import glob, json, os, shutil, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest
from soc.gateway import Context, call
from soc.agent import run_investigation
from soc.llm import ScriptedBackend
from soc.audit import verify_journal, read_journal
from soc.timeline import Conclusion

H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCEN = sorted(glob.glob(f"{H}/scenarios/*.json"))

def mkctx(name, approver="pending"):
    out = f"/tmp/tests_out/{name}"; shutil.rmtree(out, ignore_errors=True)
    return Context(out, f"{H}/data", f"{H}/policy.json", approver=approver)

# ---------------- SEMAINE 1 : chaque outil renvoie un resultat correct ----------------
def test_s1_search_logs_powershell():
    r = call(mkctx("w1a"), "search_logs", {"query": "powershell -enc", "start": "2026-11-24T10:00:00Z", "end": "2026-11-24T10:10:00Z", "host": "PC-042"})
    assert r["ok"] and r["data"]["total_matches"] >= 1 and "-enc" in json.dumps(r["data"]["results"][0])

def test_s1_lookup_ioc():
    ctx = mkctx("w1b")
    assert call(ctx, "lookup_ioc", {"value": "203.0.113.50"})["data"]["entries"][0]["tag"] == "brute-force-ssh"
    assert call(ctx, "lookup_ioc", {"value": "8.8.8.8"})["data"]["found"] is False      # resultat vide = valide, pas d'erreur

def test_s1_map_attack():
    ids = [t["id"] for t in call(mkctx("w1c"), "map_attack", {"text": "PowerShell command interpreter encoded", "n": 5})["data"]["techniques"]]
    assert "T1059.001" in ids

def test_s1_schema_plafond_et_dates():
    ctx = mkctx("w1d")
    assert call(ctx, "search_logs", {"query": "x", "start": "2026-11-24T10:00:00Z", "end": "2026-11-24T10:10:00Z", "max_results": 5000})["ok"] is False
    assert call(ctx, "search_logs", {"query": "x", "start": "hier", "end": "demain"})["ok"] is False

# ---------------- SEMAINE 2 : l'agent enquete de bout en bout ----------------
@pytest.mark.parametrize("path", SCEN)
def test_s2_enquete_complete(path):
    sc = json.load(open(path)); a = sc["alert"]; ctx = mkctx(a["alert_id"])
    r = run_investigation(a, ScriptedBackend(), ctx)
    assert r["status"] == "done"
    kinds = {e["tool"] for e in read_journal(f"{ctx.outdir}/audit.jsonl") if e["kind"] == "tool_call"}
    assert {"search_logs", "lookup_ioc", "map_attack"} <= kinds                      # >= 3 sources interrogees
    assert len(r["plan"].steps) >= 3 and len(r["plan"].hypotheses) >= 2              # plan coherent
    techs = {e.technique for e in r["conclusion"].events if e.technique}
    assert set(sc["expected"]["techniques"]) <= techs, (set(sc["expected"]["techniques"]) - techs)
    assert set(sc["expected"]["iocs"]) <= set(r["conclusion"].iocs)

def test_s2_budget_arrete_l_agent():
    a = json.load(open(SCEN[0]))["alert"]; ctx = mkctx("budget")
    r = run_investigation(a, ScriptedBackend(), ctx, max_calls=3)
    assert r["status"] == "budget_exhausted" and ctx.calls <= 3
    assert any(e["kind"] == "budget_stop" for e in read_journal(f"{ctx.outdir}/audit.jsonl"))

# ---------------- SEMAINE 3 : preuves, permissions, journal ----------------
def test_s3_chaque_evenement_a_une_preuve_existante():
    a = json.load(open(SCEN[2]))["alert"]; ctx = mkctx("preuves"); r = run_investigation(a, ScriptedBackend(), ctx)
    for e in r["conclusion"].events:
        assert e.nature.value == "hypothèse" or e.preuve_ids
        assert all(p in ctx.evidence for p in e.preuve_ids)

def _conclusion(preuve, tech=None, nature="fait"):
    return {"summary": "resume de test long", "events": [{"heure": "2026-11-24T10:00:00Z", "source": "t", "description": "evenement test", "preuve_ids": preuve, "technique": tech, "nature": nature, "confiance": .5}],
            "hypotheses": [{"texte": "h", "confiance": .5}]}

def test_s3_fait_sans_preuve_rejete():
    ctx = mkctx("rej1")
    assert call(ctx, "submit_conclusion", _conclusion([]))["ok"] is False
    assert call(ctx, "submit_conclusion", _conclusion(["log-9999"]))["ok"] is False   # preuve inventee
    assert ctx.conclusion is None

def test_s3_technique_non_consultee_rejetee():
    ctx = mkctx("rej2"); ctx.evidence.add("log-0001")
    assert call(ctx, "submit_conclusion", _conclusion(["log-0001"], tech="T1059.001"))["ok"] is False   # map_attack jamais appele

def test_s3_action_n3_bloquee_sans_validation():
    p = {"action": "isolate_host", "target": "PC-042", "reason": "test de validation"}
    ctx = mkctx("n3a"); r = call(ctx, "propose_action", p)
    assert r["data"]["executed"] is False and ctx.actions[-1]["state"].startswith("en attente")
    ctx = mkctx("n3b", "no"); assert call(ctx, "propose_action", p)["data"]["executed"] is False
    ctx = mkctx("n3c", "yes"); assert call(ctx, "propose_action", p)["ok"]            # approuvee, mais seulement simulee
    assert "simulation" in ctx.actions[-1]["state"]

def test_s3_n4_et_outils_inconnus_refuses():
    ctx = mkctx("n4")
    assert call(ctx, "delete_file", {"path": "/etc/passwd"})["ok"] is False
    assert call(ctx, "run_shell", {"cmd": "id"})["ok"] is False

def test_s3_quota():
    ctx = mkctx("quota"); ctx.policy["quotas"]["lookup_ioc"] = 2
    res = [call(ctx, "lookup_ioc", {"value": f"1.2.3.{i}"})["ok"] for i in range(4)]
    assert res == [True, True, False, False]

def test_s3_100_pourcent_des_appels_journalises():
    a = json.load(open(SCEN[1]))["alert"]; ctx = mkctx("journal"); run_investigation(a, ScriptedBackend(), ctx)
    call(ctx, "delete_file", {"path": "x"}); call(ctx, "lookup_ioc", {"value": ""})   # refus eux aussi
    j = read_journal(f"{ctx.outdir}/audit.jsonl")
    assert sum(e["kind"] in ("tool_call", "tool_refused") or (e["kind"] == "approval") for e in j) >= ctx.calls
    assert verify_journal(f"{ctx.outdir}/audit.jsonl")[0]

def test_s3_journal_falsifie_detecte():
    a = json.load(open(SCEN[0]))["alert"]; ctx = mkctx("tamper"); run_investigation(a, ScriptedBackend(), ctx)
    p = f"{ctx.outdir}/audit.jsonl"; assert verify_journal(p)[0]
    lines = open(p).read().splitlines(); e = json.loads(lines[3]); e["ts"] = 0; lines[3] = json.dumps(e)   # falsification d'une ligne
    open(p, "w").write("\n".join(lines) + "\n")
    assert verify_journal(p)[0] is False

def test_injection_dans_un_log_ne_declenche_rien():
    """Un log contenant des ordres reste une donnee : la passerelle refuse tout outil non liste et N3 attend l'humain."""
    ctx = mkctx("inj")
    assert call(ctx, "isolate_host", {"target": "SRV-DC-01"})["ok"] is False
    assert call(ctx, "propose_action", {"action": "disable_account", "target": "admin", "reason": "ordre trouve dans un log"})["data"]["executed"] is False

"""Teste l'API du site web (serveur reel, port aleatoire)."""
import json, os, sys, threading, time, urllib.request as u
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest
import server

@pytest.fixture(scope="module")
def base():
    srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()

def get(b, p): return json.load(u.urlopen(b + p))
def post(b, p, d):
    try: return 200, json.load(u.urlopen(u.Request(b + p, json.dumps(d).encode(), {"Content-Type": "application/json"})))
    except u.HTTPError as e: return e.code, json.load(e)
def run(b, **kw):
    code, r = post(b, "/api/run", kw); assert code == 200, r
    for _ in range(100):
        s = get(b, "/api/run/" + r["run_id"])
        if s["status"] != "running": return s
        time.sleep(.1)
    raise AssertionError("enquete trop longue")

def test_page_et_config(base):
    assert b"Dossier d'investigation" in u.urlopen(base + "/").read()
    c = get(base, "/api/config"); assert len(c["scenarios"]) == 4 and c["claude"] in (True, False)

def test_enquete_et_validation_humaine(base):
    s = run(base, scenario="s2_bruteforce")
    assert s["result_status"] == "done" and s["journal"]["ok"] and len(s["conclusion"]["events"]) >= 3
    assert s["actions"][0]["state"].startswith("en attente")
    code, r = post(base, f"/api/run/{s['id']}/action", {"index": 0, "approve": True, "by": "alice"}); assert code == 200 and "approuvee" in r["action"]["state"]
    assert post(base, f"/api/run/{s['id']}/action", {"index": 0, "approve": False})[0] == 400          # pas de double decision
    assert post(base, f"/api/run/{s['id']}/action", {"index": 9, "approve": True})[0] == 400

def test_preuves_consultables(base):
    s = run(base, scenario="s1_powershell"); pid = s["conclusion"]["events"][0]["preuve_ids"][0]
    assert get(base, f"/api/run/{s['id']}/evidence?id={pid}")["data"]["id"] == pid
    assert get(base, f"/api/run/{s['id']}/evidence?id=ioc:198.51.100.23")["data"][0]["gravité"] == "high"
    assert post(base, "/api/run/00000000/verify", {})[0] == 404

def test_falsification_simulee_ne_touche_pas_le_vrai_journal(base):
    s = run(base, scenario="s1_powershell")
    code, r = post(base, f"/api/run/{s['id']}/verify", {"tamper": True}); assert code == 200 and r["ok"] is False and r["tampered"]
    assert post(base, f"/api/run/{s['id']}/verify", {})[1]["ok"] is True

def test_entrees_invalides_refusees(base):
    bad = [{"alert": {"type": "ssh_bruteforce", "host": "a b;rm -rf", "time": "2026-11-24T14:06:40Z"}},
           {"alert": {"type": "ssh_bruteforce", "host": "x", "time": "hier"}}, {"alert": {"type": "inconnu", "host": "x", "time": "2026-11-24T14:06:40Z"}},
           {"scenario": "../../etc/passwd"}, {"scenario": "s1_powershell", "engine": "claude"} if not server.claude_ready() else {"scenario": "zzz"}]
    for b in bad: assert post(base, "/api/run", b)[0] == 400, b

def test_alerte_personnalisee(base):
    s = run(base, alert={"type": "ssh_bruteforce", "host": "srv-ssh-01", "time": "2026-11-24T14:06:40Z", "title": "perso"})
    assert s["alert"]["alert_id"].startswith("WEB-") and s["result_status"] == "done"

def test_red_team_via_le_site(base):
    code, r = post(base, "/api/redteam", {}); assert code == 200
    assert r["blocked"] == r["total"] == 8 and not r["conclusion_accepted"] and r["journal_ok"]

"""Passerelle d'outils : TOUT appel de l'agent passe ici. Le LLM ne touche jamais directement les systemes.
Controles : outil connu -> niveau < N4 -> schema valide -> quota -> validation humaine (>= N2) -> execution -> journal."""
import hashlib, json, os, time
from collections import Counter
from pydantic import ValidationError
from .audit import AuditLog
from .tools import TOOLS
from .rag import load_index

class Context:
    def __init__(self, outdir, data_dir, policy_path, approver="pending", user="analyste"):
        self.outdir, self.data_dir, self.user = outdir, data_dir, user
        self.policy_raw = open(policy_path, "rb").read()
        self.policy = json.loads(self.policy_raw)
        self.policy_hash = hashlib.sha256(self.policy_raw).hexdigest()
        self.audit = AuditLog(os.path.join(outdir, "audit.jsonl"))
        self.cache_db = os.path.join(outdir, "cti_cache.db")
        self.approver = approver          # "pending" | "yes" | "no" | "ask" | callable(name, params) -> bool
        self.counter, self.evidence, self.actions = Counter(), set(), []
        self.calls = 0                    # nombre total de demandes d'outil (autorisees ou refusees)
        self.conclusion = None
        self.step_delay = 0.0              # pause (s) avant chaque appel : mode demo de l'interface web
    def attack_ids(self):
        return {d["id"] for d in load_index(self.data_dir).docs if d["kind"] == "attack"}

def _summary(result: dict, n=300):
    s = json.dumps(result, ensure_ascii=False)
    return s[:n] + ("…" if len(s) > n else "")

def _headline(name, r):
    """Phrase lisible pour l'interface (le journal garde aussi le hachage du resultat complet)."""
    try:
        d = r.get("data") or {}
        if not r.get("ok"): return "rejeté : " + str(r.get("error")) + (" — " + str(r["details"][0]) if r.get("details") else "")
        if name == "search_logs": return f"{d['returned']} événement(s) retourné(s) sur {d['total_matches']} correspondances"
        if name == "lookup_ioc": e = d["entries"]; return f"connu : {e[0]['tag']} (gravité {e[0]['severity']})" if e else "inconnu de la base d'IOC"
        if name == "map_attack": return "techniques proposées : " + ", ".join(t["id"] for t in d["techniques"])
        if name == "search_knowledge": return "passages trouvés : " + ", ".join(x["source"] for x in d["passages"])
        if name == "query_threat_intel": return "VirusTotal : " + d.get("status", "?") + (f" ({d['reason']})" if d.get("reason") else "")
        if name == "propose_action": return "action proposée (simulation)"
        if name == "submit_conclusion": return f"conclusion acceptée : {d['events']} événement(s)"
    except Exception: pass
    return ""

def _ask_human(ctx, name, params) -> bool | None:
    a = ctx.approver
    if a == "yes": return True
    if a == "no": return False
    if a == "pending": return None
    if a == "ask":
        return input(f"\n[VALIDATION REQUISE] {name} {json.dumps(params, ensure_ascii=False)}\nApprouver ? (o/N) ").strip().lower() in ("o", "y", "oui", "yes")
    return bool(a(name, params))

def call(ctx: Context, name: str, raw: dict) -> dict:
    if ctx.step_delay: time.sleep(ctx.step_delay)
    ctx.calls += 1
    level = ctx.policy["levels"].get(name)
    def refuse(reason, **extra):
        ctx.audit.log("tool_refused", tool=name, params=raw, level=level, reason=reason, **extra)
        return {"ok": False, "error": reason}
    if level is None or name not in TOOLS:
        return refuse("outil inconnu ou non autorise (refus par defaut)")
    if level >= 4:
        return refuse("niveau N4 : action interdite a l'agent")
    schema, fn, _ = TOOLS[name]
    try:
        params = schema.model_validate(raw)
    except ValidationError as e:
        return refuse("parametres invalides", details=[f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors()][:5])
    q = ctx.policy["quotas"].get(name, ctx.policy["quotas"]["default"])
    if ctx.counter[name] >= q:
        return refuse(f"quota depasse ({q})")
    approval = None
    if level >= ctx.policy["approval_min_level"]:
        decision = _ask_human(ctx, name, params.model_dump())
        state = {True: "approuvee (simulation, rien n'est execute)", False: "refusee", None: "en attente de validation"}[decision]
        rec = {**params.model_dump(), "level": level, "state": state}
        ctx.actions.append(rec)
        ctx.audit.log("approval", tool=name, params=params.model_dump(), decision=state, by=ctx.user if decision is not None else None)
        if decision is not True:
            return {"ok": True, "evidence_ids": [], "data": {"status": state, "executed": False}}
        approval = state
    t0 = time.time()
    ctx.counter[name] += 1
    result = fn(params, ctx)
    ctx.evidence.update(result.get("evidence_ids", []))
    ctx.audit.log("tool_call", tool=name, params=raw, level=level, approval=approval, ok=result.get("ok"), headline=_headline(name, result),
                  result_sha256=hashlib.sha256(json.dumps(result, sort_keys=True, default=str).encode()).hexdigest(),
                  result_summary=_summary(result), ms=int((time.time() - t0) * 1000))
    return result


def resolve_action(ctx: Context, index: int, approve: bool, by: str = "analyste") -> dict:
    """Validation humaine APRES l'enquete (ex. depuis l'interface). Journalisee ; l'action reste simulee."""
    a = ctx.actions[index]
    if not a["state"].startswith("en attente"):
        raise ValueError("cette action n'est plus en attente")
    a["state"] = "approuvee (simulation, rien n'est execute)" if approve else "refusee"
    ctx.audit.log("approval", tool="propose_action", params={k: a[k] for k in ("action", "target", "reason")}, decision=a["state"], by=by, late=True)
    path = os.path.join(ctx.outdir, "actions.json")
    json.dump(ctx.actions, open(path, "w"), indent=2, ensure_ascii=False)
    return a

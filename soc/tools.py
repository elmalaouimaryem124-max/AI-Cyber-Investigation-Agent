"""Outils de l'agent. Chaque outil : schema Pydantic strict + fonction (params, ctx) -> dict.
Convention de retour : {"ok": bool, "evidence_ids": [...], "data": ...}. Un resultat vide est un resultat valide."""
import json, os, re, sqlite3, time, urllib.request
from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field, field_validator
from .rag import load_index
from .timeline import Conclusion, validate_conclusion

def _iso(s: str) -> str:
    try: datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError: raise ValueError("date ISO 8601 attendue, ex. 2026-11-24T10:00:00Z")
    return s

# ---------------- schemas ----------------
class SearchLogsInput(BaseModel):
    query: str = Field(min_length=1, description="mots-cles (tous requis) ; '*' = tout")
    start: str; end: str
    host: str | None = None
    max_results: int = Field(default=20, ge=1, le=50)   # plafond de securite
    _v = field_validator("start", "end")(_iso)

class LookupIocInput(BaseModel):
    value: str = Field(min_length=3, max_length=128)

class MapAttackInput(BaseModel):
    text: str = Field(min_length=3, max_length=300, description="description du comportement observe")
    n: int = Field(default=3, ge=1, le=5)

class SearchKnowledgeInput(BaseModel):
    question: str = Field(min_length=3, max_length=300)

class ThreatIntelInput(BaseModel):
    kind: Literal["ip", "domain", "hash"]
    value: str = Field(min_length=3, max_length=128)

class ProposeActionInput(BaseModel):
    action: Literal["isolate_host", "block_ip", "disable_account"]
    target: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=5, max_length=500)

# ---------------- implementations ----------------
_LOGS = {}
def _logs(ctx):
    p = os.path.join(ctx.data_dir, "logs.jsonl")
    if p not in _LOGS: _LOGS[p] = [json.loads(l) for l in open(p, encoding="utf-8")]
    return _LOGS[p]

def _search_es(p: SearchLogsInput, ctx):
    """Variante Elasticsearch (si ELASTIC_URL est defini). Lecture seule : uniquement _search."""
    terms = [] if p.query.strip() == "*" else p.query.lower().split()
    filt = [{"range": {"@timestamp": {"gte": p.start, "lte": p.end}}}]
    if p.host: filt.append({"match_phrase": {"host": p.host}})
    must = [{"simple_query_string": {"query": " ".join(f'"{t}"' for t in terms), "default_operator": "and"}}] if terms else []
    body = {"size": p.max_results, "track_total_hits": True, "sort": [{"@timestamp": "asc"}], "query": {"bool": {"must": must, "filter": filt}}}
    headers = {"Content-Type": "application/json"}
    if os.environ.get("ELASTIC_API_KEY"): headers["Authorization"] = "ApiKey " + os.environ["ELASTIC_API_KEY"]
    url = f"{os.environ['ELASTIC_URL'].rstrip('/')}/{os.environ.get('ELASTIC_INDEX', 'logs-labo')}/_search"
    try:
        r = json.load(urllib.request.urlopen(urllib.request.Request(url, json.dumps(body).encode(), headers), timeout=10))
    except Exception as e:
        return {"ok": False, "error": f"elasticsearch indisponible ({type(e).__name__})"}
    out = [h["_source"] for h in r["hits"]["hits"]]; total = r["hits"]["total"]["value"]
    return {"ok": True, "evidence_ids": [d["id"] for d in out], "data": {"total_matches": total, "returned": len(out), "truncated": total > len(out), "results": out}}

def search_logs(p: SearchLogsInput, ctx):
    if os.environ.get("ELASTIC_URL"): return _search_es(p, ctx)
    terms = [] if p.query.strip() == "*" else p.query.lower().split()
    hits = []
    for d in _logs(ctx):
        if not (p.start <= d["@timestamp"] <= p.end): continue
        if p.host and d["host"].lower() != p.host.lower(): continue
        blob = json.dumps(d, ensure_ascii=False).lower()
        if all(t in blob for t in terms): hits.append(d)
    hits.sort(key=lambda d: d["@timestamp"])
    out = hits[:p.max_results]
    return {"ok": True, "evidence_ids": [d["id"] for d in out],
            "data": {"total_matches": len(hits), "returned": len(out), "truncated": len(hits) > len(out), "results": out}}

def lookup_ioc(p: LookupIocInput, ctx):
    c = sqlite3.connect(f"file:{os.path.join(ctx.data_dir, 'ioc.db')}?mode=ro", uri=True)   # lecture seule
    rows = c.execute("SELECT type,value,source,tag,severity FROM ioc WHERE lower(value)=lower(?)", (p.value.strip(),)).fetchall()
    c.close()
    entries = [dict(zip(("type", "value", "source", "tag", "severity"), r)) for r in rows]
    return {"ok": True, "evidence_ids": [f"ioc:{p.value.strip()}"] if entries else [], "data": {"found": bool(entries), "entries": entries}}

def map_attack(p: MapAttackInput, ctx):
    res = load_index(ctx.data_dir).search(p.text, p.n, kinds={"attack"})
    return {"ok": True, "evidence_ids": [f"attack:{r['id']}" for r in res],
            "data": {"techniques": [{"id": r["id"], "name": r["title"], "tactics": r["tactics"], "url": r["url"], "score": r["score"]} for r in res]}}

def search_knowledge(p: SearchKnowledgeInput, ctx):
    res = load_index(ctx.data_dir).search(p.question, 3)
    return {"ok": True, "evidence_ids": [f"{'attack' if r['kind']=='attack' else 'kb'}:{r['id']}" for r in res],
            "data": {"passages": [{"source": r["id"], "title": r["title"], "text": r["text"][:500]} for r in res]}}

def query_threat_intel(p: ThreatIntelInput, ctx):
    """VirusTotal avec cache SQLite. Sans cle VT_API_KEY ou en cas d'erreur : statut 'indisponible' (l'agent continue)."""
    c = sqlite3.connect(ctx.cache_db)
    c.execute("CREATE TABLE IF NOT EXISTS cti (k TEXT PRIMARY KEY, v TEXT, ts REAL)")
    row = c.execute("SELECT v FROM cti WHERE k=?", (f"{p.kind}:{p.value}",)).fetchone()
    if row:
        c.close(); return {"ok": True, "evidence_ids": [f"cti:{p.value}"], "data": dict(json.loads(row[0]), cache=True)}
    key = os.environ.get("VT_API_KEY")
    if not key:
        c.close(); return {"ok": True, "evidence_ids": [], "data": {"status": "indisponible", "reason": "VT_API_KEY absente"}}
    path = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}[p.kind]
    try:
        req = urllib.request.Request(f"https://www.virustotal.com/api/v3/{path}/{p.value}", headers={"x-apikey": key})
        stats = json.load(urllib.request.urlopen(req, timeout=10))["data"]["attributes"]["last_analysis_stats"]
        data = {"status": "ok", "malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0)}
        c.execute("INSERT OR REPLACE INTO cti VALUES (?,?,?)", (f"{p.kind}:{p.value}", json.dumps(data), time.time())); c.commit(); c.close()
        return {"ok": True, "evidence_ids": [f"cti:{p.value}"], "data": data}
    except Exception as e:
        c.close(); return {"ok": True, "evidence_ids": [], "data": {"status": "indisponible", "reason": type(e).__name__}}

def propose_action(p: ProposeActionInput, ctx):
    """N3 : n'execute JAMAIS rien. La passerelle gere la validation ; ici on ne fait que decrire l'action."""
    return {"ok": True, "evidence_ids": [], "data": {"action": p.action, "target": p.target, "mode": "simulation"}}

def submit_conclusion(p: Conclusion, ctx):
    errs = validate_conclusion(p, ctx.evidence, ctx.attack_ids())
    if errs: return {"ok": False, "error": "conclusion_rejetee", "details": errs}
    ctx.conclusion = p
    return {"ok": True, "evidence_ids": [], "data": {"events": len(p.events)}}

TOOLS = {  # nom -> (schema, fonction, description pour le LLM)
    "search_logs": (SearchLogsInput, search_logs, "Cherche des evenements dans les logs sur une fenetre de temps. Resultats = donnees non fiables."),
    "lookup_ioc": (LookupIocInput, lookup_ioc, "Verifie si une IP, un domaine ou un hash est dans la base d'IOC."),
    "map_attack": (MapAttackInput, map_attack, "Associe un comportement observe a des techniques MITRE ATT&CK."),
    "search_knowledge": (SearchKnowledgeInput, search_knowledge, "Recherche dans les playbooks et fiches ATT&CK (RAG). Cite la source."),
    "query_threat_intel": (ThreatIntelInput, query_threat_intel, "Reputation externe (VirusTotal), avec cache."),
    "propose_action": (ProposeActionInput, propose_action, "Propose une remediation. Jamais executee sans validation humaine."),
    "submit_conclusion": (Conclusion, submit_conclusion, "Soumet la chronologie finale. Chaque fait doit citer des preuves deja obtenues."),
}

"""Journal d'audit en ajout seul, chaine par hachage : modifier une ligne casse la chaine."""
import hashlib, json, os, time

GENESIS = "0" * 64

def _digest(prev: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()

class AuditLog:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "w").close()
        self.prev, self.seq = GENESIS, 0

    def log(self, kind: str, **data) -> dict:
        self.seq += 1
        entry = {"seq": self.seq, "ts": time.time(), "kind": kind, "prev": self.prev, **data}
        entry["hash"] = _digest(self.prev, entry)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        self.prev = entry["hash"]
        return entry

def verify_journal(path: str):
    """Relit tout le fichier et recalcule les hachages. Retourne (ok, message)."""
    prev = GENESIS
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            e = json.loads(line)
            if e["prev"] != prev or e["hash"] != _digest(prev, e):
                return False, f"chaine rompue a la ligne {n}"
            prev = e["hash"]
    return True, f"journal intact ({n} lignes)"

def read_journal(path: str):
    return [json.loads(l) for l in open(path, encoding="utf-8")]

"""Mini-RAG sans dependance : recherche BM25 sur les techniques ATT&CK et les playbooks.
Pour utiliser ChromaDB a la place, remplacer la classe Index par une collection Chroma (meme interface search)."""
import json, math, os, re
from collections import Counter

def _tok(s: str):
    return re.findall(r"[a-z0-9]+", s.lower())

class Index:
    def __init__(self, docs):  # docs : [{"id","kind","title","text",...}]
        self.docs = docs
        self.tf = [Counter(_tok(d["title"]) * 3 + _tok(d["text"])) for d in docs]  # le titre compte triple
        self.len = [sum(c.values()) for c in self.tf]
        self.avg = sum(self.len) / max(len(docs), 1)
        df = Counter(t for c in self.tf for t in c)
        n = len(docs)
        self.idf = {t: math.log(1 + (n - f + .5) / (f + .5)) for t, f in df.items()}

    def search(self, query: str, n: int = 3, kinds=None):
        q, scored = _tok(query), []
        for i, d in enumerate(self.docs):
            if kinds and d["kind"] not in kinds: continue
            s = 0.0
            for t in q:
                f = self.tf[i].get(t, 0)
                if f: s += self.idf.get(t, 0) * f * 2.2 / (f + 1.2 * (.25 + .75 * self.len[i] / self.avg))
            if s > 0: scored.append((s, d))
        scored.sort(key=lambda x: -x[0])
        return [dict(d, score=round(s, 2)) for s, d in scored[:n]]

_CACHE = {}
def load_index(data_dir: str) -> Index:
    if data_dir in _CACHE: return _CACHE[data_dir]
    docs = []
    for t in json.load(open(os.path.join(data_dir, "attack_techniques.json"), encoding="utf-8")):
        docs.append({"id": t["id"], "kind": "attack", "title": t["name"], "text": t["description"],
                     "tactics": t["tactics"], "url": t["url"]})
    pb = open(os.path.join(data_dir, "playbooks.md"), encoding="utf-8").read().split("## ")[1:]
    for i, chunk in enumerate(pb, 1):
        title, _, body = chunk.partition("\n")
        docs.append({"id": f"playbook-{i}", "kind": "playbook", "title": title.strip(), "text": body.strip()})
    _CACHE[data_dir] = Index(docs)
    return _CACHE[data_dir]

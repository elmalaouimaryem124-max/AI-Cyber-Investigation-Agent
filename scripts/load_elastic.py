"""Charge data/logs.jsonl dans Elasticsearch : python scripts/load_elastic.py http://localhost:9200 [index]"""
import json, os, sys, urllib.request
url, index = sys.argv[1].rstrip("/"), (sys.argv[2] if len(sys.argv) > 2 else "logs-labo")
rows = [json.loads(l) for l in open(os.path.join(os.path.dirname(__file__), "..", "data", "logs.jsonl"), encoding="utf-8")]
bulk = "".join(json.dumps({"index": {"_index": index, "_id": d["id"]}}) + "\n" + json.dumps(d) + "\n" for d in rows)
r = json.load(urllib.request.urlopen(urllib.request.Request(f"{url}/_bulk?refresh=true", bulk.encode(), {"Content-Type": "application/x-ndjson"})))
print("erreurs :", r["errors"], "| documents :", len(rows))

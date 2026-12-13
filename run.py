"""Usage : python run.py scenarios/s1_powershell.json [--llm auto|scripted|claude] [--approve pending|ask|yes|no]"""
import argparse, json, os, sys
from soc.gateway import Context
from soc.agent import run_investigation
from soc.llm import ScriptedBackend

ap = argparse.ArgumentParser()
ap.add_argument("scenario"); ap.add_argument("--llm", default="auto"); ap.add_argument("--approve", default="pending")
a = ap.parse_args()
H = os.path.dirname(os.path.abspath(__file__))
alert = json.load(open(a.scenario))["alert"]
if a.llm == "claude" or (a.llm == "auto" and os.environ.get("ANTHROPIC_API_KEY")):
    from soc.llm import ClaudeBackend; backend = ClaudeBackend()
else:
    backend = ScriptedBackend()
ctx = Context(os.path.join(H, "out", alert["alert_id"]), os.path.join(H, "data"), os.path.join(H, "policy.json"), approver=a.approve)
r = run_investigation(alert, backend, ctx)
print(f"[{r['status']}] {alert['alert_id']} | moteur : {backend.name} | {r['calls']} appels | sortie : out/{alert['alert_id']}/")
for x in r["actions"]: print(f"  action {x['action']} -> {x['target']} : {x['state']}")

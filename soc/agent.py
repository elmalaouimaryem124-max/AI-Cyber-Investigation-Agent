"""Boucle de l'agent : plan -> (action via passerelle -> observation)* -> conclusion. Budget strict, tout est journalise."""
import json, os, time
from .gateway import Context, call
from .audit import verify_journal
from .timeline import render_report

def run_investigation(alert: dict, backend, ctx: Context, max_calls=None, max_seconds=None) -> dict:
    B = ctx.policy["budget"]; max_calls = max_calls or B["max_calls"]; max_seconds = max_seconds or B["max_seconds"]
    t0 = time.time()
    ctx.audit.log("investigation_start", alert=alert, backend=backend.name, policy_version=ctx.policy["version"], policy_sha256=ctx.policy_hash, launched_by=ctx.user)
    plan = backend.make_plan(alert)
    ctx.audit.log("plan", plan=plan.model_dump())
    last, status = [], "no_conclusion"
    for _ in range(max_calls + 5):
        calls = backend.step(alert, plan, last)
        if not calls: break
        last = []
        for c in calls:
            if ctx.calls >= max_calls or time.time() - t0 > max_seconds:
                ctx.audit.log("budget_stop", calls=ctx.calls, seconds=round(time.time() - t0, 1)); status = "budget_exhausted"; break
            last.append((c, call(ctx, c["name"], c["input"])))
        if status == "budget_exhausted" or ctx.conclusion: break
    if ctx.conclusion: status = "done"
    ctx.audit.log("investigation_end", status=status, calls=ctx.calls, seconds=round(time.time() - t0, 1))
    out = {"status": status, "calls": ctx.calls, "plan": plan, "actions": ctx.actions, "outdir": ctx.outdir}
    if ctx.conclusion:
        ok, msg = verify_journal(os.path.join(ctx.outdir, "audit.jsonl"))
        info = {"calls": ctx.calls, "journal": "audit.jsonl", "verify": msg, "policy_version": ctx.policy["version"], "policy_hash": ctx.policy_hash, "backend": backend.name}
        open(os.path.join(ctx.outdir, "rapport.md"), "w", encoding="utf-8").write(render_report(alert, plan, ctx.conclusion, ctx.actions, info))
        json.dump(ctx.conclusion.model_dump(mode="json"), open(os.path.join(ctx.outdir, "chronologie.json"), "w"), indent=2, ensure_ascii=False)
        json.dump(ctx.actions, open(os.path.join(ctx.outdir, "actions.json"), "w"), indent=2, ensure_ascii=False)
        out["conclusion"] = ctx.conclusion
    return out

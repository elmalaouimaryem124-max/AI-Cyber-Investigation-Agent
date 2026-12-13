"""Interface analyste : streamlit run app.py"""
import glob, json, os
import pandas as pd
import streamlit as st
from soc.gateway import Context, resolve_action
from soc.agent import run_investigation
from soc.llm import ScriptedBackend
from soc.audit import verify_journal, read_journal

H = os.path.dirname(os.path.abspath(__file__))
st.set_page_config(page_title="Agent d'investigation cyber", layout="wide")
st.title("Agent IA d'investigation d'incidents")
scen = {os.path.basename(p)[:-5]: p for p in sorted(glob.glob(f"{H}/scenarios/*.json"))}
with st.sidebar:
    name = st.selectbox("Alerte / scénario", list(scen))
    engine = st.radio("Moteur", ["Règles (hors-ligne)", "Claude (ANTHROPIC_API_KEY)"])
    analyst = st.text_input("Analyste", "analyste")
    go = st.button("Lancer l'enquête", type="primary")

if go:
    alert = json.load(open(scen[name]))["alert"]
    try:
        if engine.startswith("Claude"):
            from soc.llm import ClaudeBackend; backend = ClaudeBackend()
        else: backend = ScriptedBackend()
        ctx = Context(os.path.join(H, "out", "ui", alert["alert_id"]), os.path.join(H, "data"), os.path.join(H, "policy.json"), approver="pending", user=analyst)
        st.session_state.update(res=run_investigation(alert, backend, ctx), ctx=ctx, alert=alert, backend=backend.name)
    except Exception as e:
        st.error(f"Échec du lancement : {type(e).__name__}: {e}")

if "res" in st.session_state:
    res, ctx, alert = st.session_state["res"], st.session_state["ctx"], st.session_state["alert"]
    c1, c2, c3 = st.columns(3); c1.metric("Statut", res["status"]); c2.metric("Appels d'outils", f"{res['calls']} / {ctx.policy['budget']['max_calls']}"); c3.metric("Moteur", st.session_state["backend"])
    st.subheader("Alerte"); st.json(alert)
    st.subheader("Plan d'enquête"); st.write(res["plan"].model_dump())
    if res.get("conclusion"):
        c = res["conclusion"]
        st.subheader("Résumé"); st.write(c.summary)
        st.subheader("Chronologie")
        st.dataframe(pd.DataFrame([{"Heure": e.heure[11:19], "Nature": e.nature.value, "Description": e.description, "Technique": e.technique or "-", "Confiance": f"{e.confiance:.0%}", "Preuves": ", ".join(e.preuve_ids)} for e in sorted(c.events, key=lambda e: e.heure)]), use_container_width=True, hide_index=True)
        st.subheader("Hypothèses")
        for h in c.hypotheses: st.markdown(f"- **{h.texte}** ({h.confiance:.0%}) — pour : {'; '.join(h.pour) or '-'} — contre : {'; '.join(h.contre) or '-'}")
    else:
        st.warning("Aucune conclusion valide produite (voir le journal).")
    st.subheader("Actions en attente de validation humaine")
    if not ctx.actions: st.write("Aucune action proposée.")
    for i, a in enumerate(ctx.actions):
        st.write(f"**{a['action']}** → `{a['target']}` : {a['reason']}  \nÉtat : *{a['state']}*")
        if a["state"].startswith("en attente"):
            b1, b2, _ = st.columns([1, 1, 6])
            if b1.button("Approuver", key=f"ok{i}"): resolve_action(ctx, i, True, by=analyst); st.rerun()
            if b2.button("Refuser", key=f"no{i}"): resolve_action(ctx, i, False, by=analyst); st.rerun()
    st.subheader("Journal d'audit")
    ok, msg = verify_journal(os.path.join(ctx.outdir, "audit.jsonl")); (st.success if ok else st.error)(msg)
    st.dataframe(pd.DataFrame([{"n°": e["seq"], "type": e["kind"], "outil": e.get("tool", ""), "décision/résultat": e.get("decision") or e.get("reason") or e.get("result_summary", "")[:90]} for e in read_journal(os.path.join(ctx.outdir, "audit.jsonl"))]), use_container_width=True, hide_index=True)
    rp = os.path.join(ctx.outdir, "rapport.md")
    if os.path.exists(rp): st.download_button("Télécharger le rapport (Markdown)", open(rp, encoding="utf-8").read(), file_name=f"{alert['alert_id']}.md")

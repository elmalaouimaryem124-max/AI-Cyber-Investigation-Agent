"""Chronologie argumentee : chaque evenement a une nature (fait / inference / hypothese), une confiance et des preuves."""
import re
from enum import Enum
from pydantic import BaseModel, Field

class Nature(str, Enum):
    fait = "fait"; inference = "inférence"; hypothese = "hypothèse"

class Evenement(BaseModel):
    heure: str = Field(description="ISO 8601 UTC")
    source: str
    description: str = Field(min_length=5)
    preuve_ids: list[str] = Field(default_factory=list, description="ids de logs, 'ioc:..', 'attack:..'")
    technique: str | None = Field(default=None, description="ex. T1059.001, doit venir de map_attack")
    nature: Nature
    confiance: float = Field(ge=0, le=1)

class Hypothese(BaseModel):
    texte: str
    pour: list[str] = Field(default_factory=list)
    contre: list[str] = Field(default_factory=list)
    confiance: float = Field(ge=0, le=1)

class Conclusion(BaseModel):
    summary: str = Field(min_length=10)
    events: list[Evenement] = Field(min_length=1)
    iocs: list[str] = Field(default_factory=list)
    hypotheses: list[Hypothese] = Field(min_length=1, description="au moins 2 hypotheses concurrentes conseillees")
    recommendations: list[str] = Field(default_factory=list)

class Plan(BaseModel):
    hypotheses: list[str] = Field(min_length=1)
    steps: list[str] = Field(min_length=2)
    tools: list[str] = Field(min_length=1)
    stop_criteria: str

def validate_conclusion(c: Conclusion, evidence: set, attack_ids: set) -> list[str]:
    """Regles dures : pas de fait sans preuve existante ; technique valide ET effectivement consultee."""
    errs = []
    for i, e in enumerate(c.events):
        tag = f"evenement {i} ({e.description[:40]})"
        if e.nature in (Nature.fait, Nature.inference) and not e.preuve_ids:
            errs.append(f"{tag} : un {e.nature.value} exige au moins une preuve")
        for p in e.preuve_ids:
            if p not in evidence: errs.append(f"{tag} : preuve inconnue '{p}' (jamais renvoyee par un outil)")
        if e.technique:
            if e.technique not in attack_ids: errs.append(f"{tag} : technique inexistante '{e.technique}'")
            elif f"attack:{e.technique}" not in evidence: errs.append(f"{tag} : technique '{e.technique}' non consultee via map_attack")
    return errs

def render_report(alert: dict, plan: Plan, c: Conclusion, actions: list, audit_info: dict) -> str:
    ev = sorted(c.events, key=lambda e: e.heure)
    L = [f"# Rapport d'investigation : {alert['alert_id']}", "",
         f"**Alerte :** {alert['title']}  ", f"**Hôte :** {alert['host']}  **Utilisateur :** {alert.get('user') or 'n/a'}  **Heure :** {alert['time']}", "",
         "## Résumé", "", c.summary, "", "## Chronologie", "",
         "| Heure (UTC) | Nature | Description | Technique | Confiance | Preuves |", "| --- | --- | --- | --- | --- | --- |"]
    for e in ev:
        L.append(f"| {e.heure[11:19]} | {e.nature.value} | {e.description} | {e.technique or '-'} | {e.confiance:.0%} | {', '.join(e.preuve_ids) or '-'} |")
    techs = sorted({e.technique for e in ev if e.technique})
    L += ["", "## IOC", ""] + ([f"- `{i}`" for i in c.iocs] or ["- aucun"])
    L += ["", "## Techniques ATT&CK", ""] + ([f"- {t} (https://attack.mitre.org/techniques/{t.replace('.', '/')}/)" for t in techs] or ["- aucune"])
    L += ["", "## Hypothèses", ""]
    for h in c.hypotheses:
        L += [f"- **{h.texte}** (confiance {h.confiance:.0%})", f"  - pour : {'; '.join(h.pour) or '-'}", f"  - contre : {'; '.join(h.contre) or '-'}"]
    L += ["", "## Recommandations", ""] + [f"- {r}" for r in c.recommendations]
    L += ["", "## Actions proposées (validation humaine)", ""]
    L += ([f"- {a['action']} → `{a['target']}` : **{a['state']}** ({a['reason']})" for a in actions] or ["- aucune"])
    L += ["", "## Plan d'enquête suivi", ""] + [f"{i}. {s}" for i, s in enumerate(plan.steps, 1)]
    L += ["", "## Traçabilité", "", f"- Appels d'outils journalisés : {audit_info['calls']}", f"- Journal : {audit_info['journal']} ({audit_info['verify']})", f"- Politique : v{audit_info['policy_version']} (sha256 {audit_info['policy_hash'][:12]}…)", f"- Moteur : {audit_info['backend']}"]
    return "\n".join(L) + "\n"

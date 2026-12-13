# Rapport d'investigation : ALERT-S4

**Alerte :** PowerShell suspect : execution sur poste utilisateur  
**Hôte :** PC-010  **Utilisateur :** dave  **Heure :** 2026-11-24T09:30:12Z

## Résumé

PowerShell suspect : execution sur poste utilisateur sur PC-010 : aucun indicateur de compromission (pas de commande encodée, aucun IOC connu, aucune connexion suspecte). Probable faux positif.

## Chronologie

| Heure (UTC) | Nature | Description | Technique | Confiance | Preuves |
| --- | --- | --- | --- | --- | --- |
| 09:30:12 | fait | Commande observée : powershell Get-Process (sans paramètre encodé) | - | 90% | log-0041 |

## IOC

- aucun

## Techniques ATT&CK

- aucune

## Hypothèses

- **Faux positif : usage normal de PowerShell** (confiance 85%)
  - pour : Commande simple; Aucun IOC contacté
  - contre : -
- **Compromission discrète** (confiance 10%)
  - pour : -
  - contre : Aucun IOC; Aucune technique d'attaque confirmée

## Recommandations

- Clôturer l'alerte après relecture par l'analyste
- Surveiller l'hôte pendant 24 h

## Actions proposées (validation humaine)

- aucune

## Plan d'enquête suivi

1. Recuperer les logs de l'hote autour de l'alerte
2. Verifier les IOC (IP, domaines) vus dans les logs
3. Mapper les comportements sur ATT&CK
4. Proposer une remediation (validation humaine)
5. Rediger la chronologie

## Traçabilité

- Appels d'outils journalisés : 8
- Journal : audit.jsonl (journal intact (11 lignes))
- Politique : v1.0 (sha256 55638b12f6aa…)
- Moteur : scripted-playbook-v1 (sans LLM)

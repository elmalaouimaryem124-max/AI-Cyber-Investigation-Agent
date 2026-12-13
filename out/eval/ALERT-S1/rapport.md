# Rapport d'investigation : ALERT-S1

**Alerte :** PowerShell suspect : commande encodee  
**Hôte :** PC-042  **Utilisateur :** alice  **Heure :** 2026-11-24T10:02:12Z

## Résumé

PowerShell suspect : commande encodee sur PC-042 : 3 événements reconstitués, 2 IOC confirmés dans la base. L'hypothèse de compromission est la plus probable ; l'étendue (autres hôtes, données) reste à confirmer.

## Chronologie

| Heure (UTC) | Nature | Description | Technique | Confiance | Preuves |
| --- | --- | --- | --- | --- | --- |
| 10:02:11 | fait | PowerShell lancé avec une commande encodée (parent cmd.exe) | T1059.001 | 95% | log-0053, attack:T1059.001 |
| 10:02:15 | fait | powershell.exe se connecte à 198.51.100.23:443 (IOC connu : c2) | T1071.001 | 95% | log-0054, ioc:198.51.100.23, attack:T1071.001 |
| 10:03:40 | fait | Tâche planifiée créée pour relancer la commande encodée (persistance) | T1053.005 | 90% | log-0056, attack:T1053.005 |

## IOC

- `198.51.100.23`
- `evil-cdn.example`

## Techniques ATT&CK

- T1053.005 (https://attack.mitre.org/techniques/T1053/005/)
- T1059.001 (https://attack.mitre.org/techniques/T1059/001/)
- T1071.001 (https://attack.mitre.org/techniques/T1071/001/)

## Hypothèses

- **Compromission réelle : exécution encodée, C2 connu et persistance** (confiance 85%)
  - pour : PowerShell lancé avec une commande encodée (parent cmd.exe); powershell.exe se connecte à 198.51.100.23:443 (IOC connu : c2); Tâche planifiée créée pour relancer la commande encodée (persistance)
  - contre : Aucune preuve de mouvement latéral ou d'exfiltration dans la fenêtre analysée
- **Script d'administration légitime** (confiance 10%)
  - pour : Aucune preuve d'exfiltration dans la fenêtre
  - contre : PowerShell lancé avec une commande encodée (parent cmd.exe); powershell.exe se connecte à 198.51.100.23:443 (IOC connu : c2)

## Recommandations

- Valider l'action proposée (isolement ou blocage)
- Réinitialiser les identifiants concernés
- Étendre la recherche des IOC aux autres hôtes
- Conserver les logs bruts de la fenêtre

## Actions proposées (validation humaine)

- isolate_host → `PC-042` : **en attente de validation** (communication avec un IOC connu depuis ce poste)

## Plan d'enquête suivi

1. Récupérer les logs de l'hôte autour de l'alerte
2. Vérifier les IOC (IP, domaines) vus dans les logs
3. Associer les comportements à ATT&CK
4. Proposer une remédiation (validation humaine)
5. Rédiger la chronologie

## Traçabilité

- Appels d'outils journalisés : 11
- Journal : audit.jsonl (journal intact (14 lignes))
- Politique : v1.0 (sha256 55638b12f6aa…)
- Moteur : scripted-playbook-v1 (sans LLM)

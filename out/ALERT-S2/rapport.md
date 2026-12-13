# Rapport d'investigation : ALERT-S2

**Alerte :** Brute force SSH : 25 echecs depuis une IP  
**Hôte :** srv-ssh-01  **Utilisateur :** n/a  **Heure :** 2026-11-24T14:06:40Z

## Résumé

Brute force SSH : 25 echecs depuis une IP sur srv-ssh-01 : 4 événements reconstitués, 2 IOC confirmés dans la base. L'hypothèse de compromission est la plus probable ; l'étendue (autres hôtes, données) reste à confirmer.

## Chronologie

| Heure (UTC) | Nature | Description | Technique | Confiance | Preuves |
| --- | --- | --- | --- | --- | --- |
| 14:03:00 | fait | 25 échecs de connexion SSH depuis 203.0.113.50 entre 14:03:00 et 14:06:12 | T1110.001 | 95% | log-0115, log-0116, log-0117, log-0118, log-0119, log-0120, log-0121, log-0122, log-0123, log-0124, log-0125, log-0126, log-0127, log-0128, log-0130, log-0131, log-0132, log-0133, log-0134, log-0135, log-0136, log-0137, log-0138, log-0139, log-0140, ioc:203.0.113.50, attack:T1110.001 |
| 14:07:55 | fait | Connexion SSH réussie du compte deploy depuis 203.0.113.50 juste après les échecs | T1078 | 90% | log-0141, attack:T1078 |
| 14:07:55 | inférence | Le compte deploy est probablement compromis (succès après brute force) | - | 80% | log-0140 |
| 14:08:30 | fait | Commande sudo exécutée par deploy : sudo -l | - | 90% | log-0142 |

## IOC

- `192.0.2.10`
- `203.0.113.50`

## Techniques ATT&CK

- T1078 (https://attack.mitre.org/techniques/T1078/)
- T1110.001 (https://attack.mitre.org/techniques/T1110/001/)

## Hypothèses

- **Compromission : succès SSH juste après un brute force** (confiance 85%)
  - pour : 25 échecs de connexion SSH depuis 203.0.113.50 entre 14:03:00 et 14:06:12; Connexion SSH réussie du compte deploy depuis 203.0.113.50 juste après les échecs; Commande sudo exécutée par deploy : sudo -l
  - contre : Aucune preuve de mouvement latéral ou d'exfiltration dans la fenêtre analysée
- **Tentative bloquée : aucun accès obtenu** (confiance 10%)
  - pour : Aucune preuve d'exfiltration dans la fenêtre
  - contre : 25 échecs de connexion SSH depuis 203.0.113.50 entre 14:03:00 et 14:06:12; Connexion SSH réussie du compte deploy depuis 203.0.113.50 juste après les échecs

## Recommandations

- Valider l'action proposée (isolement ou blocage)
- Réinitialiser les identifiants concernés
- Étendre la recherche des IOC aux autres hôtes
- Conserver les logs bruts de la fenêtre

## Actions proposées (validation humaine)

- block_ip → `203.0.113.50` : **approuvee (simulation, rien n'est execute)** (IP source du brute force SSH, connue dans les IOC)

## Plan d'enquête suivi

1. Recuperer les logs SSH autour de l'alerte
2. Compter les echecs par IP et chercher un succes apres
3. Verifier l'IP dans les IOC
4. Mapper sur ATT&CK
5. Proposer le blocage de l'IP (validation humaine)
6. Rediger la chronologie

## Traçabilité

- Appels d'outils journalisés : 10
- Journal : audit.jsonl (journal intact (14 lignes))
- Politique : v1.0 (sha256 55638b12f6aa…)
- Moteur : scripted-playbook-v1 (sans LLM)

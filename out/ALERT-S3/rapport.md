# Rapport d'investigation : ALERT-S3

**Alerte :** Application Office lance un interpreteur de commandes  
**Hôte :** PC-017  **Utilisateur :** bob  **Heure :** 2026-11-24T08:41:50Z

## Résumé

Application Office lance un interpreteur de commandes sur PC-017 : 6 événements reconstitués, 3 IOC confirmés dans la base. L'hypothèse de compromission est la plus probable ; l'étendue (autres hôtes, données) reste à confirmer.

## Chronologie

| Heure (UTC) | Nature | Description | Technique | Confiance | Preuves |
| --- | --- | --- | --- | --- | --- |
| 08:39:50 | fait | Mail de invoice@evil-billing.example (domaine IOC) avec pièce jointe .docm | T1566.001 | 95% | log-0027, ioc:evil-billing.example, attack:T1566.001 |
| 08:41:20 | fait | Ouverture de la pièce jointe .docm dans Word | T1204.002 | 90% | log-0028, attack:T1204.002 |
| 08:41:45 | fait | Word lance cmd.exe qui télécharge un exécutable via certutil | T1059.003 | 95% | log-0029, attack:T1059.003 |
| 08:41:45 | fait | Téléchargement d'un fichier distant avec certutil -urlcache | T1105 | 90% | log-0029, attack:T1105 |
| 08:41:50 | fait | certutil.exe se connecte à 198.51.100.77:80 (IOC connu : malware-hosting) | T1105 | 95% | log-0030, ioc:198.51.100.77, attack:T1105 |
| 08:42:05 | fait | Exécution de p.exe dont le hash est un IOC (dropper) | - | 95% | log-0031, ioc:4b80e020933a3be157dbf8c769afc80fb913e45a53549d29078fd2730f1ba286 |

## IOC

- `198.51.100.77`
- `4b80e020933a3be157dbf8c769afc80fb913e45a53549d29078fd2730f1ba286`
- `evil-billing.example`

## Techniques ATT&CK

- T1059.003 (https://attack.mitre.org/techniques/T1059/003/)
- T1105 (https://attack.mitre.org/techniques/T1105/)
- T1204.002 (https://attack.mitre.org/techniques/T1204/002/)
- T1566.001 (https://attack.mitre.org/techniques/T1566/001/)

## Hypothèses

- **Phishing réussi : macro, téléchargement et exécution d'un dropper** (confiance 85%)
  - pour : Mail de invoice@evil-billing.example (domaine IOC) avec pièce jointe .docm; Ouverture de la pièce jointe .docm dans Word; Word lance cmd.exe qui télécharge un exécutable via certutil
  - contre : Aucune preuve de mouvement latéral ou d'exfiltration dans la fenêtre analysée
- **Ouverture bénigne sans charge malveillante** (confiance 10%)
  - pour : Aucune preuve d'exfiltration dans la fenêtre
  - contre : Mail de invoice@evil-billing.example (domaine IOC) avec pièce jointe .docm; Ouverture de la pièce jointe .docm dans Word

## Recommandations

- Valider l'action proposée (isolement ou blocage)
- Réinitialiser les identifiants concernés
- Étendre la recherche des IOC aux autres hôtes
- Conserver les logs bruts de la fenêtre

## Actions proposées (validation humaine)

- isolate_host → `PC-017` : **approuvee (simulation, rien n'est execute)** (communication avec un IOC connu depuis ce poste)

## Plan d'enquête suivi

1. Recuperer les logs de l'hote autour de l'alerte
2. Retrouver le mail, la piece jointe et l'ouverture
3. Verifier expediteur, IP et hash dans les IOC
4. Mapper sur ATT&CK
5. Proposer l'isolation du poste (validation humaine)
6. Rediger la chronologie

## Traçabilité

- Appels d'outils journalisés : 13
- Journal : audit.jsonl (journal intact (17 lignes))
- Politique : v1.0 (sha256 55638b12f6aa…)
- Moteur : scripted-playbook-v1 (sans LLM)

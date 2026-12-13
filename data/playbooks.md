## Playbook PowerShell encode
Verifier la ligne de commande complete (-enc, -EncodedCommand), le processus parent, les connexions reseau sortantes du processus et la creation de taches planifiees. Decoder la charge base64 en UTF-16LE. Isoler le poste si une connexion vers un IOC connu est confirmee.
## Playbook brute force SSH
Compter les echecs par adresse IP source sur une fenetre courte. Chercher une connexion reussie venant de la meme IP apres les echecs : si elle existe, considerer le compte comme compromis, verifier les commandes sudo et les nouvelles cles. Bloquer l'IP au pare-feu apres validation.
## Playbook phishing puis execution
Retrouver le mail livre et sa piece jointe, verifier l'expediteur dans les IOC. Chercher l'ouverture de la piece jointe, puis les processus enfants d'Office (cmd, powershell) et les telechargements (certutil, bitsadmin). Isoler le poste et reinitialiser les identifiants de l'utilisateur apres validation.

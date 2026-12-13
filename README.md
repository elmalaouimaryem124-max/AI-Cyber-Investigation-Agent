# Agent IA d'investigation cyber : semaines 1 à 4

## Lancer
```bash
pip install -r requirements.txt
python scripts/make_data.py              # (re)genere logs synthetiques, base IOC, scenarios
python run.py scenarios/s1_powershell.json --approve ask     # ask | pending | yes | no
python -m pytest tests -q                # 32 tests = criteres de validation des semaines 1 a 4
python evaluate.py                       # tableau de metriques + red team -> out/evaluation.md
python server.py                         # SITE WEB (http://127.0.0.1:8000) : tout se teste dans le navigateur
                                         # sous Windows : double-clic sur start.bat
streamlit run app.py                     # ancienne interface (optionnelle)
# Guide de test complet : docs/GUIDE_TEST.md
```
Sorties dans `out/<ALERT>/` : `rapport.md`, `chronologie.json`, `actions.json`, `audit.jsonl`.
Avec `ANTHROPIC_API_KEY` defini, `--llm claude` utilise un vrai LLM (memes outils, meme passerelle). Cle `VT_API_KEY` : active VirusTotal.

## Ce qui a ete fait
| Semaine | Livrable | Fichiers |
|---|---|---|
| 1 | Labo (logs, IOC, ATT&CK 706 techniques) + 3 outils a schemas Pydantic | `scripts/make_data.py`, `data/`, `soc/tools.py`, `soc/rag.py` |
| 2 | Boucle plan/action/observation, budget 30 appels / 10 min, RAG ATT&CK, CTI avec cache, plan d'enquete | `soc/agent.py`, `soc/llm.py` |
| 3 | Chronologie fait/inference/hypothese avec preuves, rapport Markdown, passerelle N0-N4, validation humaine N3, journal chaine par hachage | `soc/timeline.py`, `soc/gateway.py`, `soc/audit.py`, `policy.json` |

| 4 | Red team (LLM detourne simule), scenario faux positif, evaluation chiffree, interface Streamlit, variante Elasticsearch | `evaluate.py`, `app.py`, `soc/llm.py` (RedTeamBackend), `tests/test_semaine4.py` |

| 5 | Site web local interactif : enquete en direct, preuves cliquables, validation humaine, journal verifiable, red team, evaluation et tests depuis le navigateur | `server.py`, `web/index.html`, `start.bat`, `tests/test_web.py` |

## Ecarts avec le plan (a connaitre)
- **Elasticsearch** : Docker indisponible ici -> les logs sont lus dans `data/logs.jsonl`. `docker-compose.yml` est fourni mais NON teste ; il faudra reecrire `search_logs` avec le client Elasticsearch.
- **MISP** remplace par SQLite (`data/ioc.db`). **ChromaDB** remplace par un index BM25 sans dependance (`soc/rag.py`).
- **Logs et IOC sont synthetiques** (plages RFC 5737, domaines .example). Aucun jeu Mordor/Atomic charge. ATT&CK vient du depot officiel MITRE.
- **`ScriptedBackend`** est un enqueteur a regles, pas un LLM : il sert a tester tout le pipeline hors-ligne. **`ClaudeBackend` et VirusTotal n'ont pas ete executes** (pas de cle ici).
- Les actions N3 approuvees sont seulement **simulees**.
- Les metriques a 100 % du moteur a regles prouvent le fonctionnement de la chaine, pas la qualite d'un LLM : la vraie mesure se fait avec `--llm claude` (voir guide).
- Elasticsearch n'est teste que contre un faux serveur HTTP.
- Le site est un serveur LOCAL (127.0.0.1), sans authentification : ne pas l'exposer sur un reseau.
- La page est testee dans un navigateur simule (jsdom) et par captures avec Chromium ; essayez-la dans votre navigateur et signalez tout defaut d'affichage.

# Plateforme DevSecOps & Observabilité : Webmail

Plateforme intégrée de **sécurité applicative** (SAST, SCA, secrets, image,
DAST, politique de blocage) et de **supervision** (métriques, logs, traces,
tableaux de bord, alerting, test de charge) autour d'une application Webmail.

Architecture, choix et résultats : **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.
Déroulé de la démonstration : **[docs/DEMO.md](docs/DEMO.md)**.
Présentation : **[docs/Presentation-DevSecOps.pptx](docs/Presentation-DevSecOps.pptx)** · Guide de chaque fichier : **[docs/Guide-du-projet.pdf](docs/Guide-du-projet.pdf)**.

## Démarrage rapide

Prérequis : Docker Desktop (ou Docker + Compose v2) et Git Bash sous Windows.

```bash
cp .env.example .env            # puis adapter si besoin
docker compose up -d --build --wait
```

| Service | URL | Identifiants |
|---|---|---|
| Webmail | http://localhost:5000 | `alice` / `alice-demo`, `bob` / `bob-demo` |
| Grafana | http://localhost:3000 | `admin` / `admin` (voir `.env`) |
| Prometheus | http://localhost:9090 | |
| Alertmanager | http://localhost:9093 | |
| Pushgateway | http://localhost:9091 | |

Les tableaux de bord sont dans Grafana, dossier **DevSecOps** : *Performance*,
*Availability*, *Security*. Tous les ports sont liés à `127.0.0.1` uniquement.

### Notifications Discord

1. Discord : *Paramètres du salon → Intégrations → Webhooks → Nouveau webhook*,
   copier l'URL.
2. Coller l'URL seule dans `alertmanager/discord_webhook_url` (fichier ignoré
   par Git).
3. Dans `.env` : `DISCORD_WEBHOOK_FILE=./alertmanager/discord_webhook_url`
4. `docker compose up -d alertmanager` puis `bash scripts/demo/test_alert.sh`.

## Pipeline CI/CD

`.github/workflows/security.yml` se déclenche sur chaque push, sur les pull
requests vers `main` et manuellement :

```
tests ─► build ─► Trivy ─┐
SAST (Semgrep) ──────────┤
Secrets (Gitleaks) ──────┼─► security-gate ─► déploiement de test ─► ZAP + k6 ─► décision DAST
SCA (pip-audit) ─────────┘   (policy.yml)
```

La politique (`security/policy.yml`) bloque toute vulnérabilité **critical**
ou **high**, et plus de 10 alertes ZAP **medium**. Le résumé de chaque
exécution affiche le tableau des findings. Les rapports sont téléchargeables
dans les artefacts.

**Recommandé :** dans *Settings → Branches → Branch protection rules* de
`main`, rendre obligatoires les checks `security-gate`, `tests` et
`deploy-dast`.

## Commandes utiles

```bash
bash scripts/local_scan.sh --with-dast   # mêmes scans qu'en CI + envoi dans Grafana
bash scripts/load_test.sh load           # charge k6 (smoke | load | stress)
bash scripts/demo/brute_force.sh         # déclenche l'alerte BruteForceSuspected
bash scripts/demo/test_alert.sh          # teste la notification Discord
bash scripts/demo/inject_vuln.sh all     # scénario : vulnérabilité + secret sur une branche
GITHUB_TOKEN=... bash scripts/push_ci_results.sh   # résultat de la dernière pipeline → Grafana
```

Tests unitaires :

```bash
cd app && pip install -r requirements-dev.txt && python -m pytest -q tests
```

# Scénarios de validation et de démonstration

Pré-requis : la pile tourne (`docker compose up -d --build --wait`), Grafana
est ouvert sur http://localhost:3000 (dossier **DevSecOps**) et l'onglet
*Actions* du dépôt GitHub est ouvert.

## Scénario 1 : vulnérabilité détectée et pipeline bloquée

| # | Étape du cahier des charges | Action | Résultat attendu |
|---|---|---|---|
| 1 | Introduire une vulnérabilité | `bash scripts/demo/inject_vuln.sh all` | Branche `demo/vulnerable` : route `/ping` avec injection de commande OS (CWE-78) et jeton GitHub en dur (CWE-798) |
| 2 | Commit dans le dépôt | (fait par le script) | `git log -1` |
| 3 | Déclenchement automatique | `git push -u origin demo/vulnerable` | Une exécution « DevSecOps Pipeline » démarre |
| 4 | Analyse SAST | job `sast` | Rapport `semgrep.json` / SARIF |
| 5 | Détection et classification | job `security-gate` | Semgrep : 2 **high** (`subprocess-injection`, `dangerous-subprocess-use`) ; Gitleaks : 1 **critical** (`github-pat`) |
| 6 | Rapport et politique de blocage | résumé de l'exécution + artefact `security-gate` | **Security gate: BLOCKED**, le job `deploy-dast` ne s'exécute pas |
| 6b | Visualisation | `GITHUB_TOKEN=... bash scripts/push_ci_results.sh` (ou `bash scripts/local_scan.sh` sur la branche) | Tableau de bord *Security* : **BLOCKED** ; alerte `SecurityPipelineBlocked` sur Discord |

Nettoyage :

```bash
git checkout main
git branch -D demo/vulnerable
git push origin --delete demo/vulnerable
```

## Scénario 2 : déploiement de test et DAST

| # | Étape | Action | Résultat attendu |
|---|---|---|---|
| 7 | Déployer en environnement de test | push sur `main` (code sain) | `security-gate` PASSED → job `deploy-dast` : `docker compose up` |
| 8 | Scan DAST OWASP ZAP | job `deploy-dast` | Artefact `report-dast` : `zap.html`, `zap.json` ; décision DAST dans le résumé |

En local : `bash scripts/local_scan.sh --with-dast` puis ouvrir `reports/zap.html`.

## Scénario 3 : charge et supervision des performances

| # | Étape | Action | Résultat attendu |
|---|---|---|---|
| 9 | Générer une charge artificielle | `bash scripts/load_test.sh load` (~6 min, jusqu'à 50 utilisateurs virtuels) | Résumé k6 : p95, taux d'erreur, seuils |
| 10 | Observer CPU, RAM, temps de réponse | Grafana → *Webmail - Performance* | Montée du débit, latence p95/p99, CPU/RAM du conteneur `webapp`, CPU/RAM de l'hôte |

Pour aller plus loin : `bash scripts/load_test.sh stress` (200 utilisateurs
virtuels) fait monter la latence et peut déclencher `HighLatency`,
`HighContainerCPU` ou `TrafficAnomaly`. Cliquer sur un point (exemplar) du
graphique de latence ouvre la trace dans Tempo, puis « Logs for this span »
affiche les logs de la requête.

## Scénario 4 : détection d'incident et notification

| Action | Résultat attendu |
|---|---|
| `bash scripts/demo/brute_force.sh` | ~1 min plus tard : `BruteForceSuspected` (critical) sur Discord ; tableau de bord *Security* : pic d'échecs de connexion, IP source dans le panneau Loki |
| `docker compose stop webapp` | 30 s plus tard : `WebmailDown` (critical) sur Discord ; *Availability* passe à DOWN. Puis `docker compose start webapp` → notification « RESOLVED » |
| `bash scripts/demo/test_alert.sh` | Notification de test sur Discord |

# Architecture technique et justification des choix

Plateforme intégrée de sécurité applicative (DevSecOps) et d'observabilité
(métriques, logs, traces, alerting) autour d'une application **Webmail**.

Les deux volets ne sont pas deux projets séparés : ils partagent le même
dépôt Git, la même image Docker, le même environnement de test
(`docker-compose.yml`) et le même Grafana. Les résultats de la chaîne CI/CD
(vulnérabilités, décision de la politique) sont envoyés à Prometheus et
affichés à côté des métriques d'exécution.

## 1. Vue d'ensemble

```mermaid
flowchart LR
  dev[Développeur] -->|commit / PR / push main| gh[(GitHub)]

  subgraph CI["Bloc 1 : CI/CD GitHub Actions"]
    direction TB
    t[Tests pytest]
    sast[SAST Semgrep]
    sec[Secrets Gitleaks]
    sca[SCA pip-audit]
    build[Build image Docker] --> trivy[Scan image Trivy]
    gate{{Security gate<br/>security/policy.yml}}
    deploy[Déploiement env. de test<br/>docker compose]
    dast[DAST OWASP ZAP]
    k6[Test de charge k6]
    t --> build
    sast & sec & sca & trivy --> gate
    gate -->|PASS| deploy --> dast & k6
    gate -->|BLOCK| stop[(Pipeline bloquée)]
  end
  gh --> CI

  subgraph RUN["Bloc 2 : Webmail en environnement de test"]
    app[Webmail Flask<br/>gunicorn]
    alloy[Grafana Alloy<br/>collecteur logs + traces]
    ne[node-exporter<br/>CPU/RAM hôte]
    cad[cAdvisor<br/>CPU/RAM conteneurs]
    bb[blackbox-exporter<br/>disponibilité]
    app -- stdout JSON --> alloy
    app -- OTLP traces --> alloy
  end

  subgraph OBS["Bloc 3 : Analyse, visualisation, alerting"]
    prom[(Prometheus)]
    loki[(Loki)]
    tempo[(Tempo)]
    pgw[Pushgateway]
    am[Alertmanager]
    graf[Grafana<br/>3 tableaux de bord]
    discord([Discord])
  end

  app -- /metrics --> prom
  ne & cad & bb --> prom
  alloy --> loki
  alloy --> tempo
  tempo -- span metrics --> prom
  gate -- résultats sécurité --> pgw --> prom
  prom -- règles d'alerte --> am --> discord
  prom & loki & tempo --> graf
```

## 2. Composants et justification

### 2.1 Application cible : Webmail simplifié (Flask)

| Fonction | Route | Intérêt sécurité / performance |
|---|---|---|
| Authentification | `/login`, `/logout` | Force brute, gestion de session, CSRF |
| Boîte de réception / envoyés | `/inbox`, `/sent` | Contrôle d'accès |
| Lecture d'un message | `/email/<id>` | IDOR (accès au message d'un autre) |
| Rédaction | `/compose` | XSS stocké, CSRF, validation des entrées |
| Recherche | `/search` | Injection SQL |
| Supervision | `/health`, `/metrics` | Sonde de disponibilité, métriques |

**Pourquoi un Webmail développé plutôt que Roundcube ?** Le code est petit et
entièrement maîtrisé : on peut y injecter une vulnérabilité et voir le SAST la
détecter. L'instrumentation (métriques métier, logs JSON, traces
OpenTelemetry) est native, et Semgrep, pip-audit et pytest s'appliquent
directement (Roundcube est en PHP et nécessite un serveur IMAP/SMTP).

Mesures de sécurité intégrées : mots de passe hachés (Werkzeug/PBKDF2),
requêtes SQL paramétrées, échappement automatique Jinja2, jeton CSRF sur tous
les formulaires, contrôle d'accès par propriétaire, protection contre les
redirections ouvertes, en-têtes de sécurité (CSP, X-Frame-Options, COOP/COEP,
nosniff…), cookies `HttpOnly`/`SameSite`, conteneur non-root, image patchée.

### 2.2 Chaîne CI/CD : GitHub Actions (`.github/workflows/security.yml`)

Déclencheurs : `push` sur toutes les branches, `pull_request` vers `main`,
lancement manuel.

| Étape | Outil | Justification |
|---|---|---|
| Tests automatisés | **pytest** | 13 tests fonctionnels et de sécurité (CSRF, XSS, IDOR, open redirect, en-têtes) |
| SAST | **Semgrep** (règles `security-audit`, `python`, `flask`, `owasp-top-ten`) | Open source, rapide, règles spécifiques Flask, sortie JSON + SARIF (onglet Security de GitHub) |
| Secrets | **Gitleaks** sur tout l'historique de la branche | Détecte les secrets même supprimés dans un commit ultérieur |
| SCA | **pip-audit** | Base OSV/PyPA, résout les dépendances transitives |
| Conteneur | **Trivy** sur l'image construite | Vulnérabilités des paquets OS de l'image (« application déployée ») |
| Décision | **`scripts/security_gate.py`** + **`security/policy.yml`** | Une politique unique et versionnée pour tous les outils |
| Déploiement de test | **docker compose** (pile complète) | Même environnement qu'en local |
| DAST | **OWASP ZAP** baseline | Scanner dynamique de référence (exigé par le cahier des charges) |
| Performance | **k6** profil `smoke` | Seuils p95 < 500 ms, erreurs < 1 % |

Toutes les actions GitHub sont épinglées par SHA de commit, et les images
Docker par version. Cela protège contre les attaques de la chaîne
d'approvisionnement (une règle Semgrep le vérifie).

### 2.3 Gestion des vulnérabilités et règles de décision

Chaque rapport est normalisé dans une échelle commune :
`critical / high / medium / low / info`.

| Outil | Correspondance |
|---|---|
| Semgrep | ERROR → high, WARNING → medium, INFO → low |
| Gitleaks | tout secret → critical |
| pip-audit | CVE avec correctif → high, sans correctif → medium |
| Trivy | sévérité CVSS fournie (vulnérabilités corrigeables uniquement) |
| ZAP | riskcode 3/2/1/0 → high/medium/low/info |

Règles de `security/policy.yml` :

* **critical ou high > 0 → blocage** (tous les outils) ;
* **DAST : plus de 10 alertes medium → blocage** ;
* medium / low → avertissement seulement (visible dans le rapport et Grafana).

Le job `security-gate` publie un tableau récapitulatif dans le résumé de
l'exécution GitHub, ainsi que les artefacts `security-metrics.prom` et
`security-findings.json`. Le job de déploiement ne s'exécute que si la
politique est respectée. Les exceptions sont explicites et justifiées dans le
code (`# nosemgrep` avec commentaire).

### 2.4 Observabilité

| Besoin | Outil | Justification |
|---|---|---|
| Métriques applicatives (RED + métier) | `prometheus_client` dans l'app | Latence (histogramme), débit, erreurs par endpoint, connexions réussies/échouées, emails envoyés |
| Infrastructure (hôte) | **node-exporter** | CPU, RAM, disque de l'hôte |
| Conteneurs | **cAdvisor** | CPU/RAM par conteneur (exigé pour le scénario k6) |
| Disponibilité | **blackbox-exporter** | Sonde HTTP externe de `/health`, temps de réponse par phase |
| Stockage des métriques | **Prometheus** | Standard, PromQL, règles d'alerte |
| Collecte logs + traces | **Grafana Alloy** | Un seul collecteur (successeur de Promtail, qui est déprécié) : découverte Docker pour les logs, récepteur OTLP pour les traces |
| Logs | **Loki** | Logs JSON structurés, labels `level` et `event` |
| Traces | **OpenTelemetry** + **Tempo** | Traces Flask + SQLite ; Tempo génère les métriques des spans et le graphe de services |
| Résultats CI | **Pushgateway** | Point d'entrée des métriques de sécurité de la pipeline |
| Visualisation | **Grafana** (provisionné) | Sources de données et tableaux de bord versionnés dans le dépôt |
| Alerting | **Alertmanager → Discord** | Regroupement, inhibition, notifications de résolution |

**Corrélation métriques ↔ logs ↔ traces** : chaque ligne de log contient le
`trace_id` de la requête. Dans Grafana, un clic sur un log ouvre la trace
(Loki → Tempo), une trace affiche ses logs (Tempo → Loki), et les points
(exemplars) des graphiques de latence ouvrent la trace correspondante.

### 2.5 Tableaux de bord (dossier Grafana « DevSecOps »)

* **Webmail - Performance** : débit, latence p50/p95/p99 avec exemplars,
  latence par endpoint, codes HTTP, CPU/RAM des conteneurs et de l'hôte,
  activité métier, score d'anomalie, traces les plus lentes.
* **Webmail - Availability** : état de la sonde, disponibilité sur 24 h,
  temps de réponse, état des cibles, alertes actives, volume de logs par
  niveau, warnings/erreurs.
* **Webmail - Security** : dernier résultat de la pipeline (PASSED/BLOCKED),
  vulnérabilités par outil et sévérité, décision par outil, tentatives de
  connexion, 4xx/5xx, échecs de connexion par IP (Loki), événements de
  sécurité.

### 2.6 Alerting et détection d'anomalies (`prometheus/rules/alerts.yml`)

| Alerte | Condition | Sévérité |
|---|---|---|
| WebmailDown | sonde `/health` en échec pendant 30 s | critical |
| TargetDown | cible Prometheus injoignable pendant 1 min | warning |
| HighLatency | p95 > 500 ms pendant 2 min | warning |
| HighErrorRate | > 5 % de réponses 5xx | critical |
| HighContainerCPU | CPU du conteneur webapp > 80 % | warning |
| HighHostMemory | RAM de l'hôte > 90 % | warning |
| **TrafficAnomaly** | z-score du débit > 3 par rapport à la dernière heure | warning |
| **LatencyAnomaly** | p95 > 3 × sa moyenne sur 1 h | warning |
| BruteForceSuspected | > 10 échecs de connexion en 1 min | critical |
| ClientErrorSpike | > 5 réponses 4xx/s (scan probable) | warning |
| SecurityPipelineBlocked | la dernière pipeline a été bloquée | critical |

La détection d'anomalies est statistique (z-score sur une fenêtre glissante).
Elle s'adapte au trafic habituel au lieu d'utiliser un seuil fixe.
Alertmanager inhibe les alertes de performance quand le Webmail est
indisponible, pour éviter le bruit.

## 3. Arborescence

```
app/                    Webmail (Flask), Dockerfile, tests pytest
  telemetry.py          métriques, logs JSON, traces OpenTelemetry
.github/workflows/      pipeline DevSecOps
security/policy.yml     politique de gestion des vulnérabilités
scripts/
  security_gate.py      normalisation des rapports + décision + Pushgateway
  local_scan.sh         mêmes scans qu'en CI, en local (Docker)
  load_test.sh          test de charge k6
  push_ci_results.sh    importe le résultat de la dernière pipeline dans Grafana
  demo/                 scénarios de démonstration
load/webmail.js         scénario k6 (smoke / load / stress)
prometheus/             configuration + règles d'alerte
alertmanager/           routage des notifications (Discord)
alloy/ loki/ tempo/     collecteur, logs, traces
blackbox/               sonde de disponibilité
grafana/                sources de données + tableaux de bord provisionnés
```

## 4. Résultats obtenus (exécution locale du 02/12/2026)

| Contrôle | Résultat |
|---|---|
| Tests pytest | 14/14 réussis |
| Semgrep | 0 vulnérabilité |
| Gitleaks | 0 secret |
| pip-audit | 0 vulnérabilité |
| Trivy (image) | 0 critical/high corrigeable (5 medium, 1 low) |
| OWASP ZAP baseline | 0 high/medium/low (5 informatifs) |
| k6 smoke (5 VU) | p95 = 63 ms, 0 % d'erreurs, 100 % de vérifications |
| Injection d'une commande OS (`/ping`) | **2 findings high → pipeline BLOQUÉE** |
| Ajout d'un jeton GitHub en dur | **Gitleaks `github-pat` (critical) → BLOQUÉE** |
| Attaque par force brute simulée | Alerte `BruteForceSuspected` déclenchée et routée vers Discord |
| Pipeline GitHub sur la branche vulnérable (run 46922161362) | `security-gate` en échec, `deploy-dast` **non exécuté** |

### Scénario 3 : ce que le test de charge a révélé

Profil `load` de k6 : 50 utilisateurs virtuels pendant 6 minutes, même base de
données à chaque essai.

| Essai | p95 | Moyenne | Erreurs | Débit | CPU max | Constat |
|---|---|---|---|---|---|---|
| 1 | 2,10 s | 403 ms | 0 % | 39 req/s | 1,67 cœur | `/inbox`, `/sent`, `/search` affichaient tous les emails (600+ par boîte) |
| 2 (pagination + index) | 72 ms | 33 ms | 0,12 % | 70 req/s | 1,02 cœur | HTTP 500 : `sqlite3.OperationalError: database is locked` (vu dans Loki, relié à la trace) |
| 3 (SQLite en mode WAL) | **71 ms** | **14 ms** | **0 %** | **73,5 req/s** | 1,04 cœur | seuils k6 respectés, aucun log d'erreur |

Les deux problèmes ont été trouvés grâce à la plateforme : les tableaux de bord
pour la latence par endpoint et le CPU, puis les logs et les traces pour
l'erreur SQLite. Ils ont été corrigés et vérifiés en relançant le même test.

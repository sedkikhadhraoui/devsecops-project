#!/usr/bin/env bash
# Run the same security scanners as the CI pipeline, locally (Docker only),
# apply security/policy.yml and push the results to the local Pushgateway
# so they appear on the Grafana "Webmail - Security" dashboard.
#   usage: scripts/local_scan.sh [--with-dast]
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd -W 2>/dev/null || pwd)"     # Windows path under Git Bash
export MSYS_NO_PATHCONV=1
mkdir -p reports && chmod 777 reports

echo "==> SAST (Semgrep)"
docker run --rm -v "$ROOT:/src" -w /src semgrep/semgrep semgrep scan --metrics=off --quiet \
  --config p/security-audit --config p/python --config p/flask --config p/owasp-top-ten \
  --json-output=reports/semgrep.json >/dev/null

echo "==> Secrets (Gitleaks, full history + working tree)"
docker run --rm -v "$ROOT:/repo" zricethezav/gitleaks:v8.30.1 git /repo --no-banner \
  --log-opts=HEAD --redact --exit-code 0 --report-format json --report-path /repo/reports/gitleaks.json
docker run --rm -v "$ROOT:/repo" zricethezav/gitleaks:v8.30.1 dir /repo/app --no-banner \
  --redact --exit-code 0 --report-format json --report-path /repo/reports/gitleaks-dir.json
# merge both reports
docker run --rm -v "$ROOT/reports:/r" python:3.12-slim python -I -c \
  "import json;a=json.load(open('/r/gitleaks.json'));b=json.load(open('/r/gitleaks-dir.json'));json.dump(a+b,open('/r/gitleaks.json','w'))"
rm -f reports/gitleaks-dir.json

echo "==> SCA (pip-audit)"
docker run --rm -v "$ROOT:/src" -w /src python:3.12-slim sh -c \
  "pip install -q pip-audit >/dev/null 2>&1; pip-audit -r app/requirements.txt -f json -o reports/pip-audit.json" || true

echo "==> Container image (Trivy)"
docker build -q -t webmail:local app >/dev/null
docker run --rm -v //var/run/docker.sock:/var/run/docker.sock -v "$ROOT/reports:/out" \
  aquasec/trivy:0.77.0 image --quiet --ignore-unfixed --scanners vuln --format json \
  -o /out/trivy.json webmail:local

ONLY="sast,secrets,sca,image"
if [[ "${1:-}" == "--with-dast" ]]; then
  echo "==> DAST (OWASP ZAP baseline on http://localhost:5000)"
  docker run --rm --network host -v "$ROOT/reports:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:2.17.1 \
    zap-baseline.py -t http://localhost:5000/login -J zap.json -r zap.html -I >/dev/null
  ONLY="$ONLY,dast"
fi

echo "==> Security gate"
docker run --rm --network host -v "$ROOT:/src" -w /src python:3.12-slim sh -c \
  "pip install -q pyyaml >/dev/null 2>&1; python scripts/security_gate.py --only $ONLY --push http://localhost:9091"

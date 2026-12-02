#!/usr/bin/env bash
# Validation scenario: introduce vulnerabilities on a demo branch and commit.
#   usage: scripts/demo/inject_vuln.sh [sast|secret|all]   (default: all)
# Then:  git push -u origin demo/vulnerable   -> the pipeline is BLOCKED.
# Clean up: git checkout main && git branch -D demo/vulnerable
#           (and git push origin --delete demo/vulnerable)
set -euo pipefail
cd "$(dirname "$0")/../.."
KIND="${1:-all}"
git checkout -b demo/vulnerable 2>/dev/null || git checkout demo/vulnerable

if [[ "$KIND" == "sast" || "$KIND" == "all" ]]; then
  cat >> app/app.py <<'PY'


# --- DEMO: intentionally vulnerable endpoint (OS command injection, CWE-78)
import subprocess  # noqa: E402

from flask import request as _req  # noqa: E402


def register_demo_routes(app):
    @app.route("/ping")
    def ping():
        host = _req.args.get("host", "127.0.0.1")
        return subprocess.getoutput(f"ping -c 1 {host}")
PY
  git add app/app.py
fi

if [[ "$KIND" == "secret" || "$KIND" == "all" ]]; then
  # Random, realistic-looking (but fake) GitHub token: never a real secret
  # (|| true: tr gets SIGPIPE when head exits, which pipefail would report)
  fake="ghp_$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null | head -c 36 || true)"
  printf '# DEMO: hardcoded credential (CWE-798)\nGITHUB_TOKEN = "%s"\n' "$fake" > app/demo_config.py
  git add app/demo_config.py
fi

git commit -m "demo: introduce vulnerabilities ($KIND)"
echo
echo "Committed on branch demo/vulnerable. Push it to trigger the pipeline:"
echo "    git push -u origin demo/vulnerable"

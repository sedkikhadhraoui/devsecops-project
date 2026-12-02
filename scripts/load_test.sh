#!/usr/bin/env bash
# Generate artificial load on the Webmail with k6.
#   usage: scripts/load_test.sh [smoke|load|stress]   (default: load)
# Watch Grafana > DevSecOps > "Webmail - Performance" while it runs.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd -W 2>/dev/null || pwd)"
MSYS_NO_PATHCONV=1 docker run --rm --network host -v "$ROOT/load:/load" \
  -e PROFILE="${1:-load}" -e BASE_URL="${BASE_URL:-http://localhost:5000}" \
  grafana/k6:2.4.0 run /load/webmail.js

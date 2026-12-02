#!/usr/bin/env bash
# Download the "security-gate" artifact of the latest GitHub Actions run and
# push its metrics to the local Pushgateway (Grafana Security dashboard).
#   usage: GITHUB_TOKEN=<token with actions:read> scripts/push_ci_results.sh [owner/repo]
set -euo pipefail
REPO="${1:-$(git remote get-url origin | sed -E 's#.*github.com[:/](.*)\.git#\1#')}"
: "${GITHUB_TOKEN:?set GITHUB_TOKEN (fine-grained token, Actions: read)}"
API="https://api.github.com/repos/$REPO"
AUTH=(-H "Authorization: Bearer $GITHUB_TOKEN" -H "Accept: application/vnd.github+json")
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

url=$(curl -sf "${AUTH[@]}" "$API/actions/artifacts?name=security-gate&per_page=1" \
      | grep -o '"archive_download_url": *"[^"]*"' | head -1 | cut -d'"' -f4)
[[ -n "$url" ]] || { echo "no security-gate artifact found"; exit 1; }
curl -sfL "${AUTH[@]}" -o "$TMP/a.zip" "$url"
unzip -q "$TMP/a.zip" -d "$TMP"
curl -sf -X PUT --data-binary @"$TMP/security-metrics.prom" \
  http://localhost:9091/metrics/job/security_pipeline/stage/build
echo "pushed CI results of $REPO to the Pushgateway"

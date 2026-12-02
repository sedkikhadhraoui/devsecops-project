#!/usr/bin/env bash
# Simulate a brute-force attack on /login (fires the BruteForceSuspected alert
# after ~1 minute, visible on the Security dashboard and in Discord).
set -euo pipefail
BASE="${BASE_URL:-http://localhost:5000}"
JAR="$(mktemp)"; trap 'rm -f "$JAR"' EXIT
for i in $(seq 1 "${1:-40}"); do
  token=$(curl -s -c "$JAR" -b "$JAR" "$BASE/login" | grep -o 'name="csrf_token" value="[^"]*"' | cut -d'"' -f4)
  code=$(curl -s -o /dev/null -w '%{http_code}' -c "$JAR" -b "$JAR" \
    --data-urlencode "username=alice" --data-urlencode "password=guess$i" \
    --data-urlencode "csrf_token=$token" "$BASE/login")
  echo "attempt $i -> HTTP $code"
done

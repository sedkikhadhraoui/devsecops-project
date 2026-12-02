#!/usr/bin/env bash
# Send a test alert straight to Alertmanager to check the Discord channel.
set -euo pipefail
curl -sf -X POST -H 'Content-Type: application/json' http://localhost:9093/api/v2/alerts -d '[{
  "labels": {"alertname": "DiscordTest", "severity": "warning", "category": "test"},
  "annotations": {"summary": "Test notification from the DevSecOps platform",
                  "description": "If you can read this, Alertmanager -> Discord works."}
}]'
echo "test alert sent; it should reach Discord in ~10s"

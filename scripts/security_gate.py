#!/usr/bin/env python3
"""Security gate: normalise scanner reports, apply security/policy.yml.

Reads any of these files from --reports (missing ones are skipped):
    semgrep.json  (sast)     gitleaks.json (secrets)   pip-audit.json (sca)
    trivy.json    (image)    zap.json      (dast)

Outputs:
    - a Markdown summary (stdout, and $GITHUB_STEP_SUMMARY when set)
    - security-metrics.prom (Prometheus text format) in --out
    - security-findings.json (normalised findings) in --out
    - optional push of the metrics to a Prometheus Pushgateway (--push URL)
Exit code 1 when the policy blocks the pipeline.
"""
import argparse
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

import yaml

SEVERITIES = ["critical", "high", "medium", "low", "info"]


# ------------------------------------------------------------------ parsers
def parse_sast(data, smap):
    for r in data.get("results", []):
        yield {
            "severity": smap.get(r["extra"].get("severity"), "medium"),
            "rule": r["check_id"].split(".")[-1],
            "location": f'{r["path"]}:{r["start"]["line"]}',
            "message": r["extra"].get("message", "").strip()[:200],
        }


def parse_secrets(data, _smap):
    for r in data or []:
        yield {
            "severity": "critical",
            "rule": r.get("RuleID"),
            "location": f'{r.get("File")}:{r.get("StartLine")} '
                        f'(commit {str(r.get("Commit"))[:8]})',
            "message": r.get("Description", ""),
        }


def parse_sca(data, _smap):
    deps = data.get("dependencies", []) if isinstance(data, dict) else data
    for dep in deps:
        for v in dep.get("vulns", []):
            fix = ", ".join(v.get("fix_versions", [])) or "none"
            yield {
                "severity": "high" if v.get("fix_versions") else "medium",
                "rule": v["id"],
                "location": f'{dep["name"]}=={dep["version"]}',
                "message": f"fixed in: {fix}",
            }


def parse_image(data, smap):
    for res in data.get("Results", []) or []:
        for v in res.get("Vulnerabilities", []) or []:
            yield {
                "severity": smap.get(v.get("Severity"), "info"),
                "rule": v["VulnerabilityID"],
                "location": f'{v["PkgName"]} {v.get("InstalledVersion", "")}',
                "message": f'{v.get("Title", "")[:120]} '
                           f'(fixed in {v.get("FixedVersion") or "n/a"})',
            }


def parse_dast(data, smap):
    for site in data.get("site", []):
        for a in site.get("alerts", []):
            yield {
                "severity": smap.get(str(a.get("riskcode")), "info"),
                "rule": f'zap-{a.get("pluginid")}',
                "location": f'{site.get("@name")} ({a.get("count", "?")} urls)',
                "message": a.get("alert", a.get("name", "")),
            }


TOOLS = {
    "sast": ("semgrep.json", parse_sast, "Semgrep (SAST)"),
    "secrets": ("gitleaks.json", parse_secrets, "Gitleaks (secrets)"),
    "sca": ("pip-audit.json", parse_sca, "pip-audit (SCA)"),
    "image": ("trivy.json", parse_image, "Trivy (container image)"),
    "dast": ("zap.json", parse_dast, "OWASP ZAP (DAST)"),
}


# ------------------------------------------------------------------ policy
def thresholds(policy, tool):
    t = dict(policy.get("default", {}))
    t.update((policy.get("tools", {}) or {}).get(tool) or {})
    return t


def evaluate(counts, limits):
    """Return the list of severities whose limit is exceeded."""
    broken = []
    for sev in SEVERITIES:
        limit = limits.get(sev)
        if limit is not None and counts.get(sev, 0) > limit:
            broken.append(sev)
    return broken


# ------------------------------------------------------------------ output
def esc(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def to_prometheus(results):
    commit = os.environ.get("GITHUB_SHA", "local")[:12]
    branch = os.environ.get("GITHUB_REF_NAME", "local")
    run = os.environ.get("GITHUB_RUN_NUMBER", "0")
    lines = [
        "# TYPE security_findings gauge",
        "# HELP security_findings Findings by tool and severity",
    ]
    for tool, r in results.items():
        for sev in SEVERITIES:
            lines.append(
                f'security_findings{{tool="{tool}",severity="{sev}"}} '
                f'{r["counts"].get(sev, 0)}'
            )
    lines += ["# TYPE security_gate_passed gauge",
              "# HELP security_gate_passed 1 if the tool passes the policy"]
    for tool, r in results.items():
        lines.append(
            f'security_gate_passed{{tool="{tool}"}} {0 if r["broken"] else 1}'
        )
    blocked = any(r["broken"] for r in results.values())
    lines += [
        "# TYPE security_pipeline_blocked gauge",
        f"security_pipeline_blocked {1 if blocked else 0}",
        "# TYPE security_pipeline_last_run_timestamp_seconds gauge",
        f"security_pipeline_last_run_timestamp_seconds {int(time.time())}",
        "# TYPE security_pipeline_info gauge",
        f'security_pipeline_info{{commit="{esc(commit)}",'
        f'branch="{esc(branch)}",run="{esc(run)}"}} 1',
    ]
    return "\n".join(lines) + "\n"


def to_markdown(results):
    blocked = any(r["broken"] for r in results.values())
    out = [f'## Security gate: {"BLOCKED" if blocked else "PASSED"}', "",
           "| Tool | Critical | High | Medium | Low | Info | Decision |",
           "|---|---|---|---|---|---|---|"]
    for tool, r in results.items():
        c = r["counts"]
        decision = (f'block ({", ".join(r["broken"])})' if r["broken"]
                    else "pass")
        out.append(
            f'| {TOOLS[tool][2]} | ' +
            " | ".join(str(c.get(s, 0)) for s in SEVERITIES) +
            f" | {decision} |"
        )
    for tool, r in results.items():
        top = [f for f in r["findings"]
               if f["severity"] in ("critical", "high")][:15]
        if top:
            out += ["", f"### {TOOLS[tool][2]}: critical/high findings", "",
                    "| Severity | Rule | Location | Details |",
                    "|---|---|---|---|"]
            for f in top:
                msg = f["message"].replace("|", "\\|").replace("\n", " ")
                out.append(f'| {f["severity"]} | {f["rule"]} | '
                           f'{f["location"]} | {msg} |')
    return "\n".join(out) + "\n"


def push(url, body, stage):
    req = urllib.request.Request(
        f"{url.rstrip('/')}/metrics/job/security_pipeline/stage/{stage}",
        data=body.encode(), method="PUT",
        headers={"Content-Type": "text/plain; version=0.0.4"},
    )
    # URL comes from the --push CLI argument (operator controlled)
    with urllib.request.urlopen(req, timeout=10) as resp:  # nosemgrep
        print(f"pushed metrics to {url} ({resp.status})", file=sys.stderr)


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", default="reports")
    ap.add_argument("--policy", default="security/policy.yml")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--only", help="comma-separated tools to evaluate")
    ap.add_argument("--require", default="",
                    help="comma-separated tools whose report must exist")
    ap.add_argument("--push", help="Pushgateway base URL")
    ap.add_argument("--stage", default="build",
                    help="Pushgateway group (build or deploy)")
    args = ap.parse_args()

    policy = yaml.safe_load(Path(args.policy).read_text())
    smaps = policy.get("severity_map", {})
    wanted = args.only.split(",") if args.only else list(TOOLS)
    required = [t for t in args.require.split(",") if t]
    reports = Path(args.reports)
    results, missing = {}, []

    for tool in wanted:
        fname, parser, _label = TOOLS[tool]
        path = reports / fname
        if not path.exists() or path.stat().st_size == 0:
            if tool in required:
                missing.append(fname)
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        findings = list(parser(data, smaps.get(tool, {})))
        counts = {s: 0 for s in SEVERITIES}
        for f in findings:
            counts[f["severity"]] += 1
        results[tool] = {
            "counts": counts,
            "findings": findings,
            "broken": evaluate(counts, thresholds(policy, tool)),
        }

    md = to_markdown(results)
    if missing:
        md += f"\n**Missing required reports:** {', '.join(missing)}\n"
    print(md)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
            fh.write(md)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    prom = to_prometheus(results)
    (out / "security-metrics.prom").write_text(prom)
    (out / "security-findings.json").write_text(json.dumps(results, indent=2))
    if args.push:
        push(args.push, prom, args.stage)

    blocked = missing or any(r["broken"] for r in results.values())
    sys.exit(1 if blocked else 0)


if __name__ == "__main__":
    main()

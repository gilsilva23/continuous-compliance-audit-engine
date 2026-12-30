"""Auditor-ready report (Markdown + HTML) and posture dashboard."""
from __future__ import annotations
import html
from datetime import timedelta

FRAMEWORK_LABELS = {
    "nist_800_53": "NIST 800-53",
    "iso_27001_2022": "ISO 27001:2022",
    "pci_dss_v4": "PCI DSS v4",
    "sox_itgc": "SOX ITGC",
    "ccpa": "CCPA",
}


def summarize(results) -> dict:
    total = len(results)
    passed = sum(1 for r in results if r["passed"])
    return {"total": total, "passed": passed, "failed": total - passed,
            "posture_percent": round(100 * passed / total) if total else 0}


def exceptions(results, collected_at) -> list[dict]:
    """Open exceptions for failing controls, with owner and due date."""
    out = []
    for r in results:
        if r["passed"]:
            continue
        due = collected_at.date() + timedelta(days=30)
        out.append({"control_id": r["id"], "title": r["title"],
                    "severity": r["severity"], "owner": r["owner"],
                    "due_date": due.isoformat(), "failures": r["failures"]})
    return out


def _framework_text(control) -> str:
    parts = []
    for key, label in FRAMEWORK_LABELS.items():
        value = control["frameworks"].get(key)
        if value:
            joined = ", ".join(value) if isinstance(value, list) else str(value)
            parts.append(f"{label}: {joined}")
    return "; ".join(parts)


def render_markdown(results, snapshot, collected_at) -> str:
    summary = summarize(results)
    lines = [
        "# Continuous Compliance Audit Report",
        "",
        f"- Collected: {snapshot['payload']['collected_at']}",
        f"- Evidence snapshot SHA-256: `{snapshot['sha256']}`",
        f"- Posture: **{summary['passed']}/{summary['total']} controls passing "
        f"({summary['posture_percent']}%)**",
        "- Mode: demo data (fictional AWS / Azure / GitHub evidence)",
        "",
        "## Control results",
        "",
        "| ID | Control | Status | Severity | Owner | Frameworks |",
        "|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(f"| {r['id']} | {r['title']} | **{r['status']}** | "
                     f"{r['severity']} | {r['owner']} | {_framework_text(r)} |")
    lines += ["", "## Evidence and findings", ""]
    for r in results:
        lines.append(f"### {r['id']} — {r['title']} ({r['status']})")
        lines += [f"- Evidence: {e}" for e in r["evidence"]]
        lines += [f"- **Failure:** {f}" for f in r["failures"]]
        lines.append("")
    lines += ["## Exceptions", ""]
    open_exceptions = exceptions(results, collected_at)
    if not open_exceptions:
        lines.append("No open exceptions.")
    for exc in open_exceptions:
        lines.append(f"- **{exc['control_id']} {exc['title']}** "
                     f"({exc['severity']}) — owner: {exc['owner']}, "
                     f"due: {exc['due_date']}")
        lines += [f"  - {f}" for f in exc["failures"]]
    lines += ["", "Verify this report's evidence: re-hash the snapshot payload "
              "with SHA-256 over canonical JSON and compare to the hash above.", ""]
    return "\n".join(lines)


def render_html(results, snapshot, collected_at) -> str:
    summary = summarize(results)
    rows = "".join(
        f"<tr><td>{html.escape(r['id'])}</td><td>{html.escape(r['title'])}</td>"
        f"<td class='{r['status'].lower()}'>{r['status']}</td>"
        f"<td>{html.escape(r['severity'])}</td><td>{html.escape(r['owner'])}</td>"
        f"<td>{html.escape(_framework_text(r))}</td></tr>"
        for r in results)
    exc_items = "".join(
        f"<li><strong>{html.escape(e['control_id'])} {html.escape(e['title'])}</strong> "
        f"({html.escape(e['severity'])}) — owner: {html.escape(e['owner'])}, "
        f"due: {e['due_date']}</li>"
        for e in exceptions(results, collected_at)) or "<li>No open exceptions.</li>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Continuous Compliance Audit Report</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;max-width:64rem}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccc;padding:.4rem;text-align:left}}
.pass{{color:#137333;font-weight:700}}.fail{{color:#b3261e;font-weight:700}}
.posture{{font-size:2rem;font-weight:700}}</style></head><body>
<h1>Continuous Compliance Audit Report</h1>
<p class="posture">{summary['posture_percent']}% — {summary['passed']}/{summary['total']} controls passing</p>
<p>Collected: {html.escape(snapshot['payload']['collected_at'])}<br>
Evidence snapshot SHA-256: <code>{snapshot['sha256']}</code><br>
Mode: demo data (fictional AWS / Azure / GitHub evidence)</p>
<table><tr><th>ID</th><th>Control</th><th>Status</th><th>Severity</th><th>Owner</th><th>Frameworks</th></tr>
{rows}</table>
<h2>Exceptions</h2><ul>{exc_items}</ul>
</body></html>
"""


def render_dashboard(results, snapshot, history=None) -> str:
    """Static posture summary; `history` is an optional list of past
    {collected_at, posture_percent} dicts to show posture over time."""
    summary = summarize(results)
    history = history or []
    points = "".join(
        f"<li>{html.escape(str(h['collected_at']))}: {h['posture_percent']}%</li>"
        for h in history)
    framework_counts = {}
    for r in results:
        for key in FRAMEWORK_LABELS:
            if r["frameworks"].get(key):
                total, passed = framework_counts.get(key, (0, 0))
                framework_counts[key] = (total + 1, passed + (1 if r["passed"] else 0))
    framework_rows = "".join(
        f"<tr><td>{FRAMEWORK_LABELS[key]}</td><td>{passed}/{total} mapped controls passing</td></tr>"
        for key, (total, passed) in framework_counts.items())
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Compliance Posture</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;max-width:48rem}}
.big{{font-size:3rem;font-weight:700}}table{{border-collapse:collapse}}
td{{border:1px solid #ccc;padding:.4rem}}</style></head><body>
<h1>Compliance posture</h1>
<p class="big">{summary['posture_percent']}%</p>
<p>{summary['passed']} passing, {summary['failed']} failing, {summary['total']} controls.
Snapshot: <code>{snapshot['sha256']}</code></p>
<h2>By framework</h2><table>{framework_rows}</table>
<h2>Posture over time</h2><ul>{points or '<li>No prior snapshots supplied.</li>'}</ul>
</body></html>
"""

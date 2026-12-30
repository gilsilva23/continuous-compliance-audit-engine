# Continuous Compliance Audit Engine

Continuous compliance automation: evidence collection, control testing, and a
NIST / ISO 27001 / PCI DSS / SOX crosswalk with auditor-ready reports.

**Author:** Gil Silva, Cloud Security Engineer, Cybersecurity Consultant and Author.
Background in FedRAMP, NIST, and STIG-aligned security for mission-critical systems.

## Why

Audits fail on evidence, not intent. Teams re-collect the same screenshots
every quarter for every framework, even though one technical fact — "MFA is
enforced" — answers NIST, ISO 27001, PCI DSS, and SOX at the same time. This
project treats compliance as engineering: collect evidence once, test it
continuously, crosswalk one control to many frameworks, and hand the auditor
a hash-verified snapshot instead of a folder of screenshots.

## What it does

- **Evidence collectors** (`src/compliance/collectors.py`) for AWS, Azure, and
  GitHub evidence shapes. Demo mode ships realistic, fictional data so anyone
  can run it free — no cloud account, no spending. A real deployment swaps the
  demo payloads for read-only API calls (AWS Config, Azure Policy / Entra ID,
  GitHub API) keeping the same shapes, so control tests do not change.
- **Continuous control tests** (`src/compliance/controls.py`) — 10 small,
  deterministic, read-only checks: MFA enforced, encryption at rest,
  encryption in transit (TLS 1.2+), centralized logging with retention,
  privileged access review within 90 days, backups restore-tested within
  30 days, no publicly exposed storage, vulnerability scanning currency,
  branch protection with code review, and personal-data inventory / deletion
  request SLA.
- **Control library as code** (`controls/control_library.yaml`) — each control
  carries its test, severity, owner, and a crosswalk to NIST 800-53,
  ISO 27001:2022, PCI DSS v4, and SOX ITGC, with CCPA noted where it honestly
  applies (privacy requests, reasonable-security supporting controls) and
  `null` where it does not. One test, multiple audits.
- **Hash-verified evidence snapshots** (`src/compliance/evidence.py`) — the
  evidence, results, and collection timestamp are bound to a SHA-256 hash of
  their canonical JSON. Re-hash the payload to prove nothing was edited after
  collection.
- **Auditor-ready report** (`src/compliance/report.py`) in Markdown and HTML:
  pass/fail per control, the evidence behind each result, and exceptions for
  failures with an owner and a due date.
- **Posture dashboard** — static HTML summary: overall posture, per-framework
  mapped-control pass counts, and posture over time from prior snapshots.
- **CI** (`.github/workflows/ci.yml`) runs the unit/control tests, the demo
  audit, and snapshot-hash verification on every push and pull request.

## Architecture

```
collectors (AWS / Azure / GitHub shapes, demo data)
        |
        v
evidence dict ----> control tests <---- control library YAML (crosswalk)
        |                 |
        v                 v
   evidence snapshot   results (pass/fail + evidence + failures)
   (SHA-256, UTC)           |
        |                   v
        +----------> audit report (MD/HTML) + posture dashboard
                            |
                            v
                    exceptions (owner + due date)
```

## Quickstart (demo mode, $0)

```bash
pip install -r requirements.txt
PYTHONPATH=src python3 -m compliance.cli --demo --out out
PYTHONPATH=src python3 -m compliance.cli --verify out/evidence-snapshot.json
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Sample output:

```text
PASS  CC-01  MFA enforced for human access
PASS  CC-02  Encryption at rest enabled
FAIL  CC-03  Encryption in transit (TLS 1.2+)
PASS  CC-04  Centralized logging enabled with retention
PASS  CC-05  Privileged access reviewed within 90 days
PASS  CC-06  Backups enabled and restore-tested within 30 days
PASS  CC-07  No publicly exposed storage
PASS  CC-08  Vulnerability scanning current, no overdue criticals
FAIL  CC-09  Branch protection requires code review
PASS  CC-10  Personal-data inventory and deletion requests within SLA

Posture: 8/10 (80%)
```

The two failures are intentional demo findings (a legacy storage account
allowing TLS 1.0 and an unprotected repository) so the exception workflow is
visible. A full generated report is in
[`examples/sample-audit-report.md`](examples/sample-audit-report.md).

## Design decisions and trade-offs

- **Evidence shapes over vendor SDKs.** Collectors return plain dicts.
  Control tests never import a cloud SDK, so they are fast, testable offline,
  and portable across AWS, Azure, and GitHub. The cost: a real deployment
  must write the read-only API adapters that produce these shapes.
- **Demo data by default.** Anyone can run the full pipeline free and see a
  realistic pass/fail mix. The cost: demo mode proves the engine, not any
  real environment's posture — the report says so on its face.
- **Crosswalk in YAML, not code.** Auditors and GRC partners can review and
  edit framework mappings without reading Python. Mappings are indicative
  engineering crosswalks, not legal advice and not a claim of certification
  or attestation.
- **Hash the canonical JSON, not the file.** Sorted keys and fixed separators
  mean the same evidence always hashes the same way, regardless of formatting.
- **Exceptions are first-class.** A failing control is not just red text; it
  becomes an exception with an owner and a due date, which is how audit
  findings are actually closed.
- **Simple on purpose.** No database, no server, no dashboard framework —
  static HTML from report data. Continuous means "run it on every commit and
  on a schedule," which CI already provides.

## Repository layout

```
controls/control_library.yaml   # controls + framework crosswalk
src/compliance/
  collectors.py                 # AWS / Azure / GitHub evidence (demo data)
  controls.py                   # the 10 control tests
  library.py                    # YAML loading + test runner
  evidence.py                   # SHA-256 snapshots
  report.py                     # Markdown/HTML report + dashboard
  cli.py                        # --demo / --verify entry point
tests/                          # unit + control tests
examples/sample-audit-report.md # generated sample report
.github/workflows/ci.yml        # tests + demo audit + hash verification
```

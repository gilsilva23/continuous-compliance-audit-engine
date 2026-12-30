"""Command line: run the demo audit, or verify a snapshot.

    PYTHONPATH=src python3 -m compliance.cli --demo --out out
    PYTHONPATH=src python3 -m compliance.cli --verify out/evidence-snapshot.json
"""
from __future__ import annotations
import argparse
import json
import pathlib
import sys
from datetime import datetime, timezone

from .collectors import collect_all
from .evidence import make_snapshot, verify_snapshot
from .library import load_library, run_controls
from .report import render_dashboard, render_html, render_markdown, summarize


def run_demo(out_dir: pathlib.Path, now=None) -> dict:
    now = now or datetime.now(timezone.utc)
    evidence = collect_all(now)
    results = run_controls(load_library(), evidence, today=now.date())
    snapshot = make_snapshot(evidence, results, collected_at=now)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "evidence-snapshot.json").write_text(
        json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    (out_dir / "audit-report.md").write_text(
        render_markdown(results, snapshot, now), encoding="utf-8")
    (out_dir / "audit-report.html").write_text(
        render_html(results, snapshot, now), encoding="utf-8")
    (out_dir / "dashboard.html").write_text(
        render_dashboard(results, snapshot), encoding="utf-8")
    return {"summary": summarize(results), "sha256": snapshot["sha256"],
            "results": results}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true",
                        help="run against fictional demo evidence (free, no cloud account)")
    parser.add_argument("--out", default="out", help="output directory")
    parser.add_argument("--verify", metavar="SNAPSHOT",
                        help="verify a snapshot JSON file's SHA-256 hash")
    args = parser.parse_args(argv)
    if args.verify:
        snapshot = json.loads(pathlib.Path(args.verify).read_text(encoding="utf-8"))
        ok = verify_snapshot(snapshot)
        print(f"{args.verify}: {'hash OK' if ok else 'HASH MISMATCH'}")
        return 0 if ok else 1
    if not args.demo:
        parser.error("demo mode is the only collector mode in this project; pass --demo")
    outcome = run_demo(pathlib.Path(args.out))
    s = outcome["summary"]
    for r in outcome["results"]:
        print(f"{r['status']}  {r['id']}  {r['title']}")
    print(f"\nPosture: {s['passed']}/{s['total']} ({s['posture_percent']}%)")
    print(f"Evidence snapshot SHA-256: {outcome['sha256']}")
    print(f"Wrote report, dashboard, and snapshot to {args.out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())

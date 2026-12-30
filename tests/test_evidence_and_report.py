import copy
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from compliance.cli import run_demo
from compliance.collectors import collect_all
from compliance.evidence import make_snapshot, verify_snapshot
from compliance.library import load_library, run_controls
from compliance.report import exceptions, render_markdown, summarize

NOW = datetime(2026, 12, 30, tzinfo=timezone.utc)


class EvidenceTests(unittest.TestCase):
    def _snapshot(self):
        evidence = collect_all(NOW)
        results = run_controls(load_library(), evidence, today=NOW.date())
        return evidence, results, make_snapshot(evidence, results, collected_at=NOW)

    def test_snapshot_hash_verifies(self):
        _, _, snapshot = self._snapshot()
        self.assertTrue(verify_snapshot(snapshot))
        self.assertEqual(len(snapshot["sha256"]), 64)

    def test_tampered_snapshot_fails_verification(self):
        _, _, snapshot = self._snapshot()
        tampered = copy.deepcopy(snapshot)
        tampered["payload"]["evidence"]["aws"]["identities"][0]["mfa_enabled"] = False
        self.assertFalse(verify_snapshot(tampered))

    def test_report_lists_exceptions_with_owner_and_due_date(self):
        _, results, snapshot = self._snapshot()
        report = render_markdown(results, snapshot, NOW)
        self.assertIn("8/10 controls passing (80%)", report)
        self.assertIn(snapshot["sha256"], report)
        open_exc = exceptions(results, NOW)
        self.assertEqual({e["control_id"] for e in open_exc}, {"CC-03", "CC-09"})
        for exc in open_exc:
            self.assertTrue(exc["owner"])
            self.assertEqual(exc["due_date"], "2027-01-29")
            self.assertIn(exc["owner"], report)

    def test_demo_cli_writes_all_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            outcome = run_demo(Path(tmp), now=NOW)
            self.assertEqual(outcome["summary"]["posture_percent"], 80)
            for name in ("evidence-snapshot.json", "audit-report.md",
                         "audit-report.html", "dashboard.html"):
                self.assertTrue((Path(tmp) / name).is_file(), name)


if __name__ == "__main__":
    unittest.main()

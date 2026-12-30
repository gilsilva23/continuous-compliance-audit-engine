import copy
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from compliance.collectors import collect_all
from compliance.library import load_library, run_controls

NOW = datetime(2026, 12, 30, tzinfo=timezone.utc)


class ControlLibraryTests(unittest.TestCase):
    def test_library_loads_with_full_crosswalk(self):
        controls = load_library()
        self.assertEqual(len(controls), 10)
        for c in controls:
            for fw in ("nist_800_53", "iso_27001_2022", "pci_dss_v4", "sox_itgc"):
                self.assertTrue(c["frameworks"][fw], f"{c['id']} missing {fw}")

    def test_demo_run_has_expected_pass_and_fail(self):
        results = run_controls(load_library(), collect_all(NOW), today=NOW.date())
        by_id = {r["id"]: r["status"] for r in results}
        self.assertEqual(by_id["CC-01"], "PASS")   # MFA
        self.assertEqual(by_id["CC-03"], "FAIL")   # demo legacy TLS 1.0
        self.assertEqual(by_id["CC-09"], "FAIL")   # demo unprotected repo
        self.assertEqual(sum(r["passed"] for r in results), 8)

    def test_mfa_failure_is_detected(self):
        evidence = copy.deepcopy(collect_all(NOW))
        evidence["aws"]["identities"][0]["mfa_enabled"] = False
        results = run_controls(load_library(), evidence, today=NOW.date())
        cc01 = next(r for r in results if r["id"] == "CC-01")
        self.assertEqual(cc01["status"], "FAIL")
        self.assertTrue(any("alice.admin" in f for f in cc01["failures"]))

    def test_public_storage_is_detected(self):
        evidence = copy.deepcopy(collect_all(NOW))
        evidence["azure"]["storage"][0]["public_read"] = True
        results = run_controls(load_library(), evidence, today=NOW.date())
        cc07 = next(r for r in results if r["id"] == "CC-07")
        self.assertEqual(cc07["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()

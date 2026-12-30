"""Load the YAML control library and run its tests against evidence."""
from __future__ import annotations
import pathlib
import yaml
from .controls import TESTS

DEFAULT_LIBRARY = pathlib.Path(__file__).resolve().parents[2] / "controls" / "control_library.yaml"


def load_library(path=None) -> list[dict]:
    path = pathlib.Path(path) if path else DEFAULT_LIBRARY
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    controls = data["controls"]
    for control in controls:
        if control["test"] not in TESTS:
            raise ValueError(f"{control['id']}: unknown test {control['test']}")
        for framework in ("nist_800_53", "iso_27001_2022", "pci_dss_v4", "sox_itgc"):
            if not control["frameworks"].get(framework):
                raise ValueError(f"{control['id']}: missing {framework} mapping")
    return controls


def run_controls(controls, evidence, today=None) -> list[dict]:
    results = []
    for control in controls:
        outcome = TESTS[control["test"]](evidence, today=today)
        results.append({**control, **outcome,
                        "status": "PASS" if outcome["passed"] else "FAIL"})
    return results

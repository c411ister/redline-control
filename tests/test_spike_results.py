#!/usr/bin/env python3
"""Checks the recorded spike evidence against the schema, the scenario catalog and ADR 0001."""
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "schema"))
from validate import VALIDATOR  # noqa: E402

RESULTS = ROOT / "spike/results"
SUMMARY = json.loads((RESULTS / "summary.json").read_text())
EVENTS = [json.loads(l) for l in (RESULTS / "events.jsonl").read_text().splitlines() if l.strip()]
SCENARIOS = (ROOT / "docs/threat-model/spike-scenarios.md").read_text()
ADR = (ROOT / "docs/adr/0001-enforcement-technology.md").read_text()

SCENARIO_IDS = set(re.findall(r"^\| (S\d+) \|", SCENARIOS, re.M))
VERDICTS = {"PASS", "PASS+LAYER", "FAIL", "FINDING", "OBSERVED", "ERROR"}


class SpikeResults(unittest.TestCase):
    def test_every_event_matches_schema(self):
        self.assertGreater(len(EVENTS), 50)
        for e in EVENTS:
            errors = [err.message for err in VALIDATOR.iter_errors(e)]
            self.assertEqual(errors, [], e["event_id"])

    def test_every_scenario_has_a_result(self):
        self.assertEqual({r["id"] for r in SUMMARY["results"]}, SCENARIO_IDS)

    def test_no_errored_scenarios(self):
        self.assertEqual([r["id"] for r in SUMMARY["results"] if r["verdict"] == "ERROR"], [])

    def test_verdicts_are_known(self):
        for r in SUMMARY["results"]:
            self.assertIn(r["verdict"], VERDICTS, r["id"])

    def test_events_reference_known_scenarios(self):
        self.assertTrue({e["details"]["scenario_id"] for e in EVENTS} <= SCENARIO_IDS)

    def test_adr_reports_the_recorded_verdicts(self):
        table = ADR.split("## Spike results")[1].split("\n## ")[0]
        for r in SUMMARY["results"]:
            row = re.search(rf"^\| {r['id']} \|.*$", table, re.M)
            self.assertIsNotNone(row, f"{r['id']} missing from ADR results table")
            self.assertIn(f"| {r['verdict']} |", row.group(0), r["id"])

    def test_adr_has_a_decision(self):
        self.assertRegex(ADR, r"\*\*Status:\*\* Accepted")
        self.assertRegex(ADR, r"\*\*Decision:\*\* (Accepted|Accepted with Additional Enforcement Layer|Rejected)")


if __name__ == "__main__":
    unittest.main()

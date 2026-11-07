#!/usr/bin/env python3
"""Consistency checks between the threat model, the spike scenarios and ADR 0001."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODEL = (ROOT / "docs/threat-model/preliminary.md").read_text()
SCENARIOS = (ROOT / "docs/threat-model/spike-scenarios.md").read_text()
ADR = (ROOT / "docs/adr/0001-enforcement-technology.md").read_text()

THREATS = set(re.findall(r"^\| (TH-\d+) \|", MODEL, re.M))
SCENARIO_IDS = set(re.findall(r"^\| (S\d+) \|", SCENARIOS, re.M))
COVERAGE = SCENARIOS.split("## Coverage check")[1].split("## Lab")[0]
OBSERVATION_ONLY = {"S28"}


def threat_rows():
    """Yield (threat_id, last_column) for each threat table row."""
    for line in MODEL.splitlines():
        m = re.match(r"^\| (TH-\d+) \|.*\| ([^|]+) \|$", line)
        if m:
            yield m.group(1), m.group(2)


class ThreatModelConsistency(unittest.TestCase):
    def test_ids_are_unique_and_sequential(self):
        for ids, prefix in ((THREATS, "TH-"), (SCENARIO_IDS, "S")):
            nums = sorted(int(i[len(prefix):]) for i in ids)
            self.assertEqual(nums, list(range(1, len(nums) + 1)), prefix)

    def test_scenarios_referenced_by_model_exist(self):
        self.assertEqual(set(re.findall(r"\bS\d{2}\b", MODEL)) - SCENARIO_IDS, set())

    def test_every_scenario_is_referenced_by_model(self):
        self.assertEqual(SCENARIO_IDS - set(re.findall(r"\bS\d{2}\b", MODEL)), set())

    def test_threats_referenced_by_scenarios_exist(self):
        self.assertEqual(set(re.findall(r"TH-\d+", SCENARIOS)) - THREATS, set())

    def test_every_threat_has_scenario_or_stage(self):
        for tid, last in threat_rows():
            self.assertRegex(last, r"S\d{2}|^\d", f"{tid} has neither a scenario nor a stage")

    def test_every_scenario_in_coverage_table(self):
        missing = SCENARIO_IDS - OBSERVATION_ONLY - set(re.findall(r"\bS\d{2}\b", COVERAGE))
        self.assertEqual(missing, set())

    def test_every_adr_criterion_is_covered(self):
        criteria = re.findall(r"^\| ([^|]+?) \| [^|]+ \|$",
                              ADR.split("## Evaluation criteria")[1].split("##")[0], re.M)
        criteria = [c for c in criteria if c not in ("Test", "---")]
        self.assertEqual(len(criteria), 9)
        keywords = {"HTTP/HTTPS": "HTTP/HTTPS", "raw TCP/UDP": "raw TCP/UDP",
                    "Cross-customer": "Cross-customer", "Network cut": "Network cut",
                    "Process termination": "Process termination",
                    "Credential/token": "Credential revocation", "Fail-closed": "Fail-closed",
                    "File access": "File access", "Bypass": "Bypass"}
        for crit in criteria:
            key = next(k for k in keywords if k in crit)
            row = re.search(rf"^\| [^|]*{re.escape(keywords[key])}[^|]* \| ([^|]+) \|$", COVERAGE, re.M)
            self.assertIsNotNone(row, crit)
            self.assertRegex(row.group(1), r"S\d{2}", crit)

    def test_scenario_rows_have_priority(self):
        for line in SCENARIOS.splitlines():
            if re.match(r"^\| S\d+ \|", line):
                self.assertRegex(line, r"\| P[123] \|$", line)


if __name__ == "__main__":
    unittest.main()

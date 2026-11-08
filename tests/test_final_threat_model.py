#!/usr/bin/env python3
"""Consistency checks for the final threat model against the preliminary model and ADR 0001."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FINAL = (ROOT / "docs/threat-model/final.md").read_text()
PRELIM = (ROOT / "docs/threat-model/preliminary.md").read_text()
ADR = (ROOT / "docs/adr/0001-enforcement-technology.md").read_text()

MATRIX = {("H", "L"): "Medium", ("H", "M"): "High", ("H", "H"): "Critical",
          ("M", "L"): "Low", ("M", "M"): "Medium", ("M", "H"): "High",
          ("L", "L"): "Low", ("L", "M"): "Low", ("L", "H"): "Medium"}
STAGES = set(range(5, 13))

ROWS = {}
for line in FINAL.splitlines():
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    if len(cells) == 8 and re.fullmatch(r"TH-\d+", cells[0]):
        ROWS[cells[0]] = dict(zip(["id", "threat", "impact", "likelihood", "risk", "control", "req", "status"],
                                  cells))

REQS = {}
for line in FINAL.split("## 6.")[1].split("## 7.")[0].splitlines():
    m = re.match(r"^\| (REQ-\d+) \| (.+) \| (.+) \| (\d+) \|$", line)
    if m:
        REQS[m.group(1)] = {"threats": set(re.findall(r"TH-\d+", m.group(3))), "stage": int(m.group(4))}


class FinalThreatModel(unittest.TestCase):
    def test_every_preliminary_threat_is_rated(self):
        prelim = set(re.findall(r"^\| (TH-\d+) \|", PRELIM, re.M))
        self.assertEqual(prelim - set(ROWS), set())

    def test_ids_are_unique_and_sequential(self):
        nums = sorted(int(t[3:]) for t in ROWS)
        self.assertEqual(nums, list(range(1, len(nums) + 1)))
        self.assertEqual(len(re.findall(r"^\| TH-\d+ \|", FINAL, re.M)), len(ROWS))

    def test_risk_follows_matrix(self):
        for tid, r in ROWS.items():
            self.assertIn(r["impact"], "HML", tid)
            self.assertIn(r["likelihood"], "HML", tid)
            self.assertEqual(r["risk"], MATRIX[(r["impact"], r["likelihood"])], tid)

    def test_status_values(self):
        for tid, r in ROWS.items():
            self.assertRegex(r["status"], r"^(Verified|Accepted|Planned \((\d+)\))$", tid)
            m = re.match(r"Planned \((\d+)\)", r["status"])
            if m:
                self.assertIn(int(m.group(1)), STAGES, tid)

    def test_open_threats_have_requirements(self):
        for tid, r in ROWS.items():
            if r["status"] != "Verified":
                self.assertRegex(r["req"], r"REQ-\d+", f"{tid} is not verified but has no requirement")

    def test_requirements_exist_and_point_back(self):
        for tid, r in ROWS.items():
            for req in re.findall(r"REQ-\d+", r["req"]):
                self.assertIn(req, REQS, f"{tid} references unknown {req}")
                self.assertIn(tid, REQS[req]["threats"], f"{req} does not list {tid}")

    def test_requirement_stage_matches_planned_status(self):
        for tid, r in ROWS.items():
            m = re.match(r"Planned \((\d+)\)", r["status"])
            if m:
                stages = {REQS[q]["stage"] for q in re.findall(r"REQ-\d+", r["req"])}
                self.assertIn(int(m.group(1)), stages, tid)

    def test_requirements_reference_known_threats_and_stages(self):
        self.assertGreater(len(REQS), 10)
        for req, d in REQS.items():
            self.assertTrue(d["threats"] and d["threats"] <= set(ROWS), req)
            self.assertIn(d["stage"], STAGES, req)

    def test_verified_threats_cite_spike_evidence(self):
        for tid, r in ROWS.items():
            if r["status"] == "Verified":
                self.assertRegex(r["control"], r"S\d{2}", tid)

    def test_every_adr_finding_is_addressed(self):
        findings = set(re.findall(r"^\| (F\d+) \|", ADR, re.M))
        self.assertEqual(len(findings), 10)
        cited = set(re.findall(r"\bF\d+\b", FINAL))
        self.assertEqual(findings - cited, set())

    def test_risk_summary_matches_table(self):
        summary = FINAL.split("## 4. Risk summary")[1].split("## 5.")[0]
        for level in ("Critical", "High", "Medium", "Low"):
            row = re.search(rf"^\| {level} \| (.*) \|$", summary, re.M).group(1)
            listed = set(re.findall(r"TH-\d+", row))
            expected = {t for t, r in ROWS.items() if r["risk"] == level}
            self.assertEqual(listed, expected, level)

    def test_implementation_status_rows(self):
        section = FINAL.split("## 8. Implementation status")[1]
        rows = re.findall(r"^\| (REQ-\d+) \| (\d+) \| (Implemented|Partial) \| (.+) \|$", section, re.M)
        self.assertTrue(rows)
        for req, stage, _, evidence in rows:
            self.assertIn(req, REQS)
            self.assertEqual(int(stage), REQS[req]["stage"], req)
            for path in re.findall(r"`([\w./-]+\.(?:py|jsonl|json|md|sh))`", evidence):
                self.assertTrue((ROOT / path).exists(), f"{req}: {path} missing")

    def test_open_questions_answered(self):
        decisions = FINAL.split("## 5.")[1].split("## 6.")[0]
        self.assertEqual(len(re.findall(r"^\| [1-5] \|", decisions, re.M)), 5)


if __name__ == "__main__":
    unittest.main()

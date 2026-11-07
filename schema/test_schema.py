#!/usr/bin/env python3
"""Schema tests: valid examples pass, malformed events are rejected."""
import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

HERE = Path(__file__).parent
V = Draft202012Validator(json.loads((HERE / "event.schema.json").read_text()), format_checker=FormatChecker())
GOOD = [json.loads(l) for l in (HERE / "examples.jsonl").read_text().splitlines() if l.strip()]


def errs(e):
    return list(V.iter_errors(e))


class SchemaTest(unittest.TestCase):
    def test_examples_valid(self):
        self.assertGreaterEqual(len(GOOD), 3)
        for e in GOOD:
            self.assertEqual(errs(e), [])

    def test_all_decisions_covered(self):
        self.assertEqual({e["decision"] for e in GOOD}, {"Allow", "Deny", "Deny-FailClosed"})

    def test_each_required_field_is_required(self):
        for field in json.loads((HERE / "event.schema.json").read_text())["required"]:
            e = copy.deepcopy(GOOD[0]); del e[field]
            self.assertTrue(errs(e), f"event without {field} was accepted")

    def test_bad_decision(self):
        for bad in ("allow", "Block", "", "Deny-Failclosed"):
            e = copy.deepcopy(GOOD[0]); e["decision"] = bad
            self.assertTrue(errs(e), bad)

    def test_bad_event_type(self):
        e = copy.deepcopy(GOOD[0]); e["event_type"] = "network.bogus"
        self.assertTrue(errs(e))

    def test_bad_timestamp(self):
        for bad in ("yesterday", "2026-11-08 10:00:00", "2026-11-08T10:00:00+03:00"):
            e = copy.deepcopy(GOOD[0]); e["timestamp"] = bad
            self.assertTrue(errs(e), bad)

    def test_unknown_field_rejected(self):
        e = copy.deepcopy(GOOD[0]); e["extra"] = 1
        self.assertTrue(errs(e))

    def test_empty_string_rejected(self):
        e = copy.deepcopy(GOOD[0]); e["reason"] = ""
        self.assertTrue(errs(e))

    def test_details_optional(self):
        e = copy.deepcopy(GOOD[0]); e["details"] = {"test_id": "t1", "latency_ms": 420}
        self.assertEqual(errs(e), [])


if __name__ == "__main__":
    unittest.main()

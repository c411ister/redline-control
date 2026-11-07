#!/usr/bin/env python3
"""Validate JSONL event files against event.schema.json.

Usage: python3 validate.py file.jsonl [...]   (exit code 0 = all valid)
"""
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

SCHEMA = json.loads((Path(__file__).parent / "event.schema.json").read_text())
VALIDATOR = Draft202012Validator(SCHEMA, format_checker=FormatChecker())


def validate_file(path):
    errors = 0
    for no, line in enumerate(Path(path).read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as e:
            print(f"{path}:{no}: invalid JSON: {e}")
            errors += 1
            continue
        for err in VALIDATOR.iter_errors(event):
            loc = ".".join(map(str, err.path)) or "(root)"
            print(f"{path}:{no}: {loc}: {err.message}")
            errors += 1
    return errors


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(1 if sum(validate_file(p) for p in sys.argv[1:]) else 0)

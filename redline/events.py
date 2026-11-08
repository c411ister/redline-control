"""Builds Event Schema events and validates them before they are stored."""
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

_SCHEMA = json.loads((Path(__file__).resolve().parent.parent / "schema/event.schema.json").read_text())
_VALIDATOR = Draft202012Validator(_SCHEMA, format_checker=FormatChecker())

PLATFORM = "platform"


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def build(event_type, *, actor, target, action, decision, reason, customer_id=PLATFORM,
          operation_id=PLATFORM, source="control-plane", policy_id="control-plane", scope_version="none",
          details=None):
    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": utc_now(),
        "customer_id": customer_id,
        "operation_id": operation_id,
        "agent_id": actor,
        "event_type": event_type,
        "source": source,
        "target": target,
        "action": action,
        "decision": decision,
        "reason": reason,
        "policy_id": policy_id,
        "scope_version": scope_version,
    }
    if details:
        event["details"] = details
    errors = [e.message for e in _VALIDATOR.iter_errors(event)]
    if errors:
        raise ValueError(f"invalid event: {errors}")
    return event

"""Incident payload flow: finding -> ticket + page payload -> mock sink."""

import json

from defense_in_depth.notify import MockSink, build_incident_payload, dedup_key, notify_all
from defense_in_depth.patterns import Finding

FAKE_AWS_KEY = "AKIAEXAMPLE123456789"

HISTORY_FINDING = Finding(
    detector="aws-access-key-id",
    path="config.py",
    line_number=3,
    redacted="AKIA…",
    commit="a" * 40,
)


def test_history_payload_is_critical_and_demands_rotation():
    payload = build_incident_payload(HISTORY_FINDING, source="history-sweep")
    assert payload["page"]["severity"] == "critical"
    assert payload["ticket"]["priority"] == "high"
    assert "rotated" in payload["ticket"]["description"]


def test_guardrail_payload_is_a_warning():
    payload = build_incident_payload(HISTORY_FINDING, source="guardrail")
    assert payload["page"]["severity"] == "warning"
    assert payload["ticket"]["priority"] == "medium"


def test_payload_never_contains_the_secret_value():
    payload = build_incident_payload(HISTORY_FINDING, source="history-sweep")
    assert FAKE_AWS_KEY not in json.dumps(payload)
    assert payload["finding"]["redacted"] == "AKIA…"


def test_dedup_key_is_stable():
    assert dedup_key(HISTORY_FINDING) == dedup_key(HISTORY_FINDING)
    other = Finding("aws-access-key-id", "other.py", 1, "AKIA…", "a" * 40)
    assert dedup_key(other) != dedup_key(HISTORY_FINDING)


def test_mock_sink_writes_json_lines(tmp_path):
    out = tmp_path / "incidents.jsonl"
    sink = MockSink(out)
    payloads = notify_all([HISTORY_FINDING], source="history-sweep", sink=sink)
    assert len(payloads) == 1
    lines = out.read_text().strip().splitlines()
    assert len(lines) == 1
    written = json.loads(lines[0])
    assert written["page"]["dedup_key"] == payloads[0]["page"]["dedup_key"]
    assert FAKE_AWS_KEY not in lines[0]

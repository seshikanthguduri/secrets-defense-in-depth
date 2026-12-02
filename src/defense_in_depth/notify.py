"""Turn a finding into an incident: a ticket to track it and a page to wake
someone up, with escalation implied by the shape of the payload.

This demo never calls a real ticketing or paging system. `MockSink` writes
payloads as JSON lines to a file (or stdout), which is the seam where a real
ServiceNow / PagerDuty / Jira / Slack integration would plug in.

Payloads contain only the redacted preview — a page that itself leaks the
secret would defeat the purpose.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from .patterns import Finding


def dedup_key(finding: Finding) -> str:
    """Stable key so re-scans of the same finding page only once."""
    raw = f"{finding.detector}|{finding.path}|{finding.commit or ''}|{finding.line_number}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def build_incident_payload(finding: Finding, *, source: str) -> dict:
    """Build the generic incident payload for one finding.

    `source` is "guardrail" (blocked before commit) or "history-sweep"
    (already exposed — rotation required). History findings page at a
    higher severity because the credential must be assumed compromised.
    """
    exposed = source == "history-sweep"
    location = f"{finding.path}:{finding.line_number}"
    if finding.commit:
        location += f" (commit {finding.commit[:12]})"
    return {
        "ticket": {
            "title": f"Secret detected by {source}: {finding.detector} in {location}",
            "category": "security",
            "priority": "high" if exposed else "medium",
            "description": (
                f"Detector '{finding.detector}' matched a credential "
                f"(preview {finding.redacted}) at {location}. "
                + (
                    "The secret is in git history and must be rotated; "
                    "deleting the line is not sufficient."
                    if exposed
                    else "The push was blocked; rotate the credential if it "
                    "was ever used or shared."
                )
            ),
            "assignment_group": "security-engineering",
        },
        "page": {
            "severity": "critical" if exposed else "warning",
            "summary": f"{finding.detector} in {finding.path} — {source}",
            "dedup_key": dedup_key(finding),
            "escalation_policy": "security-oncall",
        },
        "finding": {
            "detector": finding.detector,
            "path": finding.path,
            "line_number": finding.line_number,
            "redacted": finding.redacted,
            "commit": finding.commit,
            "source": source,
        },
    }


class MockSink:
    """Stands in for the real ticket/page integrations.

    Writes one JSON payload per line to `out_path`, or to stdout when
    `out_path` is None. Returns every payload it sent, for tests.
    """

    def __init__(self, out_path: str | Path | None = None):
        self.out_path = Path(out_path) if out_path else None
        self.sent: list[dict] = []

    def send(self, payload: dict) -> dict:
        self.sent.append(payload)
        line = json.dumps(payload, sort_keys=True)
        if self.out_path:
            with self.out_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        else:
            print(line)
        return payload


def notify_all(findings: list[Finding], *, source: str, sink: MockSink) -> list[dict]:
    """Build and send one incident payload per finding."""
    return [sink.send(build_incident_payload(f, source=source)) for f in findings]

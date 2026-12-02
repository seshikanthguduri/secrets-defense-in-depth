"""Secret detectors and text scanning.

Deliberately small and readable: a handful of high-signal patterns, not a
production ruleset. Real deployments should use a maintained detector set
(see the README's alternatives section) — the point here is the *shape* of
the system: the same detectors feed both the push-time guardrail and the
history sweep, so the two lines of defense can never drift apart.

A Finding never carries the full secret value, only a short redacted
preview, so findings are safe to log, ticket, and page with.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    detector: str
    path: str
    line_number: int
    redacted: str  # e.g. "AKIA…" — never the full value
    commit: str | None = None  # set by the history sweep


def redact(value: str) -> str:
    """Keep a 4-character prefix so a human can identify the credential."""
    return value[:4] + "…" if len(value) > 4 else "…"


# (name, pattern). When a pattern has a capture group, group 1 is the secret;
# otherwise the whole match is. Known-format tokens (AKIA…, ghp_…, xox…) are
# specific enough to flag unconditionally.
DETECTORS: list[tuple[str, re.Pattern[str]]] = [
    ("aws-access-key-id", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("github-token", re.compile(r"\b(ghp_[A-Za-z0-9]{36})\b")),
    ("slack-token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("private-key", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
    (
        "generic-secret-assignment",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret|password|passwd|token)\b"""
            r"""\s*[:=]\s*["']([^"'\s]{8,})["']"""
        ),
    ),
]

# Values that are obviously placeholders, for the generic-assignment detector.
_PLACEHOLDER_HINTS = ("example", "placeholder", "changeme", "your-", "xxxx", "todo")


def _is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return (
        any(hint in lowered for hint in _PLACEHOLDER_HINTS)
        or value.startswith("${")
        or value.startswith("<")
    )


def scan_text(text: str, *, path: str = "<text>", commit: str | None = None) -> list[Finding]:
    """Scan a blob of text and return findings (values redacted)."""
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for name, pattern in DETECTORS:
            for match in pattern.finditer(line):
                value = match.group(1) if match.groups() else match.group(0)
                if name == "generic-secret-assignment" and _is_placeholder(value):
                    continue
                findings.append(
                    Finding(
                        detector=name,
                        path=path,
                        line_number=lineno,
                        redacted=redact(value),
                        commit=commit,
                    )
                )
    return findings

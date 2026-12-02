"""Line 1: the push-time guardrail.

Scans what is about to be committed — the staged content of a repository —
and fails (exit code 1) if a secret is found, so the mistake is caught at
the cheapest possible moment: before it ever enters history.

Wire it as a pre-push or pre-commit hook, or as the first job in CI.
"""

from __future__ import annotations

import subprocess

from .patterns import Finding, scan_text


def scan_files(files: dict[str, str]) -> list[Finding]:
    """Scan an in-memory {path: content} mapping. Pure and testable."""
    findings: list[Finding] = []
    for path, content in files.items():
        findings.extend(scan_text(content, path=path))
    return findings


def staged_files(repo: str = ".") -> dict[str, str]:
    """Return {path: staged content} for everything staged in `repo`."""
    names = subprocess.run(
        ["git", "-C", repo, "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    files: dict[str, str] = {}
    for name in names:
        show = subprocess.run(
            ["git", "-C", repo, "show", f":{name}"],
            capture_output=True, text=True,
        )
        if show.returncode == 0:  # skip binary/unreadable blobs
            files[name] = show.stdout
    return files


def scan_staged(repo: str = ".") -> list[Finding]:
    """Scan the staged content of `repo`."""
    return scan_files(staged_files(repo))

"""Line 2: the history second sweep.

The guardrail only sees what passes through it. Secrets that were committed
before the guardrail existed, committed with `--no-verify`, or committed in
a repository the guardrail never ran on are already in history — and a
pattern the push-time scanner's rules did not recognize can slip through
even a working guardrail.

The sweep walks the full git history (`git log -p --all`), re-running the
*same* detectors over every added line, and attributes each finding to the
commit that introduced it. Anything it finds is treated as already exposed:
the fix is rotation, not just deleting the line.
"""

from __future__ import annotations

import subprocess

from .patterns import Finding, scan_text

_MARKER = "DIDSWEEP-COMMIT "


def scan_history(repo: str = ".") -> list[Finding]:
    """Scan every commit reachable from any ref in `repo`."""
    out = subprocess.run(
        [
            "git", "-C", repo, "log", "--all", "-p", "--unified=0",
            f"--format={_MARKER}%H",
        ],
        capture_output=True, text=True, check=True,
    ).stdout

    findings: list[Finding] = []
    commit: str | None = None
    path = "<unknown>"
    for line in out.splitlines():
        if line.startswith(_MARKER):
            commit = line[len(_MARKER):].strip()
        elif line.startswith("+++ b/"):
            path = line[len("+++ b/"):]
        elif line.startswith("+") and not line.startswith("+++"):
            findings.extend(
                scan_text(line[1:], path=path, commit=commit)
            )
    # The same secret can be re-added by later commits; report each
    # (detector, path, commit) once, keeping line numbers from the diff.
    seen: set[tuple[str, str, str | None, int]] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.detector, f.path, f.commit, f.line_number)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique

"""Command line: run either line of defense, optionally emitting incidents.

Examples:
    python -m defense_in_depth guardrail .            # staged content; exit 1 on findings
    python -m defense_in_depth history .              # full-history sweep
    python -m defense_in_depth history . --notify-out incidents.jsonl
"""

from __future__ import annotations

import argparse
import sys

from .guardrail import scan_staged
from .history_scan import scan_history
from .notify import MockSink, notify_all
from .patterns import Finding


def _report(findings: list[Finding], *, source: str, notify_out: str | None) -> int:
    for f in findings:
        where = f"{f.path}:{f.line_number}"
        if f.commit:
            where += f" commit {f.commit[:12]}"
        print(f"[{source}] {f.detector} at {where} (preview {f.redacted})")
    if notify_out:
        sink = MockSink(notify_out)
        notify_all(findings, source=source, sink=sink)
        print(f"wrote {len(findings)} incident payload(s) to {notify_out}")
    print(f"{len(findings)} finding(s)")
    return 1 if findings else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name, helptext in [
        ("guardrail", "scan staged content (line 1)"),
        ("history", "scan full git history (line 2)"),
    ]:
        p = sub.add_parser(name, help=helptext)
        p.add_argument("repo", nargs="?", default=".")
        p.add_argument("--notify-out", default=None,
                       help="also write incident payloads (JSON lines) to this file")
    args = parser.parse_args(argv)

    if args.command == "guardrail":
        return _report(scan_staged(args.repo), source="guardrail",
                       notify_out=args.notify_out)
    return _report(scan_history(args.repo), source="history-sweep",
                   notify_out=args.notify_out)


if __name__ == "__main__":
    sys.exit(main())

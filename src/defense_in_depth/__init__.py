"""Secrets defense in depth: a push-time guardrail plus a history second sweep."""

from .patterns import Finding, scan_text

__all__ = ["Finding", "scan_text"]

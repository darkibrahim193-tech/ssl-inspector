"""SSL-INSPECTOR core package: shared constants and finding helpers."""

from __future__ import annotations

from typing import Any, Dict, Iterable

__version__ = "4.0.4"
__author__ = "DARK IBRAHIM"
__tagline__ = "Cyber Security Expert & Bug Hunter"
GITHUB_URL = "https://github.com/darkibrahim193-tech"

SEVERITY_RANK = {"OK": 0, "INFO": 0, "WARN": 1, "CRITICAL": 2}


def finding(severity: str, code: str, message: str, **extra: Any) -> Dict[str, Any]:
    """Build a structured finding.

    Args:
        severity: One of ``OK``, ``INFO``, ``WARN`` or ``CRITICAL``.
        code: Short machine-readable identifier (e.g. ``cert_expired``).
        message: Human-readable description.
        **extra: Optional additional fields stored in the finding.
    """
    item: Dict[str, Any] = {"severity": severity, "code": code, "message": message}
    item.update(extra)
    return item


def worst_severity(findings: Iterable[Dict[str, Any]]) -> str:
    """Return the highest severity found in ``findings`` (``OK`` if none)."""
    worst = "OK"
    for item in findings:
        if SEVERITY_RANK.get(item["severity"], 0) > SEVERITY_RANK[worst]:
            worst = item["severity"]
    return worst

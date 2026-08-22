"""Turn findings into a 0-100 posture score and a letter grade."""
from __future__ import annotations

from typing import List

from . import __version__
from .model import Finding, Report, SEVERITY_WEIGHT


def score(findings: List[Finding]) -> int:
    penalty = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    return max(0, 100 - penalty)


def grade(value: int) -> str:
    if value >= 90:
        return "A"
    if value >= 80:
        return "B"
    if value >= 70:
        return "C"
    if value >= 60:
        return "D"
    return "F"


def build_report(server_name: str, findings: List[Finding]) -> Report:
    s = score(findings)
    return Report(
        server=server_name,
        score=s,
        grade=grade(s),
        findings=findings,
        scanner_version=__version__,
    )

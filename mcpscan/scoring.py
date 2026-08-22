"""Turn findings into a 0-100 posture score and a letter grade."""
from __future__ import annotations

from typing import List, Optional

from . import __version__
from .model import (
    POSTURE_CONTROLS,
    Finding,
    Report,
    SEVERITY_WEIGHT,
    ServerManifest,
)


def penalty(findings: List[Finding]) -> int:
    """Total weight subtracted, before the 0-100 clamp."""
    return sum(SEVERITY_WEIGHT[f.severity] for f in findings)


def score(findings: List[Finding]) -> int:
    return max(0, 100 - penalty(findings))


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


def build_report(
    server_name: str,
    findings: List[Finding],
    manifest: Optional[ServerManifest] = None,
    source_path: str = "",
) -> Report:
    s = score(findings)
    return Report(
        server=server_name,
        score=s,
        grade=grade(s),
        findings=findings,
        scanner_version=__version__,
        penalty=penalty(findings),
        declared=len(manifest.declared) if manifest is not None else 0,
        controls=len(POSTURE_CONTROLS),
        source_path=source_path,
    )

"""Published prevalence figures cited by findings, and where they came from.

These numbers appear in user-facing report text, so they get one home rather than
being scattered as string literals across ``checks.py``. When a figure is restated
or a study is superseded, update it here and every report follows.

``PREVALENCE`` maps a check ID to a clause that reads naturally mid-sentence, plus
the ``SOURCES`` key backing it. A check with no entry cites nothing, which is
preferable to quoting a number we cannot attribute.
"""
from __future__ import annotations

from typing import Dict, NamedTuple, Optional

SOURCES: Dict[str, str] = {
    "owasp-agentic-2026":
        "OWASP Top 10 for Agentic Applications 2026 — "
        "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/",
    "devsecops-2026":
        "MCP Security Statistics 2026 Report — "
        "https://www.practical-devsecops.com/mcp-security-statistics-2026-report/",
    "appsecsanta-2026":
        "MCP Server Security Audit 2026 — "
        "https://appsecsanta.com/research/mcp-server-security-audit-2026",
}


class Prevalence(NamedTuple):
    clause: str   # reads as a parenthetical mid-sentence
    source: str   # key into SOURCES


PREVALENCE: Dict[str, Prevalence] = {
    "CRED-001": Prevalence(
        "53% of audited servers rely on static keys or PATs; only 8.5% use OAuth",
        "devsecops-2026",
    ),
    "CRED-003": Prevalence(
        "observed in ~79% of audited servers",
        "devsecops-2026",
    ),
    "TOOL-001": Prevalence(
        "the most common critical finding, in ~75% of audited servers",
        "appsecsanta-2026",
    ),
    "EXEC-001": Prevalence(
        "~25% of audited servers expose at least one",
        "appsecsanta-2026",
    ),
}


def cite(check_id: str) -> str:
    """Return a parenthetical prevalence clause for a check, or '' if uncited."""
    hit = PREVALENCE.get(check_id)
    return f" ({hit.clause})" if hit else ""


def source_for(check_id: str) -> Optional[str]:
    """Return the citation text backing a check's prevalence figure, if any."""
    hit = PREVALENCE.get(check_id)
    return SOURCES.get(hit.source) if hit else None

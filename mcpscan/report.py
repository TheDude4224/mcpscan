"""Render a Report as JSON, Markdown, or SARIF 2.1.0.

Manifest-supplied strings — server name, tool names — are attacker-controlled in this
tool's threat model: the whole point of PLAN-001/PLAN-002 is that hostile servers put
hostile text in their metadata. Every such string goes through `_code()` before it
reaches Markdown, which escapes invisible characters into a visible form and wraps the
result in a code span so it cannot break out of the surrounding markup. JSON and SARIF
carry the raw values; their encoders handle quoting.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Dict, List

from . import __version__
from .checks import CATALOG, HIDDEN_CHARS
from .model import ASI, DISCLAIMER, Report, Severity
from .sources import source_for

_SEV_LABEL = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MEDIUM",
    Severity.LOW: "LOW",
    Severity.INFO: "INFO",
}

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

# GitHub Code Scanning ranks alerts on this, not on `level` — without it CRITICAL and
# HIGH both arrive as plain "error" and the severity split the score is built on is lost.
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.0",
    Severity.HIGH: "7.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}

_BACKTICKS = re.compile(r"`+")


def _visible(s: str) -> str:
    """Escape characters a reader cannot see into a form they can.

    A PLAN-002 finding that prints its own zero-width characters verbatim tells the
    reviewer nothing; `sea\\u200brch` tells them exactly what and where.
    """
    out = []
    for ch in s:
        if ch.isprintable() and not HIDDEN_CHARS.match(ch):
            out.append(ch)
        elif ord(ch) > 0xFFFF:             # tag characters and other astral hides
            out.append("\\U%08x" % ord(ch))
        else:
            out.append("\\u%04x" % ord(ch))
    return "".join(out)


def _code(s: str) -> str:
    """Render manifest-supplied text as a Markdown code span, safely.

    The fence is grown past any run of backticks in the content, per CommonMark, so a
    tool name containing backticks cannot terminate the span early.
    """
    text = _visible(s)
    longest = max((len(m.group()) for m in _BACKTICKS.finditer(text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def to_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2)


def to_json_many(reports: List[Report]) -> str:
    if len(reports) == 1:
        return to_json(reports[0])
    return json.dumps([r.to_dict() for r in reports], indent=2)


def to_markdown(report: Report) -> str:
    counts = report.severity_counts()
    lines = []
    lines.append(f"# MCP Security Posture Report — {_code(report.server)}")
    lines.append("")
    lines.append(f"**Score: {report.score}/100  (Grade {report.grade})**")
    lines.append("")
    lines.append(
        f"Critical: {counts['critical']} · High: {counts['high']} · "
        f"Medium: {counts['medium']} · Low: {counts['low']}"
    )
    lines.append("")
    lines.append(
        f"Controls declared: {report.declared}/{report.controls}. "
        f"{report.inferred_count()} finding(s) below fired because a control was absent "
        "from the manifest rather than declared unsafe; those are marked *inferred*."
    )
    lines.append("")

    if report.score < 70:
        lines.append("> **Assessment:** below an acceptable production bar. Address all "
                     "CRITICAL and HIGH findings before this server is reachable by an "
                     "autonomous agent.")
        lines.append("")

    if not report.findings:
        lines.append("_No findings._")
        lines.append("")
    else:
        lines.append("## Findings")
        lines.append("")
        for f in report.findings:
            suffix = " — *inferred*" if f.inferred else ""
            lines.append(
                f"### [{_SEV_LABEL[f.severity]}] {f.title}  ({f.check_id}){suffix}"
            )
            lines.append("")
            lines.append(f"- **OWASP Agentic:** {f.asi} — {ASI.get(f.asi, '')}")
            if f.affected:
                lines.append(
                    "- **Affected tools:** "
                    + ", ".join(_code(name) for name in f.affected)
                )
            if f.inferred:
                lines.append(
                    "- **Basis:** not declared in the manifest; scored against the "
                    "fail-closed default."
                )
            lines.append(f"- **Detail:** {f.detail}")
            lines.append(f"- **Remediation:** {f.remediation}")
            lines.append("")

    covered = {f.asi for f in report.findings}
    lines.append("---")
    lines.append("")
    lines.append("### OWASP Top 10 for Agentic Applications — categories flagged")
    lines.append("")
    for cat_id in sorted(ASI):
        mark = "x" if cat_id in covered else " "
        lines.append(f"- [{mark}] {cat_id} — {ASI[cat_id]}")
    lines.append("")

    cited = []
    for f in report.findings:
        src = source_for(f.check_id)
        if src and src not in cited:
            cited.append(src)
    if cited:
        lines.append("### Sources for the prevalence figures cited above")
        lines.append("")
        for src in cited:
            lines.append(f"- {src}")
        lines.append("")

    lines.append(f"_{DISCLAIMER}_")
    return "\n".join(lines)


def _artifact_uri(path: str) -> str:
    """Repo-relative POSIX URI for a scanned manifest, as SARIF consumers expect."""
    try:
        rel = os.path.relpath(path, os.getcwd())
    except ValueError:                     # different drive on Windows
        rel = path
    if rel.startswith(os.pardir):          # outside the tree; fall back to the name
        rel = os.path.basename(path)
    return rel.replace(os.sep, "/")


def _rules(reports: List[Report]) -> List[Dict]:
    """One SARIF rule per catalog ID, enriched with text from findings we've seen."""
    seen = {}
    for report in reports:
        for f in report.findings:
            seen.setdefault(f.check_id, f)
    rules = []
    for check_id in sorted(CATALOG):
        f = seen.get(check_id)
        rule: Dict = {
            "id": check_id,
            "name": check_id,
            "shortDescription": {"text": f.title if f else check_id},
            "helpUri": "https://github.com/TheDude4224/mcpscan",
        }
        if f:
            rule["fullDescription"] = {"text": f.detail}
            rule["help"] = {"text": f"{f.detail}\n\nRemediation: {f.remediation}"}
            rule["properties"] = {
                "asi": f.asi,
                "security-severity": _SECURITY_SEVERITY[f.severity],
                "tags": ["security", "mcp", f.asi],
            }
        rules.append(rule)
    return rules


def to_sarif(reports: List[Report]) -> str:
    """SARIF 2.1.0 document, one run per scanned server."""
    rules = _rules(reports)

    runs = []
    for report in reports:
        uri = _artifact_uri(report.source_path or f"{report.server}.json")
        results = []
        for f in report.findings:
            fingerprint = hashlib.sha256(
                f"{report.server}|{f.check_id}|{','.join(f.affected)}".encode("utf-8")
            ).hexdigest()[:16]
            results.append({
                "ruleId": f.check_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {
                    "text": f"{f.title}. {f.detail}",
                },
                # GitHub Code Scanning drops results with no location.
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": 1},
                    }
                }],
                "partialFingerprints": {"mcpscanFinding/v1": fingerprint},
                "properties": {
                    "asi": f.asi,
                    "security-severity": _SECURITY_SEVERITY[f.severity],
                    "remediation": f.remediation,
                    "affected": f.affected,
                    "inferred": f.inferred,
                },
            })
        runs.append({
            "tool": {
                "driver": {
                    "name": "mcpscan",
                    "version": report.scanner_version or __version__,
                    "informationUri": "https://github.com/TheDude4224/mcpscan",
                    "rules": rules,
                }
            },
            "results": results,
            "properties": {
                "server": report.server,
                "score": report.score,
                "grade": report.grade,
                "penalty": report.penalty,
                "controls_declared": f"{report.declared}/{report.controls}",
                "disclaimer": DISCLAIMER,
            },
        })

    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": runs,
    }
    return json.dumps(doc, indent=2)

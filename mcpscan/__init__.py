"""
mcpscan — a security posture scanner for Model Context Protocol (MCP) servers.

Analyzes an MCP server manifest against a checklist mapped to the OWASP Top 10 for
Agentic Applications (2026), produces a 0-100 posture score, and emits a findings report
with prioritized remediation.

Design principle: the scanner reads a *manifest* describing a server's tools, credential
handling, transport, and deployment posture. It does NOT probe live third-party servers.
Populate the manifest from a server's advertised capabilities plus its deployment config,
for servers you own or are authorized to assess.
"""
from .model import (
    POSTURE_CONTROLS,
    Finding,
    ManifestError,
    Report,
    ServerManifest,
    Tool,
)
from .schema import json_schema, validate_document

# Single source of truth for the version; pyproject.toml reads it from here.
__version__ = "0.3.0"
__all__ = [
    "POSTURE_CONTROLS",
    "Finding",
    "ManifestError",
    "Report",
    "ServerManifest",
    "Tool",
    "json_schema",
    "validate_document",
    "__version__",
]

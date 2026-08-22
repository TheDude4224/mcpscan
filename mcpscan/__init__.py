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
__version__ = "0.1.0"

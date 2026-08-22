# mcpscan — MCP Server Security Scanner

[![CI](https://github.com/TheDude4224/mcpscan/actions/workflows/ci.yml/badge.svg)](https://github.com/TheDude4224/mcpscan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)

A security posture scanner for **Model Context Protocol (MCP)** servers. It reads a
manifest describing a server's tools, credentials, transport, and deployment posture,
runs it against a checklist mapped to the **OWASP Top 10 for Agentic Applications
(2026)**, and produces a 0–100 score with prioritized, remediation-ready findings.

Pure Python standard library. No third-party dependencies.

## Why this exists

MCP is how agents reach real systems, and the ecosystem grew to 9,400+ public servers by
mid-2026 — most built without the security review enterprise software normally gets.
Public 2026 research bears this out:

- A CoSAI audit of 17 MCP servers scored them an average of **34/100**.
- **53%** rely on static API keys / PATs; only **8.5%** use OAuth.
- **79%** pass secrets via environment variables.
- **~75%** ship mutation tools with no destructive-action flag.
- **~25%** expose tools that interpret free-form input as code.

The scanner turns that risk into a number a client can act on: *your teams are standing up
MCP servers this quarter; the median one scores 34/100; here is what yours scores and how
to fix it.*

The remediation guidance is deliberately un-exotic — scoped short-lived credentials,
egress allowlists, destructive-action gating, human-in-the-loop on high-impact tools,
tamper-evident action logging. It's classic least-privilege and segmentation applied to a
new surface.

## What it checks

15 checks across all ten OWASP Agentic categories:

| Category | Checks |
|---|---|
| ASI01 Planning | prompt-injection markers in tool descriptions |
| ASI02 Tool Use | destructive tools without a confirm flag; admin-scoped tools |
| ASI03 Identity | static/long-lived creds; no-auth; secrets in env; unauthenticated transport |
| ASI04 Supply Chain | unpinned deps; unverified provenance; unrestricted egress |
| ASI05 Code Execution | free-form input reaching an interpreter/shell |
| ASI06 Memory | tool output writable into persistent memory |
| ASI07 Inter-Agent | unauthenticated inter-agent calls |
| ASI08 Cascading Failures | no rate limiting on tool invocation |
| ASI09 Human-Agent Trust | high-impact tools with no human checkpoint |
| ASI10 Rogue Agents | tool invocations not audited |

## Run it

```bash
python3 -m mcpscan.cli scan examples/typical_server.json
python3 -m mcpscan.cli scan examples/*.json --format json
python3 -m mcpscan.cli scan examples/*.json --min-score 70   # exit 1 if any below (CI gate)

# or install it
pip install -e . && mcpscan scan examples/typical_server.json
```

Exit codes: `0` pass, `1` a server scored below `--min-score`, `2` bad input.

Three example manifests are included, and they land where the research says they should:

| Manifest | Score | Grade |
|---|---|---|
| `hardened_server.json` | 100 | A |
| `typical_server.json` (median-quality) | **32** | F |
| `insecure_server.json` (SQL exec + unflagged delete) | 0 | F |

`examples/sample_report.md` is the generated report for the median server — the shape of
the deliverable.

## Test

```bash
python3 -m pytest tests/ -q
# 10 passed
```

Covers scoring bounds, per-category coverage, suppression logic (a destructive tool with
a confirm flag and human-in-the-loop stops firing), injection-marker detection, both
report formats, CLI error handling, and the `--min-score` gate.

## A note on the heuristics

`PLAN-001` (injection markers in tool descriptions) is a regex heuristic, not a
classifier — a description containing "bypass cache" will trip it. That's acceptable for
a posture scan where a human reviews findings, but don't treat it as a verdict. The same
caution applies to any single finding here: the score is a prioritization aid, not a
substitute for review.

## The manifest

You supply a JSON manifest describing the server. Populate it from the server's advertised
capabilities (`tools/list`) plus its deployment config. Minimal example:

```json
{
  "name": "my-mcp",
  "transport": "http",
  "auth": {"type": "oauth", "secrets_via_env": false},
  "network": {"egress": "allowlist"},
  "logging": {"tool_calls_audited": true},
  "rate_limiting": true,
  "tools": [
    {"name": "search", "scope": "read", "input_interpreted_as": "query"},
    {"name": "delete", "mutates": true, "destructive": true,
     "destructive_flag": true, "human_in_loop": true, "scope": "write"}
  ]
}
```

See `examples/` for full manifests.

## Scope & ethics

This scanner analyzes a **manifest** — it does not probe live third-party servers. Build
the manifest for servers you **own or are authorized to assess**. Do not point tooling at
infrastructure you don't control.

## Contributing

New checks are the most useful contribution — the extension surface is a single decorated
function. See [CONTRIBUTING.md](CONTRIBUTING.md). Security policy and responsible-use
scope: [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).

## Sources

- OWASP Top 10 for Agentic Applications 2026 — https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- MCP Security Statistics 2026 — https://www.practical-devsecops.com/mcp-security-statistics-2026-report/
- MCP Server Security Audit 2026 — https://appsecsanta.com/research/mcp-server-security-audit-2026

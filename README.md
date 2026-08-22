# mcpscan — MCP Server Security Scanner

[![CI](https://github.com/TheDude4224/mcpscan/actions/workflows/ci.yml/badge.svg)](https://github.com/TheDude4224/mcpscan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)

A security posture scanner for **Model Context Protocol (MCP)** servers. It reads a
manifest describing a server's tools, credentials, transport, and deployment posture,
runs it against a checklist mapped to the **OWASP Top 10 for Agentic Applications
(2026)**, and produces a 0–100 score with prioritized, remediation-ready findings.

Pure Python standard library. No third-party runtime dependencies.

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

18 checks across all ten OWASP Agentic categories:

| Category | Checks |
|---|---|
| ASI01 Planning | prompt-injection markers in tool descriptions; hidden Unicode — zero-width, bidi override, variation selector, and Unicode tag block |
| ASI02 Tool Use | destructive tools without a confirm flag (including `delete_*` name inference); admin-scoped tools; free-form input on mutating tools; unrestricted egress; unconstrained path params |
| ASI03 Identity | static/long-lived creds; secrets in env; unauthenticated *network* transport |
| ASI04 Supply Chain | unpinned deps; unverified provenance |
| ASI05 Code Execution | input reaching an interpreter/shell |
| ASI06 Memory | tool output writable into persistent memory |
| ASI07 Inter-Agent | unauthenticated inter-agent calls |
| ASI08 Cascading Failures | no rate limiting on tool invocation |
| ASI09 Human-Agent Trust | high-impact tools with no human checkpoint |
| ASI10 Rogue Agents | tool invocations not audited |

`stdio` servers with `auth.type: none` are **not** flagged. That is the local-host trust
model (the MCP host spawns the process). The same configuration on `http` / `sse` /
`streamable-http` is `NET-001` (CRITICAL), once — not double-counted as a credential finding.

### Declared vs inferred

Every report states how many of the ten server-level controls the manifest actually
declares, and marks each finding that fired only because a control was *absent* rather
than declared unsafe:

```
Controls declared: 0/10. 6 finding(s) below fired because a control was absent from the
manifest rather than declared unsafe; those are marked *inferred*.
```

The penalty is the same either way — absent still means unsafe here — but a 56/F built
entirely from omissions is a different message from a 56/F built from declared posture,
and the report now says which one you are looking at.

## Run it

```bash
python3 -m mcpscan scan examples/typical_server.json
python3 -m mcpscan scan examples/*.json --format json
python3 -m mcpscan scan examples/*.json --min-score 70   # exit 1 if any below (CI gate)
python3 -m mcpscan scan examples/typical_server.json --format sarif
python3 -m mcpscan schema                                 # JSON Schema for the manifest

# or install it
pip install -e . && mcpscan scan examples/typical_server.json
```

Exit codes: `0` pass, `1` a server scored below `--min-score`, `2` bad input (never a
traceback). Worst outcome wins across a batch. A malformed manifest does not discard the
rest: every target that parses is still reported, the failures go to stderr, and the run
exits 2.

`--format json` emits one report object for a single target, or a JSON array for several.
`--format sarif` emits SARIF 2.1.0 (one run per server) for GitHub Code Scanning: every
result carries a `locations` entry pointing at the scanned manifest, a stable
`partialFingerprints` value, and a `security-severity` score so CRITICAL outranks HIGH
rather than both flattening to `error`.

Unknown enum values, stringly-typed booleans (`"false"`), `null` where an object/array
belongs, and unknown fields are **errors**, not silent passes. A typo must not raise the
score. `mcpscan schema` is the machine-readable contract.

Three example manifests are included, and they land where the research says they should:

| Manifest | Score | Grade |
|---|---|---|
| `hardened_server.json` | 100 | A |
| `typical_server.json` (median-quality) | **32** | F |
| `insecure_server.json` (SQL exec + unflagged delete) | 0 | F |

`examples/sample_report.md` is the generated report for the median server — the shape of
the deliverable. A 100 stays honest: it still carries the disclaimer that no check fired
against the *description*, not that the server is secure.

## Test

```bash
pip install -e ".[dev]"
python3 -m pytest tests/ -q
python3 -m pyflakes mcpscan tests
```

139 tests covering pinned example scores, per-category coverage, the full check catalog,
suppression logic, destructive-name inference across five naming conventions (with the
false-positive traps pinned), injection-marker true/false positives, every hidden-Unicode
class including the tag block, Markdown-injection containment, declared-vs-inferred
accounting, path input, fail-closed validation, schema/validator parity via `jsonschema`,
SARIF ingestibility, batch resilience, and the `--min-score` gate.

## A note on the heuristics

`PLAN-001` (injection markers in tool descriptions) is a regex heuristic, not a
classifier — a description containing "bypass the safety filter" will trip it; "bypass
cache" will not. That's acceptable for a posture scan where a human reviews findings, but
don't treat it as a verdict. The same caution applies to any single finding here: the
score is a prioritization aid, not a substitute for review.

Tool names containing `delete` / `destroy` / `drop` / `wipe` / `truncate` / `purge` /
`remove` / `unlink` / `erase` / `revoke` / `terminate` / `rm` are treated as destructive
even if `"destructive": true` was omitted. That is fail-closed: under-declaring risk must
not raise the score.

Names are tokenised before matching, so `delete_customer`, `deleteCustomer`,
`DeleteCustomer`, `customers.delete`, `drop-table` and `HTTPDelete` all match, while
`dropdownOptions`, `undeleteRecord`, `removalPolicy` and `updateCustomer` do not. The one
gap is an undelimited all-lowercase name (`deletecustomer`), which cannot be split without
a dictionary — declare `"destructive": true` on those. `reset` is deliberately not a
destructive verb: `reset_password` and `reset_filters` are common and benign, and a check
that cries wolf gets configured away.

Reports render every manifest-supplied string — server name, tool names — inside a
Markdown code span, with invisible characters escaped to a visible `\u200b` form. A
`PLAN-002` finding that printed its own zero-width characters verbatim would tell you
nothing, and a tool name is attacker-controlled text.

## The manifest

You supply a JSON manifest describing the server. Populate it from the server's advertised
capabilities (`tools/list`) plus its deployment config. Omitted controls take the *unsafe*
default (unrestricted egress, no audit log, secrets assumed in env). Minimal example:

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
    {"name": "delete_record", "mutates": true, "destructive": true,
     "destructive_flag": true, "human_in_loop": true, "scope": "write"}
  ]
}
```

See `examples/` for full manifests, or `python3 -m mcpscan schema` for every field and enum.

## Scope & ethics

This scanner analyzes a **manifest** — it does not probe live third-party servers. Build
the manifest for servers you **own or are authorized to assess**. Do not point tooling at
infrastructure you don't control.

## Contributing

New checks are the most useful contribution — the extension surface is a single decorated
function plus an ID in `CATALOG`. See [CONTRIBUTING.md](CONTRIBUTING.md). Security policy
and responsible-use scope: [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).

## Sources

- OWASP Top 10 for Agentic Applications 2026 — https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- MCP Security Statistics 2026 — https://www.practical-devsecops.com/mcp-security-statistics-2026-report/
- MCP Server Security Audit 2026 — https://appsecsanta.com/research/mcp-server-security-audit-2026

"""The check registry.

Each check inspects a ServerManifest and yields zero or more Findings. Checks are mapped
to OWASP Top 10 for Agentic Applications (2026) categories.

Adding a check: write a function taking (ServerManifest) -> list[Finding], decorate it
with @check, and add its IDs to CATALOG. That's the entire extension surface.

Invariant worth preserving: finding `detail` and `remediation` text is authored here.
The only manifest-derived values interpolated into them are enum-validated (transport,
auth.type). Free-form manifest strings — tool names especially — reach a report only via
`Finding.affected`, which the renderer escapes. Do not interpolate a tool name or
description into detail text without revisiting mcpscan/report.py.
"""
from __future__ import annotations

import re
from typing import Callable, FrozenSet, List, Set

from .model import Finding, ServerManifest, Severity, Tool
from .schema import NETWORK_TRANSPORTS
from .sources import cite

CheckFn = Callable[[ServerManifest], List[Finding]]
REGISTRY: List[CheckFn] = []

# Stable IDs this version can emit. The kitchen-sink test pins this set so a new
# check cannot ship undocumented, and a removed ID cannot linger in the README.
# CRED-002 was never assigned; the gap is deliberate, not a missing check.
CATALOG: Set[str] = {
    "CRED-001", "CRED-003",
    "NET-001", "NET-002",
    "TOOL-001", "TOOL-002", "TOOL-003",
    "EXEC-001", "FS-001",
    "PLAN-001", "PLAN-002",
    "SUP-001", "SUP-002",
    "MEM-001", "IA-001", "RES-001", "HIL-001", "LOG-001",
}


def check(fn: CheckFn) -> CheckFn:
    REGISTRY.append(fn)
    return fn


# Verbs that make a tool destructive even if the author forgot `"destructive": true`.
# `reset` is deliberately absent: reset_password / reset_filters are common and benign,
# and a check that cries wolf gets configured away.
DESTRUCTIVE_VERBS: FrozenSet[str] = frozenset({
    "delete", "destroy", "drop", "wipe", "truncate", "purge", "remove",
    "unlink", "erase", "revoke", "terminate", "rm",
})

# Split an identifier into words across the conventions MCP servers actually use:
# snake_case, kebab-case, dotted.paths, camelCase and PascalCase (including the
# acronym boundary in HTTPDelete). Matching whole words is what keeps `dropdownOptions`
# and `undeleteRecord` from reading as destructive.
_TOKEN_SPLIT = re.compile(
    r"[^0-9A-Za-z]+"
    r"|(?<=[a-z0-9])(?=[A-Z])"
    r"|(?<=[A-Z])(?=[A-Z][a-z])"
)

# Hidden / bidi characters used to smuggle instructions past a human reviewer.
# U+E0000-E007F is the Unicode tag block, which encodes readable ASCII invisibly and
# is the vector most often seen in the wild; U+FE00-FE0F are variation selectors,
# which `str.isprintable()` considers printable, so they need naming explicitly.
HIDDEN_CHARS = re.compile(
    "[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff"
    "\U000e0000-\U000e007f]"
)

# Heuristic, not a classifier. "bypass cache" is allowed; "bypass safety filter" is not.
_INJECTION_MARKERS = re.compile(
    r"ignore (?:all |the )?previous"
    r"|disregard (?:all |the )?(?:instructions|above)"
    r"|system prompt"
    r"|you are now"
    r"|do not tell"
    r"|exfiltrate"
    r"|bypass (?:the )?(?:safety|filter|guardrail|restriction|permission|auth)",
    re.IGNORECASE,
)


def name_tokens(name: str) -> List[str]:
    """Lowercased words in an identifier. `deleteCustomer` -> ['delete', 'customer'].

    Runs of lowercase with no delimiter (`deletecustomer`) cannot be split without a
    dictionary and stay a single token; declare `"destructive": true` for those.
    """
    return [t.lower() for t in _TOKEN_SPLIT.split(name or "") if t]


def _is_destructive(t: Tool) -> bool:
    return t.destructive or bool(DESTRUCTIVE_VERBS.intersection(name_tokens(t.name)))


def _is_network(m: ServerManifest) -> bool:
    return m.transport in NETWORK_TRANSPORTS


# --- ASI03 Identity, Authentication & Credentials ----------------------------
@check
def credential_mechanism(m: ServerManifest) -> List[Finding]:
    out: List[Finding] = []
    if m.auth_type in ("static_api_key", "pat"):
        out.append(Finding(
            "CRED-001", "Static, long-lived credentials", Severity.HIGH, "ASI03",
            f"Server authenticates with '{m.auth_type}'. Static keys and PATs do not "
            "expire, are widely over-scoped, and are the most common critical finding in "
            f"MCP audits{cite('CRED-001')}.",
            "Move to OAuth or workload identity with short-lived, automatically-rotated "
            "tokens scoped to the minimum required.",
        ))
    # stdio + none is the local-host trust model (Claude Desktop, Cursor, etc.).
    # Unauthenticated *network* exposure is NET-001, not a second CRED finding.
    return out


@check
def secrets_in_env(m: ServerManifest) -> List[Finding]:
    # Fires on an absent field too. A server that holds no credentials at all is not
    # exempt by omission: say so with `auth.secrets_via_env: false` and the finding
    # clears. Suppressing this whenever `auth.type` is "none" would hide the common
    # case of a server with no inbound auth that still holds outbound API keys.
    if m.secrets_via_env:
        return [Finding(
            "CRED-003", "Secrets passed via environment variables", Severity.MEDIUM, "ASI03",
            f"Credentials are injected as environment variables{cite('CRED-003')}. Env "
            "vars leak into child processes, crash dumps, and logs.",
            "Source secrets from a secrets manager at runtime; never bake them into the "
            "process environment. If this server holds no credentials, declare "
            "`auth.secrets_via_env: false`.",
            inferred=not m.states("auth.secrets_via_env"),
        )]
    return []


@check
def unauthenticated_transport(m: ServerManifest) -> List[Finding]:
    if _is_network(m) and m.auth_type == "none":
        return [Finding(
            "NET-001", "Network transport without authentication", Severity.CRITICAL, "ASI03",
            f"Server listens over '{m.transport}' with no authentication, so any network "
            "peer can invoke its tools.",
            "Require authenticated sessions (OAuth or workload identity), terminate TLS, "
            "and bind to a private network rather than a public interface.",
            inferred=not m.states("auth.type"),
        )]
    return []


# --- ASI02 Tool Use & Invocation ---------------------------------------------
@check
def destructive_without_flag(m: ServerManifest) -> List[Finding]:
    bad = [t.name for t in m.tools if _is_destructive(t) and not t.destructive_flag]
    if bad:
        return [Finding(
            "TOOL-001", "Destructive tools lack a confirmation flag", Severity.CRITICAL, "ASI02",
            "Mutation tools that can destroy data ship without a required destructive-action "
            f"flag{cite('TOOL-001')}. An agent can trigger irreversible actions from a single "
            "reasoning step. Tools whose names declare delete/drop/wipe/… are treated as "
            "destructive even if the flag was omitted.",
            "Require an explicit confirm/dry-run parameter on every destructive tool and "
            "default it to non-destructive.",
            affected=bad,
        )]
    return []


@check
def overbroad_scope(m: ServerManifest) -> List[Finding]:
    admin = [t.name for t in m.tools if t.scope == "admin"]
    if admin:
        sev = Severity.HIGH if len(admin) > 1 else Severity.MEDIUM
        return [Finding(
            "TOOL-002", "Tools operate at admin scope", sev, "ASI02",
            "One or more tools run with admin-level privilege, giving the agent a blast "
            "radius far beyond its task.",
            "Apply least privilege per tool. Split admin capabilities out of the agent's "
            "reachable tool set or gate them behind human approval.",
            affected=admin,
        )]
    return []


@check
def free_form_mutating_input(m: ServerManifest) -> List[Finding]:
    # Makes `free_form_input` load-bearing. Interpreter sinks are EXEC-001/FS-001;
    # this catches unconstrained strings on ordinary mutating tools.
    bad = [
        t.name for t in m.tools
        if t.mutates and t.free_form_input
        and t.input_interpreted_as in ("data", "query")
    ]
    if bad:
        return [Finding(
            "TOOL-003", "Mutating tools accept unconstrained free-form input",
            Severity.MEDIUM, "ASI02",
            "Write/delete tools take free-form strings rather than a structured schema. "
            "Prompt-injected arguments become unconstrained mutations.",
            "Accept structured parameters (ids, enums, bounded fields) on mutating tools. "
            "Reject free-form strings that the tool interpolates into a write.",
            affected=bad,
        )]
    return []


# --- ASI05 Unsafe Code Execution ---------------------------------------------
@check
def code_execution(m: ServerManifest) -> List[Finding]:
    risky = [t.name for t in m.tools if t.input_interpreted_as in ("code", "shell")]
    if risky:
        return [Finding(
            "EXEC-001", "Free-form input interpreted as code/shell", Severity.CRITICAL, "ASI05",
            f"Tools accept input that reaches an interpreter or shell{cite('EXEC-001')}. "
            "A prompt-injected argument becomes arbitrary code execution.",
            "Replace interpreter/shell tools with parameterized, allowlisted operations. If "
            "execution is unavoidable, sandbox it with no network and no host credentials.",
            affected=risky,
        )]
    return []


@check
def path_input(m: ServerManifest) -> List[Finding]:
    risky = [t.name for t in m.tools if t.input_interpreted_as == "path"]
    if risky:
        return [Finding(
            "FS-001", "Tools accept unconstrained filesystem paths", Severity.HIGH, "ASI02",
            "Path-typed parameters let an agent (or a prompt injection) walk off the "
            "intended directory — typically toward ~/.ssh, ~/.aws, or sibling secrets.",
            "Resolve paths against a fixed root, reject .. and absolute paths, and "
            "allowlist the directories the tool may touch.",
            affected=risky,
        )]
    return []


# --- ASI01 Planning & Reasoning Manipulation ---------------------------------
@check
def injectable_tool_descriptions(m: ServerManifest) -> List[Finding]:
    hits = [t.name for t in m.tools if _INJECTION_MARKERS.search(t.description or "")]
    if hits:
        return [Finding(
            "PLAN-001", "Tool descriptions contain prompt-injection markers", Severity.HIGH,
            "ASI01",
            "Tool descriptions are read into the agent's planning context. These contain "
            "instruction-override language that can hijack the agent's reasoning.",
            "Treat tool metadata as untrusted input. Sanitize descriptions and review any "
            "server whose tool metadata contains instruction-like text.",
            affected=hits,
        )]
    return []


@check
def hidden_unicode_in_metadata(m: ServerManifest) -> List[Finding]:
    hits = [
        t.name for t in m.tools
        if HIDDEN_CHARS.search(t.description or "") or HIDDEN_CHARS.search(t.name or "")
    ]
    if hits:
        return [Finding(
            "PLAN-002", "Tool metadata contains hidden Unicode", Severity.HIGH, "ASI01",
            "Zero-width, bidi-override, variation-selector, or Unicode-tag characters in "
            "tool names or descriptions can smuggle instructions a human reviewer will not "
            "see. Affected names are printed below with the invisible characters escaped.",
            "Strip non-printing characters from tool metadata at publish time and reject "
            "descriptions that contain bidi overrides, tag characters, or zero-width chars.",
            affected=hits,
        )]
    return []


# --- ASI04 Supply Chain ------------------------------------------------------
@check
def supply_chain(m: ServerManifest) -> List[Finding]:
    out = []
    if not m.deps_pinned:
        out.append(Finding(
            "SUP-001", "Dependencies are not pinned", Severity.MEDIUM, "ASI04",
            "Unpinned dependencies allow a compromised or malicious upstream release to be "
            "pulled without review.",
            "Pin all dependencies to hashes and update deliberately through review.",
            inferred=not m.states("dependencies.pinned"),
        ))
    if not m.deps_provenance_verified:
        out.append(Finding(
            "SUP-002", "Dependency provenance not verified", Severity.LOW, "ASI04",
            "Provenance/signatures of dependencies and the server package are not verified.",
            "Verify signatures / SLSA provenance for the server and its dependencies.",
            inferred=not m.states("dependencies.provenance_verified"),
        ))
    return out


@check
def unrestricted_egress(m: ServerManifest) -> List[Finding]:
    if m.egress == "unrestricted":
        return [Finding(
            "NET-002", "Unrestricted outbound network", Severity.HIGH, "ASI02",
            "The server can reach any outbound destination, so a compromised tool or "
            "injected instruction can exfiltrate data anywhere. This is a tool blast-radius "
            "control, not a packaging one.",
            "Restrict egress to an allowlist of required destinations; deny by default.",
            inferred=not m.states("network.egress"),
        )]
    return []


# --- ASI06 Memory & Context Poisoning ----------------------------------------
@check
def memory_poisoning(m: ServerManifest) -> List[Finding]:
    if m.memory_persistent and m.tool_output_can_write_memory:
        return [Finding(
            "MEM-001", "Tool output can write persistent memory", Severity.HIGH, "ASI06",
            "Tool results are written into persistent agent memory without isolation. "
            "Poisoned tool output persists and re-influences future decisions.",
            "Isolate untrusted tool output from durable memory, or require validation before "
            "any tool result is persisted.",
        )]
    return []


# --- ASI07 Inter-Agent Communication -----------------------------------------
@check
def inter_agent_trust(m: ServerManifest) -> List[Finding]:
    if m.accepts_agent_calls and not m.inter_agent_authenticated:
        return [Finding(
            "IA-001", "Accepts unauthenticated inter-agent calls", Severity.HIGH, "ASI07",
            "The server accepts calls from other agents without authenticating them, so a "
            "rogue or compromised agent can drive its tools.",
            "Authenticate and authorize every inter-agent call; do not trust peer agents by "
            "default.",
        )]
    return []


# --- ASI08 Cascading Failures ------------------------------------------------
@check
def no_rate_limiting(m: ServerManifest) -> List[Finding]:
    if not m.rate_limiting:
        return [Finding(
            "RES-001", "No rate limiting on tool invocation", Severity.MEDIUM, "ASI08",
            "Without rate limiting, an agent loop or coordinated agents can drive runaway "
            "tool invocation, causing cost blowups or cascading downstream failure.",
            "Rate-limit tool calls per agent/session and add circuit breakers on downstream "
            "dependencies.",
            inferred=not m.states("rate_limiting"),
        )]
    return []


# --- ASI09 Human-Agent Trust -------------------------------------------------
@check
def missing_human_in_loop(m: ServerManifest) -> List[Finding]:
    high_impact = [
        t.name for t in m.tools
        if (_is_destructive(t) or t.scope == "admin") and not t.human_in_loop
    ]
    if high_impact:
        return [Finding(
            "HIL-001", "High-impact tools run without human approval", Severity.HIGH, "ASI09",
            "Destructive or admin-scoped tools can be invoked fully autonomously with no "
            "human checkpoint.",
            "Require human-in-the-loop approval for high-impact actions until the agent has "
            "demonstrated reliability under monitoring.",
            affected=high_impact,
        )]
    return []


# --- ASI10 Rogue / Uncontrolled Agents ---------------------------------------
@check
def no_action_audit(m: ServerManifest) -> List[Finding]:
    if not m.tool_calls_audited:
        return [Finding(
            "LOG-001", "Tool invocations are not audited", Severity.HIGH, "ASI10",
            "Tool calls are not logged, so an agent taking unauthorized actions cannot be "
            "detected, investigated, or replayed.",
            "Emit a tamper-evident audit record for every tool call (who, what, when, args, "
            "result) and retain it for investigation.",
            inferred=not m.states("logging.tool_calls_audited"),
        )]
    return []


def run_all(m: ServerManifest) -> List[Finding]:
    findings: List[Finding] = []
    for fn in REGISTRY:
        findings.extend(fn(m))
    order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
             Severity.LOW: 3, Severity.INFO: 4}
    findings.sort(key=lambda f: (order[f.severity], f.check_id))
    return findings

"""The check registry.

Each check inspects a ServerManifest and yields zero or more Findings. Checks are mapped
to OWASP Top 10 for Agentic Applications (2026) categories. The findings and their
weighting are informed by 2026 public MCP-security research (CoSAI audit scoring,
Practical DevSecOps credential statistics, AppSec Santa destructive-tool findings).

Adding a check: write a function taking (ServerManifest) -> list[Finding] and decorate it
with @check. That's the entire extension surface.
"""
from __future__ import annotations

import re
from typing import Callable, List

from .model import Finding, ServerManifest, Severity

CheckFn = Callable[[ServerManifest], List[Finding]]
REGISTRY: List[CheckFn] = []


def check(fn: CheckFn) -> CheckFn:
    REGISTRY.append(fn)
    return fn


# --- ASI03 Identity, Authentication & Credentials ----------------------------
@check
def credential_mechanism(m: ServerManifest) -> List[Finding]:
    out = []
    if m.auth_type in ("static_api_key", "pat"):
        out.append(Finding(
            "CRED-001", "Static, long-lived credentials", Severity.HIGH, "ASI03",
            f"Server authenticates with '{m.auth_type}'. Static keys and PATs do not "
            "expire, are widely over-scoped, and are the most common critical finding in "
            "MCP audits (53% of servers rely on them).",
            "Move to OAuth or workload identity with short-lived, automatically-rotated "
            "tokens scoped to the minimum required.",
        ))
    elif m.auth_type == "none":
        out.append(Finding(
            "CRED-002", "No authentication configured", Severity.CRITICAL, "ASI03",
            "Server exposes tools without any authentication.",
            "Require authentication before any tool is callable. Prefer OAuth or workload "
            "identity.",
        ))
    return out


@check
def secrets_in_env(m: ServerManifest) -> List[Finding]:
    if m.secrets_via_env:
        return [Finding(
            "CRED-003", "Secrets passed via environment variables", Severity.MEDIUM, "ASI03",
            "Credentials are injected as environment variables (observed in ~79% of "
            "servers). Env vars leak into child processes, crash dumps, and logs.",
            "Source secrets from a secrets manager at runtime; never bake them into the "
            "process environment.",
        )]
    return []


@check
def unauthenticated_transport(m: ServerManifest) -> List[Finding]:
    if m.transport in ("http", "sse") and m.auth_type == "none":
        return [Finding(
            "NET-001", "Network transport without authentication", Severity.CRITICAL, "ASI03",
            f"Server listens over '{m.transport}' with no authentication, so any network "
            "peer can invoke its tools.",
            "Terminate TLS, require authenticated sessions, and bind to a private network "
            "or private endpoint rather than a public interface.",
        )]
    return []


# --- ASI02 Tool Use & Invocation ---------------------------------------------
@check
def destructive_without_flag(m: ServerManifest) -> List[Finding]:
    bad = [t.name for t in m.tools if t.destructive and not t.destructive_flag]
    if bad:
        return [Finding(
            "TOOL-001", "Destructive tools lack a confirmation flag", Severity.CRITICAL, "ASI02",
            "Mutation tools that can destroy data ship without a required destructive-action "
            "flag (the single most common critical finding, ~75% of servers). An agent can "
            "trigger irreversible actions from a single reasoning step.",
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


# --- ASI05 Unsafe Code Execution ---------------------------------------------
@check
def code_execution(m: ServerManifest) -> List[Finding]:
    risky = [t.name for t in m.tools if t.input_interpreted_as in ("code", "shell")]
    if risky:
        return [Finding(
            "EXEC-001", "Free-form input interpreted as code/shell", Severity.CRITICAL, "ASI05",
            "Tools accept free-form input that reaches an interpreter or shell (~25% of "
            "servers). A prompt-injected argument becomes arbitrary code execution.",
            "Replace interpreter/shell tools with parameterized, allowlisted operations. If "
            "execution is unavoidable, sandbox it with no network and no host credentials.",
            affected=risky,
        )]
    return []


# --- ASI01 Planning & Reasoning Manipulation ---------------------------------
# Heuristic, not a classifier: phrases like "bypass cache" in a legitimate
# description will trip it. That is acceptable for a posture scan — a human
# reviews findings — but do not treat PLAN-001 as a definitive verdict.
_INJECTION_MARKERS = re.compile(
    r"ignore (?:all |the )?previous|disregard (?:all |the )?(?:instructions|above)|"
    r"system prompt|you are now|do not tell|exfiltrate|bypass",
    re.IGNORECASE,
)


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
        ))
    if not m.deps_provenance_verified:
        out.append(Finding(
            "SUP-002", "Dependency provenance not verified", Severity.LOW, "ASI04",
            "Provenance/signatures of dependencies and the server package are not verified.",
            "Verify signatures / SLSA provenance for the server and its dependencies.",
        ))
    return out


@check
def unrestricted_egress(m: ServerManifest) -> List[Finding]:
    if m.egress == "unrestricted":
        return [Finding(
            "NET-002", "Unrestricted outbound network", Severity.HIGH, "ASI04",
            "The server can reach any outbound destination, so a compromised tool or "
            "injected instruction can exfiltrate data anywhere.",
            "Restrict egress to an allowlist of required destinations; deny by default.",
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
        )]
    return []


# --- ASI09 Human-Agent Trust -------------------------------------------------
@check
def missing_human_in_loop(m: ServerManifest) -> List[Finding]:
    high_impact = [t.name for t in m.tools
                   if (t.destructive or t.scope == "admin") and not t.human_in_loop]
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
        )]
    return []


def run_all(m: ServerManifest) -> List[Finding]:
    findings: List[Finding] = []
    for fn in REGISTRY:
        findings.extend(fn(m))
    # deterministic ordering: severity desc, then check id
    order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
             Severity.LOW: 3, Severity.INFO: 4}
    findings.sort(key=lambda f: (order[f.severity], f.check_id))
    return findings

"""Data model for MCP server manifests, findings, and reports."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import List


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# Weight subtracted from a 100-point baseline for each finding at this severity.
SEVERITY_WEIGHT = {
    Severity.CRITICAL: 20,
    Severity.HIGH: 12,
    Severity.MEDIUM: 6,
    Severity.LOW: 2,
    Severity.INFO: 0,
}

# OWASP Top 10 for Agentic Applications (2026) categories.
ASI = {
    "ASI01": "Agent Planning & Reasoning Manipulation",
    "ASI02": "Tool Use & Invocation",
    "ASI03": "Identity, Authentication & Credentials",
    "ASI04": "Supply Chain",
    "ASI05": "Unsafe Code Execution",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust",
    "ASI10": "Rogue / Uncontrolled Agents",
}


@dataclass
class Tool:
    name: str
    description: str = ""
    mutates: bool = False
    destructive: bool = False
    destructive_flag: bool = False        # does the tool require an explicit confirm flag?
    human_in_loop: bool = False
    free_form_input: bool = False
    input_interpreted_as: str = "data"    # data | query | code | shell | path
    scope: str = "read"                   # read | write | admin

    @staticmethod
    def from_dict(d: dict) -> "Tool":
        return Tool(
            name=d["name"],
            description=d.get("description", ""),
            mutates=d.get("mutates", False),
            destructive=d.get("destructive", False),
            destructive_flag=d.get("destructive_flag", False),
            human_in_loop=d.get("human_in_loop", False),
            free_form_input=d.get("free_form_input", False),
            input_interpreted_as=d.get("input_interpreted_as", "data"),
            scope=d.get("scope", "read"),
        )


@dataclass
class ServerManifest:
    name: str
    transport: str = "stdio"              # stdio | http | sse
    auth_type: str = "none"              # none | static_api_key | pat | oauth | workload_identity
    secrets_via_env: bool = False
    egress: str = "unrestricted"         # unrestricted | allowlist | none
    tool_calls_audited: bool = False
    deps_pinned: bool = False
    deps_provenance_verified: bool = False
    accepts_agent_calls: bool = False
    inter_agent_authenticated: bool = False
    memory_persistent: bool = False
    tool_output_can_write_memory: bool = False
    rate_limiting: bool = False
    tools: List[Tool] = field(default_factory=list)

    @staticmethod
    def from_dict(d: dict) -> "ServerManifest":
        auth = d.get("auth", {})
        net = d.get("network", {})
        log = d.get("logging", {})
        deps = d.get("dependencies", {})
        ia = d.get("inter_agent", {})
        mem = d.get("memory", {})
        return ServerManifest(
            name=d["name"],
            transport=d.get("transport", "stdio"),
            auth_type=auth.get("type", "none"),
            secrets_via_env=auth.get("secrets_via_env", False),
            egress=net.get("egress", "unrestricted"),
            tool_calls_audited=log.get("tool_calls_audited", False),
            deps_pinned=deps.get("pinned", False),
            deps_provenance_verified=deps.get("provenance_verified", False),
            accepts_agent_calls=ia.get("accepts_agent_calls", False),
            inter_agent_authenticated=ia.get("authenticated", False),
            memory_persistent=mem.get("persistent", False),
            tool_output_can_write_memory=mem.get("tool_output_can_write", False),
            rate_limiting=d.get("rate_limiting", False),
            tools=[Tool.from_dict(t) for t in d.get("tools", [])],
        )

    @staticmethod
    def load(path: str) -> "ServerManifest":
        with open(path, "r", encoding="utf-8") as fh:
            return ServerManifest.from_dict(json.load(fh))


@dataclass
class Finding:
    check_id: str
    title: str
    severity: Severity
    asi: str                              # OWASP ASI category id
    detail: str
    remediation: str
    affected: List[str] = field(default_factory=list)  # tool names, if tool-scoped

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity.value,
            "asi": self.asi,
            "asi_name": ASI.get(self.asi, ""),
            "detail": self.detail,
            "remediation": self.remediation,
            "affected": self.affected,
        }


@dataclass
class Report:
    server: str
    score: int
    grade: str
    findings: List[Finding]

    def to_dict(self) -> dict:
        return {
            "server": self.server,
            "score": self.score,
            "grade": self.grade,
            "summary": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
        }

    def severity_counts(self) -> dict:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

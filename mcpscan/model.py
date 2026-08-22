"""Data model for MCP server manifests, findings, and reports."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List

from .schema import ManifestError, validate_document

# Re-exported so callers can `from mcpscan.model import ManifestError`.
__all__ = [
    "ASI",
    "Finding",
    "ManifestError",
    "Report",
    "SEVERITY_WEIGHT",
    "ServerManifest",
    "Severity",
    "Tool",
]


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


def _obj(d: Dict[str, Any], key: str) -> Dict[str, Any]:
    value = d.get(key)
    return value if isinstance(value, dict) else {}


@dataclass
class Tool:
    name: str
    description: str = ""
    mutates: bool = False
    destructive: bool = False
    destructive_flag: bool = False
    human_in_loop: bool = False
    free_form_input: bool = False
    input_interpreted_as: str = "data"    # data | query | code | shell | path
    scope: str = "read"                   # read | write | admin

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Tool":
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
    transport: str = "stdio"              # stdio | http | sse | streamable-http
    auth_type: str = "none"               # none | static_api_key | pat | oauth | workload_identity
    # Fail closed: omitting the field means we assume secrets *are* in the environment.
    secrets_via_env: bool = True
    egress: str = "unrestricted"          # unrestricted | allowlist | none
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
    def from_dict(d: Dict[str, Any]) -> "ServerManifest":
        validate_document(d)
        auth = _obj(d, "auth")
        net = _obj(d, "network")
        log = _obj(d, "logging")
        deps = _obj(d, "dependencies")
        ia = _obj(d, "inter_agent")
        mem = _obj(d, "memory")
        tools_raw = d.get("tools", [])
        return ServerManifest(
            name=d["name"].strip(),
            transport=d.get("transport", "stdio"),
            auth_type=auth.get("type", "none"),
            secrets_via_env=auth.get("secrets_via_env", True),
            egress=net.get("egress", "unrestricted"),
            tool_calls_audited=log.get("tool_calls_audited", False),
            deps_pinned=deps.get("pinned", False),
            deps_provenance_verified=deps.get("provenance_verified", False),
            accepts_agent_calls=ia.get("accepts_agent_calls", False),
            inter_agent_authenticated=ia.get("authenticated", False),
            memory_persistent=mem.get("persistent", False),
            tool_output_can_write_memory=mem.get("tool_output_can_write", False),
            rate_limiting=d.get("rate_limiting", False),
            tools=[Tool.from_dict(t) for t in tools_raw],
        )

    @staticmethod
    def load(path: str) -> "ServerManifest":
        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except FileNotFoundError:
            raise ManifestError(f"{path}: file not found") from None
        except OSError as exc:
            err = exc.strerror or str(exc)
            raise ManifestError(f"{path}: cannot read file ({err})") from exc
        except json.JSONDecodeError as exc:
            raise ManifestError(f"{path}: invalid JSON ({exc})") from exc
        try:
            return ServerManifest.from_dict(raw)
        except ManifestError as exc:
            raise ManifestError(f"{path}: {exc}") from exc


@dataclass
class Finding:
    check_id: str
    title: str
    severity: Severity
    asi: str                              # OWASP ASI category id
    detail: str
    remediation: str
    affected: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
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
    scanner_version: str = ""

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "server": self.server,
            "score": self.score,
            "grade": self.grade,
            "summary": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.scanner_version:
            out["scanner"] = "mcpscan"
            out["scanner_version"] = self.scanner_version
        return out

    def severity_counts(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

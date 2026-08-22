"""Manifest schema, validation, and JSON Schema export.

Unknown enum values, wrong types, and unknown fields are errors. A typo like
``auth.type: "oauth2"`` must not score better than an omitted field. Omitted
keys still take fail-closed defaults at construction time (see model.py).
"""
from __future__ import annotations

import difflib
from typing import Any, Dict, Iterable, Mapping, Sequence

# Values accepted in a manifest. Keep in sync with json_schema() below.
TRANSPORTS = ("stdio", "http", "sse", "streamable-http")
NETWORK_TRANSPORTS = frozenset({"http", "sse", "streamable-http"})
AUTH_TYPES = ("none", "static_api_key", "pat", "oauth", "workload_identity")
EGRESS_MODES = ("unrestricted", "allowlist", "none")
SCOPES = ("read", "write", "admin")
INPUT_MODES = ("data", "query", "code", "shell", "path")

# Harmless metadata that is not posture data.
TOP_METADATA = frozenset({"$schema", "description", "version", "comment"})

TOP_FIELDS = frozenset({
    "name", "transport", "auth", "network", "logging", "dependencies",
    "inter_agent", "memory", "rate_limiting", "tools",
}) | TOP_METADATA
AUTH_FIELDS = frozenset({"type", "secrets_via_env"})
NETWORK_FIELDS = frozenset({"egress"})
LOGGING_FIELDS = frozenset({"tool_calls_audited"})
DEPS_FIELDS = frozenset({"pinned", "provenance_verified"})
INTER_AGENT_FIELDS = frozenset({"accepts_agent_calls", "authenticated"})
MEMORY_FIELDS = frozenset({"persistent", "tool_output_can_write"})
TOOL_FIELDS = frozenset({
    "name", "description", "mutates", "destructive", "destructive_flag",
    "human_in_loop", "free_form_input", "input_interpreted_as", "scope",
})


class ManifestError(Exception):
    """A manifest could not be read, parsed, or validated. Message is user-facing."""


def json_schema() -> Dict[str, Any]:
    """JSON Schema (2020-12) matching validate_document()."""
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://github.com/TheDude4224/mcpscan/mcpscan/schema.json",
        "title": "mcpscan MCP server manifest",
        "type": "object",
        "required": ["name"],
        "additionalProperties": False,
        "properties": {
            "$schema": {"type": "string"},
            "description": {"type": "string"},
            "version": {"type": "string"},
            "comment": {"type": "string"},
            # `pattern` as well as `minLength`: validate_document rejects a
            # whitespace-only name, and the published schema must agree.
            "name": {"type": "string", "minLength": 1, "pattern": r"\S"},
            "transport": {"type": "string", "enum": list(TRANSPORTS)},
            "auth": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "type": {"type": "string", "enum": list(AUTH_TYPES)},
                    "secrets_via_env": {"type": "boolean"},
                },
            },
            "network": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "egress": {"type": "string", "enum": list(EGRESS_MODES)},
                },
            },
            "logging": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "tool_calls_audited": {"type": "boolean"},
                },
            },
            "dependencies": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "pinned": {"type": "boolean"},
                    "provenance_verified": {"type": "boolean"},
                },
            },
            "inter_agent": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "accepts_agent_calls": {"type": "boolean"},
                    "authenticated": {"type": "boolean"},
                },
            },
            "memory": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "persistent": {"type": "boolean"},
                    "tool_output_can_write": {"type": "boolean"},
                },
            },
            "rate_limiting": {"type": "boolean"},
            "tools": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["name"],
                    "additionalProperties": False,
                    "properties": {
                        "name": {"type": "string", "minLength": 1, "pattern": r"\S"},
                        "description": {"type": "string"},
                        "mutates": {"type": "boolean"},
                        "destructive": {"type": "boolean"},
                        "destructive_flag": {"type": "boolean"},
                        "human_in_loop": {"type": "boolean"},
                        "free_form_input": {"type": "boolean"},
                        "input_interpreted_as": {
                            "type": "string",
                            "enum": list(INPUT_MODES),
                        },
                        "scope": {"type": "string", "enum": list(SCOPES)},
                    },
                },
            },
        },
    }


def validate_document(raw: Any) -> Dict[str, Any]:
    """Validate a parsed JSON value. Returns the same dict on success."""
    if not isinstance(raw, dict):
        raise ManifestError(
            f"manifest must be a JSON object, got {type(raw).__name__}"
        )
    _reject_unknown(raw, TOP_FIELDS, path="")
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ManifestError("missing required field 'name' (non-empty string)")
    if "transport" in raw:
        _enum(raw["transport"], TRANSPORTS, "transport")
    _object(raw, "auth", AUTH_FIELDS)
    if "auth" in raw and isinstance(raw["auth"], dict) and "type" in raw["auth"]:
        _enum(raw["auth"]["type"], AUTH_TYPES, "auth.type")
    if "auth" in raw and isinstance(raw["auth"], dict) and "secrets_via_env" in raw["auth"]:
        _bool(raw["auth"]["secrets_via_env"], "auth.secrets_via_env")
    _object(raw, "network", NETWORK_FIELDS)
    if "network" in raw and isinstance(raw["network"], dict) and "egress" in raw["network"]:
        _enum(raw["network"]["egress"], EGRESS_MODES, "network.egress")
    _object(raw, "logging", LOGGING_FIELDS)
    if "logging" in raw and isinstance(raw["logging"], dict) and "tool_calls_audited" in raw["logging"]:
        _bool(raw["logging"]["tool_calls_audited"], "logging.tool_calls_audited")
    _object(raw, "dependencies", DEPS_FIELDS)
    if "dependencies" in raw and isinstance(raw["dependencies"], dict):
        deps = raw["dependencies"]
        if "pinned" in deps:
            _bool(deps["pinned"], "dependencies.pinned")
        if "provenance_verified" in deps:
            _bool(deps["provenance_verified"], "dependencies.provenance_verified")
    _object(raw, "inter_agent", INTER_AGENT_FIELDS)
    if "inter_agent" in raw and isinstance(raw["inter_agent"], dict):
        ia = raw["inter_agent"]
        if "accepts_agent_calls" in ia:
            _bool(ia["accepts_agent_calls"], "inter_agent.accepts_agent_calls")
        if "authenticated" in ia:
            _bool(ia["authenticated"], "inter_agent.authenticated")
    _object(raw, "memory", MEMORY_FIELDS)
    if "memory" in raw and isinstance(raw["memory"], dict):
        mem = raw["memory"]
        if "persistent" in mem:
            _bool(mem["persistent"], "memory.persistent")
        if "tool_output_can_write" in mem:
            _bool(mem["tool_output_can_write"], "memory.tool_output_can_write")
    if "rate_limiting" in raw:
        _bool(raw["rate_limiting"], "rate_limiting")
    if "tools" in raw:
        tools = raw["tools"]
        if not isinstance(tools, list):
            raise ManifestError(
                f"tools: expected array, got {type(tools).__name__}"
            )
        for i, tool in enumerate(tools):
            _validate_tool(tool, i)
        _reject_duplicate_tools(tools)
    return raw


def _reject_duplicate_tools(tools: Sequence[Any]) -> None:
    """Two tools sharing a name make findings ambiguous — which one was flagged?

    Stricter than json_schema(), which cannot express uniqueness by property.
    """
    seen: Dict[str, int] = {}
    for i, tool in enumerate(tools):
        name = tool["name"]
        if name in seen:
            raise ManifestError(
                f"tools[{i}].name: duplicate tool name {name!r} "
                f"(already declared at tools[{seen[name]}])"
            )
        seen[name] = i


def _validate_tool(tool: Any, index: int) -> None:
    path = f"tools[{index}]"
    if not isinstance(tool, dict):
        raise ManifestError(f"{path}: expected object, got {type(tool).__name__}")
    _reject_unknown(tool, TOOL_FIELDS, path)
    name = tool.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ManifestError(f"{path}.name: missing required field (non-empty string)")
    if "description" in tool and not isinstance(tool["description"], str):
        raise ManifestError(
            f"{path}.description: expected string, got {type(tool['description']).__name__}"
        )
    for key in (
        "mutates", "destructive", "destructive_flag", "human_in_loop", "free_form_input",
    ):
        if key in tool:
            _bool(tool[key], f"{path}.{key}")
    if "input_interpreted_as" in tool:
        _enum(tool["input_interpreted_as"], INPUT_MODES, f"{path}.input_interpreted_as")
    if "scope" in tool:
        _enum(tool["scope"], SCOPES, f"{path}.scope")


def _object(raw: Mapping[str, Any], key: str, allowed: Iterable[str]) -> None:
    if key not in raw:
        return
    value = raw[key]
    if not isinstance(value, dict):
        raise ManifestError(f"{key}: expected object, got {type(value).__name__}")
    _reject_unknown(value, allowed, path=key)


def _bool(value: Any, path: str) -> None:
    if not isinstance(value, bool):
        raise ManifestError(
            f"{path}: expected boolean true/false, got {type(value).__name__} "
            f"({value!r})"
        )


def _enum(value: Any, allowed: Sequence[str], path: str) -> None:
    if value not in allowed:
        options = ", ".join(repr(v) for v in allowed)
        hint = _suggest(str(value) if value is not None else "", allowed)
        raise ManifestError(
            f"{path}: unknown value {value!r}; expected one of {options}{hint}"
        )


def _reject_unknown(d: Mapping[str, Any], allowed: Iterable[str], path: str) -> None:
    allowed_set = set(allowed)
    extra = [k for k in d if k not in allowed_set]
    if not extra:
        return
    key = extra[0]
    loc = f"{path}.{key}" if path else key
    hint = _suggest(key, [a for a in allowed_set if not a.startswith("$")])
    raise ManifestError(f"{loc}: unknown field{hint}")


def _suggest(unknown: str, allowed: Iterable[str]) -> str:
    hits = difflib.get_close_matches(unknown, list(allowed), n=1, cutoff=0.55)
    if hits:
        return f"; did you mean {hits[0]!r}?"
    return ""

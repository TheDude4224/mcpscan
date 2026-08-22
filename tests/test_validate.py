"""Strict manifest validation — typos must not raise the score."""
import pytest

from mcpscan.model import ManifestError, ServerManifest
from mcpscan.schema import json_schema, validate_document


def test_unknown_auth_type_is_an_error():
    with pytest.raises(ManifestError, match="auth.type: unknown value 'oauth2'"):
        ServerManifest.from_dict({"name": "t", "auth": {"type": "oauth2"}})


def test_unknown_auth_type_suggests_oauth():
    with pytest.raises(ManifestError, match="did you mean 'oauth'"):
        ServerManifest.from_dict({"name": "t", "auth": {"type": "oauth2"}})


def test_unknown_egress_is_an_error():
    with pytest.raises(ManifestError, match="network.egress: unknown value 'open'"):
        ServerManifest.from_dict({"name": "t", "network": {"egress": "open"}})


def test_string_false_is_an_error():
    with pytest.raises(ManifestError, match="rate_limiting: expected boolean"):
        ServerManifest.from_dict({"name": "t", "rate_limiting": "false"})


def test_string_false_on_pinned_is_an_error():
    with pytest.raises(ManifestError, match="dependencies.pinned: expected boolean"):
        ServerManifest.from_dict({
            "name": "t",
            "dependencies": {"pinned": "false"},
        })


def test_tools_null_is_an_error():
    with pytest.raises(ManifestError, match="tools: expected array"):
        ServerManifest.from_dict({"name": "t", "tools": None})


def test_auth_null_is_an_error():
    with pytest.raises(ManifestError, match="auth: expected object"):
        ServerManifest.from_dict({"name": "t", "auth": None})


def test_missing_name_is_an_error():
    with pytest.raises(ManifestError, match="missing required field 'name'"):
        ServerManifest.from_dict({"transport": "http"})


def test_unknown_top_level_field_suggests():
    with pytest.raises(ManifestError, match="did you mean 'rate_limiting'"):
        ServerManifest.from_dict({"name": "t", "rate_limit": True})


def test_unknown_tool_scope_is_an_error():
    with pytest.raises(ManifestError, match="tools\\[0\\].scope: unknown value 'root'"):
        ServerManifest.from_dict({
            "name": "t",
            "tools": [{"name": "x", "scope": "root"}],
        })


def test_tool_missing_name():
    with pytest.raises(ManifestError, match="tools\\[0\\].name"):
        ServerManifest.from_dict({"name": "t", "tools": [{}]})


def test_root_must_be_object():
    with pytest.raises(ManifestError, match="JSON object"):
        validate_document([{"name": "t"}])


def test_metadata_fields_allowed():
    m = ServerManifest.from_dict({
        "name": "t",
        "$schema": "https://example.com/mcpscan.json",
        "description": "a server",
        "version": "1.0",
        "comment": "ok",
        "auth": {"type": "oauth", "secrets_via_env": False},
        "network": {"egress": "allowlist"},
        "logging": {"tool_calls_audited": True},
        "dependencies": {"pinned": True, "provenance_verified": True},
        "rate_limiting": True,
    })
    assert m.name == "t"


def test_secrets_via_env_defaults_fail_closed():
    m = ServerManifest.from_dict({"name": "t"})
    assert m.secrets_via_env is True


def test_json_schema_export_is_valid_shape():
    schema = json_schema()
    assert schema["type"] == "object"
    assert "name" in schema["required"]
    assert schema["properties"]["auth"]["properties"]["type"]["enum"]
    assert schema["additionalProperties"] is False

"""`mcpscan schema` must describe what `validate_document()` actually accepts.

The two are written by hand and drift silently otherwise — a published contract that
accepts more than the scanner does is how a typo ends up raising someone's score.

The guarantee asserted here is one-directional: anything the *published schema* rejects,
the validator must also reject. The validator is allowed to be stricter (it rejects
duplicate tool names, which JSON Schema cannot express by property), and each such case
is pinned below so a new one cannot appear unnoticed.
"""
import glob
import json
import os

import jsonschema
import pytest

from mcpscan.model import ManifestError, ServerManifest
from mcpscan.schema import json_schema, validate_document

EX = os.path.join(os.path.dirname(__file__), "..", "examples")

# Documents the published schema accepts but validate_document rejects, with why.
VALIDATOR_IS_STRICTER = [
    (
        {"name": "t", "tools": [{"name": "dup"}, {"name": "dup"}]},
        "duplicate tool names: JSON Schema cannot express uniqueness by property",
    ),
]


def _schema_ok(doc):
    try:
        jsonschema.validate(doc, json_schema())
        return True
    except jsonschema.ValidationError:
        return False


def _validator_ok(doc):
    try:
        validate_document(doc)
        return True
    except ManifestError:
        return False


@pytest.mark.parametrize("path", sorted(glob.glob(os.path.join(EX, "*.json"))))
def test_examples_satisfy_the_published_schema(path):
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    jsonschema.validate(doc, json_schema())
    assert ServerManifest.from_dict(doc).name


def test_exported_schema_is_itself_valid():
    schema = json_schema()
    jsonschema.Draft202012Validator.check_schema(schema)


INVALID_DOCS = [
    {"transport": "http"},                                     # missing name
    {"name": ""},                                              # empty name
    {"name": "   "},                                           # whitespace-only name
    {"name": "t", "auth": {"type": "oauth2"}},                 # unknown enum
    {"name": "t", "network": {"egress": "open"}},              # unknown enum
    {"name": "t", "rate_limiting": "false"},                   # stringly-typed bool
    {"name": "t", "dependencies": {"pinned": "false"}},        # stringly-typed bool
    {"name": "t", "tools": None},                              # null for array
    {"name": "t", "auth": None},                               # null for object
    {"name": "t", "rate_limit": True},                         # unknown top-level field
    {"name": "t", "tools": [{"name": "x", "scope": "root"}]},  # unknown enum
    {"name": "t", "tools": [{}]},                              # tool without a name
    {"name": "t", "tools": [{"name": "x", "bogus": 1}]},       # unknown tool field
    {"name": "t", "tools": [{"name": "x", "mutates": 1}]},     # int for bool
    {"name": "t", "transport": "grpc"},                        # unknown enum
]


@pytest.mark.parametrize("doc", INVALID_DOCS)
def test_schema_rejection_implies_validator_rejection(doc):
    """The published contract must never be laxer than the scanner."""
    if not _schema_ok(doc):
        assert not _validator_ok(doc), (
            f"published schema rejects {doc!r} but validate_document accepts it"
        )


@pytest.mark.parametrize("doc", INVALID_DOCS)
def test_both_implementations_reject_the_same_corpus(doc):
    assert not _schema_ok(doc), f"published schema accepts invalid doc {doc!r}"
    assert not _validator_ok(doc), f"validate_document accepts invalid doc {doc!r}"


@pytest.mark.parametrize("doc,reason", VALIDATOR_IS_STRICTER)
def test_documented_places_the_validator_is_stricter(doc, reason):
    assert _schema_ok(doc), f"schema unexpectedly rejects: {reason}"
    assert not _validator_ok(doc), f"validator no longer stricter: {reason}"


def test_duplicate_tool_names_are_rejected():
    with pytest.raises(ManifestError, match="duplicate tool name 'dup'"):
        ServerManifest.from_dict({
            "name": "t",
            "tools": [{"name": "dup"}, {"name": "other"}, {"name": "dup"}],
        })


def test_version_is_single_sourced():
    """pyproject.toml reads the version from mcpscan.__version__; they cannot drift."""
    from importlib.metadata import version

    import mcpscan

    assert version("mcpscan") == mcpscan.__version__

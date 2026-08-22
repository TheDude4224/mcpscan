"""CLI contract: exit codes, no tracebacks, valid JSON."""
import json
import os

from mcpscan.cli import main as cli_main

EX = os.path.join(os.path.dirname(__file__), "..", "examples")


def test_cli_missing_file_friendly_error(capsys):
    rc = cli_main(["scan", "does_not_exist.json"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "file not found" in err
    assert "Traceback" not in err


def test_cli_invalid_manifest_friendly_error(tmp_path, capsys):
    p = tmp_path / "noname.json"
    p.write_text('{"transport": "http"}')
    rc = cli_main(["scan", str(p)])
    assert rc == 2
    err = capsys.readouterr().err
    assert "missing required field" in err
    assert "Traceback" not in err


def test_cli_tools_null_friendly_error(tmp_path, capsys):
    p = tmp_path / "nulltools.json"
    p.write_text('{"name": "t", "tools": null}')
    rc = cli_main(["scan", str(p)])
    assert rc == 2
    err = capsys.readouterr().err
    assert "tools: expected array" in err
    assert "Traceback" not in err


def test_cli_auth_null_friendly_error(tmp_path, capsys):
    p = tmp_path / "nullauth.json"
    p.write_text('{"name": "t", "auth": null}')
    rc = cli_main(["scan", str(p)])
    assert rc == 2
    assert "Traceback" not in capsys.readouterr().err


def test_cli_invalid_json_friendly_error(tmp_path, capsys):
    p = tmp_path / "bad.json"
    p.write_text("{")
    rc = cli_main(["scan", str(p)])
    assert rc == 2
    assert "invalid JSON" in capsys.readouterr().err


def test_cli_min_score_gate(capsys):
    good = os.path.join(EX, "hardened_server.json")
    bad = os.path.join(EX, "insecure_server.json")
    assert cli_main(["scan", good, "--min-score", "70"]) == 0
    capsys.readouterr()
    assert cli_main(["scan", bad, "--min-score", "70"]) == 1


def test_cli_min_score_range(capsys):
    good = os.path.join(EX, "hardened_server.json")
    assert cli_main(["scan", good, "--min-score", "200"]) == 2
    assert "between 0 and 100" in capsys.readouterr().err


def test_cli_json_single_is_object(capsys):
    rc = cli_main(["scan", os.path.join(EX, "hardened_server.json"), "--format", "json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["score"] == 100
    assert payload["server"].startswith("acme-crm-mcp")


def test_cli_json_many_is_array(capsys):
    rc = cli_main([
        "scan",
        os.path.join(EX, "hardened_server.json"),
        os.path.join(EX, "typical_server.json"),
        "--format", "json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert isinstance(payload, list)
    assert [r["score"] for r in payload] == [100, 32]


def test_cli_schema(capsys):
    rc = cli_main(["schema"])
    assert rc == 0
    schema = json.loads(capsys.readouterr().out)
    assert schema["title"].startswith("mcpscan")
    assert "name" in schema["required"]


def test_cli_sarif(capsys):
    rc = cli_main([
        "scan",
        os.path.join(EX, "typical_server.json"),
        "--format", "sarif",
    ])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["properties"]["score"] == 32

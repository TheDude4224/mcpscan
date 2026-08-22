# Changelog

## 0.2.0

Fail-closed validation and honest scoring.

- **Breaking:** unknown enum values, non-boolean JSON, `null` in place of objects/arrays,
  and unknown fields are errors (exit 2), not silent passes.
- **Breaking:** `secrets_via_env` omitted now defaults to `true` (assume secrets *are*
  in the environment).
- Unauthenticated `http` / `sse` / `streamable-http` is a single CRITICAL (`NET-001`).
  `stdio` + `auth.type: none` is not flagged.
- `--format json` with multiple targets emits a JSON array (single target stays an object).
- `--format sarif` emits SARIF 2.1.0.
- `python3 -m mcpscan` works; `mcpscan schema` prints the JSON Schema.
- Destructive tool names (`delete_*`, `drop_*`, …) are inferred when the flag is omitted.
- New checks: `PLAN-002` hidden Unicode, `FS-001` path input, `TOOL-003` free-form
  mutating input. `PLAN-001` no longer flags "bypass cache".
- `NET-002` (unrestricted egress) is scored under ASI02 (tool blast radius), not ASI04.
- Empty/perfect reports still carry the "not a pentest" disclaimer.
- Example scores pinned in tests: hardened 100, typical 32, insecure 0.

## 0.1.0

Initial release.

# Changelog

## 0.3.0

Closes detection gaps found in a code review, and makes reports safe to render.

- **Destructive-name inference now understands camelCase, PascalCase and dotted names.**
  `deleteCustomer`, `dropTable`, `customers.delete` and `HTTPDelete` previously scored as
  non-destructive because the matcher required `_`/`-` delimiters — a fail-open hole in a
  fail-closed check, and the dominant naming convention in the ecosystem. Names are now
  tokenised. `dropdownOptions` / `undeleteRecord` still do not fire. Verb list widened
  with `erase`, `revoke`, `terminate`, `rm`; `reset` deliberately excluded.
- **`PLAN-002` now detects the Unicode tag block (U+E0000-E007F)** — the vector most used
  to smuggle readable ASCII invisibly — and variation selectors (U+FE00-FE0F).
- **Reports escape manifest-supplied strings.** Tool and server names render inside a
  Markdown code span with invisible characters shown as `\u200b`. Previously a `PLAN-002`
  finding printed its own zero-width characters verbatim, and a tool name containing
  Markdown could break out of the surrounding markup.
- **SARIF is now ingestible by GitHub Code Scanning:** results carry `locations`,
  `partialFingerprints`, and `security-severity` (CRITICAL 9.0 → LOW 3.0) so severity
  survives the trip. Rules carry real `shortDescription` / `fullDescription` / `help`.
- **A malformed manifest no longer discards a whole batch.** Every target that parses is
  reported; failures go to stderr; the run still exits 2. Worst outcome wins.
- **Declared vs inferred.** Reports state `Controls declared: N/10` and mark findings that
  fired only because a control was absent. Scores are unchanged — this separates "you told
  us it is unsafe" from "you told us nothing".
- `penalty` is reported alongside `score`, so two servers that both clamp to 0 are still
  distinguishable.
- The disclaimer now appears in JSON and SARIF output, not just Markdown, as SECURITY.md
  already claimed.
- Duplicate tool names are a validation error.
- Prevalence statistics moved to `mcpscan/sources.py` and are cited in the report footer
  instead of being unattributed string literals across `checks.py`.
- `mcpscan schema` and `validate_document()` are pinned to agree by a `jsonschema` parity
  test; a whitespace-only `name` is now rejected by both.
- `import mcpscan.__main__` no longer executes the CLI; version is single-sourced from
  `mcpscan.__version__`; `**` globs recurse.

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

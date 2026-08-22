# Contributing

Contributions welcome — especially new checks and better manifests.

## Setup

```bash
pip install -e ".[dev]"
python -m pytest tests/ -q
python -m pyflakes mcpscan tests
```

No runtime dependencies. Please keep it that way: the standard library is a feature here,
because it means the scanner runs anywhere without a supply chain of its own.

## Adding a check

The extension surface is one function plus its IDs. Write it in `mcpscan/checks.py`,
decorate it, add every ID it can emit to `CATALOG`, and it's registered:

```python
@check
def my_check(m: ServerManifest) -> List[Finding]:
    if not m.some_control:
        return [Finding(
            "ABC-001",                      # stable id, prefix by domain
            "Short title",                  # what's wrong
            Severity.HIGH,                  # CRITICAL/HIGH/MEDIUM/LOW/INFO
            "ASI03",                        # OWASP Agentic category
            "What the risk actually is, and why it matters in practice.",
            "The specific remediation, not 'improve security'.",
            affected=["tool_a"],            # optional, when tool-scoped
            inferred=not m.states("some.control"),   # see below
        )]
    return []
```

Guidelines that keep findings useful:

- **Fail closed on absent config.** If a manifest doesn't mention a control, assume it
  isn't there. A missing field should fire the check, not skip it. Unknown enum values
  and wrong types are **parse errors**, not optimistic passes — a typo must not raise
  the score.
- **Say whether you inferred it.** If your check can fire purely because a control was
  absent, pass `inferred=not m.states("dotted.path")` and add that path to
  `POSTURE_CONTROLS` in `model.py`. The penalty is unchanged; the report just stops
  presenting an assumption as a declaration.
- **Never fail open to avoid a false positive.** Suppressing a check because some other
  field makes it "probably fine" trades a visible false positive for a silent false
  negative, which SECURITY.md treats as a vulnerability in this tool. Give the author a
  way to declare the truth instead — that is why `auth.secrets_via_env: false` exists
  rather than CRED-003 self-suppressing when `auth.type` is `none`.
- **Match tool names by token, not substring.** Use `name_tokens()` from `checks.py`,
  which splits snake_case, kebab-case, dotted paths, camelCase and PascalCase. Substring
  matching is how `dropdownOptions` becomes a critical finding.
- **Write remediation someone can act on today.** "Require an explicit confirm parameter on
  destructive tools" beats "follow least privilege."
- **Be honest about severity.** CRITICAL means an agent can cause irreversible harm from a
  single reasoning step. Inflating severity makes the score meaningless. Do not emit two
  CRITICAL findings for the same root cause.
- **Add a test.** Include a case that fires and a case that's suppressed by correct
  configuration — the suppression test is the one that catches over-eager checks. If you
  add an ID, `test_catalog_complete` must still pass (extend the kitchen-sink manifest).
- **Never interpolate manifest strings into `detail` or `remediation`.** Those are
  rendered unescaped. Free-form manifest text reaches a report only through
  `Finding.affected`, which `report.py` escapes and wraps in a code span. Enum-validated
  values (`transport`, `auth.type`) are the only exception.

## Validation

`mcpscan/schema.py` is the contract: enums, booleans, known fields, JSON Schema export.
If you add a manifest field, add it there first (`*_FIELDS`, `json_schema()`,
`validate_document()`), then to the dataclass. `python -m mcpscan schema` must stay an
accurate description of what `from_dict` accepts.

`tests/test_schema_parity.py` pins this: anything the published schema rejects, the
validator must reject too. The validator may be *stricter* — it rejects duplicate tool
names, which JSON Schema cannot express — but each such case is listed in
`VALIDATOR_IS_STRICTER` so a new divergence cannot appear silently.

## Severity weights

Scores start at 100 and subtract: CRITICAL 20, HIGH 12, MEDIUM 6, LOW 2, INFO 0. The raw
pre-clamp total is reported as `penalty`, so two servers that both bottom out at 0 stay
distinguishable. If you add a check, consider whether it shifts the calibration of the
example manifests
(`examples/typical_server.json` is deliberately tuned to land near the published ~34/100
industry median — tests pin it at 32). New checks should not fire on that fixture unless
you re-tune it and the README together.

## Style

Match what's there: type hints, dataclasses, docstrings that explain *why* rather than
restating the code. Run `python -m pyflakes mcpscan tests` before opening a PR.

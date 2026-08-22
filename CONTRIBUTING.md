# Contributing

Contributions welcome — especially new checks and better manifests.

## Setup

```bash
pip install -e ".[dev]"
python -m pytest tests/ -q
```

No runtime dependencies. Please keep it that way: the standard library is a feature here,
because it means the scanner runs anywhere without a supply chain of its own.

## Adding a check

The extension surface is one function. Write it in `mcpscan/checks.py`, decorate it, and
it's registered:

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
        )]
    return []
```

Guidelines that keep findings useful:

- **Fail closed on absent config.** If a manifest doesn't mention a control, assume it
  isn't there. A missing field should fire the check, not skip it.
- **Write remediation someone can act on today.** "Require an explicit confirm parameter on
  destructive tools" beats "follow least privilege."
- **Be honest about severity.** CRITICAL means an agent can cause irreversible harm from a
  single reasoning step. Inflating severity makes the score meaningless.
- **Add a test.** Include a case that fires and a case that's suppressed by correct
  configuration — the suppression test is the one that catches over-eager checks.

## Severity weights

Scores start at 100 and subtract: CRITICAL 20, HIGH 12, MEDIUM 6, LOW 2, INFO 0. If you
add a check, consider whether it shifts the calibration of the example manifests
(`examples/typical_server.json` is deliberately tuned to land near the published ~34/100
industry median).

## Style

Match what's there: type hints, dataclasses, docstrings that explain *why* rather than
restating the code. Run `python -m pyflakes mcpscan/ tests/` before opening a PR — the tree
is currently clean.

# Security Policy

## Scope and intended use

`mcpscan` analyzes a **manifest** describing an MCP server. It does not connect to,
probe, or attack a running server.

Build manifests only for servers you **own or are explicitly authorized to assess**.
Assessing third-party infrastructure without permission may be unlawful in your
jurisdiction regardless of the tool used.

## Reporting a vulnerability

If you find a security issue in `mcpscan` itself, please open a private security advisory
through GitHub's "Report a vulnerability" flow rather than a public issue.

Please include: the version or commit, a minimal manifest that reproduces the behaviour,
and what you expected instead.

## What is and isn't a vulnerability here

**In scope:** a check that silently fails to fire when it should, a crash on
attacker-controlled manifest content, manifest-supplied text escaping its container in a
generated report, the scanner writing outside its working directory, or a typo / wrong
type in a manifest raising the score (validation must fail closed).

**Not in scope:** a heuristic returning a false positive or false negative on a judgement
call. `PLAN-001` (prompt-injection markers in tool descriptions) is a regex heuristic, not
a classifier — it will flag benign text like "bypass cache." Findings are prioritization
aids for a human reviewer, not verdicts. If a heuristic is wrong often enough to be
useless, that's a bug report, not a security report.

## A note on scores

The 0–100 score is advisory and reflects the supplied manifest only. A score of 100 means
"no configured checks fired against what you described," not "this server is secure."
That disclaimer is printed on every report, in every output format, including a clean
one.

Official PR-scoped run: `v0-vulnerable...main`, generated 2026-12-13 18:46 UTC.

Scanners: Bandit 1.9.4, Semgrep 1.181.0, pip-audit 2.10.1 and the built-in AST scanner all completed.
34 findings after correlation. Seven were approved by a human as false positives (FP-0001 to FP-0007 in
`security_agent/false_positives.json`, each with a reason and the approver's name) and are listed under
"Suppressed". The other 27 are marked likely false positive by the agent and are still pending human review.

The agent changes no code. Every finding was checked by hand before it was approved.

Edits made when this folder was assembled: the approved entries were applied to the saved run and the
reports re-rendered, and a local Windows path was removed from the Bandit version field.
To regenerate from scratch:
`python -m security_agent review --base v0-vulnerable --head main --output-dir security_reports/official_run`

# security_reports/

CI writes `security_report.md`, `security_report.json` and `pr_comment.md` here for each pull request and uploads them as the **security-review-report** artifact.

The folders below are committed examples produced by the agent:

- `v0_to_main/` - PR-scoped run on the team's real changes (`v0-vulnerable` to `main`).
- `sample_pr_review/` - a small PR (changed lines only, one approved false positive suppressed).
- `baseline_full_scan/` - the whole starter app scanned in `--full-scan` mode.

## How the committed examples were produced

| Folder | Produced by | Notes |
|---|---|---|
| `v0_to_main/` | `review --base v0-vulnerable --head main` | Real team changes. Only changed lines are reported. |
| `baseline_full_scan/` | `--full-scan` with Bandit + Semgrep + pip-audit | Whole starter app; not PR-scoped. |
| `offline_builtin_full_scan/` | `--full-scan --scanners builtin-ast` | Whole starter app, built-in scanner only. Reproducible anywhere; lower coverage than the external tools and says so in its coverage gaps. |
| `sample_pr_review/` | PR-scoped run on a synthetic example branch | Illustrative: the code it mentions is not in this repository. Regenerate from a real PR branch before submission. |

# Member 7 - Agent reports, security-review workflow, README and submission

**Role.** I own everything around the review engine: the Markdown and JSON reports in
`security_reports/`, the GitHub Actions workflow `.github/workflows/security-review.yml`, the agent
section of the README, running the agent on real PRs and the final report and single submission.
I have no assigned vulnerability. The agent never edits, commits or merges code; a person approves
every result.

**What I built / documented.**
- Reports: each finding carries ID and title, file and line, severity and confidence, STRIDE category,
  evidence, impact, remediation and human-review status (`pending` until a person acts).
- Workflow: runs on pull request events, runs the agent, uploads `security_reports/` as the
  `security-review-report` artifact and posts or updates one PR comment.
- `AGENT_CHALLENGE.md` and the README (setup, how to run, limitations, how reviewers use the results).

**Commands.**

    pip install -r requirements.txt -r requirements-security.txt
    python -m security_agent review --base v0-vulnerable --head main --output-dir security_reports/v0_to_main
    python -m security_agent review --full-scan --output-dir security_reports/baseline
    python -m security_agent fp add --report <report.json> --finding <SR-ID> --reason "<why>" --approved-by "<name>" --scope exact
    FLASK_TESTING=1 python -m pytest -q

**Branch / PR / tests.** Branch `feature/security-workflow-reports`, PR #31 (reviewed by Member 6).
Test: `tests/test_security_workflow.py`. I review Member 6's PR #29 (`feat/agent-engine`).

**Three questions the doctor might ask.**
1. Why does the workflow run the agent from the base commit? So a PR cannot weaken its own reviewer:
   the PR's copy of `security_agent/` is only scanned as data. The token is `contents: read` plus
   `pull-requests: write`, so the workflow can comment but cannot push or merge.
2. Who decides that a finding is a false positive? A person. The agent only suggests "likely false
   positive". An entry needs an approver and a reason, is scoped to the exact file, class and line,
   and CI reads the store from the base branch, so a PR cannot approve its own suppression.
3. Why not trust the report blindly? It scans only changed lines, has no cross-file data flow and
   cannot see missing authorisation, business logic or race conditions. Changed routes are listed
   under "Reviewer attention" and every coverage gap (a scanner missing or failing) is printed.

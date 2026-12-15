# Member 6 - Agent engine (security_agent/)

**Role.** I built the review engine: it reads a PR diff, runs Bandit, Semgrep and pip-audit only on
changed files, keeps findings on changed lines, merges duplicates, checks each one against the code,
maps it to STRIDE with a reason, scores severity and confidence, and writes Markdown and JSON.
I have no assigned vulnerability. The agent never edits, commits or merges code.

**My review duties.** I review Member 5's PRs (SCORE-05 #16, UPLOAD-07 #12, TEAM-09 #18) and Member 7's PR.

**Commands.**
    pip install -r requirements.txt -r requirements-security.txt
    python -m security_agent review --base origin/main --head HEAD --output-dir security_reports
    python -m security_agent review --full-scan --output-dir security_reports/baseline
    python -m security_agent fp add --report security_reports/security_report.json --finding SR-005 --reason "<why>" --approved-by "<name>" --scope exact
    python -m pytest -q

**Branch / PR / tests.** Branch `feat/agent-engine`, PR #29. Tests: `tests/test_security_agent.py` (24 tests).

**Three questions the doctor might ask.**
1. Why trust the agent's verdict? It does not decide. Every finding stays pending until a human acts, and each severity step is printed so a reviewer can disagree.
2. How can a PR not weaken its own reviewer? CI runs the agent, rules and false-positive store from the PR base commit, so a PR that edits security_agent/ is only scanned as data.
3. What does it miss? Missing authorisation (IDOR), business logic and race conditions. Changed routes are listed under "Reviewer attention" for manual review.

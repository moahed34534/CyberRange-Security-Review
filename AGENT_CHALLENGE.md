# CyberRange — Security Review Agent&nbsp;

## Objective

Build an AI-assisted security review agent that analyzes GitHub Pull Requests (PRs) for the CyberRange Flask application. It should help reviewers identify, validate, and prioritize security issues—not replace human review.

## Requirements

- Review only files and lines changed in the PR.  
- Run at least two security scanners, such as Bandit, Semgrep, and `pip-audit`.  
- Normalize scanner results into a common finding format and correlate duplicate or related findings.  
- Validate findings using code context; distinguish actionable issues from likely false positives.  
- Map validated findings to STRIDE categories and explain the reasoning.  
- Assign severity and confidence, with supporting evidence.  
- Keep a record of reviewed false positives so they can be recognized in future reviews. False-positive decisions must be human-approved and scoped appropriately.  
- Handle scanner errors or unavailable tools gracefully and report what was not scanned.  
- Generate both Markdown and JSON reports.  
- Integrate with GitHub Actions to run on PR events and upload the report as an artifact. A PR comment or summary may also be provided.  
- Require human review and approval. The agent must not automatically modify, commit, or merge source code.

## Report Contents

Each finding should include:

- Finding ID and title  
- File and line number(s)  
- Severity and confidence  
- Security category / STRIDE mapping  
- Evidence and explanation  
- Potential impact  
- Recommended remediation  
- Human-review status

## Deliverables

- Agent implementation under `security_agent/`  
- GitHub Actions workflow under `.github/workflows/security-review.yml`  
- Generated reports under `security_reports/`  
- Completed `AGENT_CHALLENGE.md`  
- README documentation describing setup, execution, limitations, and how reviewers use the results

## Evaluation Focus

The solution should demonstrate meaningful scanner integration, PR-change awareness, finding correlation, contextual validation, explainable STRIDE mapping, false-positive handling, useful reports, graceful failure handling, and a clear human-in-the-loop workflow.

---

# Completion Report

**Status:** complete · **Agent:** `security_agent/` · **Workflow:** `.github/workflows/security-review.yml` · **Reports:** `security_reports/` · **Docs:** `README.md` (section "Security Review Agent")

## Team contributions

| Member | Responsibility |
|---|---|
| Member 6 - Mazen Mohammed Mamoun | Agent engine: diff parsing, scanner integration (Bandit / Semgrep / pip-audit) and failure handling, normalisation and correlation, contextual validation and taint tracking, STRIDE / severity / confidence mapping, false-positive store and approval workflow |
| Member 7 - Mohamed Ahmed Fathy | Reports (Markdown + JSON), `.github/workflows/security-review.yml`, README, running the agent on real PRs (`v0-vulnerable` to `main` first), final report and single submission |

## Design in one paragraph

The agent is a deterministic pipeline, not a chatbot: no LLM and no API key, so every decision can be explained line by line. It reads the PR diff, runs three scanners only on changed files, keeps only findings on changed lines, merges duplicates, checks each one against the surrounding code, maps it to STRIDE, scores it with a printed rationale, applies human-approved false-positive entries and writes Markdown + JSON. A human decides everything; the agent has no code path that edits, commits or merges.

## Requirement checklist

| Requirement | How it is met | Where |
|---|---|---|
| Review only changed files/lines | `git diff --unified=0 base...head`; results outside added lines are dropped and counted | `diffparse.py`, `pipeline.py` |
| At least two scanners | Bandit, Semgrep (custom offline rules, taint mode), pip-audit, plus a labelled offline fallback (`builtin-ast`) that is excluded from the confidence "independent scanners" bonus; the report warns when fewer than two external scanners completed | `scanners.py`, `rules/cyberrange.yml`, `scanner_builtin.py` |
| Normalise + correlate | Common `RawFinding` shape; same class/file/nearby lines merge; dependencies merge per package; different classes on same lines are cross-linked | `models.py`, `correlate.py` |
| Validate with code context | AST + taint tracker: route auth, request/DB sources, sanitisers, constants, test files, `__main__` guard; verdict actionable / needs review / likely FP | `context.py`, `validate.py` |
| STRIDE with reasoning | Per-class table with a sentence of reasoning; login SQLi adds Spoofing; advisory text mapped by keyword | `knowledge.py`, `scoring.py` |
| Severity + confidence + evidence | Base severity adjusted by reachability/taint/mitigation; confidence from scanner agreement and own analysis; every step printed | `scoring.py` |
| False-positive record | JSON store; approver + reason required; `exact` scope tied to code hash; expiry; wildcards rejected; CI reads base-branch copy | `fpstore.py`, `false_positives.json` |
| Graceful scanner failure | Status per scanner, "not fully scanned", list of uncovered files, no crash | `scanners.py`, `report.py` |
| Markdown + JSON | `security_report.md/json` (+ `pr_comment.md`) | `report.py` |
| GitHub Actions | PR trigger, artifact upload, job summary, sticky PR comment; agent, rules and FP store run from the PR *base* commit so a PR cannot alter its own reviewer | `security-review.yml` |
| Human approval; no auto-modification | Status `pending` on every finding; read-only token for contents; `agent_modifies_code: false` in the JSON; no write/commit/merge code | whole design |

Every finding in the report carries: ID and title, file and lines, severity and confidence, CWE, STRIDE mapping with reasoning, evidence and explanation, potential impact, recommended remediation and human-review status.

## Evidence it works

- `security_reports/baseline_full_scan/` - the starter app: SQLi in `login()` (3 scanner results merged into one finding, critical), privilege escalation in `profile()`, hard-coded `SECRET_KEY`, path traversal, upload without `secure_filename`, SSTI through `page()`, XSS, vulnerable dependencies; test-file secrets/asserts recognised as likely false positives. This baseline was scanned on the unfixed starter app. Authorisation and business-logic issues (such as IDOR) are not reliably detected by the scanners and need manual review.
- `security_reports/v0_to_main/` - the agent run on the team's real changes, from the `v0-vulnerable` tag to `main`.
- `security_reports/offline_builtin_full_scan/` - the real starter `app.py` scanned with the built-in scanner only (reproducible with no external tools): SQLi in `login()` and `search()`, privilege escalation in `profile()`, hard-coded `SECRET_KEY`, SSTI in `page()`, path traversal, unsafe upload, reflected XSS, debug mode.
- `security_reports/sample_pr_review/` - an illustrative PR from a synthetic example branch (its code is not part of this repository):  only the 23 changed lines are reviewed (30 pre-existing results ignored), the new unauthenticated SQLi is critical, debug on `0.0.0.0` is correlated across Bandit and Semgrep, Flask 2.0.1 is flagged by pip-audit, `static/app.js` is listed as not scanned, and one approved false positive is suppressed with its approver and scope.
- `tests/test_security_agent.py` - 24 tests (diff parsing, correlation, scanner failure, FP scoping and approval rules, changed-line filtering, nested SSTI not hidden, built-in scanner precision, STRIDE regression for non-auth SQLi, trusted-base workflow, duplicate-pin dependency line attribution, import-only Bandit checks).

## Honest limits

Pattern matching and per-file taint cannot find missing authorisation (IDOR), business-logic or race conditions; the report lists changed routes as "Reviewer attention" hints instead. Dependency severity is heuristic. See README "Limitations".


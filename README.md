# CyberRange — CTF Competition Platform (Vulnerable Starter)

A deliberately vulnerable Flask application for a Secure Software Development final project.
**Run locally only. Do not deploy this version to the public internet.**

## Setup
Requires Python 3.10+.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000. SQLite database is created automatically.

## Demo accounts
| Username | Password | Role |
|---|---|---|
| admin | AdminPass!2026 | admin |
| maya | MayaPass!2026 | player |
| omar | OmarPass!2026 | player |
| sara | SaraPass!2026 | author |

## Student brief
You are the product security team reviewing CyberRange before production release.
Read `PROJECT_BRIEF.md`. Do not assume the visible interface represents all server-side controls.
Review the routes, database schema, session behavior, templates, API responses, and business logic.

## Safety
Use only localhost or an isolated teaching VM. Do not test against systems you do not own.
Never commit real credentials, tokens, or personal data.

---

# Security Review Agent

An AI-assisted reviewer for pull requests. It **helps humans** find, validate and prioritise security issues in the lines a PR changes. It is deterministic (no LLM, no API key) and **never edits, commits or merges code**.

## What it does

```
PR diff ──► Bandit ┐
(changed    Semgrep ├─► normalise ─► correlate ─► validate in code ─► STRIDE + severity ─► FP memory ─► reports
 lines)     pip-audit┘   one format   duplicates    context/taint       + confidence        (human-approved)  .md + .json
```

| Stage | Where | What happens |
|---|---|---|
| PR awareness | `diffparse.py` | `git diff base...head` gives the exact changed lines; findings on other lines are dropped (and counted in the report). |
| Scanners | `scanners.py`, `rules/cyberrange.yml`, `scanner_builtin.py` | Bandit, Semgrep (offline custom Flask rules incl. taint rules) and pip-audit (only when `requirements*.txt` changed). A small built-in AST scanner (`builtin-ast`) is a labelled offline fallback: it is **not** counted as an independent scanner for confidence, and the report warns whenever fewer than two external scanners completed. |
| Normalise + correlate | `correlate.py` | Every result becomes one common shape. Same class, same file, lines within 3 → one finding that lists all contributing scanners/rules. |
| Validate | `context.py`, `validate.py` | Reads the code: route auth decorators, taint from `request.*` / path parameters / DB reads, sanitisers (`int`, `escape`, `secure_filename`), constants, test files. Verdict: **actionable**, **needs review** or **likely false positive**. |
| STRIDE | `knowledge.py`, `scoring.py` | Each class maps to STRIDE categories with a written reason (e.g. login SQLi adds *Spoofing*). |
| Severity / confidence | `scoring.py` | Base severity adjusted by reachability (anonymous?), taint source, mitigations, privilege needed; every +/- is printed. Confidence rises when independent scanners agree or our own analysis confirms the data flow. |
| False-positive memory | `fpstore.py` | Human-approved, tightly scoped entries (see below). |
| Reports | `report.py` | `security_report.md`, `security_report.json`, `pr_comment.md`. |

## Setup

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt -r requirements-security.txt
```

## Run it locally

```bash
# Review what a branch changes compared with main (what the PR workflow does)
python -m security_agent review --base origin/main --head HEAD --output-dir security_reports

# Baseline: treat every line as changed (NOT PR-scoped, useful for a first look)
python -m security_agent review --full-scan --output-dir security_reports/baseline

# Options
#   --scanners bandit,semgrep   run a subset (also: pip-audit, builtin-ast)
#   --fail-on high              optional gate: exit 1 if non-FP findings >= high (still needs a human to sign off)
#   --diff-file my.patch        use a unified diff instead of git refs
```

The command exits `0` even when it finds issues (it is advisory); it exits `2` only if it cannot work out what changed.

Pre-generated examples are in `security_reports/` (see its README for how each was produced):
`baseline_full_scan/` (the whole starter app, external scanners), `offline_builtin_full_scan/` (the whole starter app, built-in scanner only: reproducible without installing anything) and `sample_pr_review/` (an *illustrative* PR from a synthetic example branch, not part of this repository).

## GitHub Actions

`.github/workflows/security-review.yml` runs on `pull_request` (opened / synchronize / reopened). It checks out the PR **base** commit into `_trusted/` (agent code, Semgrep rules, false-positive store) and the PR head with full history into `pr/`, installs the scanners, runs the *trusted* agent against `pr/`, writes the job summary, uploads `security_reports/` as the **security-review-report** artifact and creates/updates one PR comment. Permissions are `contents: read` + `pull-requests: write`; nothing is committed or merged. Fork PRs get no comment (read-only token) but still get the artifact and summary.

## How reviewers use the report

1. Open the PR comment (short table) or the artifact `security_report.md` (full evidence).
2. Work through **Actionable** findings, highest severity first. Each shows location, verdict, severity + confidence with rationale, CWE, STRIDE with reasoning, evidence (the actual data flow), impact and remediation.
3. Decide on **Needs review** items using the evidence.
4. Read **Not fully scanned** and **Reviewer attention**: scanners cannot see missing authorisation, so changed routes are listed with hints (e.g. object id + only `login_required` ⇒ check IDOR).
5. Fix real issues yourselves on a branch with a regression test; the agent never changes code.
6. For a false positive you agree with, record it (below). Every finding stays `pending` until a human acts.

### Recording a false positive (human-approved)

```bash
python -m security_agent fp add --report security_reports/security_report.json \
    --finding SR-005 --reason "Throw-away key used only by the Flask test client" \
    --approved-by "Your Name" --scope exact --expires 2027-06-30
```

- **Approver and reason are mandatory**; entries without them are ignored and flagged.
- `exact` (default) = same file + same vulnerability class + same normalised code on the flagged line. Edit that line and the finding comes back. `file-class` is broader and is shown with a warning. Wildcard files are rejected; `--expires` forces re-review.
- The agent only *suggests* likely false positives; it never writes an approved entry.
- In CI the store is read from the **base branch** (`--fp-ref <base sha>`), so a PR cannot approve its own suppressions. Merge the entry through a reviewed PR (see `.github/CODEOWNERS`).
- Suppressed findings are still listed in a "Suppressed" table for transparency.

## Failure handling

A missing tool, timeout, non-JSON output or offline pip-audit never crashes the run or silently yields "clean". The report shows each scanner as `ok / partial / error / unavailable / skipped` with details, lists **changed files no scanner covered**, and the PR comment prints the coverage gaps.

## Limitations

- Only changed lines are reported; an issue that depends on unchanged code (e.g. a changed source whose sink did not change) can be missed.
- Pattern scanners + a small intra-file taint tracker: no cross-file data flow, no authorisation / business-logic / race-condition detection, nothing is executed or fuzzed.
- Semgrep rules are local and Flask-specific; set `SEMGREP_EXTRA_CONFIG=p/flask,p/python` to add registry rules when the network allows.
- Dependency results come from advisory databases; reachability is not analysed, and pip-audit gives no CVSS so severity is heuristic.
- Severity/confidence are explainable heuristics, not a score to trust blindly.
- Trust model: because the agent runs from the base commit, a PR cannot weaken its own reviewer in the same run (the PR's edited copy is only scanned). The very first PR that introduces `security_agent/` has no base copy, so the workflow uses the PR copy once and prints a warning. Replace the placeholder in `.github/CODEOWNERS` and enable *Require review from Code Owners* in branch protection so changes to the agent and the false-positive store need a security owner.
- The built-in scanner covers the core Flask rule families only (SQLi, SSTI/XSS sinks, path traversal, upload, privileged fields, secrets, debug/bind, shell commands). Missing authentication is not reported as a finding; changed routes without a decorator appear under *Reviewer attention*.

## Tests

```bash
pytest -q        # includes tests/test_security_agent.py (no scanners needed; 24 tests)
```

# Security Review Report

> **AI-assisted triage, not a verdict.** This agent never modifies, commits or merges code. Every finding below is `pending` until a human reviewer decides.

- **Mode:** pull-request · **Base:** `main` → **Head:** `HEAD`
- **Generated:** 2026-12-11 23:17 UTC · agent v1.0.0
- **Scope:** 4 changed file(s), 23 changed line(s); 45 raw scanner result(s) → 6 finding(s) after correlation

## Summary

| Critical | High | Medium | Low | Info |
|---|---|---|---|---|
| 1 | 1 | 2 | 0 | 0 |

**4** actionable · **0** need review · **1** likely false positive · **1** suppressed by approved false-positive entries.

_32 scanner result(s) on lines this PR did not change were ignored (app.py: 23, requirements.txt: 9)._

## Scanner status and coverage

| Scanner | Status | Version | Raw results | Detail |
|---|---|---|---|---|
| bandit | ✅ ok | bandit 1.9.4 | 7 | - |
| semgrep | ✅ ok | - | 25 | - |
| pip-audit | ✅ ok | pip-audit 2.10.1 | 13 | - |

**Changed files no scanner covered** (review manually):

- `static/app.js` – no scanner supports this file type or the applicable scanners failed

## Findings overview

| ID | Verdict | Severity | Confidence | Location | Title | STRIDE |
|---|---|---|---|---|---|---|
| SR-001 | Actionable | 🔴 critical | high | `app.py:308` | SQL injection in `api_hint_search()` | Tampering, Information Disclosure |
| SR-002 | Actionable | 🟠 high | high | `app.py:334` | Flask debug mode enabled | Information Disclosure, Elevation of Privilege |
| SR-003 | Actionable | 🟡 medium | high | `requirements.txt:1` | Vulnerable dependency flask 2.0.1 | Information Disclosure |
| SR-004 | Actionable | 🟡 medium | medium | `app.py:334` | Service bound to all network interfaces | Information Disclosure |
| SR-005 | Likely false positive | ⚪ info | low | `tests/test_hints.py:6` | Other security finding in `test_hint()` | Unclassified |

## Finding details

### SR-001 — SQL injection in `api_hint_search()`

| Field | Value |
|---|---|
| Location | `app.py:308` |
| Verdict | **Actionable** |
| Severity | 🔴 **critical** |
| Confidence | **high** |
| CWE | CWE-89 |
| STRIDE | Tampering, Information Disclosure |
| Reported by | bandit:B608, semgrep:string-built-query, semgrep:tainted-query |
| Human-review status | pending human review |

**Flagged code:** `rows = db().execute("SELECT hint FROM challenges WHERE hint LIKE '%" + term + "%'").fetchall()`

**Explanation.** Reported by bandit, semgrep (bandit:B608, semgrep:string-built-query, semgrep:tainted-query). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- Reachable by: no login required (anonymous request) (route `/api/hint-search`)
- Query is built by string formatting at line 308: `rows = db().execute("SELECT hint FROM challenges WHERE hint LIKE '%" + term + "%'").fetchall()`
- Attacker-controlled input is interpolated into the SQL text -> line 307: request data: term = request.args.get("term", "")

**STRIDE reasoning**

- **Tampering** – Attacker-controlled text becomes part of the SQL statement, so the attacker can change what the query does (read, modify or delete rows).
- **Information Disclosure** – UNION/boolean/error-based payloads can read tables the endpoint was never meant to expose (password hashes, flags).

**Why this severity / confidence**

- _Severity:_ Base severity for SQL injection is high.
- _Severity:_ +1: attacker input reaches the sink and the route needs no authentication.
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.10: 2 independent scanners agree (bandit, semgrep).
- _Confidence:_ +0.15: our own code-context analysis traced attacker input to the sink.
- _Confidence:_ Final score 0.97.

**Potential impact.** Read or modify any data in the database and, when the query is used for authentication, bypass login.

**Recommended remediation.** Use bound parameters (`db.execute("... WHERE x = ?", (value,))`). Never build SQL with %, f-strings, + or .format().

---

### SR-002 — Flask debug mode enabled

| Field | Value |
|---|---|
| Location | `app.py:334` |
| Verdict | **Actionable** |
| Severity | 🟠 **high** |
| Confidence | **high** |
| CWE | CWE-94, CWE-489 |
| STRIDE | Information Disclosure, Elevation of Privilege |
| Reported by | bandit:B201, semgrep:flask-debug-true |
| Related findings | SR-004 |
| Human-review status | pending human review |

**Flagged code:** `app.run(host="0.0.0.0",port=5000,debug=True)`

**Explanation.** Reported by bandit, semgrep (bandit:B201, semgrep:flask-debug-true). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- `app.run(debug=True)` at line 334; guarded by `if __name__ == '__main__'`: True; host: 0.0.0.0.
- Debug mode is enabled outside a dev-only entry point or on a non-loopback interface.

**STRIDE reasoning**

- **Information Disclosure** – The Werkzeug debugger shows source code, variables and stack traces to anyone who triggers an error.
- **Elevation of Privilege** – The interactive debugger console executes arbitrary Python if reached (protected only by a guessable PIN in some setups).

**Why this severity / confidence**

- _Severity:_ Base severity for Flask debug mode enabled is high.
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.10: 2 independent scanners agree (bandit, semgrep).
- _Confidence:_ Final score 0.85.

**Potential impact.** Source/secret disclosure and, if exposed beyond localhost, remote code execution through the debugger console.

**Recommended remediation.** Drive debug from configuration (`debug=os.environ.get('FLASK_DEBUG') == '1'`), never enable it in deployed environments, and bind to 127.0.0.1 only.

---

### SR-003 — Vulnerable dependency flask 2.0.1

| Field | Value |
|---|---|
| Location | `requirements.txt:1` |
| Verdict | **Actionable** |
| Severity | 🟡 **medium** |
| Confidence | **high** |
| CWE | CWE-1395 |
| STRIDE | Information Disclosure |
| Reported by | pip-audit:PYSEC-2023-62, pip-audit:PYSEC-2026-2151 |
| Human-review status | pending human review |

**Flagged code:** `flask==2.0.1`

**Explanation.** Reported by pip-audit (pip-audit:PYSEC-2023-62, pip-audit:PYSEC-2023-62, pip-audit:PYSEC-2026-2151, pip-audit:PYSEC-2026-2151). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- flask 2.0.1 is affected by PYSEC-2023-62 (fixed in: 2.2.5, 2.3.2).
- flask 2.0.1 is affected by PYSEC-2023-62 (fixed in: 2.2.5, 2.3.2).
- flask 2.0.1 is affected by PYSEC-2026-2151 (fixed in: 3.1.3).
- flask 2.0.1 is affected by PYSEC-2026-2151 (fixed in: 3.1.3).
- Advisory match comes from the PyPI/OSV vulnerability database. Reachability of the vulnerable code path in this app was NOT analysed.

**STRIDE reasoning**

- **Information Disclosure** – Advisory text mentions terms associated with Information Disclosure; confirm against the advisory.

**Why this severity / confidence**

- _Severity:_ Base severity for Dependency with known vulnerability is medium.
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.05: several rules of the same scanner agree.
- _Confidence:_ Advisory database match for an exact pinned version (confidence that the version is affected is high; exploitability is not assessed).
- _Confidence:_ Final score 0.80.

**Potential impact.** Depends on the advisory; exploitable only if the vulnerable code path is reachable from this app.

**Recommended remediation.** Upgrade `flask` to a fixed release (advisories list: 2.2.5, 2.3.2, 3.1.3) and re-run the test-suite.

---

### SR-004 — Service bound to all network interfaces

| Field | Value |
|---|---|
| Location | `app.py:334` |
| Verdict | **Actionable** |
| Severity | 🟡 **medium** |
| Confidence | **medium** |
| CWE | CWE-605 |
| STRIDE | Information Disclosure |
| Reported by | bandit:B104 |
| Related findings | SR-002 |
| Human-review status | pending human review |

**Flagged code:** `app.run(host="0.0.0.0",port=5000,debug=True)`

**Explanation.** Reported by bandit (bandit:B104). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- Binds to all interfaces at line 334; inside `__main__` guard: True.

**STRIDE reasoning**

- **Information Disclosure** – Binding to 0.0.0.0 exposes the service (and any debug features) to every network the host is on.

**Why this severity / confidence**

- _Severity:_ Base severity for Service bound to all network interfaces is medium.
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ Final score 0.55.

**Potential impact.** Unintended remote access to a service meant for local use.

**Recommended remediation.** Bind to 127.0.0.1 for development or place the service behind a reverse proxy in production.

---

### SR-005 — Other security finding in `test_hint()`

| Field | Value |
|---|---|
| Location | `tests/test_hints.py:6` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-703 |
| STRIDE | Unclassified |
| Reported by | bandit:B101 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `assert c.get('/login').status_code == 200`

**Explanation.** Reported by bandit (bandit:B101). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Finding is in test code (`tests/test_hints.py`); rule(s) B101 are expected noise there (e.g. `assert` is the pytest idiom).

**STRIDE reasoning**

- **Unclassified** – No STRIDE mapping is defined for this rule; reviewer must classify it.

**Why this severity / confidence**

- _Severity:_ Base severity for Other security finding is low.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Depends on the rule that fired; see the scanner message.

**Recommended remediation.** Review the scanner message and follow its guidance.

---

## Suppressed by approved false-positive entries

Shown for transparency. Each entry was approved by a human and is limited to its recorded scope; if the code on the flagged line changes, the finding returns.

| ID | Location | Class | Entry | Approved by | Scope | Reason |
|---|---|---|---|---|---|---|
| SUP-001 | `tests/test_hints.py:4` | hardcoded_secret | FP-0001 | Omar (security lead) (2026-12-12) | exact | Throw-away key used only by Flask test client in tests/; never loaded by the deployed app. |

## False-positive store

Source: git ref `main` (trusted base copy) · 1 usable of 3 entries.

- ⚠️ FP-0002: ignored - wildcard or missing file/class (scope too broad).
- ⚠️ FP-0003: ignored - missing approved_by / approved_at / reason (human approval is required).

## Reviewer attention (hints, not scanner findings)

Scanners match code patterns; they cannot see missing authorisation checks. These changed routes deserve a manual look:

| Route | Location | Auth | Hints |
|---|---|---|---|
| `GET /api/hint/<int:cid>` | `app.py:301` | authenticated | takes object id `cid` and only checks login - verify object-level authorisation (IDOR) |
| `GET /api/hint-search` | `app.py:306` | anonymous | no authentication decorator - confirm this endpoint is meant to be public |

## How to review this report

1. Start with **Actionable** findings, highest severity first; read the evidence and confirm in the code.
2. For **Needs review**, decide using the evidence; fix, or document why it is acceptable.
3. For a **likely false positive** you agree with, record it so it is recognised next time:

   ```bash
   python -m security_agent fp add --report security_reports/security_report.json \
       --finding <ID> --reason "<why this is safe>" --approved-by "<your name>" [--scope exact] [--expires YYYY-MM-DD]
   ```
   Commit the change to `security_agent/false_positives.json` through a normal reviewed PR; only entries on the base branch are honoured.
4. The agent leaves the code untouched. Fixes are made by people, on a branch, with a regression test.

## Limitations

- Only lines changed in the PR are reported; vulnerabilities that depend on unchanged code are not.
- Pattern scanners and a small taint tracker cannot find missing authorisation (IDOR), business-logic or race-condition flaws, nor test running behaviour.
- Taint tracking is per-file and per-function (plus direct helper call sites); cross-file flows are not followed.
- Dependency findings reflect advisory databases, not whether the vulnerable code path is reachable.
- Severity and confidence are heuristics with the rationale printed for each finding; they are inputs to a human decision.

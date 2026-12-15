# Findings Register

Single list of all 9 findings. Only Member 3 edits this file. Everyone else changes
their own Issue and Member 3 copies the result here.
Method and field meanings: `docs/severity-method.md`.

> **Status as of 13/12/2026.** Filled from the text of the nine Issues. Cells marked
> `TODO` wait for the owner's Issue or for a triage decision (section 5 lists them).
> ADMIN-08 is 9 Critical by team decision; its Issue must be updated to match (see section 3).

## 1. Overview and classification

| ID | Title | Area | Class | Owner | Issue | PR | Severity |
|---|---|---|---|---|---|---|---|
| CONFIG-01 | Hardcoded default SECRET_KEY allows session forgery | config | Section | Member 1 | #22 | #23 | high |
| LEADER-02 | Template injection (SSTI): user text evaluated as a Jinja template | leaderboard | Beyond | Member 2 | #4 | #7 | critical |
| AUTH-03 | SQL injection in login() allows authentication bypass as admin | auth | Section | Member 3 | #24 | #26 | critical |
| AUTH-04 | Missing rate limiting on login | auth | Beyond | Member 3 | #20 (duplicate #10) | #14 | medium |
| SCORE-05 | Duplicate and concurrent correct flag submissions inflate the team score | scoring | Beyond | Member 5 | #15 | #16 | critical |
| SCORING-06 (planned XSS-06) | Werkzeug debugger exposed via debug=True | config | Beyond | Member 4 | #28 | #27 | high |
| UPLOAD-07 | Path traversal in challenge file download exposes the application database | upload | Section | Member 5 | #13 | #12 | critical |
| ADMIN-08 | Unrestricted file upload and path traversal in /manage/new | admin | Beyond | Member 4 | #11 | #19 | critical |
| TEAM-09 | IDOR allows users to access other teams' details and activity | team-agent | Section | Member 5 | #17 | #18 | high |

Count (plan in `docs/severity-method.md`): Section = CONFIG-01, AUTH-03, UPLOAD-07, TEAM-09
(4). Beyond = LEADER-02, AUTH-04, SCORE-05, SCORING-06, ADMIN-08 (5). The rule is at least
4 Beyond: met. If the class of one of the last two is reversed, it is still 4.

Notes:
- Test Vuln 6 was planned as XSS-06 (challenge content). The repo has SCORING-06. Decision:
  keep the ID SCORING-06 (PR, branch, test file and evidence folder already use it), with
  `area: config`. The method says the prefix should match the area, so this is a
  deliberate exception: tell the team.
- LEADER-02 (Issue #4) now describes SSTI only. The earlier `|safe` / stored XSS part
  is no longer in the Issue. Decide where it is tracked (own finding or dropped).
- AUTH-04: Issue #10 has the same title as #20. Register #20, close #10 as duplicate.

## 2. Attacker role, preconditions, impact and assets

| ID | Attacker role | Preconditions | Impact | Affected assets |
|---|---|---|---|---|
| CONFIG-01 | Anonymous visitor | The app runs with the default configuration (no SECRET_KEY set), which is how it was received; the attacker knows the hardcoded default key | Attacker forges a session cookie and becomes any user, including admin, and reaches admin-only functions | Accounts and sessions, administration functions, configuration and secrets |
| LEADER-02 | Player | A valid account; for the team page, also a team invite code | The server runs attacker-controlled template code (information disclosure, tampering) | Accounts and sessions, configuration and secrets, database |
| AUTH-03 | Anonymous visitor | Access to the login page; the injected payload must match the number of columns the query returns (5) | Authentication bypass: the attacker logs in as admin without a password | Accounts and sessions, database, administration functions |
| AUTH-04 | Anonymous visitor | The app is running and `/login` is public; the attacker can send repeated login requests | Repeated password guessing is possible; account takeover not demonstrated | Accounts and sessions, database (authentication records) |
| SCORE-05 | Player | A valid account, membership of a team and one correct flag; repeat case needs a browser, parallel case a request-replay tool | The same solve is counted many times; the leaderboard can be set arbitrarily high (300 -> 12800) | Scores and leaderboard, flags and submissions (solve records), database |
| SCORING-06 | Player | The app runs with `debug=True`; a valid account to reach a route that raises an exception; for code execution also the debugger PIN, which the page does not show | Without the PIN: source code and file paths shown. With the PIN: code execution on the server | Server and its operating system, configuration and secrets, accounts and sessions, database, flags and challenge answers |
| UPLOAD-07 | Player | A valid account; knowing or guessing the database file name and its position one level above the uploads folder | Any registered user downloads the whole database in one request (accounts, password hashes, teams, challenges, solves) | Database, accounts and sessions, flags and challenge answers, scores and leaderboard, files and uploads, configuration |
| ADMIN-08 | Admin or author | A valid session with role admin or author and access to `/manage/new` | Arbitrary file write outside the upload folder, including executables, with a possible path to code execution | Files and uploads, database, administration functions, configuration and secrets, accounts and sessions |
| TEAM-09 | Player | A valid account that is not a member of the target team; another team's ID (small sequential integers) | Attacker reads members, roles and full submission history (including flag text) of other teams | Team membership data, submissions, flags submitted by other teams, competition fairness |

## 3. Score (copy from each Issue)

Score = Impact x Exploitability. 9 critical, 6 high, 3 or 4 medium, 1 or 2 low.

| ID | Impact (1-3) | Exploitability (1-3) | Score | Severity | STRIDE |
|---|---|---|---|---|---|
| CONFIG-01 | 3 | 2 | 6 | high | S, E |
| LEADER-02 | 3 | 3 | 9 | critical | E (primary), T, I |
| AUTH-03 | 3 | 3 | 9 | critical | S (E as a consequence) |
| AUTH-04 | 2 | 2 | 4 | medium | S |
| SCORE-05 | 3 | 3 | 9 | critical | T (primary), R |
| SCORING-06 | 2 | 3 | 6 | high | I (primary), E, T |
| UPLOAD-07 | 3 | 3 | 9 | critical | I |
| ADMIN-08 | 3 | 3 | 9 | critical | T (primary), E |
| TEAM-09 | 2 | 3 | 6 | high | I (primary), E |

All scores match the Issue labels, except ADMIN-08, which needs its Issue corrected:
- SCORING-06: High because code execution needs the Werkzeug PIN, which is printed in the
  server terminal and not shown to a remote attacker. Critical needs evidence that a
  player can obtain the PIN (for example by chaining with UPLOAD-07).
- ADMIN-08: registered as Impact 3 x Exploitability 3 = 9 Critical (team decision). The
  Issue still says Exploitability 2, Score 6 and `severity: high`, so Omar must change the
  rationale, the score and the label to match. Exploitability 3 needs a reason: a player
  reaches admin through the Mass Assignment problem (VULN-01), which is not one of the 9
  registered findings. Register it, or explain the chain in the Issue. A score of 7 or 8
  is not valid (only 1, 2, 3, 4, 6 and 9).

## 4. Fix order

Highest score first. On a tie, higher exploitability first. Remaining ties are ordered by ID
(the method does not give a further rule).

| Order | ID | Score | Exploitability |
|---|---|---|---|
| 1 | ADMIN-08 | 9 | 3 |
| 2 | AUTH-03 | 9 | 3 |
| 3 | LEADER-02 | 9 | 3 |
| 4 | SCORE-05 | 9 | 3 |
| 5 | UPLOAD-07 | 9 | 3 |
| 6 | SCORING-06 | 6 | 3 |
| 7 | TEAM-09 | 6 | 3 |
| 8 | CONFIG-01 | 6 | 2 |
| 9 | AUTH-04 | 4 | 2 |

Ties are ordered by ID.

## 5. Open items by owner

**Member 1 (Nouran), CONFIG-01 #22**
- Check the evidence folder name on main (`evidnce/CONFIG-01` was missing an "e").

**Member 2 (Nada), LEADER-02 #4**
- Evidence is missing the `Before:` line.
- Confirm `tests/test_leader_02_behavior.py` is in the repo and fails on the old code.
- Confirm line numbers with `git grep -n "def page" v0-vulnerable -- app.py`.

**Member 3 (Nour), AUTH-03 #24 and AUTH-04 #20**
- AUTH-04: Reproduced by is done: Omar Mohamed Fathy (Member 4), 13/12/2026.
- Close Issue #10 as duplicate of #20.
- Confirm the Class of AUTH-03 and every other finding in the triage meeting.

**Member 4 (Omar), SCORING-06 #28**
- Line numbers for `debug=True` and `api_challenge` (the two `git grep` commands are in the Issue).
- Class coverage text in the Issue: Beyond (decided). Write the reason.
- Reproduction step 5: how the PIN was obtained and the command run.
- Regression test description, and the test must fail on the old code. On the old
  `app.py` it passes today (3 passed), so a test on the `app.run` call (for example with
  `ast`) is needed before PR #34 is approved.
- Add labels `area: config` and `severity: high`; the Register lists PR #27.

**Member 4 (Omar), ADMIN-08 #11**
- Line numbers: Omar gave 288 to 342 (function) and 330 (`f.save`). Check them with `git grep -n "def manage_new"` and `git grep -n "f.save"` on `v0-vulnerable`.
- Class coverage text in the Issue: Beyond (decided). Say what is not covered in class (extension allow list), as the path traversal part is in Section 1.
- Remediation text received. Check it matches PR #19, and make "Expected behavior" match it (rejected file: redirect with a flash message, not HTTP 400).
- Regression test: write what `tests/test_admin_08_behavior.py` checks and confirm it fails on the old code.
- Score: the Register has 9 Critical (Impact 3, Exploitability 3). Change the Issue rationale, the score and the label to `severity: critical`, and explain how a player reaches admin (Mass Assignment).
- Reproduction step 5 (`evil.exe` without `../`) was added by the reviewer: keep it only if it was run.
- Checklist section is missing from the pasted text.
- Reproduced by (Haidy, 12/12/2026) is a colleague: OK.

**Triage meeting decisions**
- Decided: SCORING-06 and ADMIN-08 are Beyond, so Beyond = 5.
- Decided: keep SCORING-06 (no rename to CONFIG-06). Tell the team.
- Where the LEADER-02 `|safe` / XSS part goes.
- ADMIN-08: decided 9 Critical. Still open: register Mass Assignment as a finding, or explain the chain in the Issue.

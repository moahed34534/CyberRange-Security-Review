# Member 5 - SCORE-05, UPLOAD-07, TEAM-09

> DRAFT prepared from the repository. Check every line marked [CONFIRM] and make sure you can explain it yourself.

**Role.** I found and fixed three findings by manual code review (scoring, file download/upload area, team area). For each one: Issue,
branch, PR, regression test, before/after evidence and the required fields. No repository or CI duty.

**Finding 1: SCORE-05 - repeated or concurrent correct flag submissions award points more than once.** Severity: [CONFIRM].
The `solves` table had no unique rule on `(team_id, challenge_id)`. Submitting the same correct flag again, or 50 concurrent requests
(Burp Turbo Intruder), raised a team from 300 to 12800 points. Attacker: any player. STRIDE: Tampering.
Fix: duplicate rows removed, a UNIQUE index on `solves(team_id, challenge_id)` and `INSERT OR IGNORE` with a `rowcount` check;
the second submission says "Challenge already solved. No extra points awarded." Evidence: `evidence/SCORE-05/`.

**Finding 2: UPLOAD-07 - path traversal in `GET /challenge-file/<path:filename>` downloads the database.** Severity: [CONFIRM].
The upload folder and the URL file name were joined with no containment check, so `/challenge-file/..%2Fcyberrange.sqlite` returned the
SQLite file (with `password_hash`). Attacker: any logged-in user. STRIDE: Information disclosure.
Fix: `os.path.realpath` plus `os.path.commonpath`; anything outside the uploads folder returns 404. Evidence: `evidence/UPLOAD-07/`.

**Finding 3: TEAM-09 - IDOR/BOLA on team pages and activity.** Severity: [CONFIRM].
`/team/<id>` and `/api/team/<id>/activity` checked only `@login_required`, so `maya` (team 1) could read team 2's members and submission
history by changing the id. Attacker: any player. STRIDE: Information disclosure.
Fix: both handlers check the `members` table for (team id, session user) and call `abort(403)`. Evidence: `evidence/TEAM-09/`.

**Run them.** `FLASK_TESTING=1 python -m pytest tests/test_score_05_behavior.py tests/test_upload_07_behavior.py tests/test_team_09_behavior.py -v`.

**Branch / PR / tests.** Branches `fix/SCORE-05-...`, `fix/UPLOAD-07-...` (PR #12 appears in the merge history), `fix/TEAM-09-...` [CONFIRM names and numbers]; tests `tests/test_score_05_behavior.py`, `tests/test_upload_07_behavior.py`, `tests/test_team_09_behavior.py`.

**Three questions the doctor might ask.**
1. *Why was a unique index needed and not just a check in code?* With concurrent requests two requests can both pass the check before either inserts. The database constraint is atomic and enforces the rule whatever the code does.
2. *Why `%2f` in the traversal URL?* The browser would collapse a literal `../` before sending it; the encoded form reaches the server, which decodes it into a path.
3. *What is IDOR and how did you fix it?* Insecure direct object reference: the server trusts an id from the URL without checking that the user may access that object. The fix is an authorisation check against membership on every request.

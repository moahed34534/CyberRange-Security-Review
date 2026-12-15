# Member 3 - Findings Register and triage, AUTH-03, AUTH-04

> DRAFT prepared from the repository. Check every line marked [CONFIRM] and make sure you can explain it yourself.

**Role.** I own the Findings Register: I am the only person who edits it, I collect each member's finding, classify it as inside or
beyond the class sections, run the triage meeting, and record attacker role, preconditions, impact and affected assets for every finding,
using the method in `docs/severity-method.md`. [CONFIRM: Register location and triage meeting date]

**Finding 1: AUTH-03 - SQL injection in `login()`** (inside the class sections). Severity: [CONFIRM].
The query was built with string formatting (`%s`). The payload `' UNION SELECT 1,'admin',...--` returned a forged admin row, so the
attacker logged in as `admin` without the password. Attacker: anonymous visitor. STRIDE: Spoofing, Elevation of privilege.
Fix: a parameterised query (`?`), so input is always data. Evidence and script: `evidence/AUTH-03/` (`repro.md`, `test_sqli.py`).

**Finding 2: AUTH-04 - no rate limiting on login** (beyond the class sections). Severity: [CONFIRM].
Before: 20 failed attempts all returned HTTP 200. Fix: after 4 failed attempts in 60 seconds the app returns HTTP 429
("Too many login attempts. Try again later."); the limit resets after 60 seconds. Attacker: anonymous visitor. STRIDE: Spoofing (brute force).
Evidence: `evidence/AUTH-04/` (`repro.md`, `rate_limit_demo.py`, before/after).

**Run them.** `FLASK_TESTING=1 python -m pytest tests/test_auth_03_behavior.py tests/test_auth_04_behavior.py -v`
(PowerShell: `$env:FLASK_TESTING="1"` first).

**Branch / PR / tests.** Branches `fix/AUTH-03-...` and `fix/AUTH-04-...`, PRs [CONFIRM numbers]; tests `tests/test_auth_03_behavior.py`, `tests/test_auth_04_behavior.py`.

**Three questions the doctor might ask.**
1. *Why does a parameterised query stop SQL injection?* The SQL text and the values are sent separately; the database never parses user input as SQL, so quotes and `UNION` stay plain text.
2. *What are the limits of your rate limit?* The counter is in memory: it is per process, resets on restart and is keyed by client address. A real deployment would use shared storage and account-based limits too.
3. *How did you decide severity in triage?* Score = impact x exploitability from `docs/severity-method.md`; AUTH-03 gives full admin takeover with no account, so impact is high and exploitability is easy.

# AUTH-04 – Missing Rate Limiting on Login

## Environment
- Application: CyberRange Vulnerable Starter Project
- Target: http://127.0.0.1:5000/login
- Attacker role: Anonymous visitor
- Script: `evidence/AUTH-04/test_rate_limit.py` (requires `pip install requests`)

## Steps to Reproduce
1. Start the application locally (`python app.py`). Restart it before each run, because the attempt counter is kept in memory.
2. Run `python evidence/AUTH-04/test_rate_limit.py`. It sends 20 failed login attempts to `/login`.
3. Observe the HTTP status code and response for each attempt.
4. Check whether the application temporarily blocks further attempts.

## Observed Result (before fix)
- All 20 attempts returned HTTP 200.
- "Invalid credentials" was shown every time.
- No lockout message was observed.

## Expected Result
The application should restrict repeated failed login attempts after a defined threshold.

## Result after fix
- Attempts 1–4 return HTTP 200 (invalid credentials).
- From attempt 5 the application returns HTTP 429 with "Too many login attempts. Try again later."
- After 60 seconds without new failed attempts, the limit resets.
- Note: after the run, the tester's IP stays blocked for up to 60 seconds. Wait before testing again.

## Evidence
- Before: `before/evidence_AUTH-04_before.txt`
- After: `after/evidence_AUTH-04_after.txt`
- Regression test: `tests/test_auth_04_behavior.py` (run with `python -m pytest tests/test_auth_04_behavior.py -v`)

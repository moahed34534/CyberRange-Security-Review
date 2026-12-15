# Member 4 - Test harness, SCORING-06, ADMIN-08

> DRAFT prepared from the repository. Check every line marked [CONFIRM] and make sure you can explain it yourself.

**Role.** After the handover from Member 1 I maintain `tests/conftest.py` and the shared helpers (temporary database and uploads folder per
test, clients for each user); nobody else changes them. I help each member write one regression test per finding, named
`test_ID_behavior`. [CONFIRM: the test harness work you did]

**Finding 1: SCORING-06 - Werkzeug debugger exposed (remote code execution).** Severity: Critical. CWE-215, CWE-489, CWE-749.
`app.run(debug=True)` serves an interactive Python console in the browser whenever an unhandled exception happens (for example
`/api/challenge/<huge_int>`). Attacker: anyone who can send the request. STRIDE: Tampering (leading to code execution).
Fix: debug mode is off by default and is enabled only by the environment variable `FLASK_DEBUG=true`; the app also has a generic 500 handler.
Evidence: `evidence/SCORING-06/`.

**Finding 2: ADMIN-08 - arbitrary file write through the upload filename.** Severity: [CONFIRM].
`POST /manage/new` used the uploaded file name as given, so a name like `../poc.exe` wrote a file outside `instance/uploads/`
(the repro shows it landing in `instance/`). Attacker: an admin account, or anyone who obtains one. STRIDE: Tampering.
Fix: extension allow-list (`ALLOWED_EXTENSIONS`, `allowed_file()`), `secure_filename()` and a resolved-path containment check; the request
is refused with a flash message and nothing is written. Evidence: `evidence/ADMIN-08/`.

**Run them.** `FLASK_TESTING=1 python -m pytest tests/test_scoring_06_behavior.py tests/test_admin_08_arbitrary_file_write.py -v`.

**Branch / PR / tests.** Branches `fix/SCORING-06-...` and `fix/ADMIN-08-...`, PRs [CONFIRM numbers]; tests `tests/test_scoring_06_behavior.py`, `tests/test_admin_08_arbitrary_file_write.py`.

**Three questions the doctor might ask.**
1. *Why is `debug=True` critical and not just information leakage?* The Werkzeug debugger console runs arbitrary Python on the server for whoever reaches it, so it is remote code execution.
2. *Why `secure_filename` and an allow-list together?* `secure_filename` removes path parts such as `../`; the allow-list blocks dangerous types such as `.exe`. The containment check is a third layer in case either is bypassed.
3. *Why do tests use a temporary database?* Each test must start from a known state and never touch real data, so they can run in CI in any order.

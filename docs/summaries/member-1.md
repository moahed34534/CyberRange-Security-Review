# Member 1 - Infrastructure and repository, CONFIG-01

> DRAFT prepared from the repository. Check every line marked [CONFIRM] and make sure you can explain it yourself.

**Role.** I set up the shared repository and the working rules: first commit with the starter exactly as received, tag `v0-vulnerable`,
branch protection on `main`, Issue and PR templates (`.github/ISSUE_TEMPLATE/`, `.github/pull_request_template.md`), labels, the
test structure (`tests/conftest.py`, `docs/testing.md`), CI (`.github/workflows/tests.yml`, runs `pytest -q`) and the severity method
(`docs/severity-method.md`).

**Finding: CONFIG-01 - hard-coded default `SECRET_KEY` lets anyone forge an admin session.** Severity: [CONFIRM from the Register].
`app.py` used `os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")`. Flask signs the session cookie but does not encrypt it,
so anyone who knows the key can sign `{"user_id": 1, "role": "admin"}` and be admin without a password. Attacker: anonymous visitor.
STRIDE: Spoofing, Elevation of privilege.

**Run the vulnerability / the fix.** Steps and forged-cookie script: `evidence/CONFIG-01/repro.md`; screenshots in `before/` and `after/`.
Fix: the app reads `SECRET_KEY` from the environment and refuses to start (`RuntimeError`) if it is missing; a fixed test key is allowed
only when `FLASK_TESTING=1`.
Test: `FLASK_TESTING=1 python -m pytest tests/test_config_01_behavior.py -v` (PowerShell: `$env:FLASK_TESTING="1"` first).

**Branch / PR / tests.** PR #23, branch `fix/CONFIG-01-hardcoded-...` [CONFIRM full name]; test `tests/test_config_01_behavior.py`.

**Three questions the doctor might ask.**
1. *Why is a hard-coded `SECRET_KEY` critical?* The session cookie is only signed. With the key, an attacker builds a valid admin cookie offline; no login, no database access needed.
2. *`app.py` still contains "test-only-secret". Is that the same bug?* No. It is used only when `FLASK_TESTING=1` and no `SECRET_KEY` is set; otherwise the app does not start. The review agent flags it and the team recorded it as an approved false positive (FP-0001).
3. *Why tag `v0-vulnerable` and protect `main`?* The tag keeps the untouched code so every "before" evidence can be reproduced and the agent can diff `v0-vulnerable` to `main`; branch protection forces one approval and green CI before anything reaches `main`.

"""AUTH-03: SQL Injection in /login.

Vulnerable behavior: a crafted `identity` using UNION SELECT can forge
a fake user row and log the attacker in as admin.
Fixed behavior: the query is parameterized, so injection payloads are
treated as plain data and login fails with invalid credentials.
"""
import app as app_module


SQLI_PAYLOAD = (
    "' UNION SELECT 1,'admin','a@a.com',"
    "'pbkdf2:md5:1$h$2821f04b1ab9e0764bf6b50de9df600c','admin' --"
)


def _prepare(tmp_path):
    app_module.login_attempts.clear()
    app_module.app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test_auth_03.sqlite"),
    )
    return app_module.app.test_client()


def test_sqli_payload_does_not_log_in(tmp_path):
    client = _prepare(tmp_path)

    response = client.post(
        "/login",
        data={"identity": SQLI_PAYLOAD, "password": "Member3Pwn2026!"},
        follow_redirects=True,
    )

    assert b"Operations Hub" not in response.data
    assert b"Invalid credentials" in response.data


def test_normal_login_still_works(tmp_path):
    client = _prepare(tmp_path)

    response = client.post(
        "/login",
        data={"identity": "admin", "password": "AdminPass!2026"},
        follow_redirects=True,
    )

    assert b"Operations Hub" in response.data
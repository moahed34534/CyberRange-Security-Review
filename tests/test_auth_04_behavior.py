"""AUTH-04: Missing rate limiting on /login.

Vulnerable behavior: unlimited failed login attempts return HTTP 200.
Fixed behavior: after 4 failed attempts within 60 seconds, the next
attempt returns HTTP 429, and the limit resets after the window passes.
"""
import time

import app as app_module


def _failed_login(client, n):
    return client.post(
        "/login",
        data={"identity": "nonexistent-user", "password": f"wrong-password-{n}"},
    )


def _prepare(tmp_path):
    # The old (vulnerable) code has no login_attempts, so don't require it
    getattr(app_module, "login_attempts", {}).clear()
    app_module.app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test_auth_04.sqlite"),
    )
    return app_module.app.test_client()


def test_login_blocked_after_4_failed_attempts(tmp_path):
    client = _prepare(tmp_path)

    # First 4 failed attempts are allowed
    for i in range(4):
        assert _failed_login(client, i).status_code == 200

    # The 5th attempt must be blocked
    assert _failed_login(client, 5).status_code == 429


def test_login_rate_limit_resets_after_60_seconds(tmp_path, monkeypatch):
    client = _prepare(tmp_path)

    current_time = [1000.0]
    monkeypatch.setattr(time, "time", lambda: current_time[0])

    for i in range(4):
        assert _failed_login(client, i).status_code == 200

    assert _failed_login(client, 5).status_code == 429

    # Simulate 61 seconds passing
    current_time[0] += 61

    assert _failed_login(client, 6).status_code == 200
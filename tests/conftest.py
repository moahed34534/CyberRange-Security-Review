"""Shared fixtures and helpers for the CyberRange regression tests.

Owner: Member 1 created this file; Member 4 maintains it from now on.
Everyone else asks Member 4 for changes instead of editing it.

Every test gets its own throw-away SQLite database and upload folder, so tests
never touch instance/cyberrange.sqlite and never affect each other.
"""
import sqlite3

import pytest

from app import app as flask_app
from app import setup as seed_database

# Demo accounts created by setup() in app.py: username -> (password, role)
DEMO_USERS = {
    "admin": ("AdminPass!2026", "admin"),
    "maya": ("MayaPass!2026", "player"),
    "omar": ("OmarPass!2026", "player"),
    "sara": ("SaraPass!2026", "author"),
}


@pytest.fixture
def app(tmp_path, monkeypatch):
    """The Flask app pointed at a fresh temporary database and upload folder."""
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    monkeypatch.setitem(flask_app.config, "TESTING", True)
    monkeypatch.setitem(flask_app.config, "SECRET_KEY", "test-only-secret")
    monkeypatch.setitem(flask_app.config, "DATABASE", str(tmp_path / "test.sqlite"))
    monkeypatch.setitem(flask_app.config, "UPLOAD_FOLDER", str(uploads))
    with flask_app.app_context():
        seed_database()  # create the tables and the demo data up front
    return flask_app


@pytest.fixture
def client(app):
    """An anonymous (not logged in) test client."""
    return app.test_client()


@pytest.fixture
def login_as(app):
    """Factory: login_as("maya") returns a NEW client already logged in as maya.

    Each call returns a separate client with its own cookies, so one test can
    use several users at the same time (for example an attacker and a victim).
    """

    def _login(username):
        password = DEMO_USERS[username][0]
        c = app.test_client()
        response = c.post("/login", data={"identity": username, "password": password})
        assert response.status_code == 302, f"login failed for {username}"
        return c

    return _login


@pytest.fixture
def admin_client(login_as):
    return login_as("admin")


@pytest.fixture
def player_client(login_as):
    """Logged in as maya (player, captain of team 1)."""
    return login_as("maya")


@pytest.fixture
def player2_client(login_as):
    """Logged in as omar (player, captain of team 2)."""
    return login_as("omar")


@pytest.fixture
def author_client(login_as):
    return login_as("sara")


@pytest.fixture
def query_db(app):
    """Read-only helper: query_db("SELECT ... WHERE id=?", (1,)) returns rows."""

    def _query(sql, params=()):
        conn = sqlite3.connect(app.config["DATABASE"])
        conn.row_factory = sqlite3.Row
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    return _query

"""Regression test for CONFIG-01 (hardcoded default SECRET_KEY).

This test does NOT use the `app` fixture from conftest.py, because that fixture sets
SECRET_KEY directly on the already-imported app object. The vulnerability and the fix
are both about what happens at import time, before any fixture runs, so this test
starts a fresh subprocess with a controlled environment instead.
"""
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_import_with_env(env):
    """Import app.py in a clean subprocess with the given environment variables."""
    result = subprocess.run(
        [sys.executable, "-c", "import app"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    return result


def test_app_refuses_to_start_without_secret_key(monkeypatch):
    """On the old code this imports fine and silently uses the hardcoded default.
    On the fixed code it must fail instead of falling back to a known value."""
    env = os.environ.copy()
    env.pop("SECRET_KEY", None)
    env.pop("FLASK_TESTING", None)
    result = _run_import_with_env(env)
    assert result.returncode != 0, (
        "app.py imported successfully without SECRET_KEY set. "
        "It must refuse to start instead of falling back to a hardcoded key."
    )
    assert "SECRET_KEY" in result.stderr


def test_app_starts_when_secret_key_is_set():
    """A real SECRET_KEY from the environment must still work."""
    env = os.environ.copy()
    env["SECRET_KEY"] = "a-real-secret-for-this-test"
    result = _run_import_with_env(env)
    assert result.returncode == 0, result.stderr


def test_hardcoded_default_key_is_gone_from_source():
    """The known default value must not appear anywhere in app.py anymore."""
    source = (REPO_ROOT / "app.py").read_text(encoding="utf-8")
    assert "cyberrange-dev-secret-change-me" not in source

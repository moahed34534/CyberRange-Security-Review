"""LEADER-02: user text must never be evaluated as a Jinja template (SSTI).

These tests assert the SECURE behaviour: they FAIL on the vulnerable app and PASS after the fix.
"""
import pytest

from app import app as flask_app


@pytest.fixture()
def client(tmp_path):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    flask_app.config.update(TESTING=True, DATABASE=str(tmp_path / "test.sqlite"),
                            UPLOAD_FOLDER=str(uploads))
    return flask_app.test_client()


def _register(client, username, email):
    # registering also logs the new user in
    client.post("/register", data={"username": username, "email": email, "password": "Password!2026"})


def test_leader_02_search_does_not_evaluate_template_syntax(client):
    _register(client, "probe_user", "probe@x.local")
    body = client.get("/search", query_string={"q": "{{7*7}}"}).get_data(as_text=True)
    # the page CSS contains "#493c22", so check the reflected input value, not a bare "49"
    assert "value='49'" not in body and 'value="49"' not in body
    assert "{{7*7}}" in body


def test_leader_02_stored_username_is_not_evaluated_on_team_page(client):
    _register(client, "{{7*7}}", "ssti@x.local")
    client.post("/team/join", data={"team_id": "1", "invite_code": "NULL-2026"})
    body = client.get("/team/1").get_data(as_text=True)
    assert "<li>49" not in body
    assert "{{7*7}}" in body


def test_leader_02_challenge_description_is_escaped(client):
    client.post("/login", data={"identity": "sara", "password": "SaraPass!2026"})
    client.post("/manage/new", data={"title": "t", "category": "c", "points": "1", "flag": "f",
                                     "description": "<script>alert(1)</script>"})
    body = client.get("/challenge/5").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body
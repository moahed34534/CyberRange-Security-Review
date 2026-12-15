"""UPLOAD-07: /challenge-file/<path:filename> must only serve files that are
inside the uploads folder (no path traversal).

The shared `app` fixture puts the database at <tmp>/test.sqlite and the
uploads folder at <tmp>/uploads, i.e. the database sits one level above the
uploads folder, exactly like instance/cyberrange.sqlite in the real app.
"""
from pathlib import Path


def test_database_cannot_be_downloaded_with_path_traversal(app, player_client):
    db_path = Path(app.config["DATABASE"])
    assert db_path.is_file()  # a 404 must not pass just because the file is missing

    response = player_client.get(f"/challenge-file/..%2f{db_path.name}")

    assert response.status_code in (400, 403, 404)
    assert not response.data.startswith(b"SQLite format 3")


def test_other_file_outside_uploads_cannot_be_downloaded(app, player_client):
    outside = Path(app.config["UPLOAD_FOLDER"]).parent / "path-traversal-test.txt"
    outside.write_text("Path Traversal Test - CyberRange\n")

    response = player_client.get("/challenge-file/..%2fpath-traversal-test.txt")

    assert response.status_code in (400, 403, 404)
    assert b"Path Traversal Test" not in response.data


def test_legitimate_challenge_file_can_still_be_downloaded(app, player_client):
    inside = Path(app.config["UPLOAD_FOLDER"]) / "evidence.txt"
    inside.write_text("hello challenge")

    response = player_client.get("/challenge-file/evidence.txt")

    assert response.status_code == 200
    assert response.data == b"hello challenge"

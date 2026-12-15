"""
Regression test for ADMIN-08: Unrestricted File Upload with Path Traversal.

Member 4 — Test harness maintenance.

Primary CWE: CWE-434 (Unrestricted Upload of File with Dangerous Type)
Secondary CWE: CWE-22 (Path Traversal)
STRIDE: Tampering
Severity: Critical

Focus: the server accepts .exe uploads WITHOUT any extension validation,
independent of whether ../ is present.
"""
import os
import pytest
from io import BytesIO


def _upload(admin_client, filename, content=b"payload"):
    """Helper: POST /manage/new with a file part."""
    data = {
        "title": "Test Challenge",
        "category": "web",
        "description": "Test",
        "points": "100",
        "flag": "flag{test}",
        "hint": "none",
        "file": (BytesIO(content), filename, "application/octet-stream"),
    }
    return admin_client.post(
        "/manage/new", data=data, content_type="multipart/form-data"
    )


# ---------- Unrestricted Upload (PRIMARY) ----------

def test_executable_upload_blocked(admin_client, app):
    """
    GIVEN an admin
    WHEN they upload a .exe file (no traversal)
    THEN the upload must be rejected and the file must NOT appear in UPLOAD_FOLDER
    """
    _upload(admin_client, "malware.exe", b"MZ\x90\x00")

    upload_folder = app.config["UPLOAD_FOLDER"]
    assert not os.path.exists(os.path.join(upload_folder, "malware.exe")), \
        "Executable files must be rejected by extension whitelist"


def test_executable_upload_with_traversal_blocked(admin_client, app):
    """
    GIVEN an admin
    WHEN they upload a .exe file with ../ in the name (combined attack)
    THEN the file must NOT be written outside UPLOAD_FOLDER
    """
    _upload(admin_client, "../poc.exe", b"MZ\x90\x00")

    upload_folder = app.config["UPLOAD_FOLDER"]
    escaped = os.path.realpath(os.path.join(upload_folder, "../poc.exe"))
    assert not os.path.exists(escaped), \
        f"Executable must not escape UPLOAD_FOLDER: {escaped}"


# ---------- Path Traversal (SECONDARY) ----------

def test_path_traversal_txt_blocked(admin_client, app):
    """
    GIVEN an admin
    WHEN they upload a .txt with ../ in the name
    THEN the file must NOT be written outside UPLOAD_FOLDER
    """
    _upload(admin_client, "../poc.txt", b"HACKED")

    upload_folder = app.config["UPLOAD_FOLDER"]
    escaped = os.path.realpath(os.path.join(upload_folder, "../poc.txt"))
    assert not os.path.exists(escaped), \
        f"File must not escape UPLOAD_FOLDER: {escaped}"


# ---------- Sanitization ----------

def test_secure_filename_applied(admin_client, app):
    """
    GIVEN an admin
    WHEN they upload a file with spaces and special characters
    THEN the saved name must be sanitized by secure_filename()
    """
    _upload(admin_client, "file with spaces & special!.txt", b"ok")

    upload_folder = app.config["UPLOAD_FOLDER"]
    saved = os.listdir(upload_folder)
    assert any("file_with_spaces" in f for f in saved), \
        f"Filename should be sanitized. Got: {saved}"


# ---------- No Regression ----------

def test_normal_upload_still_works(admin_client, app):
    """
    GIVEN an admin
    WHEN they upload a legitimate .txt file
    THEN it must be saved INSIDE UPLOAD_FOLDER (fix must not break normal flow)
    """
    _upload(admin_client, "legit.txt", b"legit content")

    upload_folder = app.config["UPLOAD_FOLDER"]
    assert os.path.exists(os.path.join(upload_folder, "legit.txt")), \
        "Normal uploads must still succeed after the fix"
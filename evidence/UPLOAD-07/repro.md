# UPLOAD-07 - Reproduction steps

Path traversal in `GET /challenge-file/<path:filename>` lets any logged-in user download the application database.
Tested locally only (http://127.0.0.1:5000).

## Before the fix (vulnerable `main`)

1. Review `app.py`: `UPLOAD_FOLDER` = `instance/uploads` (line 9), `DATABASE` = `instance/cyberrange.sqlite` (line 8),
   and `challenge_file()` (lines 247-252) joins the upload folder and the URL file name with no containment check.
   -> `before/Figure_01_Source_Code_and_Configuration.png`
2. Create a harmless proof file outside the uploads folder:
   `printf 'Path Traversal Test - CyberRange\n' > instance/path-traversal-test.txt`
3. Log in with any account and open `http://127.0.0.1:5000/challenge-file/..%2fpath-traversal-test.txt`.
   The browser downloads the file (33 bytes). -> `before/Figure_02_Proof_File_Downloaded_Before_Fix.png`
4. Open `http://127.0.0.1:5000/challenge-file/..%2Fcyberrange.sqlite`.
   The browser downloads `cyberrange.sqlite` (52.0 KB). -> `before/Figure_03_Database_Downloaded_Before_Fix.png`
5. Open the downloaded file in DB Browser for SQLite: 8 tables, `users` has a `password_hash` column.
   -> `before/Figure_04_Database_Opened_in_DB_Browser.png`

(`%2f` is used because the browser would collapse a literal `../` before sending the request.)

## After the fix

1. `challenge_file()` resolves the real path and serves it only if it stays inside the uploads folder
   (`os.path.realpath` + `os.path.commonpath`, `os.path.isfile`). -> `after/Figure_06_Patch_Script.png`
2. The same request to `/challenge-file/..%2Fcyberrange.sqlite` now returns `404 Not Found`, no download.
   -> `after/Figure_07_Database_Request_404_After_Fix.png`

## Regression test

File: `tests/test_upload_07_behavior.py` (run with `pytest -q`).

| Code | Result |
|---|---|
| Vulnerable `main` + test file | 2 failed (database and text file outside uploads), 1 passed (normal download) |
| With the UPLOAD-07 fix | all passed |

Screenshots to add (run `pytest -q` and take a screenshot each time):
- `before/pytest_before_fix_failed.png`
- `after/pytest_after_fix_passed.png`

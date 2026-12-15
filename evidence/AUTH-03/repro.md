# AUTH-03: SQL Injection in `login()` - Reproduction Steps

## Summary

The `login()` function in `app.py` built its SQL query using string formatting (`%s`). This allowed an attacker to inject SQL through the login input and authenticate as `admin` without valid credentials (UNION-based SQL injection).

**Fix:** the query was changed to a parameterized query (`?` placeholders), so user input is always treated as data and never as SQL.

## Environment

- Windows, PowerShell, Python 3.11
- Virtual environment: `.venv`
- Dependency for the test script: `requests`

```powershell
.\.venv\Scripts\Activate.ps1
pip install requests
```

## Payload

```
' UNION SELECT 1,'admin','a@a.com','pbkdf2:md5:1$h$2821f04b1ab9e0764bf6b50de9df600c','admin' --
```

The payload closes the original query, appends a `UNION SELECT` that returns a forged `admin` row, and comments out the rest of the original query.

## Steps to Reproduce (vulnerable version)

1. Make sure `app.py` contains the **vulnerable** version of `login()` (string formatting with `%s`).
2. Start the server (restart it if it was already running, so it loads the current `app.py`).
3. From the project root, run:

   ```powershell
   python evidence\AUTH-03\test_sqli.py
   ```

4. The script sends the payload to the login endpoint and writes the result to `evidence_AUTH-03_result.txt`.

**Result before the fix** (`evidence_AUTH-03_before.txt`):

```
Status: 200
Logged in as admin via injection: True
Shows invalid credentials message: False
```

The injection succeeded: the attacker is logged in as `admin` and no error is shown.

## Steps to Verify the Fix

1. Apply the fix: `login()` in `app.py` uses a parameterized query (`?`).
2. **Restart the server** so it loads the fixed code.
3. Run the same script again:

   ```powershell
   python evidence\AUTH-03\test_sqli.py
   ```

**Result after the fix** (`evidence_AUTH-03_after.txt`):

```
Status: 200
Logged in as admin via injection: False
Shows invalid credentials message: True
```

The injection failed: the payload is treated as a plain (invalid) credential and the login is rejected.

## Automated Test

`tests/test_AUTH-03_behavior.py` (pytest) checks two things:

- The injection payload does **not** log the attacker in as `admin`.
- A normal, valid login still works (no regression).

```powershell
pytest tests\test_AUTH-03_behavior.py
```

## Evidence Files

| File | Description |
|------|-------------|
| `evidence\AUTH-03\test_sqli.py` | Script that sends the payload to the live server and records the result |
| `evidence\AUTH-03\before\evidence_AUTH-03_before.txt` | Result on the vulnerable version (injection succeeded) |
| `evidence\AUTH-03\after\evidence_AUTH-03_after.txt` | Result on the fixed version (injection blocked) |
| `tests\test_AUTH-03_behavior.py` | Automated regression test |

## Conclusion

| | Injected as admin | Invalid-credentials message |
|---|---|---|
| Before fix | Yes | No |
| After fix | No | Yes |

The vulnerability is confirmed on the original code and resolved by the parameterized query.


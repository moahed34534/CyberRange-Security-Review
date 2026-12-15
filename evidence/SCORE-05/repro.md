# SCORE-05 - Reproduction steps

Duplicate / concurrent correct flag submissions award points more than once.
Tested locally only (http://127.0.0.1:5000) as `maya`, the only member of team 1 (NullPointers).

## Before the fix (vulnerable `main`)

1. Read `submit()` in `app.py` (lines 193-208) and the `solves` table (lines 44-45).
   The insert at lines 203-204 runs for every correct flag and the table has no unique rule
   on `(team_id, challenge_id)`. -> `before/fig01`, `fig02`, `fig03`
2. Log in as `maya`, open challenge 1 (Cookie Crumbs, 100 points) and submit the correct flag.
   Message: "Correct flag! Points added." -> `before/fig04`
3. Submit the same correct flag again. It is accepted again; `/leaderboard/1` shows 200 points
   for a 100-point challenge. -> `before/fig05`, `fig06`
4. A third submission gives 300 points. -> `before/fig07`
5. Open challenge 4 (The Scorekeeper, 250 points). -> `before/fig08`
6. In Burp Suite send `POST /submit/4` with `flag=flag{one_solve_one_score}` to Turbo Intruder:
   50 identical requests, 50 concurrent connections, 1 request per connection. -> `before/fig09`
7. Every response is `302` to `/challenge/4` (the redirect is the same whether or not points were added),
   so the result is read from the database / leaderboard, not from status codes. -> `before/fig10`
8. `/leaderboard/1`: team NullPointers goes from 300 to **12800** points. -> `before/fig11`
9. Duplicate query: `SELECT team_id, challenge_id, COUNT(*) FROM solves GROUP BY team_id, challenge_id HAVING COUNT(*) > 1;`
   returns 3 rows for challenge 1 and 50 rows for challenge 4. -> `before/fig12`

## After the fix

1. Duplicate rows removed and a UNIQUE index created on `solves(team_id, challenge_id)`;
   `submit()` uses `INSERT OR IGNORE` and checks `cursor.rowcount`. -> `after/fig13`, `fig14`
2. Score reset to 0. -> `after/fig15`
3. First submission of the challenge 1 flag still works (100 points). -> `after/fig16`
4. Second submission: "Challenge already solved. No extra points awarded." -> `after/fig17`
5. Leaderboard stays at 100. -> `after/fig18`
6. Same 50-request Turbo Intruder batch against the patched app. -> `after/fig19`, `fig20`
7. Leaderboard after the batch: 100 points, a single solve record. -> `after/fig21`

## Regression test

File: `tests/test_score_05_behavior.py` (run with `pytest -q`, no environment variables needed).

| Code | Result |
|---|---|
| Vulnerable `main` + test file | 2 failed (repeated flag, concurrent flags), 2 passed |
| With the SCORE-05 fix | all passed |

Pytest screenshots (taken in Kali with the earlier versions of the tests, which needed `APP_FILE` / `CREATE_UNIQUE_INDEX`;
the committed `tests/test_score_05_behavior.py` covers the same cases without environment variables):
- `before/fig24-pytest-race-failed.png` (concurrent insert test fails without the unique index)
- `after/fig23-pytest-duplicate-passed.png` (duplicate-solve test passes with the fix)
- `after/fig25-pytest-race-passed.png` (concurrent insert test passes with the fix)

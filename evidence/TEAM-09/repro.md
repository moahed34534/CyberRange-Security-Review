# TEAM-09 - Reproduction steps

IDOR / BOLA: any logged-in player can read another team's page and submission history by changing the team id.
Tested locally only (http://127.0.0.1:5000) as `maya` (member of team 1 only). `omar` is the member of team 2.

## Before the fix (vulnerable `main`)

1. Review `app.py`: `team_detail()` (lines 220-224) and `api_team_activity()` (lines 312-316) use the team id from the URL
   with `@login_required` only. -> `before/Figure_01_Source_Code_Before_Fix.jpg`
2. Log in as `maya`, open `/profile` to confirm the session identity (maya@cyberrange.local). -> `before/Figure_02_Profile_Session_Identity.png`
3. `GET /team/1` -> own team page (NullPointers). -> `before/Figure_03_Own_Team_Page_Before_Fix.png`
4. `GET /api/team/1/activity` -> own submissions (ids 4, 2, 1). -> `before/Figure_05_Own_Team_Activity_Before_Fix.jpg`
5. Change the id: `GET /team/2` -> team PacketPirates and its member omar are shown (should be refused). -> `before/Figure_04_Other_Team_Page_Before_Fix.png`
6. `GET /api/team/2/activity` -> the other team's submission record is returned as JSON
   (id 3, user omar, submitted_flag, is_correct, submitted_at). -> `before/Figure_06_Other_Team_Activity_Before_Fix.jpg`

## After the fix

1. Both handlers now check the `members` table for (team id, session user) and call `abort(403)` for non-members.
   -> `after/Figure_07_Patch_Script.png`
2. `/profile` again shows maya (same identity). -> `after/Figure_08_Profile_After_Fix.png`
3. `/team/1` still works for its own member. -> `after/Figure_09_Own_Team_Page_After_Fix.png`
4. `/team/2` -> `403 Forbidden`. -> `after/Figure_10_Other_Team_Page_403_After_Fix.png`
5. `/api/team/1/activity` still works. -> `after/Figure_11_Own_Team_Activity_After_Fix.png`
6. `/api/team/2/activity` -> `403 Forbidden`. -> `after/Figure_12_Other_Team_Activity_403_After_Fix.png`

## Regression test

File: `tests/test_team_09_behavior.py` (run with `pytest -q`).

| Code | Result |
|---|---|
| Vulnerable `main` + test file | 3 failed (cross-team access), 2 passed (own-team access) |
| With the TEAM-09 fix | all passed |

Pytest screenshots (taken in Kali with the earlier version of the test file; same four checks):
- `before/Figure_13_Pytest_Vulnerable_Code_2_Failed.png` (2 failed, 2 passed on the vulnerable code)
- `after/Figure_14_Pytest_Fixed_Code_4_Passed.png` (4 passed with the fix)

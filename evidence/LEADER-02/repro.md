# LEADER-02: user text is run as template code

## Affected code
`page()` in `app.py` on `v0-vulnerable`, where user text is joined into the template string.

## Setup
1. Use a local copy only. Check out `v0-vulnerable` for the old behaviour, or `main` for the fixed one.
2. `pip install -r requirements.txt`
3. On `main` only, set `SECRET_KEY` to any long random text.
4. `python app.py`, then open http://127.0.0.1:5000

## Steps

### A. Search box
1. Log in as `maya` / `MayaPass!2026`.
2. Open `/search?q={{7*7}}`

### B. Team page
1. Log out and register a user named `{{7*7}}` with a password of at least 8 characters.
2. Join team 1. There is no join form, so open the browser console (F12) and run:
   ```js
   fetch('/team/join',{method:'POST',body:new URLSearchParams({team_id:1,invite_code:'NULL-2026'})}).then(()=>location.href='/team/1')
   ```

## Expected behaviour
All user text is shown exactly as typed.

## Result

| Step | Before the fix | After the fix |
|---|---|---|
| A | The search box shows `49` | It shows `{{7*7}}` |
| B | The member list shows `49` | It shows `{{7*7}}` |

## Regression test
`tests/test_leader_02_behavior.py`

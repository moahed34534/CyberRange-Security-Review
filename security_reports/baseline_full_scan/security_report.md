# Security Review Report

> **AI-assisted triage, not a verdict.** This agent never modifies, commits or merges code. Every finding below is `pending` until a human reviewer decides.

- **Mode:** full-scan (not PR-scoped)
- **Generated:** 2026-12-11 23:17 UTC · agent v1.0.0
- **Scope:** 3 changed file(s), 331 changed line(s); 41 raw scanner result(s) → 20 finding(s) after correlation

## Summary

| Critical | High | Medium | Low | Info |
|---|---|---|---|---|
| 2 | 4 | 5 | 7 | 0 |

**12** actionable · **6** need review · **2** likely false positive · **0** suppressed by approved false-positive entries.

## Scanner status and coverage

| Scanner | Status | Version | Raw results | Detail |
|---|---|---|---|---|
| bandit | ✅ ok | bandit 1.9.4 | 5 | - |
| semgrep | ✅ ok | - | 23 | - |
| pip-audit | ✅ ok | pip-audit 2.10.1 | 13 | - |

All changed files were covered by at least one scanner.

## Findings overview

| ID | Verdict | Severity | Confidence | Location | Title | STRIDE |
|---|---|---|---|---|---|---|
| SR-001 | Actionable | 🔴 critical | high | `app.py:142-143` | SQL injection in `login()` | Spoofing, Tampering, Information Disclosure |
| SR-002 | Actionable | 🔴 critical | medium | `app.py:239` | Privilege field accepted from the request (mass assignment) in `profile()` | Elevation of Privilege |
| SR-003 | Actionable | 🟠 high | high | `app.py:7` | Hard-coded secret or credential | Information Disclosure, Spoofing |
| SR-004 | Actionable | 🟠 high | high | `app.py:258-259` | SQL injection in `search()` | Tampering, Information Disclosure |
| SR-005 | Actionable | 🟠 high | medium | `app.py:29` | Server-side template injection in `page()` | Tampering, Elevation of Privilege, Information Disclosure |
| SR-006 | Actionable | 🟠 high | medium | `app.py:252` | Path traversal in `challenge_file()` | Information Disclosure |
| SR-007 | Actionable | 🟡 medium | high | `app.py:260-261` | Cross-site scripting / unescaped HTML in `search()` | Tampering, Spoofing |
| SR-008 | Actionable | 🟡 medium | high | `app.py:277` | Unsafe file upload / arbitrary file write in `new_challenge()` | Tampering, Elevation of Privilege |
| SR-009 | Actionable | 🟡 medium | high | `requirements.txt:1` | Vulnerable dependency flask 3.1.0 | Information Disclosure |
| SR-010 | Actionable | 🟡 medium | high | `requirements.txt:2` | Vulnerable dependency werkzeug 3.1.3 | Tampering |
| SR-011 | Actionable | 🔵 low | high | `app.py:320` | Flask debug mode enabled | Information Disclosure, Elevation of Privilege |
| SR-012 | Actionable | 🔵 low | high | `requirements.txt:3` | Vulnerable dependency pytest 8.3.4 | Denial of Service |
| SR-013 | Needs review | 🟡 medium | medium | `app.py:79-82` | Hard-coded secret or credential in `setup()` | Information Disclosure, Spoofing |
| SR-014 | Needs review | 🔵 low | low | `app.py:24` | Cross-site scripting / unescaped HTML | Tampering, Spoofing |
| SR-015 | Needs review | 🔵 low | low | `app.py:167` | Cross-site scripting / unescaped HTML in `dashboard()` | Tampering, Spoofing |
| SR-016 | Needs review | 🔵 low | low | `app.py:178` | Cross-site scripting / unescaped HTML in `competition()` | Tampering, Spoofing |
| SR-017 | Needs review | 🔵 low | low | `app.py:186` | Cross-site scripting / unescaped HTML in `challenge()` | Tampering, Spoofing |
| SR-018 | Needs review | 🔵 low | low | `app.py:224` | Cross-site scripting / unescaped HTML in `team_detail()` | Tampering, Spoofing |
| SR-019 | Likely false positive | ⚪ info | low | `tests/test_smoke.py:5` | Hard-coded secret or credential in `test_login_page_loads()` | Information Disclosure, Spoofing |
| SR-020 | Likely false positive | ⚪ info | low | `tests/test_smoke.py:8` | Other security finding in `test_login_page_loads()` | Unclassified |

## Finding details

### SR-001 — SQL injection in `login()`

| Field | Value |
|---|---|
| Location | `app.py:142-143` |
| Verdict | **Actionable** |
| Severity | 🔴 **critical** |
| Confidence | **high** |
| CWE | CWE-89 |
| STRIDE | Spoofing, Tampering, Information Disclosure |
| Reported by | bandit:B608, semgrep:non-literal-query, semgrep:string-built-query, semgrep:tainted-query |
| Human-review status | pending human review |

**Flagged code:** `sql = "SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity) user=db().execute(sql).fetchone()`

**Explanation.** Reported by bandit, semgrep (bandit:B608, semgrep:string-built-query, semgrep:non-literal-query, semgrep:tainted-query). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- Reachable by: no login required (anonymous request) (route `/login`)
- Query is built by string formatting at line 142: `sql = "SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)`
- Attacker-controlled input is interpolated into the SQL text -> line 139: request data: identity=request.form.get("identity","").strip(); line 139: request data: identity=request.form.get("identity","").strip()

**STRIDE reasoning**

- **Spoofing** – The injected query is part of authentication, so the attacker can log in as another user without their password.
- **Tampering** – Attacker-controlled text becomes part of the SQL statement, so the attacker can change what the query does (read, modify or delete rows).
- **Information Disclosure** – UNION/boolean/error-based payloads can read tables the endpoint was never meant to expose (password hashes, flags).

**Why this severity / confidence**

- _Severity:_ Base severity for SQL injection is high.
- _Severity:_ +1: attacker input reaches the sink and the route needs no authentication.
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.10: 2 independent scanners agree (bandit, semgrep).
- _Confidence:_ +0.15: our own code-context analysis traced attacker input to the sink.
- _Confidence:_ Final score 0.97.

**Potential impact.** Read or modify any data in the database and, when the query is used for authentication, bypass login.

**Recommended remediation.** Use bound parameters (`db.execute("... WHERE x = ?", (value,))`). Never build SQL with %, f-strings, + or .format().

---

### SR-002 — Privilege field accepted from the request (mass assignment) in `profile()`

| Field | Value |
|---|---|
| Location | `app.py:239` |
| Verdict | **Actionable** |
| Severity | 🔴 **critical** |
| Confidence | **medium** |
| CWE | CWE-269, CWE-915 |
| STRIDE | Elevation of Privilege |
| Reported by | semgrep:privileged-field-from-request |
| Human-review status | pending human review |

**Flagged code:** `role=request.form.get("role"); email=request.form.get("email","")`

**Explanation.** Reported by semgrep (semgrep:privileged-field-from-request). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- Reachable by: any logged-in user (route `/profile`)
- `email` comes from the request (line 239) and is written to the database at line 241 with no authorisation check on the caller.
- No allow-list, role comparison or `abort(403)` found for this value.

**STRIDE reasoning**

- **Elevation of Privilege** – The caller supplies their own role/privilege value and the server stores it with no authorisation check, so any user can promote themselves.

**Why this severity / confidence**

- _Severity:_ Base severity for Privilege field accepted from the request (mass assignment) is critical.
- _Severity:_ Attacker-controlled input reaches the sink (no change).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ +0.15: our own code-context analysis traced attacker input to the sink.
- _Confidence:_ Final score 0.70.

**Potential impact.** Any authenticated user can grant themselves admin/author rights.

**Recommended remediation.** Never read role/privilege fields from user input. Update only an allow-list of safe fields, and change roles through an admin-only endpoint with an explicit authorisation check.

---

### SR-003 — Hard-coded secret or credential

| Field | Value |
|---|---|
| Location | `app.py:7` |
| Verdict | **Actionable** |
| Severity | 🟠 **high** |
| Confidence | **high** |
| CWE | CWE-321, CWE-798 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | semgrep:flask-secret-key-literal |
| Human-review status | pending human review |

**Flagged code:** `app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")`

**Explanation.** Reported by semgrep (semgrep:flask-secret-key-literal). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- The key is read from the environment but falls back to a literal committed in source; if the variable is missing the app silently runs with a publicly known key.
- Code: `app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")`

**STRIDE reasoning**

- **Information Disclosure** – The secret is stored in source control, so anyone with repository or source access (including via a file-read bug) learns it.
- **Spoofing** – A known signing key / credential lets an attacker forge sessions or authenticate as someone else.

**Why this severity / confidence**

- _Severity:_ Base severity for Hard-coded secret or credential is high.
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ Final score 0.75.

**Potential impact.** Anyone who can read the code can forge Flask session cookies or reuse the credential.

**Recommended remediation.** Load secrets from the environment or a secret store and fail closed when missing (`os.environ["SECRET_KEY"]`, no default). Rotate any value that was committed.

---

### SR-004 — SQL injection in `search()`

| Field | Value |
|---|---|
| Location | `app.py:258-259` |
| Verdict | **Actionable** |
| Severity | 🟠 **high** |
| Confidence | **high** |
| CWE | CWE-89 |
| STRIDE | Tampering, Information Disclosure |
| Reported by | bandit:B608, semgrep:non-literal-query, semgrep:string-built-query, semgrep:tainted-query |
| Related findings | SR-007 |
| Human-review status | pending human review |

**Flagged code:** `sql=f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'" rows=db().execute(sql).fetchall()`

**Explanation.** Reported by bandit, semgrep (bandit:B608, semgrep:string-built-query, semgrep:non-literal-query, semgrep:tainted-query). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- Reachable by: any logged-in user (route `/search`)
- Query is built by string formatting at line 258: `sql=f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"`
- Attacker-controlled input is interpolated into the SQL text -> line 257: request data: q=request.args.get("q",""); line 257: request data: q=request.args.get("q","")

**STRIDE reasoning**

- **Tampering** – Attacker-controlled text becomes part of the SQL statement, so the attacker can change what the query does (read, modify or delete rows).
- **Information Disclosure** – UNION/boolean/error-based payloads can read tables the endpoint was never meant to expose (password hashes, flags).

**Why this severity / confidence**

- _Severity:_ Base severity for SQL injection is high.
- _Severity:_ Attacker-controlled input reaches the sink (no change).
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.10: 2 independent scanners agree (bandit, semgrep).
- _Confidence:_ +0.15: our own code-context analysis traced attacker input to the sink.
- _Confidence:_ Final score 0.97.

**Potential impact.** Read or modify any data in the database and, when the query is used for authentication, bypass login.

**Recommended remediation.** Use bound parameters (`db.execute("... WHERE x = ?", (value,))`). Never build SQL with %, f-strings, + or .format().

---

### SR-005 — Server-side template injection in `page()`

| Field | Value |
|---|---|
| Location | `app.py:29` |
| Verdict | **Actionable** |
| Severity | 🟠 **high** |
| Confidence | **medium** |
| CWE | CWE-1336 |
| STRIDE | Tampering, Elevation of Privilege, Information Disclosure |
| Reported by | semgrep:render-template-string-nonliteral |
| Human-review status | pending human review |

**Flagged code:** `return render_template_string(LAYOUT, body=render_template_string(body, **kwargs))`

**Explanation.** Reported by semgrep (semgrep:render-template-string-nonliteral). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- Reachable by: not a route handler (helper function).
- Template source is the parameter `body` of helper `page()`; the risk depends on its call sites.
- Call sites: 5 pass a literal, 6 pass built strings.
- Request data reaches the template source at call site line(s) 260 (attacker can submit `{{...}}` expressions).
- 2 render_template_string() calls on these lines were assessed; the riskiest verdict is reported.

**STRIDE reasoning**

- **Tampering** – Data that reaches the template engine is executed as template code, letting the attacker change server-side behaviour.
- **Elevation of Privilege** – Jinja expressions can reach Python objects (config, os), which commonly leads to secret disclosure and code execution on the server.
- **Information Disclosure** – `{{ config }}` style payloads expose SECRET_KEY and other server configuration.

**Why this severity / confidence**

- _Severity:_ Base severity for Server-side template injection is high.
- _Severity:_ Attacker-controlled input reaches the sink (no change).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ +0.15: our own code-context analysis traced attacker input to the sink.
- _Confidence:_ Final score 0.70.

**Potential impact.** Disclosure of server configuration (including SECRET_KEY) and potentially remote code execution.

**Recommended remediation.** Never pass user- or data-derived text as the *template source*. Use a fixed template and pass data as variables: `render_template_string(FIXED, value=value)`.

---

### SR-006 — Path traversal in `challenge_file()`

| Field | Value |
|---|---|
| Location | `app.py:252` |
| Verdict | **Actionable** |
| Severity | 🟠 **high** |
| Confidence | **medium** |
| CWE | CWE-22 |
| STRIDE | Information Disclosure |
| Reported by | semgrep:send-file-dynamic |
| Human-review status | pending human review |

**Flagged code:** `return send_file(path,as_attachment=True)`

**Explanation.** Reported by semgrep (semgrep:send-file-dynamic). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- Reachable by: any logged-in user (route `/challenge-file/<path:filename>`)
- Attacker-controlled path reaches send_file() -> line 249: route parameter <path:filename> (attacker-chosen string)
- No `send_from_directory`, `secure_filename` or realpath+prefix check found.
- `os.path.exists()` only checks existence; it does not restrict the directory, so it is not a mitigation.

**STRIDE reasoning**

- **Information Disclosure** – A user-controlled path segment can point outside the intended folder and download source code, the database or secrets.

**Why this severity / confidence**

- _Severity:_ Base severity for Path traversal is high.
- _Severity:_ Attacker-controlled input reaches the sink (no change).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ +0.15: our own code-context analysis traced attacker input to the sink.
- _Confidence:_ Final score 0.70.

**Potential impact.** Arbitrary file read from the server (source code, SQLite database, configuration).

**Recommended remediation.** Use `flask.send_from_directory(BASE, filename)` (it enforces containment) or resolve with `os.path.realpath` and verify it starts with the allowed base directory.

---

### SR-007 — Cross-site scripting / unescaped HTML in `search()`

| Field | Value |
|---|---|
| Location | `app.py:260-261` |
| Verdict | **Actionable** |
| Severity | 🟡 **medium** |
| Confidence | **high** |
| CWE | CWE-79, CWE-1336 |
| STRIDE | Tampering, Spoofing |
| Reported by | semgrep:tainted-html-sink |
| Related findings | SR-004 |
| Human-review status | pending human review |

**Flagged code:** `return page("<h1>Search</h1><form><input name=q value='"+q+"'><button>Search</button></form><ul>"+ "".join(f"<li><a href=/challenge/{r['id']}>{r['title']}</a></li>" for r in rows)+"</ul>")`

**Explanation.** Reported by semgrep (semgrep:tainted-html-sink). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- Reachable by: any logged-in user (route `/search`)
- Request data reaches HTML/template text without escaping -> line 257: request data: q=request.args.get("q","")
- `page()` compiles its argument as a Jinja template, so the same flaw also allows template injection (`{{7*7}}`).

**STRIDE reasoning**

- **Tampering** – Injected markup changes the page other users see and run, altering application behaviour in their browser.
- **Spoofing** – Script running in a victim's session can act as that victim (steal the session, submit forms).

**Why this severity / confidence**

- _Severity:_ Base severity for Cross-site scripting / unescaped HTML is medium.
- _Severity:_ Attacker-controlled input reaches the sink (no change).
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.15: our own code-context analysis traced attacker input to the sink.
- _Confidence:_ Final score 0.90.

**Potential impact.** Script execution in other users' browsers: session abuse, defacement, actions performed as the victim.

**Recommended remediation.** Escape output (Jinja `{{ value }}` auto-escapes; use `markupsafe.escape()` when concatenating). Avoid `|safe` and string-built HTML; render real templates with variables.

---

### SR-008 — Unsafe file upload / arbitrary file write in `new_challenge()`

| Field | Value |
|---|---|
| Location | `app.py:277` |
| Verdict | **Actionable** |
| Severity | 🟡 **medium** |
| Confidence | **high** |
| CWE | CWE-22, CWE-434 |
| STRIDE | Tampering, Elevation of Privilege |
| Reported by | semgrep:unsanitised-save |
| Human-review status | pending human review |

**Flagged code:** `f.save(os.path.join(app.config["UPLOAD_FOLDER"],filename))`

**Explanation.** Reported by semgrep (semgrep:unsanitised-save). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- Reachable by: logged-in user with role admin/author (route `/manage/new`)
- Client-supplied filename reaches save() unsanitised -> line 274: request data: f=request.files.get("file"); filename=None
- No `secure_filename()` call, extension allow-list or containment check in the function.

**STRIDE reasoning**

- **Tampering** – A client-chosen filename decides where the server writes, so files can be created or overwritten outside the upload folder.
- **Elevation of Privilege** – Overwriting application files or planting code can turn a file-upload feature into code execution.

**Why this severity / confidence**

- _Severity:_ Base severity for Unsafe file upload / arbitrary file write is high.
- _Severity:_ Attacker-controlled input reaches the sink (no change).
- _Severity:_ -1: the route requires a privileged role (admin/author).
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.15: our own code-context analysis traced attacker input to the sink.
- _Confidence:_ Final score 0.90.

**Potential impact.** Write files at attacker-chosen paths; may overwrite code/config or plant payloads.

**Recommended remediation.** Pass the filename through `werkzeug.utils.secure_filename()`, reject empty results, restrict extensions and size, and store under a server-generated name.

---

### SR-009 — Vulnerable dependency flask 3.1.0

| Field | Value |
|---|---|
| Location | `requirements.txt:1` |
| Verdict | **Actionable** |
| Severity | 🟡 **medium** |
| Confidence | **high** |
| CWE | CWE-1395 |
| STRIDE | Information Disclosure |
| Reported by | pip-audit:PYSEC-2026-1377, pip-audit:PYSEC-2026-2151 |
| Human-review status | pending human review |

**Flagged code:** `flask==3.1.0`

**Explanation.** Reported by pip-audit (pip-audit:PYSEC-2026-1377, pip-audit:PYSEC-2026-2151, pip-audit:PYSEC-2026-1377, pip-audit:PYSEC-2026-2151). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- flask 3.1.0 is affected by PYSEC-2026-1377 (fixed in: 3.1.1).
- flask 3.1.0 is affected by PYSEC-2026-2151 (fixed in: 3.1.3).
- flask 3.1.0 is affected by PYSEC-2026-1377 (fixed in: 3.1.1).
- flask 3.1.0 is affected by PYSEC-2026-2151 (fixed in: 3.1.3).
- Advisory match comes from the PyPI/OSV vulnerability database. Reachability of the vulnerable code path in this app was NOT analysed.

**STRIDE reasoning**

- **Information Disclosure** – Advisory text mentions terms associated with Information Disclosure; confirm against the advisory.

**Why this severity / confidence**

- _Severity:_ Base severity for Dependency with known vulnerability is medium.
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.05: several rules of the same scanner agree.
- _Confidence:_ Advisory database match for an exact pinned version (confidence that the version is affected is high; exploitability is not assessed).
- _Confidence:_ Final score 0.80.

**Potential impact.** Depends on the advisory; exploitable only if the vulnerable code path is reachable from this app.

**Recommended remediation.** Upgrade `flask` to a fixed release (advisories list: 3.1.1, 3.1.3) and re-run the test-suite.

---

### SR-010 — Vulnerable dependency werkzeug 3.1.3

| Field | Value |
|---|---|
| Location | `requirements.txt:2` |
| Verdict | **Actionable** |
| Severity | 🟡 **medium** |
| Confidence | **high** |
| CWE | CWE-1395 |
| STRIDE | Tampering |
| Reported by | pip-audit:PYSEC-2026-2044, pip-audit:PYSEC-2026-2046, pip-audit:PYSEC-2026-2320, pip-audit:PYSEC-2026-4312 |
| Human-review status | pending human review |

**Flagged code:** `werkzeug==3.1.3`

**Explanation.** Reported by pip-audit (pip-audit:PYSEC-2026-2046, pip-audit:PYSEC-2026-2044, pip-audit:PYSEC-2026-2320, pip-audit:PYSEC-2026-2046, pip-audit:PYSEC-2026-2044, pip-audit:PYSEC-2026-2320, pip-audit:PYSEC-2026-4312). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- werkzeug 3.1.3 is affected by PYSEC-2026-2046 (fixed in: 3.1.4).
- werkzeug 3.1.3 is affected by PYSEC-2026-2044 (fixed in: 3.1.5).
- werkzeug 3.1.3 is affected by PYSEC-2026-2320 (fixed in: 3.1.6).
- werkzeug 3.1.3 is affected by PYSEC-2026-2046 (fixed in: 3.1.4).
- werkzeug 3.1.3 is affected by PYSEC-2026-2044 (fixed in: 3.1.5).
- werkzeug 3.1.3 is affected by PYSEC-2026-2320 (fixed in: 3.1.6).
- werkzeug 3.1.3 is affected by PYSEC-2026-4312 (fixed in: 3.1.9).
- Advisory match comes from the PyPI/OSV vulnerability database. Reachability of the vulnerable code path in this app was NOT analysed.

**STRIDE reasoning**

- **Tampering** – Advisory text did not match a STRIDE keyword; mapped to Tampering by default - reviewer should confirm.

**Why this severity / confidence**

- _Severity:_ Base severity for Dependency with known vulnerability is medium.
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.05: several rules of the same scanner agree.
- _Confidence:_ Advisory database match for an exact pinned version (confidence that the version is affected is high; exploitability is not assessed).
- _Confidence:_ Final score 0.80.

**Potential impact.** Depends on the advisory; exploitable only if the vulnerable code path is reachable from this app.

**Recommended remediation.** Upgrade `werkzeug` to a fixed release (advisories list: 3.1.4, 3.1.5, 3.1.6, 3.1.9) and re-run the test-suite.

---

### SR-011 — Flask debug mode enabled

| Field | Value |
|---|---|
| Location | `app.py:320` |
| Verdict | **Actionable** |
| Severity | 🔵 **low** |
| Confidence | **high** |
| CWE | CWE-94, CWE-489 |
| STRIDE | Information Disclosure, Elevation of Privilege |
| Reported by | bandit:B201, semgrep:flask-debug-true |
| Human-review status | pending human review |

**Flagged code:** `app.run(host="127.0.0.1",port=5000,debug=True)`

**Explanation.** Reported by bandit, semgrep (bandit:B201, semgrep:flask-debug-true). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- `app.run(debug=True)` at line 320; guarded by `if __name__ == '__main__'`: True; host: 127.0.0.1.
- Only active when the file is executed directly and bound to loopback, so exposure is limited to the local machine. It becomes serious if this entry point is used on a server or the host is changed to 0.0.0.0.

**STRIDE reasoning**

- **Information Disclosure** – The Werkzeug debugger shows source code, variables and stack traces to anyone who triggers an error.
- **Elevation of Privilege** – The interactive debugger console executes arbitrary Python if reached (protected only by a guessable PIN in some setups).

**Why this severity / confidence**

- _Severity:_ Base severity for Flask debug mode enabled is high.
- _Severity:_ Set to low: contextual override (see evidence).
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.10: 2 independent scanners agree (bandit, semgrep).
- _Confidence:_ Final score 0.85.

**Potential impact.** Source/secret disclosure and, if exposed beyond localhost, remote code execution through the debugger console.

**Recommended remediation.** Drive debug from configuration (`debug=os.environ.get('FLASK_DEBUG') == '1'`), never enable it in deployed environments, and bind to 127.0.0.1 only.

---

### SR-012 — Vulnerable dependency pytest 8.3.4

| Field | Value |
|---|---|
| Location | `requirements.txt:3` |
| Verdict | **Actionable** |
| Severity | 🔵 **low** |
| Confidence | **high** |
| CWE | CWE-1395 |
| STRIDE | Denial of Service |
| Reported by | pip-audit:PYSEC-2026-1845 |
| Human-review status | pending human review |

**Flagged code:** `pytest==8.3.4`

**Explanation.** Reported by pip-audit (pip-audit:PYSEC-2026-1845, pip-audit:PYSEC-2026-1845). Validated against the surrounding code: this looks like a real issue.

**Evidence**

- pytest 8.3.4 is affected by PYSEC-2026-1845 (fixed in: 9.0.3).
- pytest 8.3.4 is affected by PYSEC-2026-1845 (fixed in: 9.0.3).
- Advisory match comes from the PyPI/OSV vulnerability database. Reachability of the vulnerable code path in this app was NOT analysed.

**STRIDE reasoning**

- **Denial of Service** – Advisory text mentions terms associated with Denial of Service; confirm against the advisory.

**Why this severity / confidence**

- _Severity:_ Base severity for Dependency with known vulnerability is medium.
- _Severity:_ -1: dev/test-only dependency, not shipped with the app.
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.05: several rules of the same scanner agree.
- _Confidence:_ Advisory database match for an exact pinned version (confidence that the version is affected is high; exploitability is not assessed).
- _Confidence:_ Final score 0.80.

**Potential impact.** Depends on the advisory; exploitable only if the vulnerable code path is reachable from this app.

**Recommended remediation.** Upgrade `pytest` to a fixed release (advisories list: 9.0.3) and re-run the test-suite.

---

### SR-013 — Hard-coded secret or credential in `setup()`

| Field | Value |
|---|---|
| Location | `app.py:79-82` |
| Verdict | **Needs review** |
| Severity | 🟡 **medium** |
| Confidence | **medium** |
| CWE | CWE-798 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | semgrep:ctf-flag-literal |
| Human-review status | pending human review |

**Flagged code:** `("Cookie Crumbs","Web","Inspect how identity and session state are handled.",100,"flag{cookie_crumbs}","What does the browser send on every request?",1), ("Hidden in Plain Sight","Forensics","Download the evidence bundle`

**Explanation.** Reported by semgrep (semgrep:ctf-flag-literal, semgrep:ctf-flag-literal, semgrep:ctf-flag-literal, semgrep:ctf-flag-literal). Scanner reported it, but the code context does not settle whether it is exploitable; a human should decide.

**Evidence**

- CTF flag literal at line 79 inside `setup()`.
- Used to seed demo challenges, so it is expected demo data, but anyone who can read the source (e.g. through a file-read bug) can solve every challenge.

**STRIDE reasoning**

- **Information Disclosure** – The secret is stored in source control, so anyone with repository or source access (including via a file-read bug) learns it.
- **Spoofing** – A known signing key / credential lets an attacker forge sessions or authenticate as someone else.

**Why this severity / confidence**

- _Severity:_ Base severity for Hard-coded secret or credential is high.
- _Severity:_ -1: literal is demo seed data rather than a production credential.
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ +0.05: several rules of the same scanner agree.
- _Confidence:_ Final score 0.60.

**Potential impact.** Anyone who can read the code can forge Flask session cookies or reuse the credential.

**Recommended remediation.** Load secrets from the environment or a secret store and fail closed when missing (`os.environ["SECRET_KEY"]`, no default). Rotate any value that was committed.

---

### SR-014 — Cross-site scripting / unescaped HTML

| Field | Value |
|---|---|
| Location | `app.py:24` |
| Verdict | **Needs review** |
| Severity | 🔵 **low** |
| Confidence | **low** |
| CWE | CWE-79 |
| STRIDE | Tampering, Spoofing |
| Reported by | semgrep:jinja-safe-filter |
| Human-review status | pending human review |

**Flagged code:** `{{ body|safe }}`

**Explanation.** Reported by semgrep (semgrep:jinja-safe-filter). Scanner reported it, but the code context does not settle whether it is exploitable; a human should decide.

**Evidence**

- `{{ ?|safe }}` disables auto-escaping for `?`.
- `?` is not tied to a request or database source in this file. In a base layout this usually passes through already-rendered HTML; whether it is safe depends on how callers build that HTML (see related XSS findings).

**STRIDE reasoning**

- **Tampering** – Injected markup changes the page other users see and run, altering application behaviour in their browser.
- **Spoofing** – Script running in a victim's session can act as that victim (steal the session, submit forms).

**Why this severity / confidence**

- _Severity:_ Base severity for Cross-site scripting / unescaped HTML is medium.
- _Severity:_ -1: no attacker-controlled source was demonstrated.
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ -0.20: no attacker-controlled source demonstrated.
- _Confidence:_ Final score 0.35.

**Potential impact.** Script execution in other users' browsers: session abuse, defacement, actions performed as the victim.

**Recommended remediation.** Escape output (Jinja `{{ value }}` auto-escapes; use `markupsafe.escape()` when concatenating). Avoid `|safe` and string-built HTML; render real templates with variables.

---

### SR-015 — Cross-site scripting / unescaped HTML in `dashboard()`

| Field | Value |
|---|---|
| Location | `app.py:167` |
| Verdict | **Needs review** |
| Severity | 🔵 **low** |
| Confidence | **low** |
| CWE | CWE-79 |
| STRIDE | Tampering, Spoofing |
| Reported by | semgrep:stored-data-in-html |
| Human-review status | pending human review |

**Flagged code:** `return page(body)`

**Explanation.** Reported by semgrep (semgrep:stored-data-in-html). Scanner reported it, but the code context does not settle whether it is exploitable; a human should decide.

**Evidence**

- Reachable by: any logged-in user (route `/dashboard`)
- Database-sourced values are concatenated into HTML without escaping -> line 162: database read: comps=db().execute("SELECT * FROM competitions ORDER BY id DESC").fetc; line 163: database read: anns=db().execute("SELECT announcements.*,users.username author FROM a
- Exploitable only if a user can store markup in those fields (check who can write them).

**STRIDE reasoning**

- **Tampering** – Injected markup changes the page other users see and run, altering application behaviour in their browser.
- **Spoofing** – Script running in a victim's session can act as that victim (steal the session, submit forms).

**Why this severity / confidence**

- _Severity:_ Base severity for Cross-site scripting / unescaped HTML is medium.
- _Severity:_ -1: dangerous value comes from stored data, which an attacker must first plant.
- _Confidence:_ Highest scanner confidence is low (0.35).
- _Confidence:_ No change: only stored data reaches the sink.
- _Confidence:_ Final score 0.35.

**Potential impact.** Script execution in other users' browsers: session abuse, defacement, actions performed as the victim.

**Recommended remediation.** Escape output (Jinja `{{ value }}` auto-escapes; use `markupsafe.escape()` when concatenating). Avoid `|safe` and string-built HTML; render real templates with variables.

---

### SR-016 — Cross-site scripting / unescaped HTML in `competition()`

| Field | Value |
|---|---|
| Location | `app.py:178` |
| Verdict | **Needs review** |
| Severity | 🔵 **low** |
| Confidence | **low** |
| CWE | CWE-79 |
| STRIDE | Tampering, Spoofing |
| Reported by | semgrep:stored-data-in-html |
| Human-review status | pending human review |

**Flagged code:** `return page(body)`

**Explanation.** Reported by semgrep (semgrep:stored-data-in-html). Scanner reported it, but the code context does not settle whether it is exploitable; a human should decide.

**Evidence**

- Reachable by: any logged-in user (route `/competition/<int:cid>`)
- Database-sourced values are concatenated into HTML without escaping -> line 172: database read: comp=db().execute("SELECT * FROM competitions WHERE id=?",(cid,)).fetc; line 174: database read: rows=db().execute("SELECT * FROM challenges WHERE competition_id=?",(c
- Exploitable only if a user can store markup in those fields (check who can write them).

**STRIDE reasoning**

- **Tampering** – Injected markup changes the page other users see and run, altering application behaviour in their browser.
- **Spoofing** – Script running in a victim's session can act as that victim (steal the session, submit forms).

**Why this severity / confidence**

- _Severity:_ Base severity for Cross-site scripting / unescaped HTML is medium.
- _Severity:_ -1: dangerous value comes from stored data, which an attacker must first plant.
- _Confidence:_ Highest scanner confidence is low (0.35).
- _Confidence:_ No change: only stored data reaches the sink.
- _Confidence:_ Final score 0.35.

**Potential impact.** Script execution in other users' browsers: session abuse, defacement, actions performed as the victim.

**Recommended remediation.** Escape output (Jinja `{{ value }}` auto-escapes; use `markupsafe.escape()` when concatenating). Avoid `|safe` and string-built HTML; render real templates with variables.

---

### SR-017 — Cross-site scripting / unescaped HTML in `challenge()`

| Field | Value |
|---|---|
| Location | `app.py:186` |
| Verdict | **Needs review** |
| Severity | 🔵 **low** |
| Confidence | **low** |
| CWE | CWE-79 |
| STRIDE | Tampering, Spoofing |
| Reported by | semgrep:jinja-safe-filter |
| Human-review status | pending human review |

**Flagged code:** `<div class=card>{{c.description|safe}}</div>`

**Explanation.** Reported by semgrep (semgrep:jinja-safe-filter). Scanner reported it, but the code context does not settle whether it is exploitable; a human should decide.

**Evidence**

- `{{ ?|safe }}` disables auto-escaping for `?`.
- Reachable by: any logged-in user (route `/challenge/<int:challenge_id>`)
- `?` is not tied to a request or database source in this file. In a base layout this usually passes through already-rendered HTML; whether it is safe depends on how callers build that HTML (see related XSS findings).

**STRIDE reasoning**

- **Tampering** – Injected markup changes the page other users see and run, altering application behaviour in their browser.
- **Spoofing** – Script running in a victim's session can act as that victim (steal the session, submit forms).

**Why this severity / confidence**

- _Severity:_ Base severity for Cross-site scripting / unescaped HTML is medium.
- _Severity:_ -1: no attacker-controlled source was demonstrated.
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ -0.20: no attacker-controlled source demonstrated.
- _Confidence:_ Final score 0.35.

**Potential impact.** Script execution in other users' browsers: session abuse, defacement, actions performed as the victim.

**Recommended remediation.** Escape output (Jinja `{{ value }}` auto-escapes; use `markupsafe.escape()` when concatenating). Avoid `|safe` and string-built HTML; render real templates with variables.

---

### SR-018 — Cross-site scripting / unescaped HTML in `team_detail()`

| Field | Value |
|---|---|
| Location | `app.py:224` |
| Verdict | **Needs review** |
| Severity | 🔵 **low** |
| Confidence | **low** |
| CWE | CWE-79 |
| STRIDE | Tampering, Spoofing |
| Reported by | semgrep:stored-data-in-html |
| Human-review status | pending human review |

**Flagged code:** `return page("<h1>Team: "+t["name"]+"</h1><ul>"+"".join(f"<li>{m['username']} — {m['member_role']}</li>" for m in members)+"</ul><a href=/api/team/"+str(team_id)+"/activity>Activity API</a>")`

**Explanation.** Reported by semgrep (semgrep:stored-data-in-html). Scanner reported it, but the code context does not settle whether it is exploitable; a human should decide.

**Evidence**

- Reachable by: any logged-in user (route `/team/<int:team_id>`)
- Database-sourced values are concatenated into HTML without escaping -> line 221: database read: t=db().execute("SELECT * FROM teams WHERE id=?",(team_id,)).fetchone(); line 223: database read: members=db().execute("SELECT users.username,members.member_role FROM m
- Exploitable only if a user can store markup in those fields (check who can write them).

**STRIDE reasoning**

- **Tampering** – Injected markup changes the page other users see and run, altering application behaviour in their browser.
- **Spoofing** – Script running in a victim's session can act as that victim (steal the session, submit forms).

**Why this severity / confidence**

- _Severity:_ Base severity for Cross-site scripting / unescaped HTML is medium.
- _Severity:_ -1: dangerous value comes from stored data, which an attacker must first plant.
- _Confidence:_ Highest scanner confidence is low (0.35).
- _Confidence:_ No change: only stored data reaches the sink.
- _Confidence:_ Final score 0.35.

**Potential impact.** Script execution in other users' browsers: session abuse, defacement, actions performed as the victim.

**Recommended remediation.** Escape output (Jinja `{{ value }}` auto-escapes; use `markupsafe.escape()` when concatenating). Avoid `|safe` and string-built HTML; render real templates with variables.

---

### SR-019 — Hard-coded secret or credential in `test_login_page_loads()`

| Field | Value |
|---|---|
| Location | `tests/test_smoke.py:5` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-259, CWE-321, CWE-798 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | bandit:B106, semgrep:flask-secret-key-literal |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `app.config.update(TESTING=True, SECRET_KEY='test-only-secret')`

**Explanation.** Reported by bandit, semgrep (bandit:B106, semgrep:flask-secret-key-literal). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`tests/test_smoke.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

**STRIDE reasoning**

- **Information Disclosure** – (If confirmed real) The secret is stored in source control, so anyone with repository or source access (including via a file-read bug) learns it.
- **Spoofing** – (If confirmed real) A known signing key / credential lets an attacker forge sessions or authenticate as someone else.

**Why this severity / confidence**

- _Severity:_ Base severity for Hard-coded secret or credential is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.10: 2 independent scanners agree (bandit, semgrep).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Anyone who can read the code can forge Flask session cookies or reuse the credential.

**Recommended remediation.** Load secrets from the environment or a secret store and fail closed when missing (`os.environ["SECRET_KEY"]`, no default). Rotate any value that was committed.

---

### SR-020 — Other security finding in `test_login_page_loads()`

| Field | Value |
|---|---|
| Location | `tests/test_smoke.py:8` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-703 |
| STRIDE | Unclassified |
| Reported by | bandit:B101 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `assert response.status_code == 200`

**Explanation.** Reported by bandit (bandit:B101). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Finding is in test code (`tests/test_smoke.py`); rule(s) B101 are expected noise there (e.g. `assert` is the pytest idiom).

**STRIDE reasoning**

- **Unclassified** – No STRIDE mapping is defined for this rule; reviewer must classify it.

**Why this severity / confidence**

- _Severity:_ Base severity for Other security finding is low.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Depends on the rule that fired; see the scanner message.

**Recommended remediation.** Review the scanner message and follow its guidance.

---

## False-positive store

Source: working tree file `false_positives.json` · 0 usable of 0 entries.


## Reviewer attention (hints, not scanner findings)

Scanners match code patterns; they cannot see missing authorisation checks. These changed routes deserve a manual look:

| Route | Location | Auth | Hints |
|---|---|---|---|
| `GET /` | `app.py:114` | anonymous | no authentication decorator - confirm this endpoint is meant to be public |
| `GET, POST /register` | `app.py:117` | anonymous | no authentication decorator - confirm this endpoint is meant to be public; state-changing method - check CSRF protection and role checks |
| `GET, POST /login` | `app.py:137` | anonymous | no authentication decorator - confirm this endpoint is meant to be public; state-changing method - check CSRF protection and role checks |
| `GET /logout` | `app.py:155` | anonymous | no authentication decorator - confirm this endpoint is meant to be public |
| `GET /competition/<int:cid>` | `app.py:171` | authenticated | takes object id `cid` and only checks login - verify object-level authorisation (IDOR) |
| `GET /challenge/<int:challenge_id>` | `app.py:182` | authenticated | takes object id `challenge_id` and only checks login - verify object-level authorisation (IDOR) |
| `POST /submit/<int:challenge_id>` | `app.py:193` | authenticated | state-changing method - check CSRF protection and role checks |
| `GET /leaderboard/<int:cid>` | `app.py:212` | authenticated | takes object id `cid` and only checks login - verify object-level authorisation (IDOR) |
| `GET /team/<int:team_id>` | `app.py:220` | authenticated | takes object id `team_id` and only checks login - verify object-level authorisation (IDOR) |
| `POST /team/join` | `app.py:228` | authenticated | state-changing method - check CSRF protection and role checks |
| `GET, POST /profile` | `app.py:237` | authenticated | state-changing method - check CSRF protection and role checks |
| `GET /challenge-file/<path:filename>` | `app.py:249` | authenticated | takes object id `filename` and only checks login - verify object-level authorisation (IDOR) |
| `GET, POST /manage/new` | `app.py:272` | role:admin/author | state-changing method - check CSRF protection and role checks |
| `POST /manage/announcement` | `app.py:292` | role:admin/author | state-changing method - check CSRF protection and role checks |
| `GET /api/challenge/<int:cid>` | `app.py:305` | authenticated | takes object id `cid` and only checks login - verify object-level authorisation (IDOR) |
| `GET /api/team/<int:tid>/activity` | `app.py:312` | authenticated | takes object id `tid` and only checks login - verify object-level authorisation (IDOR) |

## How to review this report

1. Start with **Actionable** findings, highest severity first; read the evidence and confirm in the code.
2. For **Needs review**, decide using the evidence; fix, or document why it is acceptable.
3. For a **likely false positive** you agree with, record it so it is recognised next time:

   ```bash
   python -m security_agent fp add --report security_reports/security_report.json \
       --finding <ID> --reason "<why this is safe>" --approved-by "<your name>" [--scope exact] [--expires YYYY-MM-DD]
   ```
   Commit the change to `security_agent/false_positives.json` through a normal reviewed PR; only entries on the base branch are honoured.
4. The agent leaves the code untouched. Fixes are made by people, on a branch, with a regression test.

## Limitations

- Only lines changed in the PR are reported; vulnerabilities that depend on unchanged code are not.
- Pattern scanners and a small taint tracker cannot find missing authorisation (IDOR), business-logic or race-condition flaws, nor test running behaviour.
- Taint tracking is per-file and per-function (plus direct helper call sites); cross-file flows are not followed.
- Dependency findings reflect advisory databases, not whether the vulnerable code path is reachable.
- Severity and confidence are heuristics with the rationale printed for each finding; they are inputs to a human decision.

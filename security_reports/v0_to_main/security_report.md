# Security Review Report

> **AI-assisted triage, not a verdict.** This agent never modifies, commits or merges code. Every finding below is `pending` until a human reviewer decides.

- **Mode:** pull-request · **Base:** `v0-vulnerable` → **Head:** `main`
- **Generated:** 2026-12-13 18:46 UTC · agent v1.0.0
- **Scope:** 88 changed file(s), 17741 changed line(s); 74 raw scanner result(s) → 34 finding(s) after correlation

## Summary

| Critical | High | Medium | Low | Info |
|---|---|---|---|---|
| 0 | 0 | 0 | 0 | 0 |

**0** actionable · **0** need review · **27** likely false positive · **7** suppressed by approved false-positive entries.

_29 scanner result(s) on lines this PR did not change were ignored (app.py: 16, requirements.txt: 13)._

## Scanner status and coverage

| Scanner | Status | Version | Raw results | Detail |
|---|---|---|---|---|
| bandit | ✅ ok | 1.9.4 | 28 | - |
| semgrep | ✅ ok | 1.181.0 | 22 | - |
| pip-audit | ✅ ok | pip-audit 2.10.1 | 13 | - |
| builtin-ast | ✅ ok | agent 1.0.0 | 11 | - |

**Changed files no scanner covered** (review manually):

- `.github/CODEOWNERS` – no scanner supports this file type or the applicable scanners failed
- `.github/workflows/security-review.yml` – no scanner supports this file type or the applicable scanners failed
- `.github/workflows/tests.yml` – no scanner supports this file type or the applicable scanners failed
- `.gitignore` – no scanner supports this file type or the applicable scanners failed
- `docs/threat-model/CyberRange_ThreatModel.tm7` – no scanner supports this file type or the applicable scanners failed
- `docs/threat-model/CyberRange_ThreatModel_Report.htm` – no scanner supports this file type or the applicable scanners failed
- `pytest.ini` – no scanner supports this file type or the applicable scanners failed
- `security_agent/false_positives.json` – no scanner supports this file type or the applicable scanners failed
- `security_agent/rules/cyberrange.yml` – no scanner supports this file type or the applicable scanners failed
- `security_reports/baseline_full_scan/security_report.json` – no scanner supports this file type or the applicable scanners failed
- `security_reports/offline_builtin_full_scan/security_report.json` – no scanner supports this file type or the applicable scanners failed
- `security_reports/sample_pr_review/security_report.json` – no scanner supports this file type or the applicable scanners failed
- `security_reports/v0_to_main/security_report.json` – no scanner supports this file type or the applicable scanners failed

## Findings overview

| ID | Verdict | Severity | Confidence | Location | Title | STRIDE |
|---|---|---|---|---|---|---|
| SR-001 | Likely false positive | ⚪ info | low | `app.py:319` | Path traversal in `challenge_file()` | Information Disclosure |
| SR-002 | Likely false positive | ⚪ info | low | `app.py:369` | Unsafe file upload / arbitrary file write in `new_challenge()` | Tampering, Elevation of Privilege |
| SR-003 | Likely false positive | ⚪ info | low | `docs/threat-model/model_build_scripts/build_tm7.py:15-16` | Other security finding | Unclassified |
| SR-004 | Likely false positive | ⚪ info | low | `docs/threat-model/model_build_scripts/triage.py:7` | Other security finding | Unclassified |
| SR-005 | Likely false positive | ⚪ info | low | `evidence/AUTH-03/test_sqli.py:8-12` | Other security finding | Unclassified |
| SR-006 | Likely false positive | ⚪ info | low | `evidence/AUTH-03/test_sqli.py:10` | Hard-coded secret or credential | Information Disclosure, Spoofing |
| SR-007 | Likely false positive | ⚪ info | low | `evidence/AUTH-04/test_rate_limit.py:13` | Other security finding | Unclassified |
| SR-008 | Likely false positive | ⚪ info | low | `security_agent/diffparse.py:5` | Other security finding | Unclassified |
| SR-009 | Likely false positive | ⚪ info | low | `security_agent/diffparse.py:53` | OS command injection in `git()` | Elevation of Privilege, Tampering |
| SR-010 | Likely false positive | ⚪ info | low | `security_agent/scanners.py:13` | Other security finding | Unclassified |
| SR-011 | Likely false positive | ⚪ info | low | `security_agent/scanners.py:26` | OS command injection in `_run()` | Elevation of Privilege, Tampering |
| SR-012 | Likely false positive | ⚪ info | low | `test_auth_04_behavior.py:22-26` | Hard-coded secret or credential in `_prepare()` | Information Disclosure, Spoofing |
| SR-013 | Likely false positive | ⚪ info | low | `test_smoke.py:5` | Hard-coded secret or credential in `test_login_page_loads()` | Information Disclosure, Spoofing |
| SR-014 | Likely false positive | ⚪ info | low | `tests/test_admin_08_arbitrary_file_write.py:26` | Hard-coded secret or credential in `_upload()` | Information Disclosure, Spoofing |
| SR-015 | Likely false positive | ⚪ info | low | `tests/test_auth_03_behavior.py:19-23` | Hard-coded secret or credential in `_prepare()` | Information Disclosure, Spoofing |
| SR-016 | Likely false positive | ⚪ info | low | `tests/test_auth_03_behavior.py:32` | Hard-coded secret or credential in `test_sqli_payload_does_not_log_in()` | Information Disclosure, Spoofing |
| SR-017 | Likely false positive | ⚪ info | low | `tests/test_auth_03_behavior.py:45` | Hard-coded secret or credential in `test_normal_login_still_works()` | Information Disclosure, Spoofing |
| SR-018 | Likely false positive | ⚪ info | low | `tests/test_auth_04_behavior.py:22-26` | Hard-coded secret or credential in `_prepare()` | Information Disclosure, Spoofing |
| SR-019 | Likely false positive | ⚪ info | low | `tests/test_config_01_behavior.py:9` | Other security finding | Unclassified |
| SR-020 | Likely false positive | ⚪ info | low | `tests/test_config_01_behavior.py:18-27` | OS command injection in `_run_import_with_env()` | Elevation of Privilege, Tampering |
| SR-021 | Likely false positive | ⚪ info | low | `tests/test_config_01_behavior.py:48` | Hard-coded secret or credential in `test_app_starts_when_secret_key_is_set()` | Information Disclosure, Spoofing |
| SR-022 | Likely false positive | ⚪ info | low | `tests/test_leader_02_behavior.py:21` | Hard-coded secret or credential in `_register()` | Information Disclosure, Spoofing |
| SR-023 | Likely false positive | ⚪ info | low | `tests/test_leader_02_behavior.py:41` | Hard-coded secret or credential in `test_leader_02_challenge_description_is_escaped()` | Information Disclosure, Spoofing |
| SR-024 | Likely false positive | ⚪ info | low | `tests/test_score_05_behavior.py:9` | Hard-coded secret or credential | Information Disclosure, Spoofing |
| SR-025 | Likely false positive | ⚪ info | low | `tests/test_score_05_behavior.py:66` | Hard-coded secret or credential in `test_wrong_flag_awards_nothing()` | Information Disclosure, Spoofing |
| SR-026 | Likely false positive | ⚪ info | low | `tests/test_security_agent.py:195` | Cross-site scripting / unescaped HTML in `test_nested_dangerous_template_call_is_not_hidden_by_safe_outer_call()` | Tampering, Spoofing |
| SR-027 | Likely false positive | ⚪ info | low | `tests/test_security_agent.py:297` | Cross-site scripting / unescaped HTML in `test_template_and_test_code_noise_is_not_reported()` | Tampering, Spoofing |

## Finding details

### SR-001 — Path traversal in `challenge_file()`

| Field | Value |
|---|---|
| Location | `app.py:319` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-22 |
| STRIDE | Information Disclosure |
| Reported by | builtin-ast:send-file-dynamic, semgrep:send-file-dynamic |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `return send_file(requested_path,as_attachment=True)`

**Explanation.** Reported by builtin-ast, semgrep (semgrep:send-file-dynamic, builtin-ast:send-file-dynamic). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Reachable by: any logged-in user (route `/challenge-file/<path:filename>`)
- Containment control present in the function: commonpath, realpath.

**STRIDE reasoning**

- **Information Disclosure** – (If confirmed real) A user-controlled path segment can point outside the intended folder and download source code, the database or secrets.

**Why this severity / confidence**

- _Severity:_ Base severity for Path traversal is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ +0.05: several rules of the same scanner agree.
- _Confidence:_ -0.20: no attacker-controlled source demonstrated.
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Arbitrary file read from the server (source code, SQLite database, configuration).

**Recommended remediation.** Use `flask.send_from_directory(BASE, filename)` (it enforces containment) or resolve with `os.path.realpath` and verify it starts with the allowed base directory.

---

### SR-002 — Unsafe file upload / arbitrary file write in `new_challenge()`

| Field | Value |
|---|---|
| Location | `app.py:369` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-434 |
| STRIDE | Tampering, Elevation of Privilege |
| Reported by | builtin-ast:unsanitised-save |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `f.save(target)`

**Explanation.** Reported by builtin-ast (builtin-ast:unsanitised-save). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Reachable by: logged-in user with role admin/author (route `/manage/new`)
- `secure_filename()` is applied in this function.

**STRIDE reasoning**

- **Tampering** – (If confirmed real) A client-chosen filename decides where the server writes, so files can be created or overwritten outside the upload folder.
- **Elevation of Privilege** – (If confirmed real) Overwriting application files or planting code can turn a file-upload feature into code execution.

**Why this severity / confidence**

- _Severity:_ Base severity for Unsafe file upload / arbitrary file write is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is low (0.35).
- _Confidence:_ -0.20: no attacker-controlled source demonstrated.
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.15.

**Potential impact.** Write files at attacker-chosen paths; may overwrite code/config or plant payloads.

**Recommended remediation.** Pass the filename through `werkzeug.utils.secure_filename()`, reject empty results, restrict extensions and size, and store under a server-generated name.

---

### SR-003 — Other security finding

| Field | Value |
|---|---|
| Location | `docs/threat-model/model_build_scripts/build_tm7.py:15-16` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-20 |
| STRIDE | Unclassified |
| Reported by | bandit:B405, bandit:B406 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `import xml.etree.ElementTree as ET from xml.sax.saxutils import escape`

**Explanation.** Reported by bandit (bandit:B405, bandit:B406). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Import-only check: importing a risky module is not a vulnerability by itself. Any dangerous call is analysed by its own rule (e.g. shell=True, pickle.loads).

**STRIDE reasoning**

- **Unclassified** – No STRIDE mapping is defined for this rule; reviewer must classify it.

**Why this severity / confidence**

- _Severity:_ Base severity for Other security finding is low.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.05: several rules of the same scanner agree.
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Depends on the rule that fired; see the scanner message.

**Recommended remediation.** Review the scanner message and follow its guidance.

---

### SR-004 — Other security finding

| Field | Value |
|---|---|
| Location | `docs/threat-model/model_build_scripts/triage.py:7` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-20 |
| STRIDE | Unclassified |
| Reported by | bandit:B406 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `from xml.sax.saxutils import escape`

**Explanation.** Reported by bandit (bandit:B406). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Import-only check: importing a risky module is not a vulnerability by itself. Any dangerous call is analysed by its own rule (e.g. shell=True, pickle.loads).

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

### SR-005 — Other security finding

| Field | Value |
|---|---|
| Location | `evidence/AUTH-03/test_sqli.py:8-12` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-400 |
| STRIDE | Unclassified |
| Reported by | bandit:B113 |
| Related findings | SR-006 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `r = requests.post( URL, data={"identity": PAYLOAD, "password": "Member3Pwn2026!"}, allow_redirects=True, )`

**Explanation.** Reported by bandit (bandit:B113). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Finding is in test code (`evidence/AUTH-03/test_sqli.py`); rule(s) B113 are expected noise there (e.g. `assert` is the pytest idiom).

**STRIDE reasoning**

- **Unclassified** – No STRIDE mapping is defined for this rule; reviewer must classify it.

**Why this severity / confidence**

- _Severity:_ Base severity for Other security finding is medium.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is low (0.35).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Depends on the rule that fired; see the scanner message.

**Recommended remediation.** Review the scanner message and follow its guidance.

---

### SR-006 — Hard-coded secret or credential

| Field | Value |
|---|---|
| Location | `evidence/AUTH-03/test_sqli.py:10` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-259 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | bandit:B105 |
| Related findings | SR-005 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `data={"identity": PAYLOAD, "password": "Member3Pwn2026!"},`

**Explanation.** Reported by bandit (bandit:B105). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`evidence/AUTH-03/test_sqli.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

**STRIDE reasoning**

- **Information Disclosure** – (If confirmed real) The secret is stored in source control, so anyone with repository or source access (including via a file-read bug) learns it.
- **Spoofing** – (If confirmed real) A known signing key / credential lets an attacker forge sessions or authenticate as someone else.

**Why this severity / confidence**

- _Severity:_ Base severity for Hard-coded secret or credential is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Anyone who can read the code can forge Flask session cookies or reuse the credential.

**Recommended remediation.** Load secrets from the environment or a secret store and fail closed when missing (`os.environ["SECRET_KEY"]`, no default). Rotate any value that was committed.

---

### SR-007 — Other security finding

| Field | Value |
|---|---|
| Location | `evidence/AUTH-04/test_rate_limit.py:13` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-400 |
| STRIDE | Unclassified |
| Reported by | bandit:B113 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `r = requests.post(URL, data={"identity": IDENTITY, "password": f"wrong-guess-{i}"})`

**Explanation.** Reported by bandit (bandit:B113). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Finding is in test code (`evidence/AUTH-04/test_rate_limit.py`); rule(s) B113 are expected noise there (e.g. `assert` is the pytest idiom).

**STRIDE reasoning**

- **Unclassified** – No STRIDE mapping is defined for this rule; reviewer must classify it.

**Why this severity / confidence**

- _Severity:_ Base severity for Other security finding is medium.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is low (0.35).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Depends on the rule that fired; see the scanner message.

**Recommended remediation.** Review the scanner message and follow its guidance.

---

### SR-008 — Other security finding

| Field | Value |
|---|---|
| Location | `security_agent/diffparse.py:5` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-78 |
| STRIDE | Unclassified |
| Reported by | bandit:B404 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `import subprocess`

**Explanation.** Reported by bandit (bandit:B404). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Import-only check: importing a risky module is not a vulnerability by itself. Any dangerous call is analysed by its own rule (e.g. shell=True, pickle.loads).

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

### SR-009 — OS command injection in `git()`

| Field | Value |
|---|---|
| Location | `security_agent/diffparse.py:53` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-78 |
| STRIDE | Elevation of Privilege, Tampering |
| Reported by | bandit:B603, bandit:B607 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `out = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)`

**Explanation.** Reported by bandit (bandit:B607, bandit:B603). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Process is started with an argument list and without a shell, so input cannot add extra commands (argument injection is still possible if a value is attacker-controlled). No attacker-controlled source traced.

**STRIDE reasoning**

- **Elevation of Privilege** – (If confirmed real) Shell metacharacters in attacker-influenced input run extra commands as the server user.
- **Tampering** – (If confirmed real) Commands can modify files and system state.

**Why this severity / confidence**

- _Severity:_ Base severity for OS command injection is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ +0.05: several rules of the same scanner agree.
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Remote command execution on the host.

**Recommended remediation.** Call subprocess with a list of arguments and shell=False; validate inputs against an allow-list.

---

### SR-010 — Other security finding

| Field | Value |
|---|---|
| Location | `security_agent/scanners.py:13` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-78 |
| STRIDE | Unclassified |
| Reported by | bandit:B404 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `import subprocess`

**Explanation.** Reported by bandit (bandit:B404). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Import-only check: importing a risky module is not a vulnerability by itself. Any dangerous call is analysed by its own rule (e.g. shell=True, pickle.loads).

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

### SR-011 — OS command injection in `_run()`

| Field | Value |
|---|---|
| Location | `security_agent/scanners.py:26` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-78 |
| STRIDE | Elevation of Privilege, Tampering |
| Reported by | bandit:B603 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)`

**Explanation.** Reported by bandit (bandit:B603). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Process is started with an argument list and without a shell, so input cannot add extra commands (argument injection is still possible if a value is attacker-controlled). No attacker-controlled source traced.

**STRIDE reasoning**

- **Elevation of Privilege** – (If confirmed real) Shell metacharacters in attacker-influenced input run extra commands as the server user.
- **Tampering** – (If confirmed real) Commands can modify files and system state.

**Why this severity / confidence**

- _Severity:_ Base severity for OS command injection is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Remote command execution on the host.

**Recommended remediation.** Call subprocess with a list of arguments and shell=False; validate inputs against an allow-list.

---

### SR-012 — Hard-coded secret or credential in `_prepare()`

| Field | Value |
|---|---|
| Location | `test_auth_04_behavior.py:22-26` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-259, CWE-321, CWE-798 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | bandit:B106, semgrep:flask-secret-key-literal |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `app_module.app.config.update( TESTING=True, SECRET_KEY="test-only-secret", DATABASE=str(tmp_path / "test_auth_04.sqlite"), )`

**Explanation.** Reported by bandit, semgrep (bandit:B106, semgrep:flask-secret-key-literal). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`test_auth_04_behavior.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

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

### SR-013 — Hard-coded secret or credential in `test_login_page_loads()`

| Field | Value |
|---|---|
| Location | `test_smoke.py:5` |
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

- Located in test code (`test_smoke.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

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

### SR-014 — Hard-coded secret or credential in `_upload()`

| Field | Value |
|---|---|
| Location | `tests/test_admin_08_arbitrary_file_write.py:26` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-798 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | semgrep:ctf-flag-literal |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `"flag": "flag{test}",`

**Explanation.** Reported by semgrep (semgrep:ctf-flag-literal). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`tests/test_admin_08_arbitrary_file_write.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

**STRIDE reasoning**

- **Information Disclosure** – (If confirmed real) The secret is stored in source control, so anyone with repository or source access (including via a file-read bug) learns it.
- **Spoofing** – (If confirmed real) A known signing key / credential lets an attacker forge sessions or authenticate as someone else.

**Why this severity / confidence**

- _Severity:_ Base severity for Hard-coded secret or credential is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Anyone who can read the code can forge Flask session cookies or reuse the credential.

**Recommended remediation.** Load secrets from the environment or a secret store and fail closed when missing (`os.environ["SECRET_KEY"]`, no default). Rotate any value that was committed.

---

### SR-015 — Hard-coded secret or credential in `_prepare()`

| Field | Value |
|---|---|
| Location | `tests/test_auth_03_behavior.py:19-23` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-259, CWE-321, CWE-798 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | bandit:B106, semgrep:flask-secret-key-literal |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `app_module.app.config.update( TESTING=True, SECRET_KEY="test-only-secret", DATABASE=str(tmp_path / "test_auth_03.sqlite"), )`

**Explanation.** Reported by bandit, semgrep (bandit:B106, semgrep:flask-secret-key-literal). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`tests/test_auth_03_behavior.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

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

### SR-016 — Hard-coded secret or credential in `test_sqli_payload_does_not_log_in()`

| Field | Value |
|---|---|
| Location | `tests/test_auth_03_behavior.py:32` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-259 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | bandit:B105 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `data={"identity": SQLI_PAYLOAD, "password": "Member3Pwn2026!"},`

**Explanation.** Reported by bandit (bandit:B105). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`tests/test_auth_03_behavior.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

**STRIDE reasoning**

- **Information Disclosure** – (If confirmed real) The secret is stored in source control, so anyone with repository or source access (including via a file-read bug) learns it.
- **Spoofing** – (If confirmed real) A known signing key / credential lets an attacker forge sessions or authenticate as someone else.

**Why this severity / confidence**

- _Severity:_ Base severity for Hard-coded secret or credential is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Anyone who can read the code can forge Flask session cookies or reuse the credential.

**Recommended remediation.** Load secrets from the environment or a secret store and fail closed when missing (`os.environ["SECRET_KEY"]`, no default). Rotate any value that was committed.

---

### SR-017 — Hard-coded secret or credential in `test_normal_login_still_works()`

| Field | Value |
|---|---|
| Location | `tests/test_auth_03_behavior.py:45` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-259 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | bandit:B105 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `data={"identity": "admin", "password": "AdminPass!2026"},`

**Explanation.** Reported by bandit (bandit:B105). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`tests/test_auth_03_behavior.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

**STRIDE reasoning**

- **Information Disclosure** – (If confirmed real) The secret is stored in source control, so anyone with repository or source access (including via a file-read bug) learns it.
- **Spoofing** – (If confirmed real) A known signing key / credential lets an attacker forge sessions or authenticate as someone else.

**Why this severity / confidence**

- _Severity:_ Base severity for Hard-coded secret or credential is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Anyone who can read the code can forge Flask session cookies or reuse the credential.

**Recommended remediation.** Load secrets from the environment or a secret store and fail closed when missing (`os.environ["SECRET_KEY"]`, no default). Rotate any value that was committed.

---

### SR-018 — Hard-coded secret or credential in `_prepare()`

| Field | Value |
|---|---|
| Location | `tests/test_auth_04_behavior.py:22-26` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-259, CWE-321, CWE-798 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | bandit:B106, semgrep:flask-secret-key-literal |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `app_module.app.config.update( TESTING=True, SECRET_KEY="test-only-secret", DATABASE=str(tmp_path / "test_auth_04.sqlite"), )`

**Explanation.** Reported by bandit, semgrep (bandit:B106, semgrep:flask-secret-key-literal). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`tests/test_auth_04_behavior.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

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

### SR-019 — Other security finding

| Field | Value |
|---|---|
| Location | `tests/test_config_01_behavior.py:9` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-78 |
| STRIDE | Unclassified |
| Reported by | bandit:B404 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `import subprocess`

**Explanation.** Reported by bandit (bandit:B404). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Import-only check: importing a risky module is not a vulnerability by itself. Any dangerous call is analysed by its own rule (e.g. shell=True, pickle.loads).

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

### SR-020 — OS command injection in `_run_import_with_env()`

| Field | Value |
|---|---|
| Location | `tests/test_config_01_behavior.py:18-27` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-78 |
| STRIDE | Elevation of Privilege, Tampering |
| Reported by | bandit:B603 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `result = subprocess.run( [sys.executable, "-c", "import app"], cwd=REPO_ROOT, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15, )`

**Explanation.** Reported by bandit (bandit:B603). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Finding is in test code (`tests/test_config_01_behavior.py`); rule(s) B603 are expected noise there (e.g. `assert` is the pytest idiom).

**STRIDE reasoning**

- **Elevation of Privilege** – (If confirmed real) Shell metacharacters in attacker-influenced input run extra commands as the server user.
- **Tampering** – (If confirmed real) Commands can modify files and system state.

**Why this severity / confidence**

- _Severity:_ Base severity for OS command injection is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is high (0.75).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Remote command execution on the host.

**Recommended remediation.** Call subprocess with a list of arguments and shell=False; validate inputs against an allow-list.

---

### SR-021 — Hard-coded secret or credential in `test_app_starts_when_secret_key_is_set()`

| Field | Value |
|---|---|
| Location | `tests/test_config_01_behavior.py:48` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-259, CWE-798 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | bandit:B105, builtin-ast:flask-secret-key-literal |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `env["SECRET_KEY"] = "a-real-secret-for-this-test"`

**Explanation.** Reported by bandit, builtin-ast (bandit:B105, builtin-ast:flask-secret-key-literal). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`tests/test_config_01_behavior.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

**STRIDE reasoning**

- **Information Disclosure** – (If confirmed real) The secret is stored in source control, so anyone with repository or source access (including via a file-read bug) learns it.
- **Spoofing** – (If confirmed real) A known signing key / credential lets an attacker forge sessions or authenticate as someone else.

**Why this severity / confidence**

- _Severity:_ Base severity for Hard-coded secret or credential is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ +0.05: several rules of the same scanner agree.
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Anyone who can read the code can forge Flask session cookies or reuse the credential.

**Recommended remediation.** Load secrets from the environment or a secret store and fail closed when missing (`os.environ["SECRET_KEY"]`, no default). Rotate any value that was committed.

---

### SR-022 — Hard-coded secret or credential in `_register()`

| Field | Value |
|---|---|
| Location | `tests/test_leader_02_behavior.py:21` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-259 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | bandit:B105 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `client.post("/register", data={"username": username, "email": email, "password": "Password!2026"})`

**Explanation.** Reported by bandit (bandit:B105). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`tests/test_leader_02_behavior.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

**STRIDE reasoning**

- **Information Disclosure** – (If confirmed real) The secret is stored in source control, so anyone with repository or source access (including via a file-read bug) learns it.
- **Spoofing** – (If confirmed real) A known signing key / credential lets an attacker forge sessions or authenticate as someone else.

**Why this severity / confidence**

- _Severity:_ Base severity for Hard-coded secret or credential is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Anyone who can read the code can forge Flask session cookies or reuse the credential.

**Recommended remediation.** Load secrets from the environment or a secret store and fail closed when missing (`os.environ["SECRET_KEY"]`, no default). Rotate any value that was committed.

---

### SR-023 — Hard-coded secret or credential in `test_leader_02_challenge_description_is_escaped()`

| Field | Value |
|---|---|
| Location | `tests/test_leader_02_behavior.py:41` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-259 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | bandit:B105 |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `client.post("/login", data={"identity": "sara", "password": "SaraPass!2026"})`

**Explanation.** Reported by bandit (bandit:B105). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`tests/test_leader_02_behavior.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

**STRIDE reasoning**

- **Information Disclosure** – (If confirmed real) The secret is stored in source control, so anyone with repository or source access (including via a file-read bug) learns it.
- **Spoofing** – (If confirmed real) A known signing key / credential lets an attacker forge sessions or authenticate as someone else.

**Why this severity / confidence**

- _Severity:_ Base severity for Hard-coded secret or credential is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Anyone who can read the code can forge Flask session cookies or reuse the credential.

**Recommended remediation.** Load secrets from the environment or a secret store and fail closed when missing (`os.environ["SECRET_KEY"]`, no default). Rotate any value that was committed.

---

### SR-024 — Hard-coded secret or credential

| Field | Value |
|---|---|
| Location | `tests/test_score_05_behavior.py:9` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-798 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | semgrep:ctf-flag-literal |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `FLAG = "flag{one_solve_one_score}"`

**Explanation.** Reported by semgrep (semgrep:ctf-flag-literal). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`tests/test_score_05_behavior.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

**STRIDE reasoning**

- **Information Disclosure** – (If confirmed real) The secret is stored in source control, so anyone with repository or source access (including via a file-read bug) learns it.
- **Spoofing** – (If confirmed real) A known signing key / credential lets an attacker forge sessions or authenticate as someone else.

**Why this severity / confidence**

- _Severity:_ Base severity for Hard-coded secret or credential is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Anyone who can read the code can forge Flask session cookies or reuse the credential.

**Recommended remediation.** Load secrets from the environment or a secret store and fail closed when missing (`os.environ["SECRET_KEY"]`, no default). Rotate any value that was committed.

---

### SR-025 — Hard-coded secret or credential in `test_wrong_flag_awards_nothing()`

| Field | Value |
|---|---|
| Location | `tests/test_score_05_behavior.py:66` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-798 |
| STRIDE | Information Disclosure, Spoofing |
| Reported by | semgrep:ctf-flag-literal |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `player_client.post(f"/submit/{CHALLENGE_ID}", data={"flag": "flag{wrong}"})`

**Explanation.** Reported by semgrep (semgrep:ctf-flag-literal). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`tests/test_score_05_behavior.py`): the literal is a throw-away value used only by the test client, not by the deployed app.

**STRIDE reasoning**

- **Information Disclosure** – (If confirmed real) The secret is stored in source control, so anyone with repository or source access (including via a file-read bug) learns it.
- **Spoofing** – (If confirmed real) A known signing key / credential lets an attacker forge sessions or authenticate as someone else.

**Why this severity / confidence**

- _Severity:_ Base severity for Hard-coded secret or credential is high.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Anyone who can read the code can forge Flask session cookies or reuse the credential.

**Recommended remediation.** Load secrets from the environment or a secret store and fail closed when missing (`os.environ["SECRET_KEY"]`, no default). Rotate any value that was committed.

---

### SR-026 — Cross-site scripting / unescaped HTML in `test_nested_dangerous_template_call_is_not_hidden_by_safe_outer_call()`

| Field | Value |
|---|---|
| Location | `tests/test_security_agent.py:195` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-79 |
| STRIDE | Tampering, Spoofing |
| Reported by | builtin-ast:jinja-safe-filter, semgrep:jinja-safe-filter |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `LAYOUT = "<html>{{ body|safe }}</html>"`

**Explanation.** Reported by builtin-ast, semgrep (semgrep:jinja-safe-filter, builtin-ast:jinja-safe-filter). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`tests/test_security_agent.py`): template text there is test data, not served to users.

**STRIDE reasoning**

- **Tampering** – (If confirmed real) Injected markup changes the page other users see and run, altering application behaviour in their browser.
- **Spoofing** – (If confirmed real) Script running in a victim's session can act as that victim (steal the session, submit forms).

**Why this severity / confidence**

- _Severity:_ Base severity for Cross-site scripting / unescaped HTML is medium.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ +0.05: several rules of the same scanner agree.
- _Confidence:_ -0.20: no attacker-controlled source demonstrated.
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Script execution in other users' browsers: session abuse, defacement, actions performed as the victim.

**Recommended remediation.** Escape output (Jinja `{{ value }}` auto-escapes; use `markupsafe.escape()` when concatenating). Avoid `|safe` and string-built HTML; render real templates with variables.

---

### SR-027 — Cross-site scripting / unescaped HTML in `test_template_and_test_code_noise_is_not_reported()`

| Field | Value |
|---|---|
| Location | `tests/test_security_agent.py:297` |
| Verdict | **Likely false positive** |
| Severity | ⚪ **info** |
| Confidence | **low** |
| CWE | CWE-79 |
| STRIDE | Tampering, Spoofing |
| Reported by | builtin-ast:jinja-safe-filter, semgrep:jinja-safe-filter |
| Human-review status | pending - agent suggests false positive; a human must confirm before it is remembered |

**Flagged code:** `name = _write(tmp_path, "tests/test_x.py", 'T = "{{ x|safe }}"\n')`

**Explanation.** Reported by builtin-ast, semgrep (semgrep:jinja-safe-filter, builtin-ast:jinja-safe-filter). Code context suggests this is probably a false positive; a human should confirm.

**Evidence**

- Located in test code (`tests/test_security_agent.py`): template text there is test data, not served to users.

**STRIDE reasoning**

- **Tampering** – (If confirmed real) Injected markup changes the page other users see and run, altering application behaviour in their browser.
- **Spoofing** – (If confirmed real) Script running in a victim's session can act as that victim (steal the session, submit forms).

**Why this severity / confidence**

- _Severity:_ Base severity for Cross-site scripting / unescaped HTML is medium.
- _Severity:_ Downgraded to info: validation found it is probably a false positive (needs human confirmation).
- _Confidence:_ Highest scanner confidence is medium (0.55).
- _Confidence:_ +0.05: several rules of the same scanner agree.
- _Confidence:_ -0.20: no attacker-controlled source demonstrated.
- _Confidence:_ Capped at 0.30: validation indicates a likely false positive.
- _Confidence:_ Final score 0.30.

**Potential impact.** Script execution in other users' browsers: session abuse, defacement, actions performed as the victim.

**Recommended remediation.** Escape output (Jinja `{{ value }}` auto-escapes; use `markupsafe.escape()` when concatenating). Avoid `|safe` and string-built HTML; render real templates with variables.

---

## Suppressed by approved false-positive entries

Shown for transparency. Each entry was approved by a human and is limited to its recorded scope; if the code on the flagged line changes, the finding returns.

| ID | Location | Class | Entry | Approved by | Scope | Reason |
|---|---|---|---|---|---|---|
| SUP-001 | `app.py:26` | hardcoded_secret | FP-0001 | Mohamed Ahmed Fathy (2026-12-13) | exact | Test-only key used only when FLASK_TESTING=1; production requires SECRET_KEY |
| SUP-002 | `security_agent/scanner_builtin.py:74` | network_exposure | FP-0002 | Mazen (2026-12-13) | exact | Agent rule that only checks for the string 0.0.0.0 in scanned code. It does not bind a socket. |
| SUP-003 | `docs/threat-model/model_build_scripts/build_tm7.py:286` | hardcoded_secret | FP-0003 | Mazen (2026-12-13) | exact | Line 286 is threat-model description text that mentions the flag{...} format. It is not a real flag. Documentation script, not deployed. |
| SUP-004 | `docs/threat-model/model_build_scripts/build_tm7.py:30` | other | FP-0004 | Mazen (2026-12-13) | exact | build_tm7.py parses XML that the same script generated, not untrusted input. Documentation script, not deployed. |
| SUP-005 | `docs/threat-model/model_build_scripts/build_tm7.py:329` | other | FP-0005 | Mazen (2026-12-13) | exact | Well-formedness check on XML the script just generated. Not untrusted input. Documentation script, not deployed. |
| SUP-006 | `evidence/AUTH-04/rate_limit_demo.py:13` | other | FP-0006 | Mazen (2026-12-13) | exact | Evidence demo script for AUTH-04, run by hand against localhost. Not application code and not deployed. |
| SUP-007 | `tests/conftest.py:93` | sql_injection | FP-0007 | Mazen (2026-12-13) | exact | Test helper that runs SQL written by the tests with params passed separately. Not reachable from a route. |

## False-positive store

Source: working tree file `false_positives.json` · 7 usable of 7 entries.


## Reviewer attention (hints, not scanner findings)

Scanners match code patterns; they cannot see missing authorisation checks. These changed routes deserve a manual look:

| Route | Location | Auth | Hints |
|---|---|---|---|
| `GET, POST /login` | `app.py:171` | anonymous | no authentication decorator - confirm this endpoint is meant to be public; state-changing method - check CSRF protection and role checks |
| `GET /competition/<int:cid>` | `app.py:224` | authenticated | takes object id `cid` and only checks login - verify object-level authorisation (IDOR) |
| `GET /challenge/<int:challenge_id>` | `app.py:235` | authenticated | takes object id `challenge_id` and only checks login - verify object-level authorisation (IDOR) |
| `POST /submit/<int:challenge_id>` | `app.py:246` | authenticated | state-changing method - check CSRF protection and role checks |
| `GET /leaderboard/<int:cid>` | `app.py:268` | authenticated | takes object id `cid` and only checks login - verify object-level authorisation (IDOR) |
| `GET /challenge-file/<path:filename>` | `app.py:310` | authenticated | takes object id `filename` and only checks login - verify object-level authorisation (IDOR) |
| `GET, POST /manage/new` | `app.py:343` | role:admin/author | state-changing method - check CSRF protection and role checks |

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

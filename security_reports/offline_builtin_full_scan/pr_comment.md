<!-- security-review-agent -->
## 🔐 Security review (AI-assisted)

_Triage for human reviewers. The agent does not change code and nothing here is final until a person reviews it._

**9** actionable · **7** need review · **2** likely false positive · 0 suppressed (approved) — 🔴 2 · 🟠 4 · 🟡 2 · 🔵 7

**⚠️ Coverage gaps:** Fewer than two external scanners completed (none): results rely on the built-in AST rules, which are heuristic and cover fewer rule families than Bandit/Semgrep.; `requirements-security.txt` not scanned; `requirements.txt` not scanned

| ID | Severity | Conf. | Location | Finding | STRIDE |
|---|---|---|---|---|---|
| SR-001 | 🔴 critical | medium | `app.py:142-143` | SQL injection in `login()` | Spoofing, Tampering, Information Disclosure |
| SR-002 | 🔴 critical | medium | `app.py:239` | Privilege field accepted from the request (mass assignment) in `profile()` | Elevation of Privilege |
| SR-003 | 🟠 high | medium | `app.py:7` | Hard-coded secret or credential | Information Disclosure, Spoofing |
| SR-004 | 🟠 high | medium | `app.py:29` | Server-side template injection in `page()` | Tampering, Elevation of Privilege, Information Disclosure |
| SR-005 | 🟠 high | medium | `app.py:252` | Path traversal in `challenge_file()` | Information Disclosure |
| SR-006 | 🟠 high | medium | `app.py:258-259` | SQL injection in `search()` | Tampering, Information Disclosure |
| SR-007 | 🟡 medium | medium | `app.py:260-261` | Cross-site scripting / unescaped HTML in `search()` | Tampering, Spoofing |
| SR-008 | 🟡 medium | medium | `app.py:277` | Unsafe file upload / arbitrary file write in `new_challenge()` | Tampering, Elevation of Privilege |
| SR-009 | 🔵 low | high | `app.py:320` | Flask debug mode enabled | Information Disclosure, Elevation of Privilege |
| SR-010 | 🔵 low | low | `app.py:24` | Cross-site scripting / unescaped HTML | Tampering, Spoofing |

…and 8 more in the full report.

Full Markdown/JSON report: workflow artifact **security-review-report**.
<!-- security-review-agent -->
## 🔐 Security review (AI-assisted)

_Triage for human reviewers. The agent does not change code and nothing here is final until a person reviews it._

**4** actionable · **0** need review · **1** likely false positive · 1 suppressed (approved) — 🔴 1 · 🟠 1 · 🟡 2 · 🔵 0

**⚠️ Coverage gaps:** `static/app.js` not scanned

| ID | Severity | Conf. | Location | Finding | STRIDE |
|---|---|---|---|---|---|
| SR-001 | 🔴 critical | high | `app.py:308` | SQL injection in `api_hint_search()` | Tampering, Information Disclosure |
| SR-002 | 🟠 high | high | `app.py:334` | Flask debug mode enabled | Information Disclosure, Elevation of Privilege |
| SR-003 | 🟡 medium | high | `requirements.txt:1` | Vulnerable dependency flask 2.0.1 | Information Disclosure |
| SR-004 | 🟡 medium | medium | `app.py:334` | Service bound to all network interfaces | Information Disclosure |

…and 1 more in the full report.

Full Markdown/JSON report: workflow artifact **security-review-report**.
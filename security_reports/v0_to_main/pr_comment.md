<!-- security-review-agent -->
## 🔐 Security review (AI-assisted)

_Triage for human reviewers. The agent does not change code and nothing here is final until a person reviews it._

**2** actionable · **4** need review · **28** likely false positive · 0 suppressed (approved) — 🔴 0 · 🟠 2 · 🟡 4 · 🔵 0

**⚠️ Coverage gaps:** pip-audit: partial - requirements.txt: audit failed (offline? unpinned?): ERROR:pip_audit._cli:requirement requests is not pinned: requests (from RequirementLine(line_number=4, line='requests', filename=PosixPath('requirements.txt'))); `.github/CODEOWNERS` not scanned; `.github/workflows/security-review.yml` not scanned; `.github/workflows/tests.yml` not scanned; `.gitignore` not scanned; `docs/threat-model/CyberRange_ThreatModel.tm7` not scanned; `docs/threat-model/CyberRange_ThreatModel_Report.htm` not scanned; `pytest.ini` not scanned; `security_agent/false_positives.json` not scanned; `security_agent/rules/cyberrange.yml` not scanned; `security_reports/baseline_full_scan/security_report.json` not scanned; `security_reports/offline_builtin_full_scan/security_report.json` not scanned; `security_reports/sample_pr_review/security_report.json` not scanned; `security_reports/v0-vulnerable_to_team_snapshot_2026-12-12/security_report.json` not scanned

| ID | Severity | Conf. | Location | Finding | STRIDE |
|---|---|---|---|---|---|
| SR-001 | 🟠 high | medium | `app.py:26` | Hard-coded secret or credential | Information Disclosure, Spoofing |
| SR-002 | 🟡 medium | medium | `security_agent/scanner_builtin.py:74` | Service bound to all network interfaces in `_scan_py()` | Information Disclosure |
| SR-003 | 🟠 high | medium | `docs/threat-model/model_build_scripts/build_tm7.py:286` | Hard-coded secret or credential | Information Disclosure, Spoofing |
| SR-004 | 🟡 medium | high | `docs/threat-model/model_build_scripts/build_tm7.py:30` | Other security finding | Unclassified |
| SR-005 | 🟡 medium | high | `docs/threat-model/model_build_scripts/build_tm7.py:329` | Other security finding | Unclassified |
| SR-006 | 🟡 medium | low | `tests/conftest.py:93` | SQL injection in `_query()` | Tampering, Information Disclosure |

…and 28 more in the full report.

Full Markdown/JSON report: workflow artifact **security-review-report**.
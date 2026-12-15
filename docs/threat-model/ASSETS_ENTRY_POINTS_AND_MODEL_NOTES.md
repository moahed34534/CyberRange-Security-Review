# CyberRange – Threat Model: Assets, Entry Points, Trust Boundaries, Method

Model file: `CyberRange_ThreatModel.tm7` (Microsoft Threat Modeling Tool 7.3.51110.1, template **SDL TM Knowledge Base (Core) 4.1.0.1**, extended with CyberRange threat types CR1–CR8).
Report: `CyberRange_ThreatModel_Report.htm` (exported from MTMT → Reports → Create Full Report). Triage table: `threat_triage.csv`.

## Level 1 DFD elements
| Kind | ID / Name | MTMT stencil | Key properties set |
|---|---|---|---|
| External entity | Player (browser) | Browser | Authenticates itself = Yes |
| External entity | Challenge Author (browser) | Browser | Authenticates itself = Yes |
| External entity | Administrator (browser) | Browser | Authenticates itself = Yes |
| Process | 1.0 Authentication & Session (`/register /login /logout /profile /api/me`) | Web Application | Accepts input from any remote user; AuthN = Yes; AuthZ = Yes; Sanitizes input/output = No; CTF Function = Authentication and Session |
| Process | 2.0 Challenges & Flag Submission (`/competition /challenge /submit /search /challenge-file /api/challenge`) | Web Application | same + CTF Function = Flag Submission |
| Process | 3.0 Team Management (`/team/join /team/<id> /api/team/<id>/activity`) | Web Application | same + CTF Function = Team Management |
| Process | 4.0 Scoreboard (`/leaderboard /dashboard`) | Web Application | same + CTF Function = Scoreboard |
| Process | 5.0 Content Management (`/manage /manage/new /manage/announcement`) | Web Application | same + CTF Function = Content Management |
| Data store | SQLite DB `instance/cyberrange.sqlite` | SQL Database | Stores credentials = Yes; Stores log data = Yes (set in MTMT GUI); Encrypted/Signed = No |
| Data store | Uploads folder `instance/uploads` | File System | Write access = Yes; Encrypted = No |
| Data flows | F1–F12 (browser ↔ processes) | HTTP | Contains cookies = Yes; Forgery protection = None (state-changing) / N/A (read-only); HTTP static: no auth, no confidentiality, no integrity |
| Data flows | F13–F22 (processes ↔ stores) | Generic Data Flow | local in-process I/O, no cookies |
| Trust boundary | TB1 Internet / untrusted clients | Generic Trust Border | browsers, attacker-controlled |
| Trust boundary | TB2 CyberRange Flask app (127.0.0.1:5000) | Generic Trust Border | server-side code |
| Trust boundary | TB3 Server storage (instance/) | Generic Trust Border | DB + uploads |
| Trust boundary | TB4 Privileged author/admin functions | Generic Trust Border | role-gated management |

## Assets
| Asset | Where | Why it matters |
|---|---|---|
| A1 Challenge flags (flag_hash) and unpublished challenges | `challenges` table | Flag disclosure = free points; unreleased content leak |
| A2 Scores / solves / leaderboard integrity | `solves` table, `/leaderboard` | The core business value of a CTF |
| A3 User accounts, password hashes, roles | `users` table | Account takeover, privilege escalation |
| A4 Session cookie and `SECRET_KEY` | Flask signed cookie, `app.config` | Forged sessions = impersonation |
| A5 Team membership and invite codes | `teams`, `members` | Team integrity, fair play |
| A6 Submission history (incl. submitted flags) | `submissions` table | Leaks correct flags; audit evidence |
| A7 Challenge files | `instance/uploads` | Integrity of distributed files; server files |
| A8 Server host / application code | Flask process | Code execution, full compromise |
| A9 Announcements / page content | `announcements`, challenge descriptions | Stored XSS / defacement against players |

## Entry points
| # | Entry point | Who can reach it |
|---|---|---|
| EP1 | `POST /login`, `POST /register` | anonymous |
| EP2 | `GET/POST /profile`, `GET /api/me` | any logged-in user |
| EP3 | `GET /competition/<id>`, `GET /challenge/<id>`, `GET /api/challenge/<id>` | any logged-in user |
| EP4 | `POST /submit/<id>` | logged-in team member |
| EP5 | `GET /search?q=` | any logged-in user |
| EP6 | `GET /challenge-file/<path:filename>` | any logged-in user |
| EP7 | `POST /team/join`, `GET /team/<id>`, `GET /api/team/<id>/activity` | any logged-in user |
| EP8 | `GET /leaderboard/<id>`, `GET /dashboard` | any logged-in user |
| EP9 | `GET /manage`, `GET/POST /manage/new` (multipart upload), `POST /manage/announcement` | role author/admin |
| EP10 | Session cookie (sent on every request) | every client |

## Status (before fixes)
MTMT generated 213 threats (205 from the SDL template, 8 custom CR1-CR8).
* 104 Relevant (Needs Investigation)
* 107 Not Applicable, each with a written justification
* 2 Mitigated by design (password and flag hashing)

Threats move to Mitigated only after the matching fix is merged and its test passes.

## How the model was produced
Template selection, property review, threat generation and report export were done in MTMT. The DFD and the CR1-CR8 extension were written into the .tm7 with `model_build_scripts/build_tm7.py`, and triage decisions were applied with `model_build_scripts/triage.py`, except two made by hand in MTMT. Flow F19 and threats #152, #158, #159 were later corrected to cover announcements and competition text read by the dashboard.

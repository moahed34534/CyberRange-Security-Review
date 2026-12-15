# Severity Method

One method for all 9 findings. Every member uses it to write the "severity rationale"
field. Member 3 copies the result (attacker role, preconditions, impact, assets) into the
Findings Register.

## 1. Finding IDs and naming

Each finding keeps the number of its Test Vuln. If the real area turns out to be
different from the plan, keep the number, change the prefix, and tell Member 3.

| Test Vuln | Area | Class sections | Finding ID | Owner |
|---|---|---|---|---|
| 1 | Configuration | Inside | CONFIG-01 | Member 1 |
| 2 | Leaderboard (beyond the class sections) | Beyond | LEADER-02 | Member 2 |
| 3 | Authentication | Inside | AUTH-03 | Member 3 |
| 4 | Authentication (beyond the class sections) | Beyond | AUTH-04 | Member 3 |
| 5 | Scoring (beyond the class sections) | Beyond | SCORE-05 | Member 5 |
| 6 | Challenge content | Inside | XSS-06 | Member 4 |
| 7 | File upload | Inside | UPLOAD-07 | Member 5 |
| 8 | Admin (beyond the class sections) | Beyond | ADMIN-08 | Member 4 |
| 9 | Team and agent | Inside | TEAM-09 | Member 5 |

Split: 5 inside (1, 3, 6, 7, 9) and 4 beyond (2, 4, 5, 8).
Per member: Member 1 = 1 inside. Member 2 = 1 beyond. Member 3 = 1 inside + 1 beyond.
Member 4 = 1 inside + 1 beyond. Member 5 = 2 inside + 1 beyond.

At least 4 findings must be beyond the class sections. If a "beyond" finding turns out
to be covered in class, replace it from the candidate pool and tell Member 3.

Area labels: `area: config`, `area: leaderboard`, `area: auth`, `area: scoring`,
`area: challenge`, `area: upload`, `area: admin`, `area: team-agent`.

Names, using CONFIG-01 as the example:

- Issue title: `[CONFIG-01] Short title`, with one `severity:` label and one `area:` label
- Branch: `fix/CONFIG-01-short-words`
- Commit message: `CONFIG-01: what changed`
- Regression test: `tests/test_config_01_behavior.py` (lowercase, underscores instead of the hyphen)
- Evidence folder: `evidence/CONFIG-01/before/`, `evidence/CONFIG-01/after/`, `evidence/CONFIG-01/repro.md`

## 2. Step 1: attacker role and preconditions

Attacker role (pick one): anonymous visitor, player (any registered user), team captain,
author, admin.

Preconditions: what must already be true for the attack to work. Examples: "the attacker
has a valid account", "the attacker knows another team's ID", "the app runs with the default
settings".

## 3. Step 2: affected assets

List every asset that is affected: accounts and sessions, flags and challenge answers,
scores and leaderboard, challenge files and uploads, database, administration functions,
configuration and secrets.

## 4. Step 3: STRIDE mapping

Pick the main category (more than one is allowed) and explain in one sentence why.

| Letter | Category | Question to ask |
|---|---|---|
| S | Spoofing | Can the attacker pretend to be someone else? |
| T | Tampering | Can the attacker change data or code they should not change? |
| R | Repudiation | Can an action be done without a trustworthy record of who did it? |
| I | Information disclosure | Can the attacker read data they should not see? |
| D | Denial of service | Can the attacker make the service or a team unusable? |
| E | Elevation of privilege | Can the attacker do something their role does not allow? |

## 5. Step 4: severity score

Score = Impact x Exploitability.

Impact:

| Value | Meaning |
|---|---|
| 3 High | Attacker takes over an admin or another user's account, reads or changes data of many users, or tampers with flags or scores of the competition. |
| 2 Medium | Attacker reads or changes limited data of other users or teams, or disrupts one team. |
| 1 Low | Minor information leak, or the effect is limited to the attacker's own data. |

Exploitability:

| Value | Meaning |
|---|---|
| 3 Easy | Anonymous visitor or any player, one or two requests, no special conditions. |
| 2 Moderate | Needs a specific role (captain or author), a guessed or obtained ID, or several steps. |
| 1 Hard | Needs admin access, precise timing, or chaining with another finding. |

Score to severity:

| Score | Severity | GitHub label |
|---|---|---|
| 9 | Critical | `severity: critical` |
| 6 | High | `severity: high` |
| 3 or 4 | Medium | `severity: medium` |
| 1 or 2 | Low | `severity: low` |

Fix order: highest score first. On a tie, the finding with the higher exploitability first.

## 6. Severity rationale template

Copy this into the finding and fill it in:

> Attacker: <role>. Preconditions: <what must be true>.
> Impact <1-3> because <reason>. Exploitability <1-3> because <reason>.
> Score <n> = <Severity>.

Generic examples (not tied to any real finding):

- Any logged-in player can read private data of other teams in one request.
  Impact 2 x Exploitability 3 = 6, High.
- A page that needs a login shows unescaped input to the same user who typed it.
  Impact 1 x Exploitability 3 = 3, Medium.
- A verbose error page that only an admin can trigger.
  Impact 1 x Exploitability 1 = 1, Low.

## 7. A finding is done only when all of this exists

Found by manual review (file, function, line), classified as section or beyond (recorded in the Register), Issue, a colleague reproduced it, before
evidence, a regression test that fails on the old code and passes after the fix, a merged
PR with real CI and review comments, after evidence, all 11 fields complete, and the
Register holds the attacker role, preconditions, impact and assets.

The 11 fields: ID, title, affected route or function, reproduction steps, expected versus
actual behavior, impact, STRIDE mapping, severity rationale, remediation, before and after
evidence, regression test.

## 8. Finding file

The finding file is the GitHub Issue, written with the Issue template (`.github/ISSUE_TEMPLATE/finding.md`).
Member 3 collects the Issue links and enters each finding in the Findings Register.

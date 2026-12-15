---
name: Security finding
about: Report one finding that was found by manual review
title: "[AREA-NN] Short title"
labels: []
assignees: ''
---

**Finding ID:** AREA-NN
**Severity label and area label:** add them from the right side of this page
**Owner:**

## Affected route / function
File, function and line number(s):

## Affected assets
Accounts and sessions, flags, scores and leaderboard, files and uploads, database,
admin functions, configuration and secrets (list the ones that apply):

## Class coverage
Your view: section or beyond the class sections? Which lecture or section covers it,
or write "not covered in class". Member 3 confirms the classification in the Register.

## Reproduction steps
1.
2.
3.

## Expected behavior


## Actual behavior


## Impact


## STRIDE mapping
Category and a one-sentence reason:

## Severity rationale
Use the template in `docs/severity-method.md`.

Attacker: <role>. Preconditions: <what must be true>.
Impact <1-3> because <reason>. Exploitability <1-3> because <reason>.
Score <n> = <Severity>.

## Remediation


## Evidence
- Before: `evidence/AREA-NN/before/`
- After: `evidence/AREA-NN/after/`
- Steps: `evidence/AREA-NN/repro.md`

## Regression test
`tests/test_area_nn_behavior.py`

## Reproduced by
Name and date:

## Checklist
- [ ] Found by manual review (not scanner output alone)
- [ ] A colleague reproduced it
- [ ] Before evidence saved
- [ ] Regression test fails on the old code and passes after the fix
- [ ] PR merged with CI green and review comments
- [ ] After evidence saved
- [ ] Register has the attacker role, preconditions, impact and affected assets

## Finding
**Finding ID:** AREA-NN
**Issue:** Closes #

## What changed


## Evidence
- Before: `evidence/AREA-NN/before/`
- After: `evidence/AREA-NN/after/`
- Steps: `evidence/AREA-NN/repro.md`

## Regression test
`tests/test_area_nn_behavior.py`

How to run: the command in `docs/testing.md`

## Author checklist
- [ ] Branch is named `fix/AREA-NN-short-words` and the commits carry the finding ID
- [ ] The regression test fails on the old code and passes with this fix
- [ ] CI is green
- [ ] No real secrets or `.env` files
- [ ] Evidence folder added (before, after, repro.md)
- [ ] I did not edit `tests/conftest.py` or the shared helpers (only Member 4 changes them after the handover)

## Reviewer checklist
- [ ] I reproduced the vulnerability on the old code
- [ ] The fix removes the problem and does not break anything else
- [ ] I left at least one review comment on the PR
- [ ] CI is green and I approved the PR before merging it

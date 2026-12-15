# Member 2 - Threat model, LEADER-02

> DRAFT prepared from the repository. Check every line marked [CONFIRM] and make sure you can explain it yourself.

**Role.** I built the threat model in `docs/threat-model/`: actors, assets and entry points (`ASSETS_ENTRY_POINTS_AND_MODEL_NOTES.md`),
the Level 1 DFD and the Microsoft Threat Modeling Tool model (`CyberRange_ThreatModel.tm7`, report `CyberRange_ThreatModel_Report.htm`,
screenshots in `screenshots/`), the review comments on the generated model (`DFD_REVIEW_NOTES.md`), the threat triage
(`threat_triage.csv`) and the findings-to-threats mapping. [CONFIRM: DFD workshop with the team held and recorded?]

**Finding: LEADER-02 - user text is run as template code (server-side template injection).** Severity: [CONFIRM from the Register].
`page()` in `app.py` joined user text into the template string that Flask then rendered. The search box (`/search?q={{7*7}}`) and the
team member list showed `49` instead of the typed text. Attacker: any registered player. STRIDE: Tampering, Elevation of privilege.

**Run the vulnerability / the fix.** `evidence/LEADER-02/repro.md` (log in as `maya`, open `/search?q={{7*7}}`; register a user named
`{{7*7}}` and open the team page). Before: `49`. After: `{{7*7}}` shown exactly as typed.
Test: `FLASK_TESTING=1 python -m pytest tests/test_leader_02_behavior.py -v`.

**Branch / PR / tests.** Branch `fix/LEADER-02-...`, PR [CONFIRM numbers]; test `tests/test_leader_02_behavior.py`.

**Three questions the doctor might ask.**
1. *Why is `{{7*7}}` turning into `49` dangerous?* The server evaluates attacker input as code. In Jinja this can reach objects and configuration, so it can escalate to reading secrets or running code, not just math.
2. *What do the DFD trust boundaries show?* The browser (untrusted) talks to the Flask process over HTTP; the process reads and writes the SQLite database and the uploads folder. Every flow that crosses the boundary carries user input and is a threat entry point.
3. *How did you treat threats that the tool generated?* I reviewed them one by one, marked irrelevant or duplicate ones with a written reason (e.g. repeated file-download threats are kept once) and listed the missing ones: hard-coded secret, login brute force, debug mode, CSRF (`DFD_REVIEW_NOTES.md`, `threat_triage.csv`). [CONFIRM: what was agreed in the workshop]

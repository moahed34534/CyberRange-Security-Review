# DFD review notes: CyberRange Level 1 threat model

These are written review comments on `CyberRange_ThreatModel.tm7`. The team has not discussed them in a workshop.

| Area | Comment | Proposed change |
|---|---|---|
| Data flows | `/manage` reads challenges and the role check reads users, but no flow goes from the database to 5.0 Content Management. | Add a flow from the SQLite DB to 5.0. |
| Actors | Authors and administrators have flows only to 5.0, although they log in through `/login`. | Add their login flows to 1.0. |
| Readability | Several flow labels overlap other lines. | Move each label onto its own line. |
| Missing threat | The app falls back to a hard-coded `SECRET_KEY`, so session cookies can be forged. | Add a spoofing threat. |
| Missing threat | `/login` has no limit on password attempts in the original code. | Add a password brute force threat. |
| Missing threat | The app runs with `debug=True`, which can expose the Werkzeug debugger. Only denial of service is described. | Add an elevation of privilege threat. |
| Missing threat | State-changing forms have no CSRF protection. | Add a tampering threat. |
| Triage | The same file download justification appears on threats #90, #111, #132, #164 and #173. | Keep #90 and mark the others as duplicates. |
| Consistency | Threat #156 still uses the old name for flow F19. | Rename it to match the diagram. |

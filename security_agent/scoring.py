"""Severity, confidence and STRIDE assignment, each with a written rationale."""
from __future__ import annotations

from .knowledge import VULN_CLASSES, ADVISORY_STRIDE
from .models import SEVERITIES

CONF = {"low": 0.35, "medium": 0.55, "high": 0.75}


def _shift(sev: str, n: int) -> str:
    return SEVERITIES[max(0, min(len(SEVERITIES) - 1, SEVERITIES.index(sev) + n))]


def label(score: float) -> str:
    return "high" if score >= 0.75 else "medium" if score >= 0.5 else "low"


def score_finding(f, v):
    cls = VULN_CLASSES.get(f.vuln_class, VULN_CLASSES["other"])
    base = {"mass_assignment": "critical"}.get(f.vuln_class, cls["base_severity"])
    if f.vuln_class == "other":
        base = max((s["severity"] for s in f.sources), key=lambda s: SEVERITIES.index(s if s in SEVERITIES else "medium"), default="medium")
    sev, why = base, [f"Base severity for {cls['title']} is {base}."]

    if v.verdict == "likely_false_positive":
        sev = "info"
        why.append("Downgraded to info: validation found it is probably a false positive (needs human confirmation).")
    else:
        if v.taint == "request" and v.anonymous and f.vuln_class not in ("debug_enabled", "hardcoded_secret", "vulnerable_dependency"):
            sev = _shift(sev, 1)
            why.append("+1: attacker input reaches the sink and the route needs no authentication.")
        elif v.taint == "request":
            why.append("Attacker-controlled input reaches the sink (no change).")
        if v.privileged_only:
            sev = _shift(sev, -1)
            why.append("-1: the route requires a privileged role (admin/author).")
        if v.taint == "stored":
            sev = _shift(sev, -1)
            why.append("-1: dangerous value comes from stored data, which an attacker must first plant.")
        if v.taint in ("none", "unknown") and f.vuln_class in ("sql_injection", "xss", "ssti", "path_traversal", "unrestricted_upload"):
            sev = _shift(sev, -1)
            why.append("-1: no attacker-controlled source was demonstrated.")
        if v.mitigated and v.severity_override is None:
            sev = _shift(sev, -1)
            why.append("-1: a partial mitigation is present in the code.")
        if v.note == "seed":
            sev = _shift(sev, -1)
            why.append("-1: literal is demo seed data rather than a production credential.")
        if v.note == "dev":
            sev = _shift(sev, -1)
            why.append("-1: dev/test-only dependency, not shipped with the app.")
        if v.severity_override:
            sev = v.severity_override
            why.append(f"Set to {sev}: contextual override (see evidence).")
    f.severity, f.severity_rationale = sev, why

    # confidence
    score = max(CONF.get(s["confidence"], 0.55) for s in f.sources)
    cw = [f"Highest scanner confidence is {max(f.sources, key=lambda s: CONF.get(s['confidence'], .5))['confidence']} ({score:.2f})."]
    scanners = {s["scanner"] for s in f.sources} - {"builtin-ast"}   # not independent of our validators
    if len(scanners) > 1:
        score += min(0.2, 0.1 * (len(scanners) - 1))
        cw.append(f"+{min(0.2, 0.1 * (len(scanners) - 1)):.2f}: {len(scanners)} independent scanners agree ({', '.join(sorted(scanners))}).")
    if len(f.sources) > 1 and len(scanners) == 1:
        score += 0.05
        cw.append("+0.05: several rules of the same scanner agree.")
    if v.taint == "request" and v.verdict == "actionable":
        score += 0.15
        cw.append("+0.15: our own code-context analysis traced attacker input to the sink.")
    if v.taint == "stored":
        cw.append("No change: only stored data reaches the sink.")
    if v.taint in ("none", "unknown") and f.vuln_class in ("sql_injection", "xss", "ssti", "path_traversal", "unrestricted_upload"):
        score -= 0.2
        cw.append("-0.20: no attacker-controlled source demonstrated.")
    if v.verdict == "likely_false_positive":
        score = min(score, 0.3)
        cw.append("Capped at 0.30: validation indicates a likely false positive.")
    if f.vuln_class == "vulnerable_dependency":
        score = max(score, 0.75)
        cw.append("Advisory database match for an exact pinned version (confidence that the version is affected is high; exploitability is not assessed).")
    score = max(0.05, min(0.97, score))
    f.confidence, f.confidence_rationale = label(score), cw + [f"Final score {score:.2f}."]


def assign_stride(f, v):
    cls = VULN_CLASSES.get(f.vuln_class, VULN_CLASSES["other"])
    out = [{"category": c, "reasoning": r} for c, r in cls["stride"]]
    if f.vuln_class == "sql_injection" and v.note == "auth_query":
        c, r = cls["login_stride"]
        out.insert(0, {"category": c, "reasoning": r})
    if f.vuln_class == "vulnerable_dependency":
        text = " ".join(s["message"].lower() for s in f.sources)
        cats = []
        for kws, cat in ADVISORY_STRIDE:
            if any(k in text for k in kws) and cat not in cats:
                cats.append(cat)
        if cats:
            out = [{"category": c, "reasoning": f"Advisory text mentions terms associated with {c}; confirm against the advisory."} for c in cats[:2]]
        else:
            out = [{"category": "Tampering", "reasoning": "Advisory text did not match a STRIDE keyword; mapped to Tampering by default - reviewer should confirm."}]
    if v.verdict == "likely_false_positive":
        for o in out:
            o["reasoning"] = "(If confirmed real) " + o["reasoning"]
    if not out:
        out = [{"category": "Unclassified", "reasoning": "No STRIDE mapping is defined for this rule; reviewer must classify it."}]
    f.stride = out
    f.impact = cls["impact"]
    f.remediation = cls["remediation"]
    if f.vuln_class == "vulnerable_dependency":
        fixes = sorted({fx for s in f.sources for fx in s["extra"].get("fix_versions", [])})
        pkg = f.sources[0]["extra"].get("package")
        f.remediation = f"Upgrade `{pkg}`" + (f" to a fixed release (advisories list: {', '.join(fixes)})" if fixes else "") + " and re-run the test-suite."

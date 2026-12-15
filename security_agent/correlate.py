"""Group scanner results that describe the same underlying problem."""
from __future__ import annotations

from .models import Finding, RawFinding
from .knowledge import VULN_CLASSES

WINDOW = 3   # lines: a taint sink and the line that builds the string are usually adjacent


def _source(r: RawFinding) -> dict:
    return {"scanner": r.scanner, "rule_id": r.rule_id, "severity": r.severity, "confidence": r.confidence,
            "message": r.message, "line": r.line, "end_line": r.end_line, "cwe": r.cwe,
            "snippet": r.snippet.strip()[:300], "extra": r.extra}


def correlate(raws: list) -> list:
    """Cluster by (file, class, nearby lines). Dependency advisories cluster per package."""
    clusters: list = []
    for r in sorted(raws, key=lambda x: (x.file, x.vuln_class, x.line)):
        placed = False
        for c in clusters:
            if c["file"] != r.file or c["cls"] != r.vuln_class:
                continue
            if r.vuln_class == "vulnerable_dependency":
                same = c["raws"][0].extra.get("package") == r.extra.get("package")
            else:
                same = r.line <= c["end"] + WINDOW and r.end_line >= c["start"] - WINDOW
            if same:
                c["raws"].append(r)
                c["start"], c["end"] = min(c["start"], r.line), max(c["end"], r.end_line)
                placed = True
                break
        if not placed:
            clusters.append({"file": r.file, "cls": r.vuln_class, "start": r.line, "end": r.end_line, "raws": [r]})
    findings = []
    for c in clusters:
        raws_c = c["raws"]
        cwe = sorted({x for r in raws_c for x in r.cwe})
        f = Finding(file=c["file"], line=c["start"], end_line=c["end"], vuln_class=c["cls"], cwe=cwe,
                    sources=[_source(r) for r in raws_c])
        f.title = VULN_CLASSES.get(c["cls"], VULN_CLASSES["other"])["title"]
        findings.append(f)
    # relate different-class findings that touch the same lines (e.g. XSS + SSTI on one call)
    for a in findings:
        for b in findings:
            if a is not b and a.file == b.file and a.vuln_class != b.vuln_class \
                    and a.line <= b.end_line + 1 and b.line <= a.end_line + 1:
                a.related_ids.append((b.file, b.line, b.vuln_class))
    return findings

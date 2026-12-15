"""Markdown / JSON / PR-comment rendering."""
from __future__ import annotations

import json
from pathlib import Path

SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
VERDICT_TXT = {"actionable": "Actionable", "needs_review": "Needs review", "likely_false_positive": "Likely false positive"}
COMMENT_MARKER = "<!-- security-review-agent -->"
STATUS_ICON = {"ok": "✅", "partial": "⚠️", "error": "❌", "unavailable": "❌", "skipped": "➖"}


def _loc(f):
    return f"`{f['file']}:{f['line']}`" if f["line"] == f["end_line"] else f"`{f['file']}:{f['line']}-{f['end_line']}`"


def _esc(t: str) -> str:
    return str(t).replace("|", "\\|").replace("\n", " ")


def render_markdown(d: dict) -> str:
    m, s = d["meta"], d["summary"]
    o = []
    o.append("# Security Review Report\n")
    o.append("> **AI-assisted triage, not a verdict.** This agent never modifies, commits or merges code. "
             "Every finding below is `pending` until a human reviewer decides.\n")
    o.append(f"- **Mode:** {m['mode']}" + (f" · **Base:** `{m['base']}` → **Head:** `{m['head']}`" if m["base"] else ""))
    o.append(f"- **Generated:** {m['generated_at']} · agent v{m['version']}" + (f" · **PR:** #{m['pull_request']}" if m["pull_request"] else ""))
    o.append(f"- **Scope:** {s['changed_files']} changed file(s), {s['changed_lines']} changed line(s); "
             f"{s['raw_scanner_results']} raw scanner result(s) → {s['findings_after_correlation']} finding(s) after correlation\n")

    o.append("## Summary\n")
    sev = s["by_severity_excluding_likely_fp"]
    o.append("| Critical | High | Medium | Low | Info |")
    o.append("|---|---|---|---|---|")
    o.append(f"| {sev['critical']} | {sev['high']} | {sev['medium']} | {sev['low']} | {sev['info']} |\n")
    o.append(f"**{s['actionable']}** actionable · **{s['needs_review']}** need review · "
             f"**{s['likely_false_positive']}** likely false positive · **{s['suppressed_by_approved_fp']}** suppressed by approved false-positive entries.\n")
    if s["dropped_outside_changed_lines"]:
        dr = ", ".join(f"{k}: {v}" for k, v in s["dropped_outside_changed_lines"].items())
        o.append(f"_{sum(s['dropped_outside_changed_lines'].values())} scanner result(s) on lines this PR did not change were ignored ({dr})._\n")

    o.append("## Scanner status and coverage\n")
    o.append("| Scanner | Status | Version | Raw results | Detail |")
    o.append("|---|---|---|---|---|")
    for sc in d["scanners"]:
        o.append(f"| {sc['name']} | {STATUS_ICON.get(sc['status'], '')} {sc['status']} | {_esc(sc['version'] or '-')} | {sc['raw_count']} | {_esc(sc['detail'] or '-')} |")
    o.append("")
    if d["coverage_gaps"]:
        o.append("**⚠️ Not fully scanned:**\n")
        for g in d["coverage_gaps"]:
            o.append(f"- {g}")
        o.append("")
    if d["not_scanned"]:
        o.append("**Changed files no scanner covered** (review manually):\n")
        for n in d["not_scanned"]:
            o.append(f"- `{n['file']}` – {n['reason']}")
        o.append("")
    if not d["coverage_gaps"] and not d["not_scanned"]:
        o.append("All changed files were covered by at least one scanner.\n")

    if d["findings"]:
        o.append("## Findings overview\n")
        o.append("| ID | Verdict | Severity | Confidence | Location | Title | STRIDE |")
        o.append("|---|---|---|---|---|---|---|")
        for f in d["findings"]:
            st = ", ".join(x["category"] for x in f["stride"])
            o.append(f"| {f['id']} | {VERDICT_TXT[f['verdict']]} | {SEV_ICON[f['severity']]} {f['severity']} | {f['confidence']} | {_loc(f)} | {_esc(f['title'])} | {st} |")
        o.append("")
        o.append("## Finding details\n")
        for f in d["findings"]:
            o += _detail(f)
    else:
        o.append("## Findings\n\nNo findings on the lines changed by this PR. This does **not** prove the change is secure - see limitations below.\n")

    if d["suppressed"]:
        o.append("## Suppressed by approved false-positive entries\n")
        o.append("Shown for transparency. Each entry was approved by a human and is limited to its recorded scope; if the code on the flagged line changes, the finding returns.\n")
        o.append("| ID | Location | Class | Entry | Approved by | Scope | Reason |")
        o.append("|---|---|---|---|---|---|---|")
        for f in d["suppressed"]:
            sp = f["suppression"]
            warn = " ⚠️ broad" if sp["scope"] == "file-class" else ""
            o.append(f"| {f['id']} | {_loc(f)} | {f['vuln_class']} | {sp['entry']} | {sp['approved_by']} ({sp['approved_at']}) | {sp['scope']}{warn} | {_esc(sp['reason'])} |")
        o.append("")

    fp = d["false_positive_store"]
    o.append("## False-positive store\n")
    o.append(f"Source: {fp['source']} · {fp['usable']} usable of {fp['entries']} entr{'y' if fp['entries'] == 1 else 'ies'}.\n")
    for w in fp["warnings"]:
        o.append(f"- ⚠️ {w}")
    o.append("")

    if d["reviewer_hints"]:
        o.append("## Reviewer attention (hints, not scanner findings)\n")
        o.append("Scanners match code patterns; they cannot see missing authorisation checks. These changed routes deserve a manual look:\n")
        o.append("| Route | Location | Auth | Hints |")
        o.append("|---|---|---|---|")
        for h in d["reviewer_hints"]:
            o.append(f"| `{', '.join(h['methods'])} {h['route']}` | `{h['file']}:{h['line']}` | {h['auth']} | {_esc('; '.join(h['hints']))} |")
        o.append("")

    o.append("## How to review this report\n")
    o.append("1. Start with **Actionable** findings, highest severity first; read the evidence and confirm in the code.")
    o.append("2. For **Needs review**, decide using the evidence; fix, or document why it is acceptable.")
    o.append("3. For a **likely false positive** you agree with, record it so it is recognised next time:\n")
    o.append("   ```bash")
    o.append("   python -m security_agent fp add --report security_reports/security_report.json \\")
    o.append("       --finding <ID> --reason \"<why this is safe>\" --approved-by \"<your name>\" [--scope exact] [--expires YYYY-MM-DD]")
    o.append("   ```")
    o.append("   Commit the change to `security_agent/false_positives.json` through a normal reviewed PR; only entries on the base branch are honoured.")
    o.append("4. The agent leaves the code untouched. Fixes are made by people, on a branch, with a regression test.\n")

    o.append("## Limitations\n")
    o.append("- Only lines changed in the PR are reported; vulnerabilities that depend on unchanged code are not.")
    o.append("- Pattern scanners and a small taint tracker cannot find missing authorisation (IDOR), business-logic or race-condition flaws, nor test running behaviour.")
    o.append("- Taint tracking is per-file and per-function (plus direct helper call sites); cross-file flows are not followed.")
    o.append("- Dependency findings reflect advisory databases, not whether the vulnerable code path is reachable.")
    o.append("- Severity and confidence are heuristics with the rationale printed for each finding; they are inputs to a human decision.\n")
    return "\n".join(o)


def _detail(f: dict) -> list:
    o = [f"### {f['id']} — {f['title']}\n"]
    o.append("| Field | Value |")
    o.append("|---|---|")
    o.append(f"| Location | {_loc(f)} |")
    o.append(f"| Verdict | **{VERDICT_TXT[f['verdict']]}** |")
    o.append(f"| Severity | {SEV_ICON[f['severity']]} **{f['severity']}** |")
    o.append(f"| Confidence | **{f['confidence']}** |")
    o.append(f"| CWE | {', '.join('CWE-%d' % c for c in f['cwe']) or '-'} |")
    o.append(f"| STRIDE | {', '.join(x['category'] for x in f['stride'])} |")
    o.append(f"| Reported by | {', '.join(sorted({s['scanner'] + ':' + s['rule_id'].split('.')[-1] for s in f['sources']}))} |")
    if f["related_ids"]:
        o.append(f"| Related findings | {', '.join(f['related_ids'])} |")
    o.append(f"| Human-review status | {f['review_status']} |\n")
    o.append(f"**Flagged code:** `{f['code'][:220]}`\n" if f["code"] else "")
    o.append(f"**Explanation.** {f['explanation']}\n")
    o.append("**Evidence**\n")
    for e in f["evidence"]:
        o.append(f"- {e}")
    o.append("\n**STRIDE reasoning**\n")
    for x in f["stride"]:
        o.append(f"- **{x['category']}** – {x['reasoning']}")
    o.append("\n**Why this severity / confidence**\n")
    for r in f["severity_rationale"]:
        o.append(f"- _Severity:_ {r}")
    for r in f["confidence_rationale"]:
        o.append(f"- _Confidence:_ {r}")
    o.append(f"\n**Potential impact.** {f['impact']}\n")
    o.append(f"**Recommended remediation.** {f['remediation']}\n")
    o.append("---\n")
    return o


def render_comment(d: dict, artifact_hint: str = "") -> str:
    s = d["summary"]
    sev = s["by_severity_excluding_likely_fp"]
    o = [COMMENT_MARKER, "## 🔐 Security review (AI-assisted)\n",
         "_Triage for human reviewers. The agent does not change code and nothing here is final until a person reviews it._\n",
         f"**{s['actionable']}** actionable · **{s['needs_review']}** need review · **{s['likely_false_positive']}** likely false positive · "
         f"{s['suppressed_by_approved_fp']} suppressed (approved) — 🔴 {sev['critical']} · 🟠 {sev['high']} · 🟡 {sev['medium']} · 🔵 {sev['low']}\n"]
    if d["coverage_gaps"] or d["not_scanned"]:
        o.append("**⚠️ Coverage gaps:** " + "; ".join(d["coverage_gaps"] + [f"`{n['file']}` not scanned" for n in d["not_scanned"]]) + "\n")
    top = [f for f in d["findings"] if f["verdict"] != "likely_false_positive"][:10]
    if top:
        o.append("| ID | Severity | Conf. | Location | Finding | STRIDE |")
        o.append("|---|---|---|---|---|---|")
        for f in top:
            o.append(f"| {f['id']} | {SEV_ICON[f['severity']]} {f['severity']} | {f['confidence']} | {_loc(f)} | {_esc(f['title'])} | {', '.join(x['category'] for x in f['stride'])} |")
        if len(d["findings"]) > len(top):
            o.append(f"\n…and {len(d['findings']) - len(top)} more in the full report.")
    else:
        o.append("No findings on the changed lines.")
    o.append(f"\nFull Markdown/JSON report: workflow artifact **security-review-report**{artifact_hint}.")
    text = "\n".join(o)
    return text[:60000]


def write_reports(d: dict, out_dir: str):
    p = Path(out_dir)
    p.mkdir(parents=True, exist_ok=True)
    (p / "security_report.json").write_text(json.dumps(d, indent=2) + "\n", encoding="utf-8")
    (p / "security_report.md").write_text(render_markdown(d), encoding="utf-8")
    (p / "pr_comment.md").write_text(render_comment(d), encoding="utf-8")
    return [str(p / n) for n in ("security_report.md", "security_report.json", "pr_comment.md")]

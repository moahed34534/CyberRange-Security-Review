"""End-to-end review pipeline: diff -> scan -> normalise -> correlate -> validate -> score -> report data."""
from __future__ import annotations

import datetime as dt
import os
import json
from pathlib import Path

from . import __version__, fpstore
from .context import FileContext, dotted
from .correlate import correlate
from .diffparse import git, DiffError
from .models import SEVERITIES
from .scanners import SCANNERS
from .scoring import score_finding, assign_stride
from .validate import validate

APPLIES = {
    "bandit": lambda f: f.endswith(".py"),
    "semgrep": lambda f: f.endswith((".py", ".html", ".j2", ".jinja2")),
    "pip-audit": lambda f: Path(f).name.startswith("requirements") and f.endswith(".txt"),
    "builtin-ast": lambda f: f.endswith((".py", ".html", ".j2", ".jinja2")),
}
CONF_ORDER = {"high": 0, "medium": 1, "low": 2}
VERDICT_ORDER = {"actionable": 0, "needs_review": 1, "likely_false_positive": 2}


DOC_MEDIA_SUFFIXES = (".md", ".rst", ".txt", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".pdf", ".csv")


def _is_doc_or_media(path: str) -> bool:
    """Documentation and screenshots carry no executable code, so they are not a coverage gap."""
    return path.lower().endswith(DOC_MEDIA_SUFFIXES)


def _rev(ref: str, root: str) -> str:
    try:
        return git(["rev-parse", "--short", ref], root).strip()
    except DiffError:
        return ref


def _load_fp_store(root: str, fp_ref: str | None, fp_path: Path | None):
    """Prefer the BASE-branch copy so a PR cannot approve its own suppressions."""
    path_in_repo = "security_agent/false_positives.json"
    notes = []
    if fp_ref:
        try:
            text = git(["show", f"{fp_ref}:{path_in_repo}"], root)
            return fpstore.load_text(text), f"git ref `{fp_ref}` (trusted base copy)", notes
        except DiffError as exc:
            notes.append(f"Could not read the false-positive store from `{fp_ref}` ({exc}); no suppressions applied.")
            return {"version": 1, "entries": []}, "none (base copy unreadable)", notes
    p = fp_path or fpstore.STORE_PATH
    return fpstore.load_file(p), f"working tree file `{p.name}`", notes


def _route_hints(root, changed):
    hints = []
    for path, lines in changed.items():
        if not path.endswith(".py") or not lines:
            continue
        ctx = FileContext(path, root)
        if not ctx.tree:
            continue
        seen = set()
        for ln in lines:
            fn = ctx.enclosing_function(ln)
            if fn is None or id(fn) in seen:
                continue
            seen.add(id(fn))
            ri = ctx.route_info(fn)
            if not ri:
                continue
            ids = [p for p, c in ri["converters"].items()]
            notes = []
            if ri["auth"] == "anonymous":
                notes.append("no authentication decorator - confirm this endpoint is meant to be public")
            if ids and ri["auth"] == "authenticated":
                body = ast_text(fn)
                if "session" not in body.replace("session[\"user_id\"]", "").replace("session.get(\"user_id\")", ""):
                    notes.append(f"takes object id `{', '.join(ids)}` and only checks login - verify object-level authorisation (IDOR)")
            if "POST" in ri["methods"] or "PUT" in ri["methods"] or "DELETE" in ri["methods"]:
                notes.append("state-changing method - check CSRF protection and role checks")
            if notes:
                hints.append({"file": path, "line": fn.lineno, "route": ri["path"], "methods": ri["methods"],
                              "auth": ri["auth"], "hints": notes})
    return hints


def ast_text(fn):
    import ast
    return ast.unparse(fn)


def run_review(root=".", changed=None, mode="pull-request", base="", head="", scanners=None,
               fp_ref=None, fp_path=None):
    changed = {p: l for p, l in (changed or {}).items() if Path(root, p).exists()}
    selected = scanners or list(SCANNERS)
    files = sorted(changed)

    statuses, raws = [], []
    for name in selected:
        runner = SCANNERS[name]
        st, found = runner([f for f in files if APPLIES[name](f)], cwd=root)
        statuses.append(st)
        raws += found

    # ---- keep only findings on changed lines
    in_scope, dropped = [], {}
    for r in raws:
        lines = set(changed.get(r.file, []))
        if any(l in lines for l in range(r.line, r.end_line + 1)):
            in_scope.append(r)
        else:
            dropped[r.file] = dropped.get(r.file, 0) + 1

    findings = correlate(in_scope)
    ctxs = {}
    for f in findings:
        ctx = ctxs.setdefault(f.file, FileContext(f.file, root))
        v = validate(ctx, f)
        f.verdict, f.evidence = v.verdict, v.evidence
        if f.vuln_class == "vulnerable_dependency":
            f.code = "; ".join(sorted({f"{s['extra'].get('package')}=={s['extra'].get('version')}" for s in f.sources}))
        else:
            f.code = ctx.code(f.line, f.end_line)
        f.fingerprint = fpstore.fingerprint(f.file, f.vuln_class, f.code)
        assign_stride(f, v)
        score_finding(f, v)
        f.explanation = _explain(f)
        if f.vuln_class not in ("vulnerable_dependency",):
            f.title = f"{f.title}" + (f" in `{ctx.enclosing_function(f.line).name}()`" if ctx.enclosing_function(f.line) else "")
        else:
            f.title = f"Vulnerable dependency {f.code.replace('==', ' ')}"

    # ---- false-positive memory (human-approved only)
    store, store_src, store_notes = _load_fp_store(root, fp_ref, fp_path)
    usable, fp_warn = fpstore.validate_entries(store)
    active, suppressed = [], []
    for f in findings:
        e = fpstore.match(usable, f)
        if e:
            f.suppression = {"entry": e["id"], "approved_by": e["approved_by"], "approved_at": e["approved_at"],
                             "scope": e.get("scope", "exact"), "reason": e["reason"]}
            f.review_status = f"approved false positive ({e['id']}, by {e['approved_by']}, scope {e.get('scope', 'exact')})"
            suppressed.append(f)
        else:
            f.review_status = ("pending - agent suggests false positive; a human must confirm before it is remembered"
                               if f.verdict == "likely_false_positive" else "pending human review")
            active.append(f)

    key = lambda f: (VERDICT_ORDER[f.verdict], -SEVERITIES.index(f.severity), CONF_ORDER[f.confidence], f.file, f.line)
    active.sort(key=key)
    suppressed.sort(key=key)
    by_fp = {id(f): f for f in findings}
    for i, f in enumerate(active, 1):
        f.id = f"SR-{i:03d}"
    for i, f in enumerate(suppressed, 1):
        f.id = f"SUP-{i:03d}"
    idmap = {(f.file, f.line, f.vuln_class): f.id for f in active + suppressed}
    for f in active + suppressed:
        f.related_ids = sorted({idmap[r] for r in f.related_ids if r in idmap})

    # ---- coverage
    coverage = []
    for p in files:
        used = [s.name for s in statuses if APPLIES[s.name](p) and s.status in ("ok", "partial")]
        coverage.append({"file": p, "changed_lines": len(changed[p]), "scanned_by": used})
    not_scanned = [{"file": c["file"], "reason": "no scanner supports this file type or the applicable scanners failed"}
                   for c in coverage if not c["scanned_by"] and not _is_doc_or_media(c["file"])]
    gaps = [f"{s.name}: {s.status} - {s.detail}" for s in statuses if s.status in ("error", "unavailable", "partial")]

    external_ok = [s.name for s in statuses if s.name != "builtin-ast" and s.status in ("ok", "partial")]
    if len(external_ok) < 2:
        gaps.append(f"Fewer than two external scanners completed ({', '.join(external_ok) or 'none'}): results rely on the "
                    "built-in AST rules, which are heuristic and cover fewer rule families than Bandit/Semgrep.")

    counts = {s: sum(1 for f in active if f.severity == s and f.verdict != "likely_false_positive") for s in reversed(SEVERITIES)}
    data = {
        "meta": {
            "tool": "CyberRange Security Review Agent", "version": __version__, "mode": mode,
            "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "base": base, "head": head, "repository": os.environ.get("GITHUB_REPOSITORY", ""),
            "pull_request": os.environ.get("PR_NUMBER", ""),
            "human_review_required": True,
            "agent_modifies_code": False,
        },
        "summary": {
            "changed_files": len(files), "changed_lines": sum(len(l) for l in changed.values()),
            "raw_scanner_results": len(raws), "findings_after_correlation": len(findings),
            "by_severity_excluding_likely_fp": counts,
            "actionable": sum(1 for f in active if f.verdict == "actionable"),
            "needs_review": sum(1 for f in active if f.verdict == "needs_review"),
            "likely_false_positive": sum(1 for f in active if f.verdict == "likely_false_positive"),
            "suppressed_by_approved_fp": len(suppressed),
            "dropped_outside_changed_lines": dropped,
        },
        "scanners": [s.__dict__ for s in statuses],
        "coverage": coverage, "not_scanned": not_scanned, "coverage_gaps": gaps,
        "false_positive_store": {"source": store_src, "entries": len(store.get("entries", [])), "usable": len(usable),
                                 "warnings": fp_warn + store_notes},
        "findings": [f.to_dict() for f in active],
        "suppressed": [f.to_dict() for f in suppressed],
        "reviewer_hints": _route_hints(root, changed),
    }
    return data


def _explain(f) -> str:
    scanners = sorted({s["scanner"] for s in f.sources})
    rules = ", ".join(f"{s['scanner']}:{s['rule_id'].split('.')[-1]}" for s in f.sources)
    verdict = {"actionable": "Validated against the surrounding code: this looks like a real issue.",
               "needs_review": "Scanner reported it, but the code context does not settle whether it is exploitable; a human should decide.",
               "likely_false_positive": "Code context suggests this is probably a false positive; a human should confirm."}[f.verdict]
    return f"Reported by {', '.join(scanners)} ({rules}). {verdict}"

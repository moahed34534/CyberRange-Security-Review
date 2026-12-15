"""Command line interface: `python -m security_agent review|fp`."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import fpstore
from .diffparse import DiffError, diff_from_git, full_tree, parse_unified_diff
from .models import SEVERITIES
from .pipeline import run_review
from .report import write_reports
from .scanners import SCANNERS


def cmd_review(a) -> int:
    try:
        if a.full_scan:
            changed, mode = full_tree(a.root), "full-scan (not PR-scoped)"
        elif a.diff_file:
            changed, mode = parse_unified_diff(Path(a.diff_file).read_text(encoding="utf-8")), "pull-request (diff file)"
        else:
            if not a.base or not a.head:
                print("error: provide --base and --head (or --diff-file / --full-scan)", file=sys.stderr)
                return 2
            changed, mode = diff_from_git(a.base, a.head, a.root), "pull-request"
    except (DiffError, OSError) as exc:
        print(f"error: could not determine changed lines: {exc}", file=sys.stderr)
        return 2
    names = [n.strip() for n in a.scanners.split(",")] if a.scanners else None
    if names and any(n not in SCANNERS for n in names):
        print(f"error: unknown scanner; choose from {', '.join(SCANNERS)}", file=sys.stderr)
        return 2
    data = run_review(a.root, changed, mode, a.base or "", a.head or "", names, a.fp_ref,
                      Path(a.fp_file) if a.fp_file else None)
    paths = write_reports(data, a.output_dir)
    s = data["summary"]
    print(f"Security review done: {s['actionable']} actionable, {s['needs_review']} need review, "
          f"{s['likely_false_positive']} likely FP, {s['suppressed_by_approved_fp']} suppressed.")
    for g in data["coverage_gaps"]:
        print(f"WARNING coverage gap: {g}")
    print("Reports:", ", ".join(paths))
    if a.fail_on:
        limit = SEVERITIES.index(a.fail_on)
        bad = [f for f in data["findings"] if f["verdict"] != "likely_false_positive" and SEVERITIES.index(f["severity"]) >= limit]
        if bad:
            print(f"--fail-on {a.fail_on}: {len(bad)} finding(s) at or above this level need human sign-off.")
            return 1
    return 0


def cmd_fp_add(a) -> int:
    data = json.loads(Path(a.report).read_text(encoding="utf-8"))
    match = next((f for f in data["findings"] if f["id"] == a.finding), None)
    if not match:
        print(f"error: finding {a.finding} not found in {a.report}", file=sys.stderr)
        return 2
    try:
        e = fpstore.add_entry(Path(a.store) if a.store else fpstore.STORE_PATH, match, a.reason, a.approved_by, a.scope, a.expires)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"Added {e['id']} (scope={e['scope']}) for {e['file']} [{e['vuln_class']}].")
    print("Now commit security_agent/false_positives.json via a reviewed PR; CI only trusts the base-branch copy.")
    return 0


def cmd_fp_list(a) -> int:
    store = fpstore.load_file(Path(a.store) if a.store else fpstore.STORE_PATH)
    ok, warns = fpstore.validate_entries(store)
    for e in store["entries"]:
        print(f"{e['id']}  {e['scope']:<10} {e['file']}  [{e['vuln_class']}]  by {e.get('approved_by')}  expires {e.get('expires')}  - {e.get('reason')}")
    for w in warns:
        print("WARNING", w)
    print(f"{len(ok)} usable / {len(store['entries'])} total")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="security_agent", description="Human-in-the-loop security reviewer for pull requests.")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("review", help="review the lines changed by a PR")
    r.add_argument("--base", help="base ref/sha (e.g. origin/main)")
    r.add_argument("--head", help="head ref/sha (default in CI: HEAD)")
    r.add_argument("--diff-file", help="unified diff file instead of git refs")
    r.add_argument("--full-scan", action="store_true", help="treat every line as changed (baseline, not PR-scoped)")
    r.add_argument("--root", default=".")
    r.add_argument("--output-dir", default="security_reports")
    r.add_argument("--scanners", help=f"comma list from: {', '.join(SCANNERS)}")
    r.add_argument("--fp-ref", help="read the false-positive store from this git ref (use the PR base branch in CI)")
    r.add_argument("--fp-file", help="explicit false-positive store path")
    r.add_argument("--fail-on", choices=SEVERITIES, help="optional gate: exit 1 if non-FP findings reach this severity")
    r.set_defaults(fn=cmd_review)
    fp = sub.add_parser("fp", help="manage human-approved false positives")
    fsub = fp.add_subparsers(dest="fp_cmd", required=True)
    add = fsub.add_parser("add", help="record a finding as an approved false positive (human action)")
    add.add_argument("--report", required=True)
    add.add_argument("--finding", required=True)
    add.add_argument("--reason", required=True)
    add.add_argument("--approved-by", required=True)
    add.add_argument("--scope", default="exact", choices=sorted(fpstore.SCOPES))
    add.add_argument("--expires")
    add.add_argument("--store")
    add.set_defaults(fn=cmd_fp_add)
    ls = fsub.add_parser("list")
    ls.add_argument("--store")
    ls.set_defaults(fn=cmd_fp_list)
    args = p.parse_args(argv)
    return args.fn(args)

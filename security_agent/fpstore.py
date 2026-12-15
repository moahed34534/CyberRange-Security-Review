"""False-positive memory.

Only HUMAN-approved entries are honoured, and each is tightly scoped:
  scope "exact"      -> same file + same vulnerability class + same normalised code text
  scope "file-class" -> same file + same class (broader; shown with a warning in the report)
Entries with no approver/reason, wildcard files, unknown scope or a past expiry are rejected
and reported. The agent itself never writes an approved entry: a human runs `fp add`.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from pathlib import Path

STORE_PATH = Path(__file__).parent / "false_positives.json"
SCOPES = {"exact", "file-class"}


def normalise(code: str) -> str:
    return re.sub(r"\s+", " ", code).strip()


def fingerprint(file: str, vuln_class: str, code: str) -> str:
    return hashlib.sha256(f"{file}|{vuln_class}|{normalise(code)}".encode()).hexdigest()[:16]


def load_text(text: str | None):
    if not text:
        return {"version": 1, "entries": []}
    return json.loads(text)


def load_file(path: Path = STORE_PATH):
    try:
        return load_text(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"version": 1, "entries": []}


def validate_entries(store: dict, today: dt.date | None = None):
    """Return (usable_entries, warnings)."""
    today = today or dt.date.today()
    ok, warns = [], []
    for e in store.get("entries", []):
        eid = e.get("id", "?")
        if not e.get("approved_by") or not e.get("reason") or not e.get("approved_at"):
            warns.append(f"{eid}: ignored - missing approved_by / approved_at / reason (human approval is required).")
        elif e.get("scope", "exact") not in SCOPES:
            warns.append(f"{eid}: ignored - unknown scope '{e.get('scope')}'.")
        elif not e.get("file") or "*" in e.get("file", "") or not e.get("vuln_class"):
            warns.append(f"{eid}: ignored - wildcard or missing file/class (scope too broad).")
        elif e.get("scope", "exact") == "exact" and not e.get("fingerprint"):
            warns.append(f"{eid}: ignored - exact scope needs a fingerprint.")
        elif e.get("expires") and dt.date.fromisoformat(e["expires"]) < today:
            warns.append(f"{eid}: expired on {e['expires']} - finding is reported again for re-review.")
        else:
            ok.append(e)
    return ok, warns


def match(entries: list, finding):
    for e in entries:
        if e["file"] != finding.file or e["vuln_class"] != finding.vuln_class:
            continue
        if e.get("scope", "exact") == "file-class" or e.get("fingerprint") == finding.fingerprint:
            return e
    return None


def add_entry(store_path: Path, finding: dict, reason: str, approver: str, scope="exact", expires=None):
    if not approver.strip() or not reason.strip():
        raise ValueError("approver and reason are required")
    if scope not in SCOPES:
        raise ValueError(f"scope must be one of {sorted(SCOPES)}")
    store = load_file(store_path)
    n = len(store["entries"]) + 1
    entry = {
        "id": f"FP-{n:04d}", "scope": scope, "file": finding["file"], "vuln_class": finding["vuln_class"],
        "fingerprint": finding["fingerprint"], "code": finding.get("code", "")[:200],
        "rule_ids": sorted({s["rule_id"] for s in finding["sources"]}),
        "reason": reason.strip(), "approved_by": approver.strip(),
        "approved_at": dt.date.today().isoformat(), "expires": expires,
    }
    store["entries"].append(entry)
    store_path.write_text(json.dumps(store, indent=2) + "\n", encoding="utf-8")
    return entry

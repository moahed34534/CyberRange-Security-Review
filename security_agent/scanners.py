"""Scanner adapters (Bandit, Semgrep, pip-audit).

Every adapter returns (ScannerStatus, [RawFinding]) and NEVER raises: a missing
binary, a timeout or unparsable output becomes a status the report shows, so a
broken tool cannot silently produce a "clean" review.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .knowledge import BANDIT_CLASS, CWE_CLASS
from .models import RawFinding, ScannerStatus

RULES_DIR = Path(__file__).parent / "rules"
TIMEOUT = int(os.environ.get("SECURITY_AGENT_TIMEOUT", "300"))


def _run(cmd: list, cwd: str = ".", timeout: int = TIMEOUT):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)


def _binary(name: str):
    """Locate a tool on PATH or next to the running interpreter (venv/bin)."""
    found = shutil.which(name)
    if found:
        return found
    cand = Path(sys.executable).parent / name
    return str(cand) if cand.exists() else None


def _version(binary: str, flag: str = "--version") -> str:
    try:
        out = _run([binary, flag], timeout=30)
        return (out.stdout or out.stderr).strip().splitlines()[0][:80]
    except Exception:  # noqa: BLE001 - version is cosmetic
        return ""


def _norm_path(p: str) -> str:
    p = p.replace("\\", "/")
    return p[2:] if p.startswith("./") else p


def _cwe_ints(value) -> list:
    out = []
    items = value if isinstance(value, list) else [value]
    for item in items:
        if isinstance(item, dict):
            item = item.get("id")
        m = re.search(r"(\d+)", str(item)) if item is not None else None
        if m:
            out.append(int(m.group(1)))
    return out


def _class_from_cwe(cwes: list) -> str:
    for c in cwes:
        if c in CWE_CLASS:
            return CWE_CLASS[c]
    return "other"


# ------------------------------------------------------------------ Bandit
def run_bandit(files: list, cwd: str = ".", **_):
    st = ScannerStatus("bandit", "ok", files=list(files))
    py = [f for f in files if f.endswith(".py")]
    if not py:
        st.status, st.detail = "skipped", "No changed Python files."
        return st, []
    binary = _binary("bandit")
    if not binary:
        st.status, st.detail = "unavailable", "bandit is not installed (pip install bandit)."
        return st, []
    st.version = _version(binary)
    t0 = time.time()
    try:
        out = _run([binary, "-f", "json", "-q", "--exit-zero", *py], cwd)
    except subprocess.TimeoutExpired:
        st.status, st.detail = "error", f"bandit timed out after {TIMEOUT}s."
        return st, []
    except OSError as exc:
        st.status, st.detail = "error", f"bandit could not start: {exc}"
        return st, []
    st.duration_s = round(time.time() - t0, 2)
    try:
        data = json.loads(out.stdout)
    except json.JSONDecodeError:
        st.status = "error"
        st.detail = f"bandit output was not JSON (exit {out.returncode}): {(out.stderr or out.stdout)[-300:]}"
        return st, []
    raws = []
    for r in data.get("results", []):
        cwes = _cwe_ints(r.get("issue_cwe"))
        tid = r.get("test_id", "")
        if tid == "B101" and _is_test_file(r.get("filename", "")):
            continue  # `assert` is how pytest tests work; B101 only matters in production code
        rng = r.get("line_range") or [r.get("line_number", 0)]
        raws.append(RawFinding(
            scanner="bandit", rule_id=tid, title=r.get("test_name", tid).replace("_", " "),
            file=_norm_path(r.get("filename", "")), line=min(rng), end_line=max(rng),
            message=r.get("issue_text", ""), severity=r.get("issue_severity", "MEDIUM").lower(),
            confidence=r.get("issue_confidence", "MEDIUM").lower(), cwe=cwes,
            vuln_class=BANDIT_CLASS.get(tid) or _class_from_cwe(cwes),
            snippet=r.get("code", ""), extra={"more_info": r.get("more_info", "")},
        ))
    errs = data.get("errors") or []
    if errs:
        st.status = "partial"
        st.detail = "; ".join(f"{e.get('filename')}: {e.get('reason')}" for e in errs)[:400]
    st.raw_count = len(raws)
    return st, raws


# ------------------------------------------------------------------ Semgrep
SEMGREP_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


def run_semgrep(files: list, cwd: str = ".", **_):
    st = ScannerStatus("semgrep", "ok", files=list(files))
    targets = [f for f in files if f.endswith((".py", ".html", ".j2", ".jinja2"))]
    if not targets:
        st.status, st.detail = "skipped", "No changed Python/template files."
        return st, []
    binary = _binary("semgrep")
    if not binary:
        st.status, st.detail = "unavailable", "semgrep is not installed (pip install semgrep)."
        return st, []
    st.version = _version(binary)
    cmd = [binary, "--config", str(RULES_DIR), "--json", "--quiet", "--metrics", "off",
           "--disable-version-check", "--no-git-ignore", *targets]
    extra_cfg = os.environ.get("SEMGREP_EXTRA_CONFIG")     # e.g. "p/flask" when the registry is reachable
    if extra_cfg:
        for c in extra_cfg.split(","):
            cmd[1:1] = ["--config", c.strip()]
    t0 = time.time()
    try:
        out = _run(cmd, cwd)
    except subprocess.TimeoutExpired:
        st.status, st.detail = "error", f"semgrep timed out after {TIMEOUT}s."
        return st, []
    except OSError as exc:
        st.status, st.detail = "error", f"semgrep could not start: {exc}"
        return st, []
    st.duration_s = round(time.time() - t0, 2)
    try:
        data = json.loads(out.stdout)
    except json.JSONDecodeError:
        st.status = "error"
        st.detail = f"semgrep output was not JSON (exit {out.returncode}): {(out.stderr or out.stdout)[-300:]}"
        return st, []
    raws = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        cwes = _cwe_ints(meta.get("cwe", []))
        rule = r.get("check_id", "").split(".")[-1]
        raws.append(RawFinding(
            scanner="semgrep", rule_id=r.get("check_id", ""),
            title=rule.replace("-", " "), file=_norm_path(r.get("path", "")),
            line=r["start"]["line"], end_line=r["end"]["line"], message=extra.get("message", ""),
            severity=SEMGREP_SEV.get(extra.get("severity", "WARNING"), "medium"),
            confidence=str(meta.get("confidence", "medium")).lower(), cwe=cwes,
            vuln_class=meta.get("vuln_class") or _class_from_cwe(cwes),
            snippet=extra.get("lines", ""), extra={"rule": rule},
        ))
    errs = [e for e in data.get("errors", []) if e.get("level", "error") == "error"]
    if errs:
        st.status = "partial"
        st.detail = "; ".join(str(e.get("message", e))[:150] for e in errs[:3])
    st.raw_count = len(raws)
    return st, raws


# ------------------------------------------------------------------ pip-audit
def _is_test_file(path: str) -> bool:
    p = path.replace("\\", "/").lstrip("./")
    name = p.rsplit("/", 1)[-1]
    return p.startswith("tests/") or "/tests/" in p or name.startswith("test_") or name.endswith("_test.py")


def _dep_line(lines: list, name: str, version) -> int:
    """Line of `name` in a requirements file. With the same package pinned twice, prefer the line
    that carries the audited version so the finding is attributed to the right (changed) line."""
    cands = [i + 1 for i, l in enumerate(lines) if re.match(rf"^\s*{re.escape(name)}\b", l, re.I)]
    if not cands:
        return 1
    if version:
        for ln in cands:
            if re.search(rf"(?<![\w.]){re.escape(str(version))}(?![\w.])", lines[ln - 1]):
                return ln
    return cands[0]


def run_pip_audit(files: list, cwd: str = ".", **_):
    st = ScannerStatus("pip-audit", "ok", files=list(files))
    reqs = [f for f in files if Path(f).name.startswith("requirements") and f.endswith(".txt")]
    if not reqs:
        st.status, st.detail = "skipped", "No changed requirements*.txt file."
        return st, []
    binary = _binary("pip-audit")
    if not binary:
        st.status, st.detail = "unavailable", "pip-audit is not installed (pip install pip-audit)."
        return st, []
    st.version = _version(binary)
    raws, problems = [], []
    t0 = time.time()
    for req in reqs:
        try:
            out = _run([binary, "-r", req, "-f", "json", "--no-deps", "--disable-pip",
                        "--progress-spinner", "off"], cwd)
        except subprocess.TimeoutExpired:
            problems.append(f"{req}: timed out after {TIMEOUT}s")
            continue
        except OSError as exc:
            problems.append(f"{req}: {exc}")
            continue
        try:
            data = json.loads(out.stdout)
        except json.JSONDecodeError:
            tail = (out.stderr or out.stdout).strip().splitlines()[-1:] or ["no output"]
            problems.append(f"{req}: audit failed (offline? unpinned?): {tail[0][:200]}")
            continue
        lines = Path(cwd, req).read_text(encoding="utf-8", errors="replace").splitlines()
        for dep in data.get("dependencies", []):
            for v in dep.get("vulns", []):
                name = dep["name"]
                ln = _dep_line(lines, name, dep.get("version"))
                raws.append(RawFinding(
                    scanner="pip-audit", rule_id=v.get("id", "advisory"),
                    title=f"{name} {dep.get('version')} has {v.get('id')}",
                    file=_norm_path(req), line=ln, end_line=ln,
                    message=(v.get("description") or "").strip()[:600], severity="medium",
                    confidence="high", cwe=[1395], vuln_class="vulnerable_dependency",
                    snippet=lines[ln - 1] if lines else "",
                    extra={"package": name, "version": dep.get("version"),
                           "fix_versions": v.get("fix_versions", []), "aliases": v.get("aliases", [])},
                ))
    st.duration_s = round(time.time() - t0, 2)
    if problems:
        st.status = "error" if not raws and len(problems) == len(reqs) else "partial"
        st.detail = " | ".join(problems)
    st.raw_count = len(raws)
    return st, raws


from .scanner_builtin import run_builtin  # noqa: E402  (offline fallback, see scanner_builtin.py)

SCANNERS = {"bandit": run_bandit, "semgrep": run_semgrep, "pip-audit": run_pip_audit, "builtin-ast": run_builtin}

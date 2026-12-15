"""Work out which files and lines a pull request changed."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


class DiffError(RuntimeError):
    pass


def parse_unified_diff(text: str) -> dict:
    """Return {path: sorted list of added/modified line numbers in the NEW file}.

    Deleted files are omitted. A file with only deletions maps to [] (it still
    counts as "changed" but has no lines to review).
    """
    changed: dict = {}
    current = None
    new_line = 0
    for raw in text.splitlines():
        if raw.startswith("+++ "):
            target = raw[4:].strip()
            current = None if target == "/dev/null" else (target[2:] if target.startswith("b/") else target)
            if current is not None:
                changed.setdefault(current, set())
            continue
        if raw.startswith("--- ") or raw.startswith("diff ") or raw.startswith("index "):
            continue
        m = HUNK_RE.match(raw)
        if m:
            new_line = int(m.group(1))
            continue
        if current is None:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            changed[current].add(new_line)
            new_line += 1
        elif raw.startswith("-"):
            continue
        elif raw.startswith("\\"):
            continue
        else:
            new_line += 1
    return {p: sorted(l) for p, l in changed.items()}


def git(args: list, cwd: str = ".") -> str:
    try:
        out = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    except FileNotFoundError as exc:
        raise DiffError("git is not installed") from exc
    if out.returncode != 0:
        raise DiffError(f"git {' '.join(args)} failed: {out.stderr.strip()[:300]}")
    return out.stdout


def diff_from_git(base: str, head: str, cwd: str = ".") -> dict:
    """Three-dot diff (merge-base..head) = exactly what the PR introduces."""
    text = git(["diff", "--unified=0", "--no-color", "--diff-filter=AMR", f"{base}...{head}"], cwd)
    return parse_unified_diff(text)


def full_tree(root: str = ".", suffixes=(".py", ".html", ".j2", ".jinja2", "requirements.txt")) -> dict:
    """Full-scan mode: treat every line of every relevant file as changed."""
    skip = {".git", ".venv", "venv", "node_modules", "__pycache__", "security_reports"}
    result = {}
    for p in Path(root).rglob("*"):
        if any(part in skip for part in p.parts) or not p.is_file():
            continue
        if p.name.endswith(suffixes) or p.name.startswith("requirements"):
            try:
                n = len(p.read_text(encoding="utf-8", errors="replace").splitlines())
            except OSError:
                continue
            result[p.relative_to(root).as_posix()] = list(range(1, n + 1))
    return result

"""Code-context helpers: AST access, route metadata and a small intra-file taint tracker.

This is intentionally simple and explainable. "Taint" = data that an attacker can
influence (request.*, path/string route parameters) or data read back from the
database ("stored"). Sanitizers such as int()/escape()/secure_filename() clean a value.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

SANITIZERS = {"int", "float", "escape", "secure_filename", "bool", "len", "uuid"}
SAFE_CONVERTERS = {"int", "float", "uuid"}
DB_READS = {"fetchone", "fetchall", "fetchmany"}
PARAM_RE = re.compile(r"<(?:(\w+):)?(\w+)>")


def dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        inner = dotted(node.func)
        parts.append(inner + "()")
    return ".".join(reversed(parts))


def is_test_path(path: str) -> bool:
    p = path.replace("\\", "/").lower()
    name = p.rsplit("/", 1)[-1]
    return p.startswith("tests/") or "/tests/" in p or name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py"


class FileContext:
    def __init__(self, path: str, root: str = "."):
        self.path = path
        self.abs = Path(root, path)
        try:
            self.text = self.abs.read_text(encoding="utf-8", errors="replace")
        except OSError:
            self.text = ""
        self.lines = self.text.splitlines()
        self.tree = None
        if path.endswith(".py"):
            try:
                self.tree = ast.parse(self.text)
                for parent in ast.walk(self.tree):
                    for child in ast.iter_child_nodes(parent):
                        child.parent = parent
            except SyntaxError:
                self.tree = None
        self._funcs = []
        self.consts = {}
        if self.tree:
            self._funcs = [n for n in ast.walk(self.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            counts = {}
            for n in self.tree.body:
                if isinstance(n, ast.Assign):
                    for t in n.targets:
                        if isinstance(t, ast.Name):
                            counts[t.id] = counts.get(t.id, 0) + 1
                            if isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                                self.consts[t.id] = n.value.value
            self.consts = {k: v for k, v in self.consts.items() if counts.get(k) == 1}
        self._env_cache = {}

    # ---------------------------------------------------------------- basics
    @property
    def is_test(self) -> bool:
        return is_test_path(self.path)

    def code(self, line: int, end: int | None = None, limit: int = 300) -> str:
        end = end or line
        seg = " ".join(l.strip() for l in self.lines[max(line - 1, 0):end])
        return seg[:limit]

    def line_text(self, n: int) -> str:
        return self.lines[n - 1].strip() if 0 < n <= len(self.lines) else ""

    def enclosing_function(self, line: int):
        best = None
        for f in self._funcs:
            if f.lineno <= line <= (f.end_lineno or f.lineno):
                if best is None or f.lineno >= best.lineno:
                    best = f
        return best

    def nodes_between(self, start: int, end: int, types):
        if not self.tree:
            return []
        return [n for n in ast.walk(self.tree)
                if isinstance(n, types) and hasattr(n, "lineno") and start <= n.lineno <= end]

    def in_main_guard(self, node) -> bool:
        cur = node
        while hasattr(cur, "parent"):
            cur = cur.parent
            if isinstance(cur, ast.If) and "__name__" in ast.unparse(cur.test) and "__main__" in ast.unparse(cur.test):
                return True
        return False

    # ---------------------------------------------------------------- routes
    def route_info(self, func):
        if func is None:
            return None
        route = None
        decos = []
        roles = []
        for d in func.decorator_list:
            if isinstance(d, ast.Call):
                name = dotted(d.func)
                if name.endswith(".route") or name == "route":
                    path = d.args[0].value if d.args and isinstance(d.args[0], ast.Constant) else ""
                    methods = ["GET"]
                    for kw in d.keywords:
                        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                            methods = [e.value for e in kw.value.elts if isinstance(e, ast.Constant)]
                    route = {"path": path, "methods": methods}
                    continue
                decos.append(name)
                if name.split(".")[-1] == "role_required":
                    roles += [a.value for a in d.args if isinstance(a, ast.Constant)]
            else:
                decos.append(dotted(d))
        if route is None:
            return None
        conv = {}
        for c, p in PARAM_RE.findall(route["path"]):
            conv[p] = c or "string"
        names = [d.split(".")[-1] for d in decos]
        if roles:
            auth = "role:" + "/".join(roles)
        elif "login_required" in names:
            auth = "authenticated"
        else:
            auth = "anonymous"
        return {**route, "converters": conv, "decorators": names, "roles": roles, "auth": auth}

    def precondition(self, func) -> dict:
        ri = self.route_info(func)
        if not ri:
            return {"auth": "unknown", "text": "not a route handler (helper function)", "route": None}
        text = {"anonymous": "no login required (anonymous request)",
                "authenticated": "any logged-in user"}.get(ri["auth"],
                                                           "logged-in user with role " + ri["auth"].split(":", 1)[1] if ":" in ri["auth"] else ri["auth"])
        return {"auth": ri["auth"], "text": text, "route": ri}

    # ---------------------------------------------------------------- taint
    def sources(self, node, env) -> list:
        out = []
        if node is None:
            return out
        if isinstance(node, ast.Call):
            fname = dotted(node.func).split(".")[-1]
            if fname in SANITIZERS:
                return []
            if isinstance(node.func, ast.Attribute) and node.func.attr in DB_READS:
                out.append(("db", node.lineno, f"database read: {self.line_text(node.lineno)[:70]}"))
        if isinstance(node, ast.Name):
            if node.id == "request":
                out.append(("request", node.lineno, f"request data: {self.line_text(node.lineno)[:70]}"))
            elif node.id in env:
                out.extend(env[node.id])
        for ch in ast.iter_child_nodes(node):
            out.extend(self.sources(ch, env))
        seen, uniq = set(), []
        for s in out:
            if (s[0], s[1]) not in seen:
                seen.add((s[0], s[1]))
                uniq.append(s)
        return uniq

    def env(self, func) -> dict:
        key = id(func)
        if key in self._env_cache:
            return self._env_cache[key]
        env = {}
        ri = self.route_info(func)
        if ri:
            for p, c in ri["converters"].items():
                if c not in SAFE_CONVERTERS:
                    env[p] = [("request", func.lineno, f"route parameter <{c}:{p}> (attacker-chosen string)")]
        stmts = sorted([n for n in ast.walk(func) if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.For))],
                       key=lambda n: n.lineno)
        for _ in range(3):
            for n in stmts:
                if isinstance(n, ast.For):
                    value, targets = n.iter, [n.target]
                elif isinstance(n, ast.Assign):
                    value, targets = n.value, n.targets
                elif isinstance(n, ast.AugAssign):
                    value, targets = n.value, [n.target]
                else:
                    value, targets = n.value, [n.target]
                srcs = self.sources(value, env)
                if not srcs:
                    continue
                for t in targets:
                    for nm in ast.walk(t):
                        if isinstance(nm, ast.Name):
                            cur = env.setdefault(nm.id, [])
                            for s in srcs:
                                if s not in cur:
                                    cur.append(s)
        self._env_cache[key] = env
        return env

    def calls(self, func, names: set):
        scope = func if func is not None else self.tree
        if scope is None:
            return []
        return [n for n in ast.walk(scope) if isinstance(n, ast.Call) and dotted(n.func).split(".")[-1] in names]

    def assignment_of(self, func, name: str, before_line: int):
        """Latest simple assignment `name = <expr>` before a line inside func."""
        best = None
        scope = func if func is not None else self.tree
        if scope is None:
            return None
        for n in ast.walk(scope):
            if isinstance(n, ast.Assign) and n.lineno <= before_line:
                for t in n.targets:
                    if isinstance(t, ast.Name) and t.id == name and (best is None or n.lineno >= best.lineno):
                        best = n
        return best.value if best else None


def summarize_sources(srcs: list, limit: int = 3) -> str:
    return "; ".join(f"line {ln}: {desc}" for _, ln, desc in srcs[:limit])

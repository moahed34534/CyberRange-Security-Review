"""Built-in AST scanner ("builtin-ast"): an offline safety net for when Bandit/Semgrep are missing.

It emits *candidates* in the same RawFinding shape as the external tools; the contextual
validators (validate.py) then confirm or refute them. It is deliberately NOT counted as an
independent scanner when confidence is scored (it shares the AST helpers with the validators),
so it can never inflate confidence by "agreeing" with itself.
"""
from __future__ import annotations

import ast
import re

from . import __version__
from .context import FileContext, dotted
from .models import RawFinding, ScannerStatus
from .validate import _is_formatted, _looks_sql

NAME = "builtin-ast"
SECRET_NAME = re.compile(r"(secret|passw(or)?d|token|api[_-]?key|private[_-]?key)", re.I)
PRIV_FIELDS = {"role", "is_admin", "admin", "is_staff", "privilege", "permissions"}
SAFE_RE = re.compile(r"\{\{[^}]*\|\s*safe\b")   # only inside a {{ ... }} expression, so docs/regex strings do not match


def _mk(ctx, rule, cls, line, end, msg, severity="medium", confidence="low", cwe=()):
    return RawFinding(scanner=NAME, rule_id=f"builtin.{rule}", title=rule.replace("-", " "), file=ctx.path,
                      line=line, end_line=max(line, end), message=msg, severity=severity, confidence=confidence,
                      cwe=list(cwe), vuln_class=cls, snippet=ctx.code(line, max(line, end), 200))


def _contains(node, name) -> bool:
    return any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(node))


def _scan_py(ctx: FileContext) -> list:
    out = []
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.Call):
            fn = dotted(node.func)
            last = fn.split(".")[-1]
            func = ctx.enclosing_function(node.lineno)
            if isinstance(node.func, ast.Attribute) and last.startswith("execute") and node.args:
                a0 = node.args[0]
                start = None
                if _is_formatted(a0) and _looks_sql(a0):
                    start = a0.lineno
                elif isinstance(a0, ast.Name):
                    asg = ctx.assignment_of(func, a0.id, node.lineno)
                    if asg is not None and _is_formatted(asg) and _looks_sql(asg):
                        start = asg.lineno
                if start:
                    out.append(_mk(ctx, "string-built-query", "sql_injection", start, node.end_lineno,
                                   "SQL statement is built by string formatting instead of bound parameters.",
                                   "high", "medium", [89]))
            if last == "render_template_string" and node.args and not isinstance(node.args[0], ast.Constant):
                out.append(_mk(ctx, "render-template-string-nonliteral", "ssti", node.lineno, node.end_lineno,
                               "render_template_string() receives a non-literal template source.", "high", "low", [1336]))
            if last in ("page", "render_template_string") and node.args:
                srcs = ctx.sources(node.args[0], ctx.env(func) if func else {})
                if any(s[0] in ("request", "db") for s in srcs):
                    out.append(_mk(ctx, "tainted-html-sink", "xss", node.lineno, node.end_lineno,
                                   "Request or database data reaches HTML/template text without escaping.", "medium", "low", [79]))
            if last == "send_file" and node.args and not isinstance(node.args[0], ast.Constant):
                out.append(_mk(ctx, "send-file-dynamic", "path_traversal", node.lineno, node.end_lineno,
                               "send_file() is called with a computed path.", "high", "low", [22]))
            if isinstance(node.func, ast.Attribute) and last == "save" and node.args and func is not None \
                    and "request.files" in ast.unparse(func) and not isinstance(node.args[0], ast.Constant):
                out.append(_mk(ctx, "unsanitised-save", "unrestricted_upload", node.lineno, node.end_lineno,
                               "Uploaded file is saved to a computed path.", "high", "low", [434]))
            if last == "run":
                kw = {k.arg: k.value for k in node.keywords}
                if isinstance(kw.get("debug"), ast.Constant) and kw["debug"].value is True:
                    out.append(_mk(ctx, "flask-debug-true", "debug_enabled", node.lineno, node.end_lineno,
                                   "Flask is started with debug=True.", "high", "high", [489]))
                if isinstance(kw.get("host"), ast.Constant) and kw["host"].value == "0.0.0.0":
                    out.append(_mk(ctx, "bind-all-interfaces", "network_exposure", node.lineno, node.end_lineno,
                                   "Server binds to 0.0.0.0.", "medium", "medium", [605]))
            shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
            if (fn.startswith("subprocess.") and shell) or fn in ("os.system", "os.popen"):
                out.append(_mk(ctx, "shell-command", "command_injection", node.lineno, node.end_lineno,
                               "Command is executed through a shell.", "high", "medium", [78]))
        elif isinstance(node, ast.Assign):
            tgt = node.targets[0]
            key = None
            if isinstance(tgt, ast.Subscript) and isinstance(tgt.slice, ast.Constant):
                key = str(tgt.slice.value)
            elif isinstance(tgt, ast.Name):
                key = tgt.id
            v = node.value
            lit = isinstance(v, ast.Constant) and isinstance(v.value, str) and len(v.value) >= 6
            dflt = (isinstance(v, ast.Call) and dotted(v.func).split(".")[-1] in ("get", "getenv") and len(v.args) >= 2
                    and isinstance(v.args[1], ast.Constant) and isinstance(v.args[1].value, str)
                    and len(v.args[1].value) >= 6)       # `.get("password", "")` is an empty default, not a secret
            if key and SECRET_NAME.search(key) and (lit or dflt):
                out.append(_mk(ctx, "flask-secret-key-literal", "hardcoded_secret", node.lineno, node.end_lineno,
                               f"`{key}` is a literal or has a literal fallback committed in source.", "high", "medium", [798]))
            req_value = any(isinstance(n, ast.Name) and n.id == "request" for n in ast.walk(v))
            names = {c.value for c in ast.walk(v) if isinstance(c, ast.Constant) and isinstance(c.value, str)}
            if req_value and names & PRIV_FIELDS:
                out.append(_mk(ctx, "privileged-field-from-request", "mass_assignment", node.lineno, node.end_lineno,
                               "A privilege-related field is read from the request.", "high", "low", [915]))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            for m in SAFE_RE.finditer(node.value):
                ln = node.lineno + node.value[:m.start()].count("\n")
                out.append(_mk(ctx, "jinja-safe-filter", "xss", ln, ln,
                               "`|safe` disables Jinja auto-escaping.", "medium", "low", [79]))
    return out


def _scan_template(ctx: FileContext) -> list:
    return [_mk(ctx, "jinja-safe-filter", "xss", i, i, "`|safe` disables Jinja auto-escaping.", "medium", "low", [79])
            for i, line in enumerate(ctx.lines, 1) if SAFE_RE.search(line)]


def run_builtin(files: list, cwd: str = ".", **_):
    st = ScannerStatus(NAME, "ok", files=list(files), version=f"agent {__version__}")
    targets = [f for f in files if f.endswith((".py", ".html", ".j2", ".jinja2"))]
    if not targets:
        st.status, st.detail = "skipped", "No changed Python/template files."
        return st, []
    raws, bad = [], []
    for path in targets:
        try:
            ctx = FileContext(path, cwd)
            if path.endswith(".py"):
                if ctx.tree is None:
                    bad.append(path)
                    continue
                raws += _scan_py(ctx)
            else:
                raws += _scan_template(ctx)
        except Exception as exc:  # noqa: BLE001 - one bad file must not stop the review
            bad.append(f"{path} ({type(exc).__name__})")
    if bad:
        st.status, st.detail = "partial", "could not analyse: " + ", ".join(bad)
    st.raw_count = len(raws)
    return st, raws

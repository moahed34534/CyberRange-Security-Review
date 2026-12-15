"""Contextual validation: read the code around a finding and decide whether it is real.

Each validator returns a Validation:
  verdict   actionable | needs_review | likely_false_positive
  taint     request | stored | none | unknown   (where the dangerous value comes from)
  evidence  human-readable facts the verdict is based on
  mitigated True when a protective control was found in the code
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field

from .context import FileContext, dotted, summarize_sources

SQL_WORDS = ("select ", "insert ", "update ", "delete ", "create ", "drop ", "replace ")


@dataclass
class Validation:
    verdict: str = "needs_review"
    taint: str = "unknown"
    evidence: list = field(default_factory=list)
    mitigated: bool = False
    privileged_only: bool = False
    anonymous: bool = False
    severity_override: str | None = None
    note: str = ""


def _taint_kind(srcs):
    if any(s[0] == "request" for s in srcs):
        return "request"
    if any(s[0] == "db" for s in srcs):
        return "stored"
    return "none"


def _precondition(ctx, func, v: Validation):
    pre = ctx.precondition(func)
    v.evidence.append(f"Reachable by: {pre['text']}" + (f" (route `{pre['route']['path']}`)" if pre["route"] else "."))
    v.anonymous = pre["auth"] == "anonymous"
    v.privileged_only = pre["auth"].startswith("role:")
    return pre


def _is_formatted(node) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(x, ast.FormattedValue) for x in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        return any(isinstance(n, ast.Constant) and isinstance(n.value, str) for n in ast.walk(node))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)
    return False


def _looks_sql(node) -> bool:
    text = " ".join(n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)).lower()
    return any(w in text for w in SQL_WORDS)


# ------------------------------------------------------------------ SQL injection
def v_sql(ctx: FileContext, f) -> Validation:
    v = Validation()
    func = ctx.enclosing_function(f.line)
    pre = _precondition(ctx, func, v)
    env = ctx.env(func) if func else {}
    nodes = ctx.nodes_between(f.line, f.end_line + 1, (ast.JoinedStr, ast.BinOp, ast.Call))
    built = [n for n in nodes if _is_formatted(n) and _looks_sql(n)]
    # Fall back to execute(<name>) -> resolve the name
    if not built:
        for call in [n for n in nodes if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr.startswith("execute")]:
            if not call.args:
                continue
            arg = call.args[0]
            if isinstance(arg, ast.Name):
                if arg.id in ctx.consts:
                    ok = "?" in ctx.consts[arg.id] or "%s" not in ctx.consts[arg.id]
                    v.verdict, v.taint, v.mitigated = "likely_false_positive", "none", True
                    v.evidence.append(f"`{arg.id}` is a module-level constant SQL string (no interpolation); values are bound separately ({'parameters passed' if len(call.args) > 1 else 'no parameters needed'}).")
                    return v
                val = ctx.assignment_of(func, arg.id, call.lineno)
                if val is not None and _is_formatted(val):
                    built.append(val)
                elif val is not None and isinstance(val, ast.Constant):
                    v.verdict, v.taint, v.mitigated = "likely_false_positive", "none", True
                    v.evidence.append(f"`{arg.id}` is assigned a constant SQL string at line {val.lineno}; no untrusted data is interpolated.")
                    return v
            elif isinstance(arg, ast.Constant):
                v.verdict, v.taint, v.mitigated = "likely_false_positive", "none", True
                v.evidence.append("execute() receives a constant SQL literal"
                                  + (" with bound parameters." if len(call.args) > 1 else "."))
                return v
    if not built:
        v.evidence.append("Could not locate a string-built query near the flagged line; manual review needed.")
        return v
    node = built[0]
    pieces = []
    if isinstance(node, ast.JoinedStr):
        pieces = [x.value for x in node.values if isinstance(x, ast.FormattedValue)]
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        pieces = list(node.right.elts) if isinstance(node.right, ast.Tuple) else [node.right]
    elif isinstance(node, ast.BinOp):
        pieces = [n for n in (node.left, node.right) if not isinstance(n, ast.Constant)]
    elif isinstance(node, ast.Call):
        pieces = list(node.args) + [k.value for k in node.keywords]
    srcs = []
    for p in pieces:
        srcs += ctx.sources(p, env)
    v.taint = _taint_kind(srcs)
    v.evidence.append(f"Query is built by string formatting at line {node.lineno}: `{ctx.code(node.lineno, node.end_lineno)[:140]}`")
    if v.taint == "request":
        v.verdict = "actionable"
        v.evidence.append("Attacker-controlled input is interpolated into the SQL text -> " + summarize_sources([s for s in srcs if s[0] == "request"]))
        qcode = ctx.code(node.lineno, node.end_lineno).lower()
        fsrc = ast.unparse(func) if func else ""
        if (func and func.name in ("login", "signin", "authenticate")) or ("from users" in qcode and "check_password_hash" in fsrc):
            v.note = "auth_query"
    elif v.taint == "stored":
        v.verdict = "needs_review"
        v.evidence.append("Interpolated values come from earlier database reads (second-order injection possible): " + summarize_sources(srcs))
    else:
        v.verdict = "needs_review"
        v.evidence.append("No attacker-controlled source found for the interpolated values (constants or integer-typed route parameters); still bad practice, but not demonstrably exploitable.")
    return v


# ------------------------------------------------------------------ XSS / SSTI
def v_xss(ctx: FileContext, f) -> Validation:
    v = Validation()
    if ctx.is_test:
        v.verdict, v.taint, v.mitigated = "likely_false_positive", "none", True
        v.evidence.append(f"Located in test code (`{f.file}`): template text there is test data, not served to users.")
        return v
    func = ctx.enclosing_function(f.line)
    rules = {s["rule_id"].split(".")[-1] for s in f.sources}
    if "jinja-safe-filter" in rules:
        return _v_safe_filter(ctx, f, func)
    pre = _precondition(ctx, func, v)
    env = ctx.env(func) if func else {}
    sinks = [n for n in ctx.nodes_between(f.line, f.end_line, (ast.Call,)) if dotted(n.func).split(".")[-1] in ("page", "render_template_string") and n.args]
    srcs = []
    for s in sinks:
        srcs += ctx.sources(s.args[0], env)
    v.taint = _taint_kind(srcs)
    if v.taint == "request":
        v.verdict = "actionable"
        v.evidence.append("Request data reaches HTML/template text without escaping -> " + summarize_sources([s for s in srcs if s[0] == "request"]))
        v.evidence.append("`page()` compiles its argument as a Jinja template, so the same flaw also allows template injection (`{{7*7}}`).")
    elif v.taint == "stored":
        v.verdict = "needs_review"
        v.evidence.append("Database-sourced values are concatenated into HTML without escaping -> " + summarize_sources([s for s in srcs if s[0] == "db"]))
        v.evidence.append("Exploitable only if a user can store markup in those fields (check who can write them).")
    else:
        v.verdict = "needs_review"
        v.evidence.append("No attacker-controlled source detected in this function; confirm callers.")
    return v


def _v_safe_filter(ctx, f, func) -> Validation:
    v = Validation()
    snippet = f.sources[0].get("snippet") or ctx.code(f.line, f.end_line)
    import re
    m = re.search(r"\{\{\s*([\w\.\[\]'\"]+)\s*\|\s*safe", snippet)
    expr = m.group(1) if m else "?"
    root = expr.split(".")[0].split("[")[0]
    v.evidence.append(f"`{{{{ {expr}|safe }}}}` disables auto-escaping for `{expr}`.")
    if func is not None:
        _precondition(ctx, func, v)
        srcs = ctx.env(func).get(root, [])
        v.taint = _taint_kind(srcs)
        if srcs:
            v.evidence.append(f"`{root}` is derived from: {summarize_sources(srcs)}")
    if v.taint == "request":
        v.verdict = "actionable"
    elif v.taint == "stored":
        v.verdict = "needs_review"
        v.evidence.append("Stored XSS if the field can contain user-authored markup (e.g. challenge descriptions written by authors).")
    else:
        v.verdict = "needs_review"
        v.evidence.append(f"`{root}` is not tied to a request or database source in this file. In a base layout this usually passes through already-rendered HTML; whether it is safe depends on how callers build that HTML (see related XSS findings).")
    return v


def v_ssti(ctx: FileContext, f) -> Validation:
    """Judge every render_template_string() on the flagged lines and keep the riskiest verdict
    (a safe outer call must not hide a dangerous nested one)."""
    func = ctx.enclosing_function(f.line)
    calls = [n for n in ctx.nodes_between(f.line, f.end_line, (ast.Call,)) if dotted(n.func).split(".")[-1] == "render_template_string" and n.args]
    if not calls:
        v = Validation()
        v.evidence.append("Could not locate render_template_string() call.")
        return v
    order = {"actionable": 0, "needs_review": 1, "likely_false_positive": 2}
    results = [_ssti_call(ctx, f, func, c) for c in calls]
    best = min(results, key=lambda r: order[r.verdict])
    if len(results) > 1:
        best.evidence.append(f"{len(results)} render_template_string() calls on these lines were assessed; the riskiest verdict is reported.")
    return best


def _ssti_call(ctx, f, func, call) -> Validation:
    v = Validation()
    arg = call.args[0]
    if isinstance(arg, ast.Name) and arg.id in ctx.consts:
        v.verdict, v.taint, v.mitigated = "likely_false_positive", "none", True
        v.evidence.append(f"Template source `{arg.id}` is a module-level constant string (never reassigned); user data is passed as variables, so it is not compiled as template code.")
        return v
    if isinstance(arg, ast.Constant):
        v.verdict, v.taint, v.mitigated = "likely_false_positive", "none", True
        v.evidence.append("Template source is a string literal.")
        return v
    params = {a.arg for a in func.args.args} if func else set()
    if isinstance(arg, ast.Name) and arg.id in params and func is not None:
        _precondition(ctx, func, v)
        v.evidence.append(f"Template source is the parameter `{arg.id}` of helper `{func.name}()`; the risk depends on its call sites.")
        req, stored, const, dyn = [], [], 0, 0
        for c in [n for n in ast.walk(ctx.tree) if isinstance(n, ast.Call) and dotted(n.func) == func.name and n.args]:
            first = c.args[0]
            caller = ctx.enclosing_function(c.lineno)
            env = ctx.env(caller) if caller else {}
            if isinstance(first, ast.Constant):
                const += 1
                continue
            srcs = ctx.sources(first, env)
            dyn += 1
            (req if any(s[0] == "request" for s in srcs) else stored if any(s[0] == "db" for s in srcs) else []).append(c.lineno)
        v.evidence.append(f"Call sites: {const} pass a literal, {dyn} pass built strings.")
        if req:
            v.verdict, v.taint = "actionable", "request"
            v.evidence.append(f"Request data reaches the template source at call site line(s) {', '.join(map(str, req))} (attacker can submit `{{{{...}}}}` expressions).")
        elif stored:
            v.verdict, v.taint = "needs_review", "stored"
            v.evidence.append(f"Database-sourced text reaches the template source at line(s) {', '.join(map(str, stored))}; exploitable if users can store `{{{{...}}}}` in those fields.")
        elif dyn == 0:
            v.verdict, v.taint, v.mitigated = "likely_false_positive", "none", True
            v.evidence.append("All call sites in this file pass literal templates.")
        else:
            v.verdict, v.taint = "needs_review", "none"
            v.evidence.append("Dynamic strings reach the helper but no attacker-controlled source was traced.")
        return v
    v.evidence.append("Non-literal template source; trace its origin manually.")
    return v


# ------------------------------------------------------------------ path traversal / upload
def v_path(ctx: FileContext, f) -> Validation:
    v = Validation()
    func = ctx.enclosing_function(f.line)
    _precondition(ctx, func, v)
    guards = {dotted(c.func).split(".")[-1] for c in ctx.calls(func, {"send_from_directory", "safe_join", "secure_filename", "realpath", "commonpath", "relative_to", "resolve"})}
    contains = bool(ctx.calls(func, {"startswith", "commonpath", "relative_to", "is_relative_to"}))
    if guards & {"send_from_directory", "safe_join", "secure_filename"} or ({"realpath", "resolve"} & guards and contains):
        v.verdict, v.mitigated, v.taint = "likely_false_positive", True, "none"
        v.evidence.append("Containment control present in the function: " + ", ".join(sorted(guards)) + ".")
        return v
    sends = [n for n in ctx.nodes_between(f.line, f.end_line, (ast.Call,)) if dotted(n.func).split(".")[-1] == "send_file" and n.args]
    env = ctx.env(func) if func else {}
    srcs = ctx.sources(sends[0].args[0], env) if sends else []
    v.taint = _taint_kind(srcs)
    exists = ctx.calls(func, {"exists", "isfile"})
    if v.taint == "request":
        v.verdict = "actionable"
        v.evidence.append("Attacker-controlled path reaches send_file() -> " + summarize_sources(srcs))
        v.evidence.append("No `send_from_directory`, `secure_filename` or realpath+prefix check found.")
        if exists:
            v.evidence.append("`os.path.exists()` only checks existence; it does not restrict the directory, so it is not a mitigation.")
    else:
        v.verdict = "needs_review"
        v.evidence.append("send_file() receives a computed path; no attacker-controlled source traced in this function.")
    return v


def v_upload(ctx: FileContext, f) -> Validation:
    v = Validation()
    func = ctx.enclosing_function(f.line)
    _precondition(ctx, func, v)
    if ctx.calls(func, {"secure_filename"}):
        v.verdict, v.mitigated, v.taint = "likely_false_positive", True, "none"
        v.evidence.append("`secure_filename()` is applied in this function.")
        return v
    env = ctx.env(func) if func else {}
    saves = [n for n in ctx.nodes_between(f.line, f.end_line, (ast.Call,)) if isinstance(n.func, ast.Attribute) and n.func.attr == "save" and n.args]
    srcs = ctx.sources(saves[0].args[0], env) if saves else []
    v.taint = _taint_kind(srcs)
    if v.taint == "request":
        v.verdict = "actionable"
        v.evidence.append("Client-supplied filename reaches save() unsanitised -> " + summarize_sources(srcs))
        v.evidence.append("No `secure_filename()` call, extension allow-list or containment check in the function.")
    else:
        v.verdict = "needs_review"
        v.evidence.append("save() path not traced to the upload; review manually.")
    return v


# ------------------------------------------------------------------ authz / secrets / config
def v_mass(ctx: FileContext, f) -> Validation:
    v = Validation()
    func = ctx.enclosing_function(f.line)
    _precondition(ctx, func, v)
    if func is None:
        return v
    var = None
    for a in ctx.nodes_between(f.line, f.end_line, (ast.Assign,)):
        if isinstance(a.targets[0], ast.Name):
            var = a.targets[0].id
    writes = []
    for c in ctx.calls(func, {"execute"}):
        text = ast.unparse(c)
        if var and var in text and ("update " in text.lower() or "insert " in text.lower()):
            writes.append(c.lineno)
    compares = [n for n in ast.walk(func) if isinstance(n, ast.Compare) and var and var in ast.unparse(n)]
    session_role = "session" in ast.unparse(func) and "role" in ast.unparse(func).replace(var or "", "")
    v.taint = "request"
    if writes:
        v.evidence.append(f"`{var}` comes from the request (line {f.line}) and is written to the database at line {writes[0]} with no authorisation check on the caller.")
    if compares:
        v.verdict = "needs_review"
        v.mitigated = True
        v.evidence.append(f"`{var}` is compared against fixed values at line {compares[0].lineno}; verify the allowed set excludes privileged roles.")
    elif writes:
        v.verdict = "actionable"
        v.evidence.append("No allow-list, role comparison or `abort(403)` found for this value.")
    else:
        v.verdict = "needs_review"
        v.evidence.append("The value is read from the request but no database write was traced; confirm how it is used.")
    return v


def v_secret(ctx: FileContext, f) -> Validation:
    v = Validation()
    func = ctx.enclosing_function(f.line)
    rules = {s["rule_id"].split(".")[-1] for s in f.sources}
    if ctx.is_test:
        v.verdict, v.taint, v.mitigated = "likely_false_positive", "none", True
        v.evidence.append(f"Located in test code (`{f.file}`): the literal is a throw-away value used only by the test client, not by the deployed app.")
        return v
    if "ctf-flag-literal" in rules:
        v.evidence.append(f"CTF flag literal at line {f.line}" + (f" inside `{func.name}()`." if func else "."))
        if func and func.name in ("setup", "seed", "init_db", "create_demo_data"):
            v.evidence.append("Used to seed demo challenges, so it is expected demo data, but anyone who can read the source (e.g. through a file-read bug) can solve every challenge.")
            v.note = "seed"
        v.verdict = "needs_review"
        return v
    code = ctx.code(f.line, f.end_line)
    if "environ" in code or "getenv" in code:
        v.evidence.append("The key is read from the environment but falls back to a literal committed in source; if the variable is missing the app silently runs with a publicly known key.")
    else:
        v.evidence.append("The secret value is a literal committed in source.")
    v.evidence.append(f"Code: `{code[:140]}`")
    v.verdict = "actionable"
    v.taint = "none"
    return v


def v_debug(ctx: FileContext, f) -> Validation:
    v = Validation()
    calls = [n for n in ctx.nodes_between(f.line, f.end_line, (ast.Call,)) if dotted(n.func).endswith(".run") or dotted(n.func) == "run"]
    host, guarded = None, False
    if calls:
        c = calls[0]
        guarded = ctx.in_main_guard(c)
        for kw in c.keywords:
            if kw.arg == "host" and isinstance(kw.value, ast.Constant):
                host = kw.value.value
    loop = host in ("127.0.0.1", "localhost", "::1")
    v.evidence.append(f"`app.run(debug=True)` at line {f.line}; guarded by `if __name__ == '__main__'`: {guarded}; host: {host or 'default (127.0.0.1)'}.")
    if (guarded or ctx.is_test) and (loop or host is None):
        v.verdict, v.taint, v.mitigated = "actionable", "none", True
        v.severity_override = "low"
        v.evidence.append("Only active when the file is executed directly and bound to loopback, so exposure is limited to the local machine. It becomes serious if this entry point is used on a server or the host is changed to 0.0.0.0.")
    else:
        v.verdict = "actionable"
        v.evidence.append("Debug mode is enabled outside a dev-only entry point or on a non-loopback interface.")
    return v


def v_network(ctx: FileContext, f) -> Validation:
    v = Validation()
    func = ctx.enclosing_function(f.line)
    nodes = ctx.nodes_between(f.line, f.end_line, (ast.Call,))
    guarded = any(ctx.in_main_guard(n) for n in nodes)
    v.evidence.append(f"Binds to all interfaces at line {f.line}; inside `__main__` guard: {guarded}.")
    v.verdict = "actionable" if not ctx.is_test else "likely_false_positive"
    return v


def v_dependency(ctx: FileContext, f) -> Validation:
    v = Validation(verdict="actionable", taint="none")
    pkgs = {(s["extra"].get("package"), s["extra"].get("version")) for s in f.sources}
    for s in f.sources:
        ex = s["extra"]
        fixes = ", ".join(ex.get("fix_versions") or []) or "no fixed version listed"
        v.evidence.append(f"{ex.get('package')} {ex.get('version')} is affected by {s['rule_id']} (fixed in: {fixes}).")
    pkg = next(iter(pkgs))[0] if pkgs else ""
    v.evidence.append("Advisory match comes from the PyPI/OSV vulnerability database. Reachability of the vulnerable code path in this app was NOT analysed.")
    v.note = "dev" if (pkg or "").lower() in __import__("security_agent.knowledge", fromlist=["x"]).DEV_ONLY_PACKAGES else ""
    return v


def v_generic(ctx: FileContext, f) -> Validation:
    v = Validation()
    ids = {s["rule_id"] for s in f.sources}
    if ctx.is_test:
        v.verdict, v.mitigated = "likely_false_positive", True
        v.evidence.append(f"Finding is in test code (`{f.file}`); rule(s) {', '.join(sorted(ids))} are expected noise there (e.g. `assert` is the pytest idiom).")
        return v
    v.evidence.append("No class-specific validator exists for this rule; the scanner's own assessment is reported unchanged.")
    return v


def v_command(ctx: FileContext, f) -> Validation:
    v = Validation()
    if ctx.is_test:
        return v_generic(ctx, f)
    calls = [n for n in ctx.nodes_between(f.line, f.end_line, (ast.Call,)) if dotted(n.func).startswith("subprocess.") or dotted(n.func).split(".")[-1] in ("system", "popen")]
    imports = ctx.nodes_between(f.line, f.end_line, (ast.Import, ast.ImportFrom))
    if not calls:
        if imports:
            v.verdict, v.taint, v.mitigated = "likely_false_positive", "none", True
            v.evidence.append("This line only imports `subprocess`; the risk lies in how it is called (see call-site findings).")
        else:
            v.evidence.append("Could not locate the process-spawning call; manual review needed.")
        return v
    c = calls[0]
    shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in c.keywords)
    func = ctx.enclosing_function(f.line)
    env = ctx.env(func) if func else {}
    srcs = ctx.sources(c.args[0], env) if c.args else []
    v.taint = _taint_kind(srcs)
    if shell or dotted(c.func).endswith("system"):
        v.verdict = "actionable" if v.taint == "request" else "needs_review"
        v.evidence.append("Command is run through a shell (`shell=True`/os.system), so metacharacters in any interpolated value are interpreted.")
        if srcs:
            v.evidence.append("Value flows from: " + summarize_sources(srcs))
        return v
    if c.args and isinstance(c.args[0], (ast.List, ast.Tuple)) or c.args and isinstance(c.args[0], ast.Name):
        v.verdict, v.mitigated = "likely_false_positive" if v.taint != "request" else "needs_review", True
        v.evidence.append("Process is started with an argument list and without a shell, so input cannot add extra commands (argument injection is still possible if a value is attacker-controlled)."
                          + (" Attacker-controlled data reaches the arguments: " + summarize_sources(srcs) if v.taint == "request" else " No attacker-controlled source traced."))
    else:
        v.evidence.append("Could not determine how the command is built; manual review needed.")
    return v


VALIDATORS = {
    "sql_injection": v_sql, "xss": v_xss, "ssti": v_ssti, "path_traversal": v_path,
    "unrestricted_upload": v_upload, "mass_assignment": v_mass, "hardcoded_secret": v_secret,
    "debug_enabled": v_debug, "command_injection": v_command, "network_exposure": v_network, "vulnerable_dependency": v_dependency,
}


def _import_only(finding) -> bool:
    """True when every contributing result is a Bandit import-only check (B401-B415)."""
    ids = [s.get("rule_id", "") for s in finding.sources]
    return bool(ids) and all(i.startswith("B4") and i[1:].isdigit() and 401 <= int(i[1:]) <= 415 for i in ids)


def validate(ctx: FileContext, finding) -> Validation:
    if _import_only(finding):
        return Validation(
            verdict="likely_false_positive", taint="none", mitigated=True,
            evidence=["Import-only check: importing a risky module is not a vulnerability by itself. "
                      "Any dangerous call is analysed by its own rule (e.g. shell=True, pickle.loads)."])
    fn = VALIDATORS.get(finding.vuln_class, v_generic)
    try:
        return fn(ctx, finding)
    except Exception as exc:  # noqa: BLE001 - a validator bug must not hide the finding
        return Validation(verdict="needs_review", evidence=[f"Automatic validation failed ({type(exc).__name__}: {exc}); manual review required."])

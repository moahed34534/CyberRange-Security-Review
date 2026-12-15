"""Unit tests for the security review agent. They do not need Bandit/Semgrep/pip-audit installed."""
import datetime as dt
import json

import pytest

from security_agent import fpstore, scanners
from security_agent.context import FileContext
from security_agent.correlate import correlate
from security_agent.diffparse import parse_unified_diff
from security_agent.models import RawFinding
from security_agent.pipeline import run_review
from security_agent.report import render_markdown, render_comment


DIFF = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -10,2 +10,3 @@ def x():
 keep
-old
+new1
+new2
@@ -30,0 +32,1 @@
+added
diff --git a/gone.py b/gone.py
--- a/gone.py
+++ /dev/null
@@ -1,1 +0,0 @@
-bye
"""


def test_diff_parser_returns_new_file_line_numbers_only():
    got = parse_unified_diff(DIFF)
    assert got == {"app.py": [11, 12, 32]}      # deleted file omitted, context lines not counted


def raw(scanner, rule, line, cls="sql_injection", end=None, **kw):
    return RawFinding(scanner=scanner, rule_id=rule, title=rule, file="app.py", line=line, end_line=end or line,
                      message="m", vuln_class=cls, **kw)


def test_correlation_merges_nearby_same_class_across_scanners():
    out = correlate([raw("bandit", "B608", 142), raw("semgrep", "r1", 143), raw("semgrep", "r2", 300)])
    assert len(out) == 2
    merged = next(f for f in out if f.line == 142)
    assert {s["scanner"] for s in merged.sources} == {"bandit", "semgrep"}


def test_correlation_keeps_different_classes_separate_but_related():
    out = correlate([raw("semgrep", "a", 10, cls="xss"), raw("semgrep", "b", 10, cls="ssti")])
    assert len(out) == 2 and all(f.related_ids for f in out)


def test_unavailable_scanner_is_reported_not_raised(monkeypatch):
    monkeypatch.setattr(scanners, "_binary", lambda name: None)
    for fn, files in ((scanners.run_bandit, ["a.py"]), (scanners.run_semgrep, ["a.py"]), (scanners.run_pip_audit, ["requirements.txt"])):
        st, found = fn(files)
        assert st.status == "unavailable" and found == [] and "not installed" in st.detail


def test_scanner_without_relevant_files_is_skipped():
    st, _ = scanners.run_bandit(["README.md"])
    assert st.status == "skipped"


# --------------------------------------------------------------- false-positive store
def entry(**over):
    e = {"id": "FP-0001", "scope": "exact", "file": "tests/t.py", "vuln_class": "hardcoded_secret",
         "fingerprint": "abc", "reason": "test key", "approved_by": "omar", "approved_at": "2026-12-12"}
    e.update(over)
    return e


def test_fp_entries_need_human_approval_and_tight_scope():
    store = {"entries": [entry(approved_by=""), entry(id="FP-2", file="*"), entry(id="FP-3", scope="global"),
                         entry(id="FP-4", expires="2020-01-01"), entry(id="FP-5")]}
    ok, warns = fpstore.validate_entries(store, dt.date(2026, 12, 12))
    assert [e["id"] for e in ok] == ["FP-5"] and len(warns) == 4


def test_fp_exact_scope_stops_matching_when_code_changes():
    class F:  # minimal finding stand-in
        file, vuln_class = "tests/t.py", "hardcoded_secret"
        fingerprint = fpstore.fingerprint("tests/t.py", "hardcoded_secret", "KEY = 'a'")
    e = entry(fingerprint=F.fingerprint)
    assert fpstore.match([e], F) is e
    F.fingerprint = fpstore.fingerprint("tests/t.py", "hardcoded_secret", "KEY = 'b'")
    assert fpstore.match([e], F) is None


def test_add_entry_requires_approver_and_reason(tmp_path):
    finding = {"file": "a.py", "vuln_class": "xss", "fingerprint": "f", "code": "c", "sources": []}
    with pytest.raises(ValueError):
        fpstore.add_entry(tmp_path / "s.json", finding, "why", "  ")
    with pytest.raises(ValueError):
        fpstore.add_entry(tmp_path / "s.json", finding, "", "omar")
    e = fpstore.add_entry(tmp_path / "s.json", finding, "why", "omar")
    assert json.loads((tmp_path / "s.json").read_text())["entries"][0]["id"] == e["id"]


# --------------------------------------------------------------- pipeline with fake scanners
VULN = '''import os
from flask import Flask, request
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret")
Q = "SELECT 1 WHERE id=?"

def login_required(f): return f

@app.route("/s")
def search():
    q = request.args.get("q", "")
    return db().execute("SELECT * FROM t WHERE a LIKE '%" + q + "%'")

@app.route("/ok")
@login_required
def ok():
    return db().execute(Q, (1,))
'''


@pytest.fixture
def project(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text(VULN)
    fake = lambda files, cwd=".", **_: (scanners.ScannerStatus("semgrep", "ok", files=files), [
        raw("semgrep", "tainted-query", 11),                  # real: request -> SQL
        raw("semgrep", "non-literal-query", 17),             # parameterised constant: false positive
        raw("semgrep", "outside", 4, cls="hardcoded_secret"),  # line 4 not changed in the "PR"
    ])
    monkeypatch.setitem(scanners.SCANNERS, "semgrep", fake)
    import security_agent.pipeline as pl
    monkeypatch.setitem(pl.SCANNERS, "semgrep", fake)
    return tmp_path


def test_pipeline_only_reports_changed_lines_and_validates_context(project):
    data = run_review(str(project), {"app.py": [11, 12, 17]}, scanners=["semgrep"], fp_path=project / "none.json")
    kinds = {(f["line"], f["verdict"]) for f in data["findings"]}
    assert (11, "actionable") in kinds                    # taint from request.args confirmed
    assert (17, "likely_false_positive") in kinds         # execute(CONSTANT, params)
    assert all(f["line"] != 4 for f in data["findings"])  # unchanged line ignored
    assert data["summary"]["dropped_outside_changed_lines"] == {"app.py": 1}
    f = next(f for f in data["findings"] if f["line"] == 11)
    assert f["review_status"] == "pending human review"
    assert f["stride"] and f["severity_rationale"] and f["confidence_rationale"] and f["evidence"]
    assert data["meta"]["agent_modifies_code"] is False


def test_pipeline_reports_scanner_failure_and_unscanned_files(project, monkeypatch):
    import security_agent.pipeline as pl
    broken = lambda files, cwd=".", **_: (scanners.ScannerStatus("semgrep", "error", detail="timed out"), [])
    monkeypatch.setitem(pl.SCANNERS, "semgrep", broken)
    (project / "x.js").write_text("1")
    data = run_review(str(project), {"app.py": [11], "x.js": [1]}, scanners=["semgrep"], fp_path=project / "none.json")
    assert any("timed out" in g for g in data["coverage_gaps"])
    assert {n["file"] for n in data["not_scanned"]} == {"app.py", "x.js"}
    md = render_markdown(data)
    assert "Not fully scanned" in md and "x.js" in md


def test_approved_fp_suppresses_only_matching_finding(project):
    data = run_review(str(project), {"app.py": [11, 17]}, scanners=["semgrep"], fp_path=project / "none.json")
    fp = next(f for f in data["findings"] if f["line"] == 17)
    store = project / "fp.json"
    fpstore.add_entry(store, fp, "constant SQL with bound parameter", "omar")
    again = run_review(str(project), {"app.py": [11, 17]}, scanners=["semgrep"], fp_path=store)
    assert [f["line"] for f in again["suppressed"]] == [17]
    assert [f["line"] for f in again["findings"]] == [11]
    # code on the flagged line changes -> suppression no longer applies
    (project / "app.py").write_text(VULN.replace("db().execute(Q, (1,))", "db().execute(Q, (2,))"))
    changed = run_review(str(project), {"app.py": [11, 17]}, scanners=["semgrep"], fp_path=store)
    assert changed["suppressed"] == []


def test_reports_render(project):
    data = run_review(str(project), {"app.py": [11, 17]}, scanners=["semgrep"], fp_path=project / "none.json")
    assert "Human-review status" in render_markdown(data)
    assert "security-review-agent" in render_comment(data)
    json.dumps(data)


def test_filecontext_taint_and_route_metadata(project):
    ctx = FileContext("app.py", str(project))
    fn = ctx.enclosing_function(11)
    assert ctx.route_info(fn)["auth"] == "anonymous"
    assert ctx.env(fn)["q"][0][0] == "request"
    assert ctx.route_info(ctx.enclosing_function(17))["auth"] == "authenticated"


def test_nested_dangerous_template_call_is_not_hidden_by_safe_outer_call(tmp_path, monkeypatch):
    src = '''from flask import Flask, request, render_template_string
app = Flask(__name__)
LAYOUT = "<html>{{ body|safe }}</html>"

def page(body, **kw):
    return render_template_string(LAYOUT, body=render_template_string(body, **kw))

@app.route("/s")
def s():
    q = request.args.get("q", "")
    return page("<p>" + q + "</p>")
'''
    (tmp_path / "app.py").write_text(src)
    import security_agent.pipeline as pl
    fake = lambda files, cwd=".", **_: (scanners.ScannerStatus("semgrep", "ok", files=files),
                                         [raw("semgrep", "render-template-string-nonliteral", 6, cls="ssti")])
    monkeypatch.setitem(pl.SCANNERS, "semgrep", fake)
    data = run_review(str(tmp_path), {"app.py": [6]}, scanners=["semgrep"], fp_path=tmp_path / "none.json")
    assert data["findings"][0]["verdict"] == "actionable"


# ----------------------------------------------------------------------------- builtin fallback scanner
from pathlib import Path  # noqa: E402

from security_agent.scanner_builtin import run_builtin  # noqa: E402

VULN_APP = '''
import os, subprocess
from flask import Flask, request, render_template_string

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-me")

@app.route("/export")
def export():
    fmt = request.args.get("fmt", "csv")
    rows = db().execute("SELECT * FROM users WHERE role='%s'" % fmt).fetchall()
    subprocess.check_output("echo " + fmt, shell=True)
    return render_template_string("<p>" + fmt + "</p>")

@app.route("/safe")
def safe():
    return db().execute("SELECT * FROM users WHERE id=?", (request.args.get("id"),)).fetchall()

def login_form():
    password = request.form.get("password", "")
    return password

if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=True)
'''


def _write(tmp_path, name, text):
    p = Path(tmp_path, name)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return name


def test_builtin_scanner_finds_core_issues_and_ignores_safe_code(tmp_path):
    name = _write(tmp_path, "app.py", VULN_APP)
    st, raws = run_builtin([name], cwd=str(tmp_path))
    assert st.status == "ok"
    classes = {r.vuln_class for r in raws}
    assert {"sql_injection", "ssti", "command_injection", "hardcoded_secret", "debug_enabled"} <= classes
    sql_lines = {r.line for r in raws if r.vuln_class == "sql_injection"}
    assert 11 in sql_lines and 17 not in sql_lines             # parameterised query is not flagged
    assert not any(r.vuln_class == "hardcoded_secret" and r.line == 21 for r in raws)   # .get("password", "") is not a secret


def test_builtin_findings_are_validated_and_sql_on_non_auth_route_has_no_spoofing(tmp_path):
    name = _write(tmp_path, "app.py", VULN_APP)
    data = run_review(str(tmp_path), {name: list(range(1, 30))}, scanners=["builtin-ast"])
    sqli = next(f for f in data["findings"] if f["vuln_class"] == "sql_injection")
    assert sqli["verdict"] == "actionable" and "request" in " ".join(sqli["evidence"]).lower()
    assert "Spoofing" not in {s["category"] for s in sqli["stride"]}      # regression: /export is not an auth query
    assert any("Fewer than two external scanners" in g for g in data["coverage_gaps"])


def test_builtin_does_not_inflate_confidence_as_independent_scanner(tmp_path):
    name = _write(tmp_path, "app.py", VULN_APP)
    data = run_review(str(tmp_path), {name: list(range(1, 30))}, scanners=["builtin-ast"])
    sqli = next(f for f in data["findings"] if f["vuln_class"] == "sql_injection")
    assert not any("independent scanners agree" in c for c in sqli["confidence_rationale"])


def test_login_query_still_gets_spoofing(tmp_path):
    src = '''
from flask import request
from werkzeug.security import check_password_hash
@app.route("/login", methods=["POST"])
def login():
    ident = request.form.get("identity")
    user = db().execute("SELECT * FROM users WHERE username = '%s'" % ident).fetchone()
    return check_password_hash(user["password_hash"], request.form.get("password"))
'''
    name = _write(tmp_path, "auth.py", src)
    data = run_review(str(tmp_path), {name: list(range(1, 12))}, scanners=["builtin-ast"])
    sqli = next(f for f in data["findings"] if f["vuln_class"] == "sql_injection")
    assert "Spoofing" in {s["category"] for s in sqli["stride"]}


def test_template_and_test_code_noise_is_not_reported(tmp_path):
    name = _write(tmp_path, "tests/test_x.py", 'T = "{{ x|safe }}"\n')
    data = run_review(str(tmp_path), {name: [1]}, scanners=["builtin-ast"])
    assert all(f["verdict"] == "likely_false_positive" for f in data["findings"])
    doc = _write(tmp_path, "security_agent/doc.py", 'X = "regex: \\\\|safe"\n')
    assert run_builtin([doc], cwd=str(tmp_path))[1] == []


def test_pip_audit_attributes_duplicate_pin_to_audited_version_line():
    lines = ["Flask==3.1.0", "Werkzeug==3.1.3", "pytest==8.3.4", "flask==2.0.1"]
    assert scanners._dep_line(lines, "flask", "2.0.1") == 4     # the changed line, not the first match
    assert scanners._dep_line(lines, "flask", "3.1.0") == 1
    assert scanners._dep_line(lines, "flask", None) == 1
    assert scanners._dep_line(lines, "missing", "1.0") == 1


def test_bandit_import_checks_are_not_reported_as_command_injection():
    from security_agent.knowledge import BANDIT_CLASS
    assert BANDIT_CLASS["B404"] == "other"                      # `import subprocess` alone
    assert BANDIT_CLASS["B602"] == "command_injection"          # shell=True call stays an injection


def test_import_only_bandit_result_is_a_likely_false_positive():
    from security_agent.validate import _import_only
    class F:  # minimal stand-in for a correlated finding
        sources = [{"rule_id": "B404"}]
    assert _import_only(F())
    F.sources = [{"rule_id": "B404"}, {"rule_id": "B602"}]
    assert not _import_only(F())


def test_assert_checks_are_ignored_only_in_test_files():
    assert scanners._is_test_file("tests/test_auth_04_behavior.py")
    assert scanners._is_test_file("./evidence/AUTH-04/test_rate_limit.py")
    assert not scanners._is_test_file("app.py")


def test_docs_and_screenshots_are_not_reported_as_coverage_gaps():
    from security_agent.pipeline import _is_doc_or_media
    assert _is_doc_or_media("evidence/SCORE-05/before/fig01.png") and _is_doc_or_media("docs/a.md")
    assert not _is_doc_or_media(".github/workflows/x.yml")

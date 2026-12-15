"""Security knowledge base: vulnerability classes, CWE/Bandit mapping, STRIDE reasoning.

Keeping this in one table is deliberate: reviewers can read (and argue with) the
exact reasoning the agent uses for every STRIDE mapping.
"""

# STRIDE reasoning text, per class. Each entry: (category, why)
VULN_CLASSES = {
    "sql_injection": {
        "title": "SQL injection",
        "cwe": [89],
        "base_severity": "high",
        "stride": [
            ("Tampering", "Attacker-controlled text becomes part of the SQL statement, so the attacker can change what the query does (read, modify or delete rows)."),
            ("Information Disclosure", "UNION/boolean/error-based payloads can read tables the endpoint was never meant to expose (password hashes, flags)."),
        ],
        "login_stride": ("Spoofing", "The injected query is part of authentication, so the attacker can log in as another user without their password."),
        "impact": "Read or modify any data in the database and, when the query is used for authentication, bypass login.",
        "remediation": "Use bound parameters (`db.execute(\"... WHERE x = ?\", (value,))`). Never build SQL with %, f-strings, + or .format().",
    },
    "xss": {
        "title": "Cross-site scripting / unescaped HTML",
        "cwe": [79],
        "base_severity": "medium",
        "stride": [
            ("Tampering", "Injected markup changes the page other users see and run, altering application behaviour in their browser."),
            ("Spoofing", "Script running in a victim's session can act as that victim (steal the session, submit forms)."),
        ],
        "impact": "Script execution in other users' browsers: session abuse, defacement, actions performed as the victim.",
        "remediation": "Escape output (Jinja `{{ value }}` auto-escapes; use `markupsafe.escape()` when concatenating). Avoid `|safe` and string-built HTML; render real templates with variables.",
    },
    "ssti": {
        "title": "Server-side template injection",
        "cwe": [1336],
        "base_severity": "high",
        "stride": [
            ("Tampering", "Data that reaches the template engine is executed as template code, letting the attacker change server-side behaviour."),
            ("Elevation of Privilege", "Jinja expressions can reach Python objects (config, os), which commonly leads to secret disclosure and code execution on the server."),
            ("Information Disclosure", "`{{ config }}` style payloads expose SECRET_KEY and other server configuration."),
        ],
        "impact": "Disclosure of server configuration (including SECRET_KEY) and potentially remote code execution.",
        "remediation": "Never pass user- or data-derived text as the *template source*. Use a fixed template and pass data as variables: `render_template_string(FIXED, value=value)`.",
    },
    "path_traversal": {
        "title": "Path traversal",
        "cwe": [22],
        "base_severity": "high",
        "stride": [
            ("Information Disclosure", "A user-controlled path segment can point outside the intended folder and download source code, the database or secrets."),
        ],
        "impact": "Arbitrary file read from the server (source code, SQLite database, configuration).",
        "remediation": "Use `flask.send_from_directory(BASE, filename)` (it enforces containment) or resolve with `os.path.realpath` and verify it starts with the allowed base directory.",
    },
    "unrestricted_upload": {
        "title": "Unsafe file upload / arbitrary file write",
        "cwe": [22, 434],
        "base_severity": "high",
        "stride": [
            ("Tampering", "A client-chosen filename decides where the server writes, so files can be created or overwritten outside the upload folder."),
            ("Elevation of Privilege", "Overwriting application files or planting code can turn a file-upload feature into code execution."),
        ],
        "impact": "Write files at attacker-chosen paths; may overwrite code/config or plant payloads.",
        "remediation": "Pass the filename through `werkzeug.utils.secure_filename()`, reject empty results, restrict extensions and size, and store under a server-generated name.",
    },
    "mass_assignment": {
        "title": "Privilege field accepted from the request (mass assignment)",
        "cwe": [915, 269],
        "base_severity": "high",
        "stride": [
            ("Elevation of Privilege", "The caller supplies their own role/privilege value and the server stores it with no authorisation check, so any user can promote themselves."),
        ],
        "impact": "Any authenticated user can grant themselves admin/author rights.",
        "remediation": "Never read role/privilege fields from user input. Update only an allow-list of safe fields, and change roles through an admin-only endpoint with an explicit authorisation check.",
    },
    "hardcoded_secret": {
        "title": "Hard-coded secret or credential",
        "cwe": [798],
        "base_severity": "high",
        "stride": [
            ("Information Disclosure", "The secret is stored in source control, so anyone with repository or source access (including via a file-read bug) learns it."),
            ("Spoofing", "A known signing key / credential lets an attacker forge sessions or authenticate as someone else."),
        ],
        "impact": "Anyone who can read the code can forge Flask session cookies or reuse the credential.",
        "remediation": "Load secrets from the environment or a secret store and fail closed when missing (`os.environ[\"SECRET_KEY\"]`, no default). Rotate any value that was committed.",
    },
    "debug_enabled": {
        "title": "Flask debug mode enabled",
        "cwe": [489],
        "base_severity": "high",
        "stride": [
            ("Information Disclosure", "The Werkzeug debugger shows source code, variables and stack traces to anyone who triggers an error."),
            ("Elevation of Privilege", "The interactive debugger console executes arbitrary Python if reached (protected only by a guessable PIN in some setups)."),
        ],
        "impact": "Source/secret disclosure and, if exposed beyond localhost, remote code execution through the debugger console.",
        "remediation": "Drive debug from configuration (`debug=os.environ.get('FLASK_DEBUG') == '1'`), never enable it in deployed environments, and bind to 127.0.0.1 only.",
    },
    "network_exposure": {
        "title": "Service bound to all network interfaces",
        "cwe": [605],
        "base_severity": "medium",
        "stride": [("Information Disclosure", "Binding to 0.0.0.0 exposes the service (and any debug features) to every network the host is on.")],
        "impact": "Unintended remote access to a service meant for local use.",
        "remediation": "Bind to 127.0.0.1 for development or place the service behind a reverse proxy in production.",
    },
    "code_injection": {
        "title": "Dynamic code execution",
        "cwe": [94],
        "base_severity": "high",
        "stride": [("Elevation of Privilege", "Evaluating attacker-influenced text as code runs attacker logic with the server's privileges."),
                   ("Tampering", "Executed code can change data and behaviour arbitrarily.")],
        "impact": "Remote code execution.",
        "remediation": "Remove eval/exec; use data parsing (json, ast.literal_eval) or explicit dispatch tables.",
    },
    "command_injection": {
        "title": "OS command injection",
        "cwe": [78],
        "base_severity": "high",
        "stride": [("Elevation of Privilege", "Shell metacharacters in attacker-influenced input run extra commands as the server user."),
                   ("Tampering", "Commands can modify files and system state.")],
        "impact": "Remote command execution on the host.",
        "remediation": "Call subprocess with a list of arguments and shell=False; validate inputs against an allow-list.",
    },
    "insecure_deserialization": {
        "title": "Insecure deserialisation",
        "cwe": [502],
        "base_severity": "high",
        "stride": [("Tampering", "Untrusted serialised data is rebuilt into objects, letting the sender control object state."),
                   ("Elevation of Privilege", "pickle/yaml.load can execute code during loading.")],
        "impact": "Remote code execution via crafted serialised data.",
        "remediation": "Use JSON or `yaml.safe_load`; never unpickle untrusted data.",
    },
    "weak_crypto": {
        "title": "Weak cryptography",
        "cwe": [327],
        "base_severity": "medium",
        "stride": [("Information Disclosure", "Weak hashes/ciphers allow secrets or protected data to be recovered."),
                   ("Tampering", "Weak integrity primitives can be forged.")],
        "impact": "Recoverable secrets or forgeable integrity checks.",
        "remediation": "Use SHA-256+/HMAC for integrity and a password hash (scrypt/argon2/bcrypt) for passwords.",
    },
    "vulnerable_dependency": {
        "title": "Dependency with known vulnerability",
        "cwe": [1395],
        "base_severity": "medium",
        "stride": [("Tampering", "Default mapping for an unclassified advisory; see the advisory text for the real effect.")],
        "impact": "Depends on the advisory; exploitable only if the vulnerable code path is reachable from this app.",
        "remediation": "Upgrade to a fixed version listed in the advisory and re-run the tests.",
    },
    "other": {
        "title": "Other security finding",
        "cwe": [],
        "base_severity": "medium",
        "stride": [],
        "impact": "Depends on the rule that fired; see the scanner message.",
        "remediation": "Review the scanner message and follow its guidance.",
    },
}

# Bandit test id -> vuln class
BANDIT_CLASS = {
    "B608": "sql_injection",
    "B201": "debug_enabled",
    "B104": "network_exposure",
    "B105": "hardcoded_secret", "B106": "hardcoded_secret", "B107": "hardcoded_secret",
    "B102": "code_injection", "B307": "code_injection",
    "B602": "command_injection", "B605": "command_injection", "B604": "command_injection",
    "B301": "insecure_deserialization", "B302": "insecure_deserialization",
    "B506": "insecure_deserialization",
    "B303": "weak_crypto", "B324": "weak_crypto", "B304": "weak_crypto", "B305": "weak_crypto",
    "B701": "xss", "B703": "xss", "B308": "xss",
    # Import-only checks (B401-B415) flag that a risky module is imported, not that a call is
    # exploitable: keep them generic so `import subprocess` is not reported as command injection.
    **{f"B{n}": "other" for n in range(401, 416)},
}

CWE_CLASS = {
    89: "sql_injection", 79: "xss", 1336: "ssti", 22: "path_traversal", 434: "unrestricted_upload",
    915: "mass_assignment", 798: "hardcoded_secret", 259: "hardcoded_secret", 321: "hardcoded_secret",
    489: "debug_enabled", 605: "network_exposure", 78: "command_injection", 502: "insecure_deserialization",
    327: "weak_crypto", 328: "weak_crypto", 94: "code_injection",
}

# Dependency advisory keyword -> STRIDE (pip-audit gives no category).
ADVISORY_STRIDE = [
    (("denial of service", "dos", "resource exhaustion", "redos", "infinite loop", "excessive"), "Denial of Service"),
    (("cross-site scripting", "xss"), "Tampering"),
    (("remote code execution", "code execution", "arbitrary code"), "Elevation of Privilege"),
    (("path traversal", "directory traversal", "information disclosure", "leak", "exposure", "disclos", "cookie", "session"), "Information Disclosure"),
    (("spoof", "authentication bypass", "impersonat"), "Spoofing"),
    (("injection", "tamper", "smuggl"), "Tampering"),
]

DEV_ONLY_PACKAGES = {"pytest", "bandit", "semgrep", "pip-audit", "coverage", "flake8", "black", "mypy", "pytest-cov"}

"""
Regression test for SCORING-06: Werkzeug Interactive Debugger Exposed.

Member 4 — Test harness maintenance.

Finding: The application runs with debug=True, exposing the Werkzeug
interactive debugger on any unhandled exception. This allows arbitrary
code execution (RCE) via the browser console.

Primary CWE:  CWE-215 (Insertion of Sensitive Information Into Debugging Code)
Secondary CWE: CWE-489 (Active Debug Code)
Tertiary CWE:  CWE-749 (Exposed Dangerous Method or Function)
STRIDE: Tampering -> RCE
Severity: Critical

Focus: debug mode must be disabled in production.
"""


def test_debugger_not_exposed_on_exception(player_client):
    """
    GIVEN a request that triggers an exception
    WHEN the user visits an invalid challenge ID
    THEN the Werkzeug interactive debugger must NOT be exposed
    """
    # نستخدم رقم كبير جداً عشان نعمل OverflowError
    response = player_client.get("/api/challenge/99999")

    # بعد الإصلاح المفروض يكون الرد 404 أو 500، مش صفحة الديبجر
    assert response.status_code in (404, 500), \
        f"Expected 404/500 error page, got {response.status_code}"

    body = response.data.lower()

    # التحقق من العلامات الفريدة للـ Werkzeug Interactive Debugger فقط
    # هذه العلامات لا تظهر أبداً في صفحات الخطأ العادية
    assert b"[console ready]" not in body, \
        "Werkzeug interactive debugger is exposed! [console ready] marker found."
    
    assert b">>> " not in body, \
        "Interactive Python REPL prompt is exposed!"
        
    assert b"werkzeug.debugger" not in body, \
        "Werkzeug debugger script is loaded!"


def test_debug_mode_disabled(app):
    """
    GIVEN the Flask app
    THEN debug mode must be disabled
    """
    assert not app.debug, \
        "Debug mode is enabled! This exposes the Werkzeug debugger."


def test_normal_api_still_works(player_client):
    """
    GIVEN a valid challenge ID
    WHEN the user requests it
    THEN the API must return the challenge data
    """
    response = player_client.get("/api/challenge/1")
    assert response.status_code == 200
    data = response.get_json()
    assert "title" in data
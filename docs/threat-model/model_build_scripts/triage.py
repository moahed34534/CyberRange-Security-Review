"""Apply the team's triage decisions to every MTMT-generated threat (state + justification).
Decision table is (threat type, flow) -> (state, justification). Relevant threats are
'NeedsInvestigation' until a fix is verified; rejected ones are 'NotApplicable' with a reason."""
import sys, re
sys.path.insert(0, 'scripts')
from threats_lib import load
from xml.sax.saxutils import escape

EXT_IN = ['F1','F3','F5','F7','F9','F11']; EXT_OUT = ['F2','F4','F6','F8','F10','F12']
DS_IN = ['F13','F15','F17','F20','F21']; DS_OUT = ['F14','F16','F18','F19','F22']
NI, NA = 'NeedsInvestigation', 'NotApplicable'
TLS = 'Relevant: the app is served over plain HTTP (Flask dev server, no TLS, session cookie without Secure flag). Production release must terminate HTTPS and set SESSION_COOKIE_SECURE. Deployment control, tracked outside the code fixes.'
INPROC = 'Not applicable: SQLite is an embedded library opened by the same Flask process on the same host (fixed path instance/cyberrange.sqlite). There is no network hop or separate identity to spoof or interrupt; doing so requires prior host compromise, which is out of scope.'
D = {}
def rule(t, flows, state, j):
    for f in flows: D[(t, f)] = (state, j)

rule('S2', EXT_IN, NI, TLS)
rule('S2', DS_OUT, NA, INPROC)
rule('T1', ['F1'], NI, 'Relevant: /login builds SQL by string formatting of "identity" and /profile binds a client-supplied "role". Server-side validation is missing.')
rule('T1', ['F3'], NI, 'Relevant: /search builds SQL with an f-string and reflects q into a template; /challenge-file takes an unchecked path.')
rule('T1', ['F5'], NI, 'Relevant: /team/join accepts any team_id/invite_code with no attempt limit (see CR4).')
rule('T1', ['F7'], NA, 'Not applicable: /leaderboard/<int:cid> only takes an integer route parameter converted by Flask; no other input is processed.')
rule('T1', ['F9'], NI, 'Relevant: /manage/new stores the client-supplied filename, HTML description and points without validation.')
rule('T1', ['F11'], NI, 'Relevant: /manage/announcement stores title/body that are later rendered without escaping on the dashboard.')
rule('T13.1', ['F1'], NA, 'Not applicable for process 1.0: login/register/profile pages render values through Jinja autoescape ({{u.email}}); no raw reflection. Stored username output is covered on F18 (T13.2).')
rule('T13.1', ['F3'], NI, 'Relevant: /search reflects q into the HTML (value=\'...\') without encoding; also evaluated as a template (validated probe {{7*7}} -> 49).')
rule('T13.1', ['F5'], NA, 'Not applicable: /team/join only redirects or flashes a fixed message; input is not reflected.')
rule('T13.1', ['F7'], NA, 'Not applicable: leaderboard reflects no request input; team names are seeded and no route creates teams.')
rule('T13.1', ['F9'], NI, 'Relevant: author-supplied title is placed in the /manage page HTML via f-string without escaping.')
rule('T13.1', ['F11'], NI, 'Relevant: announcement title/body are inserted into the dashboard HTML without escaping.')
rule('T13.1', DS_OUT, NA, 'Not applicable for reflected XSS on a data-store read; stored XSS from the same data is assessed as T13.2.')
rule('T13.2', ['F14'], NA, 'Not applicable: user record values are rendered with autoescape on /profile and as JSON on /api/me.')
rule('T13.2', ['F16'], NI, 'Relevant: challenge description is rendered with |safe and competition page uses f-strings, so author content is executed in players\' browsers.')
rule('T13.2', ['F18'], NI, 'Relevant: team page renders usernames/team name via f-string inside the template body (stored XSS / template evaluation).')
rule('T13.2', ['F19'], NA, 'Not applicable: scoreboard data is integer points plus seeded team names; no player-controlled text.')
rule('T13.2', ['F22'], NA, 'Not applicable: challenge files are returned with send_file(as_attachment=True), so the browser downloads rather than renders them.')
REPUD = 'Relevant: the app writes no security/audit log (only the submissions table). Logins, joins, challenge creation and announcements are not attributable after the fact (OWASP A09).'
rule('R6', ['F1','F3','F5','F9','F11'], NI, REPUD)
rule('R6', ['F7'], NA, 'Not applicable: the leaderboard request is read-only; there is nothing to repudiate.')
rule('R6', DS_OUT, NA, 'Not applicable: reads from the embedded SQLite store by the same process; no external party can dispute receipt.')
rule('I6', EXT_IN, NI, TLS)
rule('I6', DS_IN, NA, 'Not applicable: in-process file I/O to the local SQLite file/uploads folder never leaves the host; there is no channel to sniff.')
rule('D3', EXT_IN, NI, 'Relevant: Flask development server with debug=True, no rate limiting and expensive password/flag hash checks per request; an unauthenticated/low-privileged client can degrade availability.')
rule('D3', DS_OUT, NA, 'Not applicable: data returned by the store is written only by the application itself; a crash cannot be triggered by an external agent through this flow.')
rule('D4', EXT_IN + EXT_OUT, NI, 'Relevant for deployment: HTTP flows cross the Internet boundary and can be interrupted; mitigated by hosting/network controls (reverse proxy, availability monitoring). Not a code fix.')
rule('D4', DS_IN + DS_OUT, NA, INPROC)
rule('E5', EXT_IN, NA, 'Not applicable: the Flask process never impersonates the browser\'s security context. It runs as one OS user and authorises each request from the session user_id; there is no delegation/impersonation API.')
rule('E6', ['F1'], NI, 'Relevant: registered usernames are later concatenated into a template body and evaluated by render_template_string (template injection can lead to code execution).')
rule('E6', ['F3'], NI, 'Relevant: /search evaluates q as a Jinja template (validated probe {{7*7}} -> 49); template injection can lead to remote code execution.')
rule('E6', ['F5','F7'], NA, 'Not applicable: inputs are an integer id and an invite code that is only compared, never evaluated.')
rule('E6', ['F9','F11'], NI, 'Relevant: author/admin text (titles, announcements) is concatenated into the template body and evaluated, so an author account can execute template code on the server.')
rule('E6', ['F14','F19','F22'], NA, 'Not applicable: data on this flow is not evaluated as code (escaped template values, integers, or a file streamed as an attachment).')
rule('E6', ['F16','F18'], NI, 'Relevant: stored text from the database is concatenated into the template body and evaluated by render_template_string.')
rule('E7', ['F1','F3','F9','F11','F16','F18'], NI, 'Relevant: SQL string building (/login, /search) and template evaluation of stored/reflected text let input change program execution.')
rule('E7', ['F5','F7','F14','F19','F22'], NA, 'Not applicable: the flow carries no data that is interpreted as SQL or template code.')
rule('S8', EXT_OUT, NI, TLS)
rule('R7', EXT_OUT, NA, 'Not applicable: responses are idempotent page renders; whether a browser received a page has no business or scoring consequence.')
rule('S7.1', ['F13','F15','F17','F20'], NA, INPROC)
rule('S7.1', ['F21'], NI, 'Relevant: the uploaded file is saved with the client-supplied filename, so "../" segments change the destination of the write (see CR6).')
rule('T7', ['F13'], NI, 'Relevant: /login concatenates identity into the SQL statement.')
rule('T7', ['F15'], NI, 'Relevant: /search concatenates q into a LIKE clause with an f-string.')
rule('T7', ['F17','F20'], NA, 'Not applicable: these statements use parameterised queries (? placeholders).')
rule('T18', ['F13'], NI, 'Relevant: /profile lets any user overwrite their own role column (see CR8).')
rule('T18', ['F15'], NI, 'Relevant: repeated/parallel correct submissions insert duplicate solves, corrupting score integrity (see CR2/CR3).')
rule('T18', ['F17'], NI, 'Relevant: a player can be inserted into several teams (no one-team rule, see CR4).')
rule('T18', ['F20'], NI, 'Relevant: points are taken from author input without bounds (negative/huge values change the scoreboard).')
rule('T18', ['F21'], NI, 'Relevant: path traversal in the upload filename can overwrite files outside instance/uploads (see CR6).')
rule('R8', DS_IN, NA, 'Not applicable: SQLite commits are performed by the same process; the store cannot deny a write the application committed.')
rule('I2', DS_IN, NI, 'Relevant: /challenge-file/<path:filename> joins the path without confinement; a traversal path can download files next to the uploads folder, including the SQLite database (to be validated).')
rule('I24', ['F13'], 'Mitigated', 'Mitigated by design: passwords are stored as salted Werkzeug hashes (generate_password_hash) and verified with check_password_hash.')
rule('I24', ['F15'], NI, 'Relevant: submissions.submitted_flag stores every submitted flag (including correct ones) in plaintext and it is exposed by the team activity API (see CR5).')
rule('I24', ['F17'], NI, 'Relevant: team invite codes are static, low-entropy secrets stored and compared in plaintext.')
rule('I24', ['F20'], 'Mitigated', 'Mitigated by design: challenge flags are stored only as salted hashes (flag_hash).')
rule('D2', ['F13','F15','F17'], NI, 'Relevant: no rate limiting on login, flag submission or team join; each request runs an expensive hash check and/or inserts a row.')
rule('D2', ['F20','F21'], NI, 'Relevant: uploads have no size limit (no MAX_CONTENT_LENGTH) and challenge creation is unbounded.')
rule('D5', DS_IN + DS_OUT, NA, INPROC)
rule('S7', ['F14','F16','F18','F19'], NA, INPROC)
rule('S7', ['F22'], NI, 'Relevant: the file served is chosen by an unconfined client path, so data can come from outside the uploads folder (see CR6 / I2).')
rule('T5', DS_IN + DS_OUT, NA, 'Not applicable: there are no log files or log viewers. The only log-like data (submissions) is returned as JSON via jsonify, which encodes it; no reader parses it.')
rule('R1', ['F13','F17','F20'], NA, 'Not applicable: these flows do not write log data.')
rule('R1', ['F15'], NI, 'Relevant: the submissions table is the only audit trail and is written directly from player requests without a separate tamper-evident log.')
rule('R2', ['F13','F15','F17','F20'], NA, 'Not applicable: only session-authenticated requests reach the code that writes submissions; there is no external log source.')
rule('R3', ['F13','F15','F17','F20'], NI, REPUD)
rule('R4', ['F15'], NI, 'Relevant: the submissions audit data shares the application database and can be read through the unconfined file download path.')
rule('R4', ['F13','F17','F20'], NA, 'Not applicable: these flows do not carry audit data.')
rule('I23', ['F14'], NA, 'Not applicable: user queries are scoped to the session user_id (/profile, /api/me).')
rule('I23', ['F16'], NI, 'Relevant: challenge rows are returned without checking is_published and /api/challenge serialises flag_hash and hint (see CR7).')
rule('I23', ['F18'], NI, 'Relevant: team activity (submitted flags) is returned for any team id without a membership check (see CR5).')
rule('I23', ['F19'], NA, 'Not applicable: the scoreboard is intended to be visible to every logged-in player.')
rule('I23', ['F22'], NI, 'Relevant: file reads are not confined to instance/uploads (see CR6 / I2).')
rule('T13.2', ['F19'], NI, "Relevant: the dashboard reads announcement titles and bodies written by authors/admins and concatenates them into the page template, so script in an announcement can run in a player's browser. To be validated and fixed with F-01.")
rule('E6', ['F19'], NI, 'Relevant: announcement text on this flow is concatenated into the dashboard template and can be evaluated as template code. To be validated and fixed with F-01.')
rule('E7', ['F19'], NI, 'Relevant: announcement text on this flow is concatenated into the dashboard template and can be evaluated as template code. To be validated and fixed with F-01.')
CUSTOM = {
 'CR1': 'Relevant (CTF business logic, beyond SDL template): no attempt limit on POST /submit. To be validated and fixed.',
 'CR2': 'Relevant (CTF business logic): /submit inserts a solve on every correct submission with no uniqueness check. To be validated and fixed.',
 'CR3': 'Relevant (CTF business logic): /leaderboard sums every solves row. To be validated and fixed with CR2.',
 'CR4': 'Relevant (CTF business logic): static invite codes, unlimited attempts, no one-team rule. To be validated and fixed.',
 'CR5': 'Relevant (CTF business logic): /api/team/<id>/activity returns submitted flags for any team id. To be validated and fixed.',
 'CR6': 'Relevant (file handling): upload/download use client-supplied paths. To be validated and fixed.',
 'CR7': 'Relevant (access control): challenge views and /api/challenge ignore is_published and return flag_hash. To be validated and fixed.',
 'CR8': 'Relevant (custom CTF threat CR8): POST /profile writes the client-supplied role field to users.role. To be validated on the running app and fixed with a regression test.',
}

src = sys.argv[1]; dst = sys.argv[2]
s, T = load(src)
missing = []
for t in T:
    flow = t['flow'].split(' ')[0]
    if t['type'] in CUSTOM:
        st, j = NI, CUSTOM[t['type']]
    elif (t['type'], flow) in D:
        st, j = D[(t['type'], flow)]
    else:
        missing.append((t['id'], t['type'], flow)); continue
    if t['state'] != 'AutoGenerated' and t['just']:
        continue  # keep decisions already made in the MTMT GUI
    b = t['block']
    b2 = re.sub(r'<b:State>[^<]*</b:State>', '<b:State>%s</b:State>' % st, b, 1)
    kv = '<a:KeyValueOfstringstring><a:Key>StateInformation</a:Key><a:Value>%s</a:Value></a:KeyValueOfstringstring>' % escape(j)
    if '<a:Key>StateInformation</a:Key>' in b2:
        b2 = re.sub(r'<a:KeyValueOfstringstring><a:Key>StateInformation</a:Key><a:Value>[^<]*</a:Value></a:KeyValueOfstringstring>', kv, b2, 1)
    else:
        b2 = b2.replace('<a:KeyValueOfstringstring><a:Key>InteractionString</a:Key>', kv + '<a:KeyValueOfstringstring><a:Key>InteractionString</a:Key>', 1)
    b2 = b2.replace('<b:ChangedBy i:nil="true"/>', '<b:ChangedBy>CyberRange security team (triage)</b:ChangedBy>', 1)
    s = s.replace(b, b2, 1)
open(dst, 'w', encoding='utf-8').write(s)
_, T2 = load(dst)
import collections
print('missing rules:', missing)
print(collections.Counter(t['state'] for t in T2))

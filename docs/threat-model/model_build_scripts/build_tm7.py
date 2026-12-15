"""Build the CyberRange Level-1 DFD into an MTMT .tm7 file.

The base file (CyberRange_base.tm7) was saved by Microsoft Threat Modeling Tool 7.3
with the "SDL TM Knowledge Base (Core)" template. MTMT's stencil drag-and-drop does not
accept automated mouse input, so the diagram elements are written here using the exact
property schema of the embedded knowledge base. Threat generation, triage review and the
report export are then done inside MTMT.

The knowledge base is also extended (as MTMT's template editor would do) with:
  * a process attribute "CTF Function" (ctfFunction), and
  * CyberRange-specific threat types (CR1..CR8) for business-logic / CTF threats that the
    SDL template does not generate.
"""
import re, sys, uuid
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

BASE, OUT = sys.argv[1], sys.argv[2]
s = open(BASE, encoding="utf-8-sig").read()

NS_ABS = "http://schemas.datacontract.org/2004/07/ThreatModeling.Model.Abstracts"
NS_KB = "http://schemas.datacontract.org/2004/07/ThreatModeling.KnowledgeBase"
NS_ARR = "http://schemas.microsoft.com/2003/10/Serialization/Arrays"
XS = "http://www.w3.org/2001/XMLSchema"

CTF_VALUES = ["Not Selected", "Authentication and Session", "Flag Submission",
              "Team Management", "Scoreboard", "Content Management"]

# ---------------------------------------------------------------- knowledge base
root = ET.fromstring(s)
L = lambda t: t.split("}")[1]
kb = [c for c in root if L(c.tag) == "KnowledgeBase"][0]
types = {}
for sec in kb:
    if L(sec.tag) in ("GenericElements", "StandardElements"):
        for el in sec:
            d = {L(c.tag): c for c in el}
            attrs = []
            for a in d["Attributes"]:
                ad = {L(c.tag): c for c in a}
                attrs.append(dict(name=ad["Name"].text, display=ad["DisplayName"].text,
                                  mode=ad["Mode"].text,
                                  values=[v.text for v in ad["AttributeValues"]]))
            types[d["Id"].text] = dict(name=d["Name"].text, parent=d["ParentId"].text, attrs=attrs)
types["GE.P"]["attrs"].append(dict(name="ctfFunction", display="CTF Function", mode="Dynamic",
                                   values=CTF_VALUES))

def hdr(text):
    return ('<a:anyType i:type="b:HeaderDisplayAttribute" xmlns:b="%s"><b:DisplayName>%s</b:DisplayName>'
            '<b:Name/><b:Value i:nil="true"/></a:anyType>' % (NS_KB, escape(text)))

def string_attr(display, name, value):
    v = ('<b:Value i:type="c:string" xmlns:c="%s">%s</b:Value>' % (XS, escape(value))) if value else \
        ('<b:Value i:type="c:string" xmlns:c="%s"/>' % XS)
    return ('<a:anyType i:type="b:StringDisplayAttribute" xmlns:b="%s"><b:DisplayName>%s</b:DisplayName>'
            '<b:Name>%s</b:Name>%s</a:anyType>' % (NS_KB, escape(display), name, v)) if name else \
           ('<a:anyType i:type="b:StringDisplayAttribute" xmlns:b="%s"><b:DisplayName>%s</b:DisplayName>'
            '<b:Name/>%s</a:anyType>' % (NS_KB, escape(display), v))

def bool_attr(display, name, value):
    return ('<a:anyType i:type="b:BooleanDisplayAttribute" xmlns:b="%s"><b:DisplayName>%s</b:DisplayName>'
            '<b:Name>%s</b:Name><b:Value i:type="c:boolean" xmlns:c="%s">%s</b:Value></a:anyType>'
            % (NS_KB, display, name, XS, "true" if value else "false"))

def list_attr(kind, display, name, values, idx):
    vals = "".join("<a:string>%s</a:string>" % escape(v) for v in values)
    return ('<a:anyType i:type="b:%s" xmlns:b="%s"><b:DisplayName>%s</b:DisplayName><b:Name>%s</b:Name>'
            '<b:Value i:type="a:ArrayOfstring">%s</b:Value><b:SelectedIndex>%d</b:SelectedIndex></a:anyType>'
            % (kind, NS_KB, escape(display), name, vals, idx))

def properties(type_id, name, settings):
    t = types[type_id]
    generic_id = type_id if type_id.startswith("GE.") else t["parent"]
    out = [hdr(t["name"]), string_attr("Name", None, name),
           bool_attr("Out Of Scope", "71f3d9aa-b8ef-4e54-8126-607a1d903103", False),
           string_attr("Reason For Out Of Scope", "752473b6-52d4-4776-9a24-202153f7d579", "")]
    static, own_dynamic = [], []
    if type_id != generic_id:
        static = [a for a in t["attrs"] if a["mode"] == "Static"]
        own_dynamic = [a for a in t["attrs"] if a["mode"] == "Dynamic"]
    if static:
        out.append(hdr("Predefined Static Attributes"))
        for a in static:
            out.append(list_attr("StaticListDisplayAttribute", a["display"], a["name"], a["values"], 0))
    static_names = {a["name"] for a in static}
    out.append(hdr("Configurable Attributes"))
    out.append(hdr("As " + types[generic_id]["name"]))
    for a in types[generic_id]["attrs"]:
        if a["name"] in static_names:
            continue
        idx = a["values"].index(settings[a["name"]]) if a["name"] in settings else \
            (1 if (generic_id == "GE.DF" and a["name"] == "authenticatesSource") else 0)
        out.append(list_attr("ListDisplayAttribute", a["display"], a["name"], a["values"], idx))
    if own_dynamic:
        out.append(hdr("As " + t["name"]))
        for a in own_dynamic:
            idx = a["values"].index(settings[a["name"]]) if a["name"] in settings else 0
            out.append(list_attr("ListDisplayAttribute", a["display"], a["name"], a["values"], idx))
    return '<Properties xmlns="%s">%s</Properties>' % (NS_ABS, "".join(out))

zid = [100]
def nz():
    zid[0] += 1
    return "i%d" % zid[0]

def ab(tag, val):
    return '<%s xmlns="%s">%s</%s>' % (tag, NS_ABS, val, tag)

def stencil(kind, type_id, name, left, top, w, h, settings=None):
    g = str(uuid.uuid4())
    generic = type_id if type_id.startswith("GE.") else types[type_id]["parent"]
    xml = ('<a:KeyValueOfguidanyType><a:Key>%s</a:Key><a:Value z:Id="%s" i:type="%s">%s%s%s%s%s%s'
           '<StrokeDashArray i:nil="true" xmlns="%s"/>%s%s%s</a:Value></a:KeyValueOfguidanyType>') % (
        g, nz(), kind, ab("GenericTypeId", generic), ab("Guid", g),
        properties(type_id, name, settings or {}), ab("TypeId", type_id), ab("Height", h), ab("Left", left),
        NS_ABS, ab("StrokeThickness", 1), ab("Top", top), ab("Width", w))
    return g, xml

def center(e):
    return e["left"] + e["w"] / 2, e["top"] + e["h"] / 2

def port_point(e, port):
    cx, cy = center(e)
    dx = {"East": e["w"] / 2, "West": -e["w"] / 2}.get(port, 0)
    dy = {"North": -e["h"] / 2, "South": e["h"] / 2}.get(port, 0)
    if port in ("NorthEast", "NorthWest", "SouthEast", "SouthWest"):
        dx = (e["w"] / 2.83) * (1 if "East" in port else -1)
        dy = (e["h"] / 2.83) * (1 if "South" in port else -1)
    return int(cx + dx), int(cy + dy)

def connector(type_id, name, src, sp, dst, dp, settings, handle=None):
    g = str(uuid.uuid4())
    sx, sy = port_point(src, sp)
    tx, ty = port_point(dst, dp)
    hx, hy = handle or ((sx + tx) // 2, (sy + ty) // 2)
    xml = ('<a:KeyValueOfguidanyType><a:Key>%s</a:Key><a:Value z:Id="%s" i:type="Connector">%s%s%s%s'
           '%s%s%s%s%s%s%s%s%s%s</a:Value></a:KeyValueOfguidanyType>') % (
        g, nz(), ab("GenericTypeId", "GE.DF"), ab("Guid", g), properties(type_id, name, settings),
        ab("TypeId", type_id), ab("HandleX", hx), ab("HandleY", hy), ab("PortSource", sp), ab("PortTarget", dp),
        ab("SourceGuid", src["guid"]), ab("SourceX", sx), ab("SourceY", sy),
        ab("TargetGuid", dst["guid"]), ab("TargetX", tx), ab("TargetY", ty))
    return g, xml

# ---------------------------------------------------------------- diagram content
borders, lines = [], []
E = {}

def add(key, kind, type_id, name, left, top, w, h, settings=None):
    g, xml = stencil(kind, type_id, name, left, top, w, h, settings)
    E[key] = dict(guid=g, left=left, top=top, w=w, h=h, name=name)
    borders.append(xml)

# Trust boundaries (drawn first so they sit behind the elements)
for name, l, t, w, h in [
        ("TB1 Internet / untrusted clients", 10, 10, 250, 1100),
        ("TB2 CyberRange Flask app (127.0.0.1:5000)", 400, 10, 430, 1100),
        ("TB3 Server storage (instance/)", 1010, 180, 330, 820),
        ("TB4 Privileged author/admin functions", 450, 880, 330, 200)]:
    g, xml = stencil("BorderBoundary", "GE.TB.B", name, l, t, w, h)
    borders.append(xml)

add("player", "StencilRectangle", "SE.EI.TMCore.Browser", "Player (browser)", 50, 380, 160, 90,
    dict(authenticatesItself="Yes"))
add("author", "StencilRectangle", "SE.EI.TMCore.Browser", "Challenge Author (browser)", 50, 820, 160, 80,
    dict(authenticatesItself="Yes"))
add("admin", "StencilRectangle", "SE.EI.TMCore.Browser", "Administrator (browser)", 50, 990, 160, 80,
    dict(authenticatesItself="Yes"))

proc = lambda fn: dict(acceptsInputFrom="Any Remote User or Entity", implementsAuthenticationScheme="Yes",
                       implementsCustomAuthorizationMechanism="Yes", implementsCommunicationProtocol="No",
                       hasInputSanitizers="No", hasOutputSanitizers="No",
                       runningAs="Standard User Without Elevation", ctfFunction=fn)
add("p1", "StencilEllipse", "SE.P.TMCore.WebApp", "1.0 Authentication & Session", 545, 50, 140, 120, proc("Authentication and Session"))
add("p2", "StencilEllipse", "SE.P.TMCore.WebApp", "2.0 Challenges & Flag Submission", 545, 260, 140, 120, proc("Flag Submission"))
add("p3", "StencilEllipse", "SE.P.TMCore.WebApp", "3.0 Team Management", 545, 470, 140, 120, proc("Team Management"))
add("p4", "StencilEllipse", "SE.P.TMCore.WebApp", "4.0 Scoreboard", 545, 680, 140, 120, proc("Scoreboard"))
add("p5", "StencilEllipse", "SE.P.TMCore.WebApp", "5.0 Content Management (author/admin)", 545, 920, 140, 120, proc("Content Management"))

add("db", "StencilParallelLines", "SE.DS.TMCore.SQL", "SQLite DB (cyberrange.sqlite)", 1080, 330, 200, 80,
    dict(storesCredentials="Yes", storesLogData="No", Encrypted="No", Signed="No", AccessType="Yes", Backup="No", shared="No"))
add("fs", "StencilParallelLines", "SE.DS.TMCore.FS", "Uploads folder (instance/uploads)", 1080, 820, 200, 80,
    dict(storesCredentials="No", Encrypted="No", Signed="No", AccessType="Yes", fsType="Other"))

FP = "54851a3b-65da-4902-b4e0-94ef015be735"
NA = "Not applicable because the request does not change data"
http = lambda change=True, **kw: dict(dict(Cookies="Yes", channel="Not Selected", **{FP: "None" if change else NA}), **kw)
local = lambda **kw: dict(dict(Cookies="No", channel="Not Selected", authenticatesSource="No",
                               authenticatesDestination="No", providesConfidentiality="No", providesIntegrity="No"), **kw)
H, G = "SE.DF.TMCore.HTTP", "GE.DF"
# (type, name, src, dst, settings, bend) ; bend = perpendicular offset of the curve handle
flows = [
    (H, "F1 Login/register credentials, profile update", "player", "p1", http(), -30),
    (H, "F2 Session cookie + pages", "p1", "player", http(False), -30),
    (H, "F3 Flag submit, search, file/API requests", "player", "p2", http(), -25),
    (H, "F4 Challenge content, files, JSON", "p2", "player", http(False, JSON="Yes"), -25),
    (H, "F5 Join team (team_id, invite_code)", "player", "p3", http(), -25),
    (H, "F6 Team page + activity JSON", "p3", "player", http(False, JSON="Yes"), -25),
    (H, "F7 Leaderboard request", "player", "p4", http(False), -30),
    (H, "F8 Scoreboard", "p4", "player", http(False), -30),
    (H, "F9 New challenge + file upload", "author", "p5", http(), -25),
    (H, "F10 Management pages", "p5", "author", http(False), -25),
    (H, "F11 Announcement / manage requests", "admin", "p5", http(), -25),
    (H, "F12 Management pages (admin)", "p5", "admin", http(False), -25),
    (G, "F13 User query / insert / update", "p1", "db", local(), -30),
    (G, "F14 User record (hash, role)", "db", "p1", local(), -30),
    (G, "F15 Insert submission + solve, search SQL", "p2", "db", local(), -20),
    (G, "F16 Challenge rows (flag_hash, hint)", "db", "p2", local(), -20),
    (G, "F17 Insert team membership", "p3", "db", local(), -20),
    (G, "F18 Teams, members, submissions", "db", "p3", local(), -20),
    (G, "F19 Solves, teams, competitions, announcements", "db", "p4", local(), 0),
    (G, "F20 Insert challenge + announcement", "p5", "db", local(), 0),
    (G, "F21 Write uploaded file", "p5", "fs", local(), 0),
    (G, "F22 Read file (send_file)", "fs", "p2", local(), 0),
]

def auto_ports(a, b):
    ax, ay = center(a); bx, by = center(b)
    dx, dy = bx - ax, by - ay
    if abs(dx) >= abs(dy):
        return ("East", "West") if dx > 0 else ("West", "East")
    return ("South", "North") if dy > 0 else ("North", "South")

for t, name, s_, d_, st, bend in flows:
    a, b = E[s_], E[d_]
    sp, dp = auto_ports(a, b)
    sx, sy = port_point(a, sp); tx, ty = port_point(b, dp)
    vx, vy = tx - sx, ty - sy
    ln = max((vx * vx + vy * vy) ** 0.5, 1)
    hx, hy = int((sx + tx) / 2 - vy / ln * bend), int((sy + ty) / 2 + vx / ln * bend)
    g, xml = connector(t, name, a, sp, b, dp, st, (hx, hy))
    lines.append(xml)

borders_xml = '<Borders xmlns:a="%s">%s</Borders>' % (NS_ARR, "".join(borders))
lines_xml = '<Lines xmlns:a="%s">%s</Lines>' % (NS_ARR, "".join(lines))
s = s.replace('<Borders xmlns:a="%s"/>' % NS_ARR, borders_xml, 1)
s = s.replace('<Lines xmlns:a="%s"/>' % NS_ARR, lines_xml, 1)
s = s.replace("<Header>Diagram 1</Header>", "<Header>CyberRange Level 1 DFD</Header>", 1)
s = s.replace('<b:Value i:type="c:string" xmlns:c="http://www.w3.org/2001/XMLSchema">Diagram 1</b:Value>',
              '<b:Value i:type="c:string" xmlns:c="http://www.w3.org/2001/XMLSchema">CyberRange Level 1 DFD</b:Value>', 1)

meta = dict(
    Assumptions="Starter app runs locally (python app.py, Flask dev server on 127.0.0.1:5000, HTTP, debug=True). "
                "Single SQLite file and local uploads folder. Flask client-side signed session cookie.",
    Contributors="CyberRange Product Security Team (7 members)",
    ExternalDependencies="Flask 3.1.0, Werkzeug 3.1.3, SQLite3 (Python stdlib)",
    HighLevelSystemDescription="CyberRange is a CTF competition platform. Players register, join teams, open challenges, "
        "submit flags, earn points and view the leaderboard. Challenge authors publish challenges and files. "
        "Administrators manage the competition and announcements.",
    Owner="CyberRange Product Security Team", Reviewer="Course instructor",
    ThreatModelName="CyberRange CTF Platform - Level 1 Threat Model")
for k, v in meta.items():
    s = s.replace("<%s/>" % k, "<%s>%s</%s>" % (k, escape(v), k), 1)

# ---------------------------------------------------------------- KB extension: attribute + threat types
attr_xml = ('<a:Attribute><a:IsExtension>true</a:IsExtension><a:AttributeValues xmlns:b="http://schemas.datacontract.org/2004/07/ThreatModeling.Interfaces">%s</a:AttributeValues>'
            '<a:DisplayName>CTF Function</a:DisplayName><a:Inheritance>Virtual</a:Inheritance><a:Mode>Dynamic</a:Mode>'
            '<a:Name>ctfFunction</a:Name><a:Type>List</a:Type></a:Attribute>') % "".join(
    "<b:Value>%s</b:Value>" % v for v in CTF_VALUES)
gp = s.find("<a:Id>GE.P</a:Id>")
attrs_end = s.rfind("</a:Attributes>", 0, gp)
s = s[:attrs_end] + attr_xml + s[attrs_end:]

tt_example = re.search(r"<a:ThreatType><a:IsExtension>false</a:IsExtension><a:Category>S</a:Category>"
                       r"<a:Description>\{source\.Name\}.*?</a:ThreatType>", s, re.S).group(0)
pm = re.search(r"<a:PropertiesMetaData>.*?</a:PropertiesMetaData>", tt_example, re.S).group(0)
SHORT = {m.group(1): m.group(2) for m in re.finditer(
    r"<a:ThreatCategory><a:IsExtension>false</a:IsExtension><a:Id>(\w)</a:Id><a:LongDescription/><a:Name>[^<]+</a:Name>"
    r"<a:ShortDescription>([^<]+)</a:ShortDescription>", s)}

def threat_type(tid, cat, title, desc, include, priority="High"):
    p = re.sub(r"(<Name>UserThreatShortDescription</Name>.*?<Values><b:string[^>]*>)[^<]*(</b:string>)",
               lambda m: m.group(1) + SHORT[cat] + m.group(2), pm, count=1, flags=re.S)
    p = re.sub(r"(<Name>UserThreatDescription</Name>.*?<Values><b:string[^>]*>)[^<]*(</b:string>)",
               lambda m: m.group(1) + escape(desc) + m.group(2), p, count=1, flags=re.S)
    p = re.sub(r"(<Name>Priority</Name>.*?<Values>)<b:string[^/]*/>(</Values>)",
               lambda m: m.group(1) + "<b:string>%s</b:string>" % priority + m.group(2), p, count=1, flags=re.S)
    return ("<a:ThreatType><a:IsExtension>true</a:IsExtension><a:Category>%s</a:Category><a:Description>%s</a:Description>"
            "<a:GenerationFilters><a:Exclude/><a:Include>%s</a:Include></a:GenerationFilters><a:Id>%s</a:Id>%s"
            "<a:RelatedCategory i:nil=\"true\"/><a:ShortTitle>%s</a:ShortTitle></a:ThreatType>") % (
        cat, escape(desc), escape(include), tid, p, escape(title))

EXT = "source is 'GE.EI' and target is 'GE.P' and "
custom = [
    ("CR1", "E", "CTF: Flag brute-forcing against {target.Name}",
     "{source.Name} can submit unlimited flag guesses to {target.Name}. There is no per-user/per-team attempt limit, "
     "lockout or delay, so a flag with low entropy or a known format (flag{...}) can be guessed automatically and points "
     "obtained without solving the challenge. Add per-account/per-team rate limiting and attempt counters.",
     EXT + "target.ctfFunction is 'Flag Submission'"),
    ("CR2", "T", "CTF: Race condition / replay in scoring at {target.Name}",
     "A correct flag can be submitted repeatedly or in parallel requests to {target.Name}. Without a uniqueness "
     "constraint on (team, challenge) and an atomic check-then-insert, each request inserts a new solve row and awards "
     "points again. Enforce UNIQUE(team_id, challenge_id) and award points inside one transaction.",
     EXT + "target.ctfFunction is 'Flag Submission'"),
    ("CR3", "T", "CTF: Scoreboard manipulation through {target.Name}",
     "The scoreboard sums every row in the solves table. Duplicate solves, solves for unpublished challenges or "
     "author-controlled point values directly change ranking. Leaderboard integrity depends on server-side "
     "validation of every solve. Compute scores from unique, validated solves only.",
     EXT + "target.ctfFunction is 'Scoreboard'"),
    ("CR4", "E", "CTF: Team-join abuse at {target.Name}",
     "{source.Name} can join teams by guessing or reusing static invite codes (e.g. NULL-2026), join more than one team, "
     "and submit flags for whichever team is returned first. There is no attempt limit on invite codes and no rule "
     "of one team per player. Use random single-use invite codes, rate limits and a one-team-per-user constraint.",
     EXT + "target.ctfFunction is 'Team Management'"),
    ("CR5", "I", "CTF: Cross-team flag leakage from {target.Name}",
     "Team activity data (including the plaintext flags that members submitted) is returned by {target.Name} for any "
     "team id. A player can read another team's correct flags and replay them. Check team membership before "
     "returning activity and never return submitted flag values.",
     EXT + "target.ctfFunction is 'Team Management'"),
    ("CR6", "E", "CTF: Malicious challenge-file upload / path traversal via {target.Name}",
     "Challenge files are stored using the client-supplied filename. A filename containing ../ or an absolute path "
     "can overwrite files outside the uploads folder, and download paths can read arbitrary files. Sanitize names "
     "(secure_filename), generate server-side names, restrict extensions/size and confine reads to the folder.",
     "source is 'GE.P' and target is 'SE.DS.TMCore.FS'"),
    ("CR7", "I", "CTF: Unpublished challenge and flag-hash disclosure from {target.Name}",
     "{target.Name} returns challenges regardless of is_published and serialises the full database row "
     "(flag_hash, hint) in API responses. Players can read unreleased challenges and run offline guessing against "
     "the flag hashes. Filter on is_published and return an explicit allow-list of fields.",
     EXT + "target.ctfFunction is 'Flag Submission'"),
    ("CR8", "E", "CTF: Role escalation through profile mass assignment at {target.Name}",
     "{target.Name} accepts a client-supplied role field and writes it to the user record, so any player can become "
     "author or admin and reach challenge management. Never bind authorization attributes from user input.",
     EXT + "target.ctfFunction is 'Authentication and Session'"),
]
tt_xml = "".join(threat_type(*c) for c in custom)
end_tt = s.find("</a:ThreatTypes>")
s = s[:end_tt] + tt_xml + s[end_tt:]

open(OUT, "w", encoding="utf-8").write(s)
ET.fromstring(s)  # well-formedness check
print("written", OUT, len(s), "elements", len(E), "flows", len(lines), "custom threats", len(custom))

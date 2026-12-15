import re

BLOCK = re.compile(r'<a:KeyValueOfstringThreatpc_P0_PhOB>.*?</a:KeyValueOfstringThreatpc_P0_PhOB>', re.S)


def field(b, tag):
    m = re.search(r'<b:%s>([^<]*)</b:%s>' % (tag, tag), b)
    return m.group(1) if m else ''


def prop(b, key):
    m = re.search(r'<a:Key>%s</a:Key><a:Value>([^<]*)</a:Value>' % key, b)
    return m.group(1) if m else ''


def load(path):
    s = open(path, encoding='utf-8-sig').read()
    out = []
    for m in BLOCK.finditer(s):
        b = m.group(0)
        out.append(dict(id=int(field(b, 'Id')), type=field(b, 'TypeId'), title=prop(b, 'Title'),
                        desc=prop(b, 'UserThreatDescription'), flow=prop(b, 'InteractionString'),
                        state=field(b, 'State'), just=prop(b, 'StateInformation'),
                        category=prop(b, 'UserThreatCategory'), priority=prop(b, 'Priority'), block=b))
    return s, out

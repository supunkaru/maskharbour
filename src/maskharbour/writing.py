"""Rules for ordinary writing: letters, notes and chat, where nothing carries a label."""

import re
from collections.abc import Iterator

from .names import MORE as GIVEN

# One way to match each letter only, so long words cannot make it slow.
NAME = r"(?:[A-Z]['’])?[A-Z][a-zà-öø-ÿ]+(?:-[A-Z][a-zà-öø-ÿ]+)?"
_FULL = rf"{NAME}(?: {NAME}){{0,2}}"
_MONTH = r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|Sept?(?:ember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
_DATE = rf"\d{{1,4}}[/.-]\d{{1,2}}[/.-]\d{{1,4}}|\d{{1,2}}(?:st|nd|rd|th)?(?: of)? {_MONTH},? \d{{4}}|{_MONTH} \d{{1,2}}(?:st|nd|rd|th)?,? \d{{4}}"

# Capitalised words that start sentences or name things, never people.
_PLAIN = set(
    "a about after all also am an and any are as ask at australia australian be because before best but by call can cheers "
    "christmas client company compare contact could customer dear did do does draft easter email ends every everyone explain "
    "first for friend friday from give good great happy has have he hello help her hey hi his hope how i if important in is it its "
    "january february march april june july august september october november december just kind let linkedin facebook instagram "
    "youtube twitter whatsapp github love make manager many may me monday mum dad more most my new next no not now of on one or "
    "our out patient plan please re regards rewrite said saturday says send she should sincerely sir madam so sorry spoke staff "
    "sunday support team teacher tell tenant thank thanks that the their them then there these they this those thursday to today "
    "together tomorrow translate tuesday turn two up update us use very was we wednesday welcome were what when where which who "
    "why will wishes with witness would write yes yesterday you your yours faithfully both here everybody folks guys hiring "
    "recruiter sales accounts finance human resources english spanish french german chinese japanese hindi sinhala tamil arabic "
    "python java javascript ruby rust docker linux windows google microsoft apple amazon morning afternoon evening night".split()
)
# Given names that are more often a place, a tool or an everyday word. They need a surname to count.
_AMBIGUOUS = set("georgia jordan victoria adelaide sydney florence ruby scala chelsea charlotte lisa jean jack dean grant jasmine jenny holly daisy lily rose mark will".split())
_PLACE_BEFORE = re.compile(r"(?:\b(?:in|to|from|near|around|visit|visiting|via|and|than|is|of|or)|[,(]) $", re.I)

_TITLED = re.compile(rf"\b(?P<v>(?:Mr|Mrs|Ms|Miss|Mx|Dr|Prof|Professor|Sir|Judge|Constable|Sergeant|Detective|Father|Sister|Pastor|Uncle|Aunt|Aunty|Auntie|Nurse)\.? {_FULL})")
_CALLED = re.compile(rf"(?i:\bmy name(?: is|['’]s)|\bname is|\bi['’]?m called|\bis called|\b(?:named|nicknamed)|\bI,) (?P<v>{_FULL})")
_GREETING = re.compile(rf"(?:^|[.!?\n\"] *)(?i:hi|hello|hey|dear|good (?:morning|afternoon|evening)|thanks|thank you|cheers|congratulations|happy birthday|sorry),? (?P<v>{_FULL})(?=\s*(?:[,.!:;\n]|$|and\b))", re.M)
_SIGNED = re.compile(rf"(?i:\b(?:regards|sincerely|faithfully|thanks|thank you|cheers|best|wishes|love|yours)),?[ \t]*\n+[ \t]*(?P<v>{_FULL})[ \t]*(?=\n|$)")
_RELATION = re.compile(
    r"(?i:\b(?:my|our|his|her|their|the)(?: (?:late|old|new|former|ex|eldest|youngest|best|dear))? "
    r"(?:wife|husband|partner|girlfriend|boyfriend|fianc[eé]e?|spouse|mother|father|mum|mom|dad|sister|brother|son|daughter|baby|child|uncle|aunt|cousin|"
    r"nephew|niece|grandmother|grandfather|friend|boss|manager|colleague|coworker|assistant|teacher|doctor|landlord|tenant|neighbou?r|client|customer|patient|"
    r"employee|account holder|cardholder|beneficiary|payee|witness|lawyer|accountant|supervisor|director|ceo|student|candidate|applicant|victim)(?:['’]s \w+)?),? (?P<v>" + _FULL + r")")
_ACCOUNT = re.compile(rf"(?i:\b(?:account holder|cardholder|beneficiary|payee|signed by|written by|prepared by|on behalf of)):? (?P<v>{_FULL})")
_ACTED = re.compile(rf"(?i:\b(?:ask|tell|call|text|email|message|contact|meet|met|with|remind|invite|thank|to|for|from|by|and|about|let|give|copy|cc|include|including|present|apologies|letter to|reply to|spoke to)):? (?P<v>{NAME}(?: {NAME}){{1,2}})")
_ADDRESSED = re.compile(rf"(?i:\b(?:ask|tell|remind|invite|contact|(?:letter|reply|email|message|text|note|card) to)) (?P<v>{NAME}(?: {NAME}){{0,2}})")
_HAS = re.compile(rf"(?<![\w.])(?P<v>{NAME}(?: {NAME}){{0,2}})(?=['’]s (?:number|phone|mobile|email|address|birthday|wedding|funeral|wife|husband|mother|father|mum|dad|son|daughter|family|house|job|salary|shift|passport|diagnosis|results|resume|cv)\b)")
_OWNER = re.compile(rf"(?<![\w.]){NAME}(?: {NAME}){{1,2}}(?=['’]s )")
_LIST = re.compile(r"(?i:\b(?:present|attendees|attending|apologies|participants|invited|cc|candidates|names?)):(?P<v>[^\n]*)")
_PLAIN_NAME = re.compile(rf"(?<![\w@./\\-]){NAME}(?![\w@\\]|\.\w)")
_ORG = re.compile(
    rf"(?<!\w)(?:(?:{NAME}|[A-Z]{{2,6}}|[A-Z]\w+)(?: (?:&|and|of|for) (?=[A-Z])| )){{1,5}}"
    r"(?:\(?(?:Pty|Pvt|Private)\)?\.? (?:Ltd|Limited)|Ltd|Limited|LLC|LLP|L\.L\.C|Incorporated|Inc|GmbH|PLC|plc|Corp|Corporation|Pte|S\.A|B\.V|AG|Holdings|Bhd|NV)\b\.?")
_BORN = re.compile(rf"(?i:\bborn(?: on)?|\bbirthday(?: is| was|:)?|\bbirth ?date(?: is|:)?|\bdate of birth(?: is|:)?)(?: on)? (?P<v>{_DATE})")
_PASSPORT = re.compile(r"(?i:passport)[^\n]{0,60}?(?<![A-Za-z0-9])(?P<v>[A-Z]{1,2}\d{7})(?!\w)")
_PASSPORT_NEXT = re.compile(r"(?:,|and|&) (?P<v>[A-Z]{1,2}\d{7})(?!\w)")
_SECRET = re.compile(r"(?i:\b(?:pas+[ -]?w(?:or|ro|r|o)?d|pwd|passcode|passphrase|pass|pin|secret|api key|access key|token|login)(?: (?:for|to) [\w ]{1,30}?)?) (?i:is|was|should be)(?i: now| still| set to)?:? [\"'“]?(?P<v>(?=[^\s\"'”]*[\d!@#$%^&*_])[^\s\"'”,]{4,})")
# A local number in any country: a leading zero, then groups that add up to the length of a phone number.
_LOCAL_PHONE = re.compile(r"(?<![\w.+/:#-])(?:\(0\d{1,4}\) ?|0\d{1,4}[ -])\d{2,8}(?:[ -]\d{2,4}){0,3}(?![\w/:-]|\.\d)|(?<![\w.+/:#-])0[1-9]\d{8,9}(?![\w/:-]|\.\d)")
_CODE_VALUE = re.compile(r"(?i)^(?:os\.|env|getenv|process\.|config|settings|self\.|args|input|get|load|read|fetch|none|null|true|false|\$|<|\{|api_?key|password|secret|token|key)|[(\[]")


def not_a_secret(value: str) -> bool:
    """Code that loads a secret is not the secret."""
    return bool(_CODE_VALUE.search(value))


def is_name(value: str) -> bool:
    """For names the language model suggests, which are sometimes just capitalised words."""
    words = value.lower().split()
    return not any(w in _PLAIN for w in words) and not (words[0] in _AMBIGUOUS and len(words) == 1)


def _trim(value: str) -> str:
    """Drop everyday words from both ends."""
    words = value.split(" ")
    while words and words[0].lower() in _PLAIN:
        words.pop(0)
    for i, w in enumerate(words):
        if w.lower() in _PLAIN:
            return " ".join(words[:i])
    return " ".join(words)


def find(text: str) -> Iterator[tuple[int, int, str, int]]:
    """(start, end, kind, priority)"""
    for m in _ORG.finditer(text):
        lead = 0
        for w in m.group().split(" "):  # "Draft a letter to Harbour Energy Ltd" starts at Harbour
            if w.lower() not in _PLAIN:
                break
            lead += len(w) + 1
        if m.group()[lead:].count(" "):
            yield m.start() + lead, m.end() - (m.group().endswith(".") and text[m.end() : m.end() + 1] in ("", "\n", " ")), "ORG", 60
    for m in _BORN.finditer(text):
        yield *m.span("v"), "DOB", 80
    for m in _LOCAL_PHONE.finditer(text):
        if 9 <= sum(c.isdigit() for c in m.group()) <= 12:
            yield *m.span(), "PHONE", 33
    for m in _PASSPORT.finditer(text):
        yield *m.span("v"), "PASSPORT", 80
        at = m.end()
        while n := _PASSPORT_NEXT.match(text, at + 1):
            yield *n.span("v"), "PASSPORT", 80
            at = n.end()
    for m in _SECRET.finditer(text):
        value = m["v"].rstrip(".?!")if m["v"][-1] in ".?" else m["v"]
        yield m.start("v"), m.start("v") + len(value), "SECRET", 90

    for rx, priority in ((_TITLED, 47), (_CALLED, 46), (_GREETING, 44), (_SIGNED, 44), (_RELATION, 44), (_ACCOUNT, 44), (_ADDRESSED, 40), (_HAS, 40), (_ACTED, 39), (_OWNER, 39)):
        for m in rx.finditer(text):
            a = m.start("v") if "v" in rx.groupindex else m.start()
            value = m["v"] if "v" in rx.groupindex else m.group()
            kept = value if rx is _TITLED else _trim(value)
            # Weak clues need a given name, so "with Amazon Web Services" is left alone.
            if rx in (_ACTED, _OWNER) and kept.split(" ")[0].lower() not in GIVEN:
                continue
            if kept:
                a += value.index(kept)
                yield a, a + len(kept), "PERSON", priority
    for m in _LIST.finditer(text):
        for n in re.finditer(_FULL, m["v"]):
            if kept := _trim(n.group()):
                a = m.start("v") + n.start() + n.group().index(kept)
                yield a, a + len(kept), "PERSON", 40

    words = list(_PLAIN_NAME.finditer(text))
    for i, m in enumerate(words):
        first = m.group().lower()
        if first not in GIVEN or first in _PLAIN:
            continue
        end = m.end()
        for n in words[i + 1 : i + 3]:
            if text[end : n.start()] != " " or n.group().lower() in _PLAIN:
                break
            end = n.end()
        if end == m.end() and first in _AMBIGUOUS and _PLACE_BEFORE.search(text[: m.start()][-12:]):
            continue
        yield m.start(), end, "PERSON", 41

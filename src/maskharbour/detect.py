"""Find sensitive values in security logs, and in ordinary writing for chat.

Labelled values ("tfn=...") are masked even when the check digit is wrong, because a typo in a
TFN is still somebody's data. Unlabelled numbers need a valid check digit and the usual spacing.
"""

import base64
import binascii
import ipaddress
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from functools import lru_cache
from urllib.parse import unquote

from . import checksums as ck
from .config import ConfigError, Settings
from .names import GIVEN
from .regions import LABELLED, SHAPED, coded, labelled, shaped
from .tokens import LOOSE
from .writing import find as find_in_writing
from .writing import is_name, not_a_secret


@dataclass(frozen=True)
class Finding:
    start: int
    end: int
    kind: str
    value: str
    priority: int = 50


class DetectionError(RuntimeError):
    """Detection failed, so nothing may be sent."""


_INTERNAL_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
              "169.254.0.0/16", "fc00::/7", "fe80::/10")
]  # fmt: skip
# Built-in accounts are not personal, and knowing "root" was targeted matters to an analyst.
_BUILTIN_USERS = set(
    "root admin administrator system guest nobody daemon www-data unknown none null anonymous "
    "local service network default defaultaccount krbtgt sshd ubuntu user username n/a - true "
    "false authentication replicator system$ no-reply noreply postmaster abuse info support security helpdesk the a an is was "
    "client from by for on at and or not with via failed login account mapping agent id".split()
)
_BUILTIN_USERS |= {"local service", "network service", "anonymous logon"}
_BUILTIN_DOMAINS = set("NT AUTHORITY BUILTIN SERVICE WORKGROUP HKLM HKCU HKCR HKU MACHINE USER".split())
_REFERENCE = re.compile(r"(?:CVE|CWE|CAPEC|GHSA|KB|T)-?\d[\d.-]*", re.I)  # public IDs, not usernames
_NOT_HOST = set("localhost unknown none null kernel - n/a the is was".split())
_NOT_NAME = set(
    "windows microsoft defender failed login server security event kernel mozilla chrome safari "
    "linux ubuntu firefox apple google amazon azure cisco palo alto fortinet user account logon "
    "password accepted invalid session powershell active directory remote desktop service admin "
    "administrator system network firewall alert error warning info critical high medium low "
    "office exchange sharepoint cobalt strike mimikatz blocked allowed denied source target "
    "threat file process command domain controller web application proxy gateway medicare "
    "customer tax number request response unknown".split()
)
_COMMON_WORDS = set(
    "backup oracle mysql postgres apache nginx jenkins monitor scanner support service office "
    "sales finance reception training testuser server client default account public private".split()
)

_KV = r"[\"']?\s*(?:=|:)\s*"
_NUM_L, _NUM_R = r"(?<![\w.\-])", r"(?![\w\-]|\.\d)"


_LABELLED = [
    ("IMSI", labelled(r"imsi|supi", r"\d{14,15}")),
    ("IMEI", labelled(r"imei(?:sv)?|pei", r"\d{2}[ -]?\d{6}[ -]?\d{6}[ -]?\d{1,2}|\d{14,16}")),
    ("ICCID", labelled(r"iccid|sim[ _-]?(?:serial|card)", r"\d{18,20}")),
    ("PHONE", labelled(r"msisdn|gpsi|phone|mobile|tel|telephone|fax|caller|calling|called",
                        r"(?!(?:19|20)\d\d-\d\d-\d\d)\+?\(?\d(?:[ ()-]{0,2}\d){7,14}")),
    ("SAD", labelled(r"cvv2?|cvc2?|cid|card (?:security|verification) (?:code|value)", r"\d{3,4}")),
    ("SAD", labelled(r"pin(?:[ _-]?(?:block|code|number))?", r"\d{4,6}|[0-9A-F]{16}")),
    ("HEALTH_ID", coded(r"mrn|medical[ _-]?record|patient[ _-]?id|health[ _-]?plan|member[ _-]?id|policy[ _-]?id|beneficiary", r"(?=[A-Z-]*\d)[A-Z0-9][A-Z0-9-]{4,19}")),
    ("HEALTH_DATE", labelled(r"(?:admi(?:ssion|tted)|discharged?|death|deceased|service|visit|appointment|surgery)(?:[ _-]?(?:date|on))?",
                             r"\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4}|\d{1,2} [A-Z][a-z]{2,8} \d{4}")),
    ("POSTCODE", labelled(r"zip(?:[ _-]?code)?|post(?:al)?[ _-]?code", r"\d{4,5}(?:-\d{4})?")),
    ("VEHICLE", coded(r"vin", r"[A-HJ-NPR-Z0-9]{17}")),
    ("VEHICLE", coded(r"(?:license|licence|number)[ _-]?plate|rego", r"(?=[A-Z -]*\d)[A-Z0-9][A-Z0-9 -]{3,8}[A-Z0-9]")),
    ("GEO", re.compile(r"(?i:lat(?:itude)?|lon(?:gitude)?|lng|gps|location)[\"'\s:=\[(]{1,6}(?P<v>-?\d{1,3}\.\d{3,}(?:\s*,\s*-?\d{1,3}\.\d{3,})?)")),
    ("BANK", labelled(r"bsb|routing(?:[ _-]?(?:number|no))?|aba", r"\d{3}[ -]?\d{3}(?:\d{3})?")),
    ("BANK", labelled(r"(?:bank[ _-]?)?(?:acct|account)[ _-]?(?:no|number)\.?", r"\d(?:[ -]?\d){5,9}")),
    ("BANK", re.compile(r"(?i:acct|account|acc)[^\d\n]{0,12}(?P<v>\d(?:[ -]?\d){5,9})(?=[^\n]{0,20}(?i:sort[ _-]?code|bsb|routing))")),
    ("BANK", re.compile(r"(?i:bsb|sort[ _-]?code|routing)[^\n]{0,40}?(?i:acct|account|acc)[^\d\n]{0,12}(?P<v>\d(?:[ -]?\d){5,9})(?![A-Za-z0-9])")),
    ("DOB", labelled(r"dob|date[ _]of[ _]birth|birth[ _-]?date",
                      r"\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4}|\d{1,2} [A-Z][a-z]{2,8} \d{4}")),
    ("PASSPORT", re.compile(r"(?i:passport)[^\d\n]{0,14}?(?P<v>(?<![A-Za-z])[A-Z]{1,2}\d{7})(?!\w)")),
    ("LICENCE", labelled(r"driver'?s?[ _-]?licen[cs]e(?:[ _-]?(?:number|no))?|licen[cs]e[ _-]?(?:number|no)",
                          r"\d{6,10}")),
]  # fmt: skip

_SHAPED = [
    ("SAD", re.compile(r"%?B\d{13,19}\^[^^\n]{2,26}\^\d{7}[^?\s]*\??|;\d{13,19}=\d{7}\d*\??"), None),
    ("IBAN", shaped(r"[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?"), ck.iban),
    # Log timestamps are recent, so an old date in a log is nearly always a birth date.
    ("DOB", re.compile(rf"{_NUM_L}(?:\d{{1,2}}/\d{{1,2}}/(?:19\d\d|200\d)|(?:19[2-9]\d|200\d)-\d\d-\d\d){_NUM_R}"), None),
    ("CARD", re.compile(
        rf"{_NUM_L}(?:4|5[1-5]|2[2-7]|6011|65)\d*(?:[ -]?\d{{2,4}}){{3,5}}{_NUM_R}"),
        lambda v: len(ck.digits(v)) == 16 and ck.luhn(v)),
    ("CARD", re.compile(rf"{_NUM_L}3[47]\d{{2}}[ -]?\d{{6}}[ -]?\d{{5}}{_NUM_R}"), ck.luhn),
    ("ICCID", re.compile(rf"{_NUM_L}8961\d{{14,16}}{_NUM_R}"), None),
    # A country code: any layout, such as +44 (0)20 7946 0958 or +687 20.12.34.
    ("PHONE", re.compile(r"(?<![A-Za-z\d_.\-+])\+[1-9](?:[ ().-]{0,2}\d){7,14}(?![A-Za-z\d_]|-\d)"), None),
    ("PHONE", re.compile(r"(?<![A-Za-z\d_.\-+])\+(?:290|500|682|683|690|677|247)[ -]?\d{4,5}(?![A-Za-z\d_-])"), None),
]  # fmt: skip

_SECRETS = [
    re.compile(r"(?P<v>-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z))", re.S),
    re.compile(r"(?<!\w)(?P<v>(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_\w{30,}|github_pat_\w{30,}"
               r"|sk-[\w-]{20,}|xox[abprs]-[\w-]{10,}|AIza[\w-]{35}|glpat-[\w-]{20,})(?!\w)"),
    re.compile(r"(?<!\w)(?P<v>eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]+)"),
    re.compile(r"(?i:authorization)" + _KV + r"[\"']?(?i:bearer|basic|token)\s+(?P<v>[^\s\"',;]{6,})"),
    re.compile(r"(?i:password|passwd|passphrase|pwd|secret|api[_-]?key|access[_-]?key|(?:access|auth|refresh|session|id)[_-]?token|client[_-]?secret|private[_-]?key)"
               + _KV + r"(?:\"(?P<q>[^\"\n]{3,})\"|'(?P<s>[^'\n]{3,})'|(?P<v>[^\s\"'&,;]{3,}))"),
    re.compile(r"--(?:password|passwd|token|secret|api-key)[ =](?P<v>[^\s\"']{3,})"),
    re.compile(r"://[^\s/:@\"']{1,64}:(?P<v>[^\s/@\"']{1,128})@"),
]  # fmt: skip

_VAL = r"(?:\"(?P<q>[^\"\n]{1,64})\"|'(?P<s>[^'\n]{1,64})'|(?P<v>[^\s\"'<>,;|\[\]()=&]{2,64}))"
_USER_FIELD = re.compile(
    r"(?<![A-Za-z0-9])(?i:(?:[A-Za-z]{1,20}[_.-]?)?user(?:[_ -]?name|[_ -]?id)?|account[_ ]?name|acct"
    r"|samaccountname|logon[_ ]?name|login(?:[_ ]?name)?|log[_ ]?name|usr(?:[_ ]?name)?|uname|alternate[_ ]?id|actor|owner|principal)[\"']?\s*(?:=|:)\s*" + _VAL
)
_U = r"(?P<v>[A-Za-z0-9_][\w.@$\\-]{1,63})"
_USER_PHRASES = [
    re.compile(r"(?:Failed|Accepted) \S+ for (?:invalid user |illegal user )?" + _U + r" from\b"),
    re.compile(r"(?i:invalid user|illegal user|session (?:opened|closed) for user|authenticating user"
               r"|authentication failure for|password (?:changed|reset|check failed) for(?: user)?) " + _U),
    re.compile(r"(?i:\buser) " + _U + r"(?= (?:from|by|at|on|logged|failed|authenticated|was|has|in)\b)"),
    re.compile(r"\bsudo(?:\[\d+\])?:\s+" + _U + r" :"),
    re.compile(r"(?i:\b(?:login|logon|log-?in|sign-?in|access|authentication|lockout|session|attempts?))"
               r"(?i: (?:attempt |failure |failed )?(?:for|by|from|as)) (?P<v>[A-Za-z][\w-]*[._\d][\w.-]*\w)"),
    re.compile(r"(?i:[a-z]:\\{1,2}(?:users|documents and settings)\\{1,2})(?P<v>[^\\/\s\"'<>|:]{2,64})"),
    re.compile(r"(?<![\w.])/(?:home|Users)/(?P<v>[\w.-]{2,64})"),
    re.compile(r"Name=[\"'](?:Target|Subject)?(?:User|Account)(?:Name)?[\"']>(?P<v>[^<>\n]{2,64})<"),
    re.compile(r"<(?:User|UserName|Account|AccountName)>(?P<v>[^<>\n]{2,64})</"),
    re.compile(r"\bvsftpd\[\d+\]: \[(?P<v>[\w.-]{2,64})\]"),
    re.compile(r"(?i:\b[a-z]{3,8}-ADUser|-Identity|\brun as|\bactor) (?P<v>[A-Za-z][\w.-]{1,63})"),
    re.compile(r"\bUser <(?P<v>[^<>\s]{2,64})>"),
    re.compile(r"\barn:aws[\w-]*:(?:iam|sts)::\d*:(?:user|assumed-role)/(?:[\w+=,.@-]{1,64}/){0,4}(?P<v>[\w+=,.-]{2,64})(?![\w/@])"),
    re.compile(r"-my\.sharepoint\.com/personal/(?P<v>[\w.-]{2,128})(?=/)"),
    re.compile(r"://(?P<v>[^\s/:@\"']{2,64})(?=:[^\s/@\"']{1,128}@)"),
    re.compile(r"^(?:[\d.]{7,15}|[0-9A-Fa-f:]{3,39}|[A-Za-z][\w.-]{1,252}) \S+ (?P<v>[A-Za-z][\w.@\\-]{1,63}) (?=\[\d{1,2}/)", re.M),
    re.compile(r"\bssh (?:-\S+ (?:\S+ )?)?(?P<v>[\w.-]{2,64})(?=@)"),
]  # fmt: skip
_EMAIL = re.compile(
    r"(?<![\w.+-])(?P<l>[\w.+'-]{1,64})(?:@|%40)(?P<d>(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})(?![\w-])"
)
_USER_AT_HOST = re.compile(r"(?<![\w.+-])(?P<l>[A-Za-z][\w.-]{1,63})@(?P<h>[A-Za-z][A-Za-z0-9-]{1,62}|(?:\d{1,3}\.){3}\d{1,3})(?![\w-]|\.\w)")
_DOWNLEVEL = re.compile(
    r"(?<![\\/\w-])(?P<d>[A-Za-z][A-Za-z0-9-]{1,14})\\{1,2}(?P<u>[A-Za-z0-9][\w.-]{1,63}\$?)(?![\\\w])"
)
_HOST_FIELD = re.compile(
    r"(?<![A-Za-z0-9])(?i:(?:[a-z]{1,12}[_.-]?)?host(?:[_ ]?name)?|(?:source[_ ]|target[_ ])?(?:workstation|computer|machine|device|server)(?:[_ ]?name)?|dvc|devname|node)[\"']?\s*(?:=|:)\s*"
    + _VAL
)
_SYSLOG_HOST = re.compile(
    r"(?:^|(?<=[\"\\n]))(?:<\d{1,3}>)?(?:\d )?(?:[A-Z][a-z]{2}\s+\d{1,2} (?:\d{4} )?\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?)"
    r" (?P<v>[A-Za-z][\w.-]{1,252})(?= +(?:[\w./-]+(?:\[\d+\])?:|\d,\d{4}/|:? ?%|date=))", re.M)  # fmt: skip
_RFC5424_HOST = re.compile(r"^<\d{1,3}>\d \S+ (?P<v>[A-Za-z][\w.-]{1,252}) ", re.M)
# One way to match each letter only. A nested repeat here once froze on long words.
_WORD = r"[A-Z](?:[a-z]+|['’][A-Za-z][a-z]+)(?:['’-][A-Z]?[a-z]+|[A-Z][a-z]+)*"
_DOMAIN_FIELD = re.compile(r"(?<![A-Za-z0-9])(?i:(?:[a-z]{1,20}[_ ]?)?domain(?:[_ ]?name)?)[\"']?\s*(?:=|:)\s*[\"']?(?P<v>[A-Z][A-Z0-9-]{1,14})(?![\w.-]| (?:AUTHORITY|SERVICE))")
_SID = re.compile(r"(?<![\w-])S-1-(?:5-21|12-1)(?:-\d{1,10}){3,5}(?![\w-])")
_VERBS = (r"(?:added|removed|created|deleted|disabled|enabled|modified|changed|reset|downloaded|uploaded|opened|"
          r"clicked|executed|ran|accessed|logged|connected|copied|sent|approved|requested|reported|says|said|wrote)")
_ACTOR = [
    re.compile(rf"(?<![\w.@/\\-])(?P<v>[a-z][a-z0-9]*[._][a-z0-9._-]*[a-z0-9]|[a-z]+\d+) (?={_VERBS}\b)"),
    re.compile(rf"\b(?:{_VERBS}|rejected|locked|owned|assigned|granted|membership|mailbox) (?:by|for|to|from) (?P<v>[a-z][a-z0-9]*[._][a-z][a-z0-9_-]*)(?![\w@/-]|\.\w)"),
]
_BY = re.compile(
    r"\b(?:by|por|par|von) (?P<v>(?!(?:default|design|hand|policy|rule|cron|system|admin|user|mail|email|phone|proxy|firewall|request|mistake)\b)"
    r"[a-z][a-z0-9._-]{3,40}[a-z0-9])(?= (?:from|on|at)\b|[ .]*$)", re.M)  # fmt: skip
_PERSON_VERB = re.compile(rf"(?<![\w.@/\\-])(?P<v>{_WORD} {_WORD}) (?=(?:{_VERBS}|verified|called|rang|confirmed|asked)\b)")
_PERSON_CUE = re.compile(rf"\b(?i:caller|customer|patient|subscriber|beneficiary|payee|refund to|spoke with|spoke to|on behalf of|new starter|new joiner is) (?P<v>{_WORD}(?: {_WORD}){{1,2}})(?!\w)")
_XML_HOST = re.compile(r"(?:Name=[\"'](?:WorkstationName|SourceHostname|DestinationHostname)[\"']|<Computer)>(?P<v>[\w.-]{2,253})<")
_XML_DOMAIN = re.compile(r"Name=[\"'](?:Target|Subject)DomainName[\"']>(?P<v>[^<>\s]{2,64})<")
_UNC = re.compile(r"(?<![\\\w:])\\{2,4}(?P<v>[A-Za-z][\w.-]{1,252})(?=\\)")
_HOST_SHAPE = re.compile(
    r"(?<![\w.-])(?P<v>(?:DESKTOP|LAPTOP|WIN)-[A-Z0-9]{6,12}|(?:[A-Z][A-Z0-9]{1,9}-){0,3}"
    r"(?:DC|SRV|SVR|WS|WKS|PC|LT|LAP|NB|SQL|WEB|APP|FS|DB|MAIL|EXCH|FW|VPN|PROXY|JUMP|MME|SGW|PGW|HSS|PCRF|AMF|SMF|UPF|UDM|AUSF)"
    r"-?\d{2,4}|(?:[A-Z]{2,9}-){1,3}(?:DC|SRV|SVR|WS|WKS|PC|LT|NB)\d{1,4})(?![\w-])")  # fmt: skip
_FQDN = re.compile(r"(?<![\w.@-])(?:[A-Za-z0-9_](?:[\w-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{1,23}(?![\w-])")
_PRIVATE_TLD = (".local", ".internal", ".lan", ".corp", ".intranet", ".home.arpa", ".localdomain")
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])(?=[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:)[0-9A-Fa-f:]{3,39}(?![\w:])")
_MAC = re.compile(r"(?<![\w:.-])(?:(?:[0-9A-Fa-f]{2}([:-]))(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})(?![\w:-])")
_NAME_FIELD = re.compile(
    r"(?<![A-Za-z])(?i:(?:full|display|first|last|given|family|customer|employee|patient|subscriber|contact|staff|sender)[_ ]?name"
    r"|surname|customer|employee|patient|subscriber|caller|contact)[\"']?\s*(?:=|:)\s*[\"']?(?P<v>"
    + _WORD + r"(?: " + _WORD + r"){0,3})(?![\w@.\\])")  # fmt: skip
_BARE_NAME = re.compile(r"(?<![A-Za-z])(?i:name)[\"']?\s*(?:=|:)\s*[\"']?(?P<v>" + _WORD + r"(?: " + _WORD + r"){1,3})(?![\w@.\\])")
_SALUTATION = re.compile(r"\b(?:Dear|Hi|Hello|Mr|Mrs|Ms|Miss|Dr)\.? (?P<v>" + _WORD + r"(?: " + _WORD + r"){0,2})")
_ADDRESS = re.compile(
    r"(?<![\w.])(?:(?i:unit|apt|level) \d+[A-Za-z]?[,/ ]+)?\d{1,5}[A-Za-z]?(?:/\d{1,5})? (?:[A-Z][a-z'-]+ ){1,3}"
    r"(?:Street|St|Road|Rd|Avenue|Ave|Drive|Dr|Court|Ct|Place|Pl|Lane|Ln|Crescent|Cres|Parade|Pde|Highway|Hwy|Terrace|Tce|Boulevard|Blvd|Way|Close|Cl)\b\.?"
    r"(?:,? [A-Z][A-Za-z'-]+){0,4}(?:,? \d{4,5}(?:-\d{4})?\b)?")  # fmt: skip
_CAPITALISED = re.compile(rf"(?<![\w.@\\/-])(?P<f>[A-Z][a-z]+)(?P<r>(?: {_WORD}){{0,2}})(?![\w@\\/]|\.\w)")
_DOTTED = re.compile(r"(?<![\w.@/-])(?P<f>[A-Za-z]{2,20})[._](?P<l>[A-Za-z][A-Za-z-]{1,30}\d{0,3})(?![\w@/-]|\.\w)")
_TWO_WORDS = re.compile(rf"{_WORD} {_WORD}")
_ATOM = re.compile(r"[A-Za-z0-9]+")
_B64 = re.compile(r"(?<![\w+/=])[A-Za-z0-9+/]{20,}={0,2}(?![\w+/=])")
_CHUNK = re.compile(r"[^\s&=?\"'<>]+")


@lru_cache(maxsize=1)
def _nlp():
    import spacy

    return spacy.load("en_core_web_sm", enable=["tok2vec", "ner"])


def ner_available() -> bool:
    try:
        _nlp()
        return True
    except (ImportError, OSError):
        return False


def _value(m: re.Match[str]) -> tuple[int, int, str] | None:
    for name in ("q", "s", "v"):
        if name in m.re.groupindex and m.group(name):
            return *m.span(name), m.group(name)
    return None


class Detector:
    def __init__(self, settings: Settings):
        self.s = settings
        self._writing = settings.mode == "chat"
        self._nets = _INTERNAL_NETS + [ipaddress.ip_network(n) for n in settings.internal_networks]
        self.clean_lines: set[str] | None = None  # set for large files: line shapes the model found no name in
        self._ner = settings.ner != "off" and ner_available()
        if settings.ner == "on" and not self._ner:
            raise DetectionError("ner is on, but spaCy and en_core_web_sm are not installed")
        terms = sorted((t for t in settings.custom_terms if t.strip()), key=len, reverse=True)
        self._labelled = [r for c in settings.regions for r in LABELLED.get(c, [])] + _LABELLED
        self._shaped = [r for c in settings.regions for r in SHAPED.get(c, [])] + _SHAPED
        self._directory = _load_directory(settings.directory_file, settings.directory_text)
        self._terms = (
            re.compile(r"(?<!\w)(?:" + "|".join(map(re.escape, terms)) + r")(?!\w)", re.I)
            if terms
            else None
        )

    @property
    def ner_active(self) -> bool:
        return self._ner

    # -- helpers ---------------------------------------------------------------

    def _split_domain(self, name: str) -> tuple[str, str] | None:
        """Split an internal name into (host part, domain part). None if it is public."""
        low = name.lower().rstrip(".")
        for d in sorted(self.s.internal_domains, key=len, reverse=True):
            if low == d:
                return "", name
            if low.endswith("." + d):
                return name[: -len(d) - 1], name[-len(d) :]
        if low.endswith(_PRIVATE_TLD):
            labels = name.split(".")
            keep = 3 if low.endswith(".home.arpa") else 2
            return ".".join(labels[:-keep]), ".".join(labels[-keep:])
        return None

    def _host(self, start: int, name: str, priority: int) -> Iterator[Finding]:
        name = name.rstrip(".")
        if name.lower() in _NOT_HOST or name.isdigit() or _is_ip(name):
            return
        if "." in name:
            parts = self._split_domain(name)
            if parts is None:
                return  # a public domain is evidence, not our data
            host, domain = parts
            if host:
                yield Finding(start, start + len(host), "HOST", host, priority)
            yield Finding(start + len(name) - len(domain), start + len(name), "DOMAIN", domain, priority)
        else:
            yield Finding(start, start + len(name), "HOST", name, priority)

    def _user(self, start: int, name: str, priority: int) -> Iterator[Finding]:
        if "\\" in name:
            domain, _, rest = name.partition("\\")
            user = rest.lstrip("\\")
            if domain and domain.upper() not in _BUILTIN_DOMAINS and " " not in domain:
                yield Finding(start, start + len(domain), "DOMAIN", domain, priority)
            start, name = start + len(name) - len(user), user
        if "@" in name or "%40" in name:
            return  # the email rule handles both halves
        name = name.rstrip(".:")
        if name.endswith("$"):
            yield from self._host(start, name[:-1], priority)
        elif len(name) > 1 and name.lower() not in _BUILTIN_USERS and not (_is_ip(name) or _REFERENCE.fullmatch(name)):
            yield Finding(start, start + len(name), "USER", name, priority)

    # -- detectors ---------------------------------------------------------------

    def _secrets(self, text: str) -> Iterator[Finding]:
        for rx in _SECRETS:
            for m in rx.finditer(text):
                if (hit := _value(m)) and not (self._writing and "q" in rx.groupindex and m["v"] and not_a_secret(hit[2])):
                    yield Finding(*hit[:2], "SECRET", hit[2], 90)

    def _numbers(self, text: str) -> Iterator[Finding]:
        for kind, rx in self._labelled:
            for m in rx.finditer(text):
                yield Finding(*m.span("v"), kind, m["v"], 80)
        for kind, rx, valid in self._shaped:
            for m in rx.finditer(text):
                if valid is None or valid(m.group()):
                    yield Finding(*m.span(), kind, m.group(), 60)

    def _network(self, text: str) -> Iterator[Finding]:
        for rx in (_IPV4, _IPV6):
            for m in rx.finditer(text):
                try:
                    ip = ipaddress.ip_address(m.group())
                except ValueError:
                    continue
                if ip.is_loopback or ip.is_multicast or ip.is_unspecified or str(ip) == "255.255.255.255":
                    continue
                inside = any(ip in n for n in self._nets)
                yield Finding(*m.span(), "INT_IP" if inside else "PUB_IP", m.group(), 70)
        for m in _MAC.finditer(text):
            if set(re.sub(r"\W", "", m.group()).lower()) not in ({"f"}, {"0"}):
                yield Finding(*m.span(), "MAC", m.group(), 70)

    def _identities(self, text: str) -> Iterator[Finding]:
        for m in _EMAIL.finditer(text):
            if self._writing:
                if m["l"].lower() != "git":
                    yield Finding(*m.span(), "EMAIL", m.group(), 78)
                continue
            if m["l"].lower() not in _BUILTIN_USERS:
                yield Finding(*m.span("l"), "USER", m["l"], 76)
            if self._split_domain(m["d"]):
                yield from self._host(m.start("d"), m["d"], 76)
        for m in _USER_AT_HOST.finditer(text):
            yield from self._user(m.start("l"), m["l"], 55)
            yield from self._host(m.start("h"), m["h"], 55)
        for m in _SID.finditer(text):
            yield Finding(*m.span(), "USER", m.group(), 77)
        for m in _DOWNLEVEL.finditer(text):
            domain, user = m["d"], m["u"]
            known = domain.isupper() or any(d.split(".")[0] == domain.lower() for d in self.s.internal_domains)
            if known and domain.upper() not in _BUILTIN_DOMAINS and not re.search(r"\.(exe|dll|sys|ps1|bat)$", user, re.I):
                yield Finding(*m.span("d"), "DOMAIN", domain, 56)
                yield from self._user(m.start("u"), user, 56)
        for rx in (_USER_FIELD, *_USER_PHRASES, *_ACTOR, _BY):
            for m in rx.finditer(text):
                if hit := _value(m):
                    yield from self._user(hit[0], hit[2], 55)

    def _hosts(self, text: str) -> Iterator[Finding]:
        for rx in (_HOST_FIELD, _XML_HOST, _SYSLOG_HOST, _RFC5424_HOST, _UNC, _HOST_SHAPE):
            for m in rx.finditer(text):
                if (hit := _value(m)) and re.fullmatch(r"[\w.-]+", hit[2]):
                    yield from self._host(hit[0], hit[2], 52)
        for name in _device_names(text):
            for m in re.finditer(rf"(?<![\w.-]){re.escape(name)}(?![\w-]|\.\w)", text):
                yield from self._host(m.start(), name, 54)
        for rx in (_DOMAIN_FIELD, _XML_DOMAIN):
            for m in rx.finditer(text):
                if m["v"].upper() not in _BUILTIN_DOMAINS and m["v"] != "-":
                    yield Finding(*m.span("v"), "DOMAIN", m["v"], 57)
        for m in _FQDN.finditer(text):
            if self._split_domain(m.group()):
                yield from self._host(m.start(), m.group(), 58)

    def _people(self, text: str) -> Iterator[Finding]:
        for rx in (_NAME_FIELD, _BARE_NAME, _SALUTATION, _PERSON_CUE, _PERSON_VERB):
            for m in rx.finditer(text):
                if not any(w.lower() in _NOT_NAME for w in m["v"].split()):
                    yield Finding(*m.span("v"), "PERSON", m["v"], 45)
        if self._writing:
            for start, end, kind, priority in find_in_writing(text):
                yield Finding(start, end, kind, text[start:end], priority)
        for m in () if self._writing else _CAPITALISED.finditer(text):
            if m["f"].lower() in GIVEN:
                # Keep surname words only up to the first that is clearly not a name.
                words = [m["f"]]
                for w in m["r"].split():
                    if w.lower() in _NOT_NAME:
                        break
                    words.append(w)
                name = " ".join(words)
                yield Finding(m.start(), m.start() + len(name), "PERSON", name, 38)
        for m in _DOTTED.finditer(text):
            if m["f"].lower() in GIVEN:
                yield Finding(*m.span(), "USER", m.group(), 36)
        for m in _ADDRESS.finditer(text):
            v = m.group().rstrip(" ,")
            yield Finding(m.start(), m.start() + len(v), "ADDRESS", v, 48)

    def _names(self, text: str) -> Iterator[Finding]:
        # One line at a time: the model reads sentences better than whole log files.
        offset, lines = 0, []
        for line in text.splitlines(keepends=True):
            for i in range(0, len(line), 5000):
                part = line[i : i + 5000]
                # A finding needs two capitalised words, so the model can skip a line without them.
                if _TWO_WORDS.search(part) and not (self.clean_lines and _shape(part) in self.clean_lines):
                    lines.append((part, offset + i))
            offset += len(line)
        if self.clean_lines is not None:
            lines = self._new_shapes(lines)
        for doc, base in _nlp().pipe(lines, as_tuples=True, batch_size=64):
            for ent in doc.ents:
                if ent.label_ != "PERSON":
                    continue
                m = re.search(rf"(?<!\w){_WORD}(?: {_WORD}){{1,2}}(?!\w)", ent.text)
                if m and (not self._writing or is_name(m.group())) and not any(w.lower() in _NOT_NAME for w in m.group().split()):
                    start = base + ent.start_char + m.start()
                    yield Finding(start, start + len(m.group()), "PERSON", m.group(), 40)

    def _new_shapes(self, lines: list[tuple[str, int]]) -> list[tuple[str, int]]:
        """Logs repeat the same line with other numbers. Read one of each shape, then every line of a shape that holds a name."""
        first: dict[str, str] = {}
        for part, _ in lines:
            first.setdefault(_shape(part), part)
        for shape, doc in zip(first, _nlp().pipe(first.values(), batch_size=64), strict=True):
            if not any(e.label_ == "PERSON" for e in doc.ents) and len(self.clean_lines) < 200_000:
                self.clean_lines.add(shape)
        return [x for x in lines if _shape(x[0]) not in self.clean_lines]

    def _encoded(self, text: str) -> Iterator[Finding]:
        """Hide a whole encoded blob if decoding it shows sensitive data."""
        for m in _B64.finditer(text):
            blob = m.group()
            try:
                raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            except (binascii.Error, ValueError):
                continue
            for codec in ("utf-8", "utf-16-le"):
                try:
                    plain = raw.decode(codec)
                except UnicodeDecodeError:
                    continue
                if all(31 < ord(c) < 127 or c in "\r\n\t" for c in plain) and self._sensitive(plain):
                    yield Finding(*m.span(), "ENCODED", blob, 85)
                    break
        for m in _CHUNK.finditer(text):
            if not re.search(r"%[0-9A-Fa-f]{2}", m.group()):
                continue
            plain = unquote(m.group())
            if self._sensitive(plain) and not self._sensitive(m.group()):
                yield Finding(*m.span(), "ENCODED", m.group(), 85)

    def _plain(self, text: str) -> Iterator[Finding]:
        for rule in (self._secrets, self._numbers, self._network, self._identities, self._hosts, self._people):
            yield from rule(text)
        if self._directory:
            words = list(re.finditer(r"\w+(?:[.'’-]+\w+)*", text))
            for i, w in enumerate(words):
                for last in words[i : i + 3]:
                    value = text[w.start() : last.end()]
                    if kind := self._directory.get(value.casefold()):
                        yield Finding(w.start(), last.end(), kind, value, 78)
        if self._terms:
            for m in self._terms.finditer(text):
                yield Finding(*m.span(), "CUSTOM", m.group(), 88)

    def _sensitive(self, text: str) -> bool:
        return any(self.s.action(f.kind) != "keep" for f in self._plain(text))

    # -- public ------------------------------------------------------------------

    def detect(
        self,
        text: str,
        known: Iterable[tuple[str, str]] = (),
        protected: list[tuple[int, int]] | None = None,
        hide: Iterable[str] = (),
        show: Iterable[str] = (),
        names: bool = True,
        index: dict | None = None,
    ) -> list[Finding]:
        """Return non-overlapping findings, in order.

        known: (kind, value) pairs already seen in this case, looked for everywhere.
        protected: spans that already hold tokens we issued.
        hide, show: exact values an analyst chose to hide or reveal.
        names: also use the language model that finds people.
        index: look only for these values, from index_of(). Used for the last pass over a large file.
        """
        try:
            found = list(self._plain(text)) + list(self._encoded(text)) if index is None else []
            for value in hide:
                for m in re.finditer(re.escape(value), text, re.I) if value.strip() else ():
                    found.append(Finding(*m.span(), "CUSTOM", m.group(), 95))
            visible = {v.casefold() for v in show}
            if self._ner and names and index is None:
                found += self._names(text)
            taken = _marks(len(text), protected or [])
            found += [
                Finding(*m.span(), "LITERAL", m.group(), 100) for m in LOOSE.finditer(text) if index is None
            ]
            found = [f for f in found if taken.find(1, f.start, f.end) < 0]
            seen = {(f.kind, f.value) for f in found} | set(known)
            found += [f for f in _repeats(text, index_of(seen) if index is None else index) if taken.find(1, f.start, f.end) < 0]
            # Secrets, card codes and forged tokens can never be revealed.
            found = [f for f in found if f.value.casefold() not in visible
                     or self.s.action(f.kind) in ("redact", "block") or f.kind == "LITERAL"]  # fmt: skip
        except Exception as exc:
            # Never put log content in the message.
            raise DetectionError(f"Detection failed ({type(exc).__name__})") from None

        if self._writing:
            found = _whole_names(found)
        chosen: list[Finding] = []
        used = bytearray(len(text))
        for f in sorted(found, key=lambda f: (-f.priority, f.start - f.end, f.start)):
            if self.s.action(f.kind) != "keep" and f.end > f.start and used.find(1, f.start, f.end) < 0:
                chosen.append(f)
                used[f.start : f.end] = b"\1" * (f.end - f.start)
        return sorted(chosen, key=lambda f: f.start)


def _whole_names(found: list[Finding]) -> list[Finding]:
    """Two rules can see "Lin Chen" and "Mei Lin Chen". Keep the whole name, so it gets one token."""
    names = sorted((f for f in found if f.kind == "PERSON"), key=lambda f: (f.start, -f.end))
    out, last = [f for f in found if f.kind != "PERSON"], None
    for f in names:
        if last and f.end <= last.end:
            if f.priority > last.priority:
                last = out[-1] = replace(last, priority=f.priority)
            continue
        out.append(f)
        last = f
    return out


def _load_directory(path: str, text: str = "") -> dict[str, str]:
    """Read "USER,sarah.nguyen" lines, for example exported from Active Directory."""
    if path:
        with open(path, encoding="utf-8-sig") as fh:
            text = fh.read() + "\n" + text
    out: dict[str, str] = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        kind, _, value = (p.strip() for p in line.partition(","))
        if kind not in ("USER", "HOST", "PERSON", "DOMAIN", "CUSTOM") or len(value) < 2:
            raise ConfigError(f"Directory line {n}: expected KIND,value")
        out[value.casefold()] = kind
    return out


def _device_names(text: str) -> set[str]:
    """Machine names that SIEMs nest, such as {"agent": {"name": "web-3"}} in Wazuh and Elastic."""
    names: set[str] = set()

    def walk(node: object, parent: str, depth: int) -> None:
        if depth > 12:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                path = f"{parent}.{key}".lower()
                if isinstance(value, str):
                    if path.endswith((".agent.name", ".manager.name", ".host.name", ".observer.name", ".cluster.node", ".beat.name")):
                        names.add(value)
                else:
                    walk(value, path, depth + 1)
        elif isinstance(node, list):
            for item in node:
                walk(item, parent, depth + 1)

    for line in text.split("\n"):
        if line.lstrip()[:1] == "{" and '"name"' in line or '"node"' in line or '.name"' in line:
            try:
                walk(json.loads(line), "", 0)
            except (ValueError, RecursionError):
                continue
    return {n for n in names if re.fullmatch(r"[\w.-]{2,253}", n)}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _marks(size: int, spans: Iterable[tuple[int, int]]) -> bytearray:
    out = bytearray(size)
    for a, b in spans:
        out[a:b] = b"\1" * (b - a)
    return out


def _shape(line: str) -> str:
    return re.sub(r"\d+", "0", line)


def index_of(seen: Iterable[tuple[str, str]]) -> dict[str, set[tuple[str, int, str, int]]]:
    """Values by their first word, so time grows with the text and not text x values."""
    index: dict[str, set[tuple[str, int, str, int]]] = {}
    for kind, value in seen:
        if kind not in ("USER", "HOST", "DOMAIN", "PERSON") or len(value) < 4:
            continue
        if value.isalpha() and value.lower() in _COMMON_WORDS | _NOT_NAME:
            continue
        if word := _ATOM.search(value):
            index.setdefault(word.group().lower(), set()).add((value.casefold(), word.start(), kind, 30))
        if kind == "USER" and (m := re.fullmatch(r"([A-Za-z]{2,})[._]([A-Za-z]{2,})\d*", value)):
            index.setdefault(m[1].lower(), set()).add((f"{m[1]} {m[2]}".casefold(), 0, "PERSON", 35))
    return index


def _repeats(text: str, index: dict[str, set[tuple[str, int, str, int]]]) -> Iterator[Finding]:
    """A username found in one field is masked everywhere else it appears too."""
    for atom in _ATOM.finditer(text):
        for value, offset, kind, priority in index.get(atom.group().lower(), ()):
            a = atom.start() - offset
            b = a + len(value)
            if a < 0 or text[a:b].casefold() != value:
                continue
            if (a and _ATOM.match(text[a - 1])) or _ATOM.match(text[b : b + 1]):
                continue
            yield Finding(a, b, kind, text[a:b], priority)

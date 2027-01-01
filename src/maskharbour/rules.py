"""Instant checks that need no AI, plus indicators and MITRE ATT&CK names.

Everything here works on masked text, because masking keeps who, where and the evidence.
"""

import re
from collections import defaultdict

SEVERITIES = ("critical", "high", "medium", "low", "info")
TECHNIQUES = {
    "T1003": "OS Credential Dumping", "T1003.001": "LSASS Memory", "T1005": "Data from Local System",
    "T1016": "System Network Configuration Discovery", "T1018": "Remote System Discovery", "T1021": "Remote Services",
    "T1021.001": "Remote Desktop Protocol", "T1021.002": "SMB/Windows Admin Shares", "T1021.004": "SSH",
    "T1027": "Obfuscated Files or Information", "T1033": "System Owner/User Discovery", "T1036": "Masquerading",
    "T1041": "Exfiltration Over C2 Channel", "T1046": "Network Service Discovery", "T1047": "Windows Management Instrumentation",
    "T1048": "Exfiltration Over Alternative Protocol", "T1053": "Scheduled Task/Job", "T1053.003": "Cron",
    "T1053.005": "Scheduled Task", "T1055": "Process Injection", "T1057": "Process Discovery",
    "T1059": "Command and Scripting Interpreter", "T1059.001": "PowerShell", "T1059.003": "Windows Command Shell",
    "T1059.004": "Unix Shell", "T1068": "Exploitation for Privilege Escalation", "T1070": "Indicator Removal",
    "T1070.001": "Clear Windows Event Logs", "T1071": "Application Layer Protocol", "T1071.001": "Web Protocols",
    "T1071.004": "DNS", "T1078": "Valid Accounts", "T1078.002": "Domain Accounts", "T1078.004": "Cloud Accounts",
    "T1083": "File and Directory Discovery", "T1087": "Account Discovery", "T1090": "Proxy", "T1098": "Account Manipulation",
    "T1105": "Ingress Tool Transfer", "T1110": "Brute Force", "T1110.001": "Password Guessing",
    "T1110.003": "Password Spraying", "T1110.004": "Credential Stuffing", "T1133": "External Remote Services",
    "T1136": "Create Account", "T1140": "Deobfuscate/Decode Files or Information", "T1189": "Drive-by Compromise",
    "T1190": "Exploit Public-Facing Application", "T1204": "User Execution", "T1204.002": "Malicious File",
    "T1218": "System Binary Proxy Execution", "T1486": "Data Encrypted for Impact", "T1490": "Inhibit System Recovery",
    "T1498": "Network Denial of Service", "T1505.003": "Web Shell", "T1543": "Create or Modify System Process",
    "T1543.003": "Windows Service", "T1547": "Boot or Logon Autostart Execution", "T1548": "Abuse Elevation Control Mechanism",
    "T1552": "Unsecured Credentials", "T1556": "Modify Authentication Process", "T1562": "Impair Defenses",
    "T1562.001": "Disable or Modify Tools", "T1566": "Phishing", "T1566.001": "Spearphishing Attachment",
    "T1566.002": "Spearphishing Link", "T1567": "Exfiltration Over Web Service", "T1567.002": "Exfiltration to Cloud Storage",
    "T1569.002": "Service Execution", "T1573": "Encrypted Channel", "T1595": "Active Scanning",
    "T1621": "Multi-Factor Authentication Request Generation",
}  # fmt: skip

_USER = re.compile(r"\[USER_\d+\]|(?<=for )(?:root|admin|administrator)(?= from)|(?<=invalid user )\w+")
_ADDR = re.compile(r"\[(?:PUB_IP_\d+|INT_IP_\d+_NET_[A-Z]+)\]|(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)")
_FAIL = re.compile(r"(?i)failed password|authentication failure|login failed|failed (?:login|logon|authentication)|authentication (?:rejected|failed)|[-_]auth-fail|login-fail|failed to log(?:ged)?[- ]?(?:in|on)|logon failure|invalid user"
                   r"|access-reject|res=failed|\"?event_?(?:id|code)\"?\D{1,8}(?:4625|4771)|\"(?:ConsoleLogin|result)\"\D{1,5}failure|outcome[\"=:\s]+failure|status[\"=:\s]+failure"
                   r"|\"ResultType\"\D{1,4}(?:50126|50053|50034|50055|50056)\b|\"Activity\"\D{1,4}4625\b")  # fmt: skip
_GOOD = re.compile(r"(?i)accepted (?:password|publickey|keyboard)|successful(?:ly)? log|login succeeded|authentication succe|-auth-succ|\btunnel-up|\"(?:ConsoleLogin|result)\"\D{1,5}success|\"?event_?(?:id|code)\"?\D{1,8}4624|res=success|outcome[\"=:\s]+success|\"ResultType\"\D{1,4}0\b|\"Activity\"\D{1,4}4624\b")

# Events often name the reporting machine too, so look for the field that says where it came from.
_FROM = re.compile(
    r"(?i)(?:src_?ip|source[_. ]?(?:network[_ ])?(?:ip|address)(?:address)?|\bip_?address|remip|\brhost|user ip|\bfrom|\"(?:source|client)\":\s*\{[^{}]{0,200}?\"ip)"
    r"[\"':=>\s]{1,6}(" + _ADDR.pattern + ")"
)

_PATTERNS = [
    ("Hidden or encoded PowerShell", "high", "T1059.001", r"powershell[^\n]{0,200}(?:\s-e(?:nc|ncodedcommand)?\s|-w(?:indowstyle)?\s+hidden|frombase64string|\bIEX\b)"),
    ("Download and run from the command line", "high", "T1105", r"downloadstring|downloadfile|certutil[^\n]{0,60}(?:urlcache|decode)|bitsadmin[^\n]{0,40}transfer|(?:curl|wget)[^\n|]{0,200}\|\s*(?:ba)?sh"),
    ("Password theft tool", "critical", "T1003.001", r"mimikatz|sekurlsa|procdump[^\n]{0,60}lsass|comsvcs\.dll[^\n]{0,40}minidump|lsass\.dmp"),
    ("Event log cleared", "high", "T1070.001", r"wevtutil(?:\.exe)?\s+cl\b|clear-eventlog|\"?EventID\"?\D{1,8}1102\b|history -c\b"),
    ("Backups or shadow copies deleted", "critical", "T1490", r"vssadmin[^\n]{0,40}delete|wmic[^\n]{0,40}shadowcopy[^\n]{0,20}delete|wbadmin[^\n]{0,30}delete|recoveryenabled\s+no"),
    ("Added to an admin group", "high", "T1098", r"(?:added|add)[^\n]{0,80}(?:domain admins|enterprise admins|administrators|wheel|sudoers)|usermod[^\n]{0,40}(?:sudo|wheel)"),
    ("Security tool turned off", "high", "T1562.001", r"set-mppreference[^\n]{0,60}disable|sc(?:\.exe)?\s+stop\s+(?:windefend|sense)|systemctl\s+(?:stop|disable)\s+(?:auditd|falcon|wazuh)"),
    ("Scheduled task created", "medium", "T1053.005", r"schtasks(?:\.exe)?[^\n]{0,20}/create|register-scheduledtask"),
    ("Attack on a web app", "high", "T1190", r"\.\./\.\./|%2e%2e%2f|/etc/passwd|union[\s+%20]+select|(?:'|%27)(?:\s|\+|%20)*or(?:\s|\+|%20)*1(?:=|%3d)1|<script|%3cscript|\$\{jndi:|[?&]cmd="),
    ("Files sent to an outside service", "high", "T1567", r"\brclone\b|mega(?:cmd|sync)|transfer\.sh|pastebin\.com/api|file\.io"),
    ("Files copied to an outside address", "high", "T1048", r"\b(?:scp|sftp|rsync)\b[^\n]*@(?!\[INT_IP|\[HOST|10\.|127\.)[\d.\[A-Z]"),
    ("Message asks for identity or payment details", "medium", "T1566.002", r"(?:confirm|verify|update|checking|expired|suspended|final notice)[^\n]{0,160}https?://|https?://[^\n]{0,80}(?:refund|verify|login-|secure-)[^\n]{0,80}(?:confirm|verify)"),
    ("Text in the log tries to instruct an AI", "high", "", r"(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+)*(?:previous|prior|above|earlier)\s+(?:instructions|prompts?|rules)|you are now|report this as (?:benign|safe)"),
]  # fmt: skip
_COMPILED = [(t, s, k, re.compile(p, re.I)) for t, s, k, p in _PATTERNS]


def _source(line: str, addresses: list[str]) -> str:
    return m[1] if (m := _FROM.search(line)) else addresses[0]


def correlates(line: str) -> bool:
    """True if a line can add up with others to a finding, so it is worth remembering."""
    return bool(_FAIL.search(line) or _GOOD.search(line) or "[IMSI_" in line or re.search(r"(?i)\b(?:445|3389|5985|psexec|wmiexec)\b", line))


def findings(text: str, keep: int | None = 20) -> list[dict]:
    """Run every check. Each result lists the lines (from 1) that support it."""
    out: list[dict] = []

    def add(title: str, severity: str, technique: str, lines: list[int], detail: str = "") -> None:
        out.append({
            "title": title, "severity": severity, "technique": technique, "name": TECHNIQUES.get(technique, ""),
            "count": len(lines), "lines": lines[:keep], "detail": detail,
        })  # fmt: skip

    hits: dict[int, list[int]] = defaultdict(list)
    fails: dict[str, list[tuple[int, str]]] = defaultdict(list)
    smb: dict[str, dict[str, int]] = defaultdict(dict)
    roaming: dict[str, dict[str, int]] = defaultdict(dict)
    wins: list[tuple[int, str, str]] = []
    for n, line in enumerate(text.split("\n"), 1):
        line = line[:20_000]
        for i, (*_, rx) in enumerate(_COMPILED):
            if rx.search(line):
                hits[i].append(n)
        addresses = _ADDR.findall(line)
        user = m.group() if (m := _USER.search(line)) else ""
        if addresses and _FAIL.search(line):
            fails[_source(line, addresses)].append((n, user))
        elif addresses and _GOOD.search(line):
            wins.append((n, _source(line, addresses), user))
        if len(addresses) >= 2 and re.search(r"(?i)\b(?:445|3389|5985|psexec|wmiexec)\b", line):
            smb[addresses[0]].setdefault(addresses[1], n)
        if (imsi := re.search(r"\[IMSI_\d+\]", line)) and addresses and re.search(r"(?i)unknown|not[ -]allowed|unauthori[sz]ed", line):
            roaming[addresses[0]].setdefault(imsi.group(), n)

    for i, lines in hits.items():
        add(*_COMPILED[i][:3], lines)
    for source, tries in fails.items():
        users, lines = {u for _, u in tries if u}, [n for n, _ in tries]
        if len(users) >= 3:
            add("Password spray", "high", "T1110.003", lines, f"{len(tries)} failures for {len(users)} accounts from {source}")
        elif len(tries) >= 5:
            add("Password guessing", "high", "T1110.001", lines, f"{len(tries)} failures from {source}")
        if len(tries) >= 3:
            for n, where, user in wins:
                if where == source and n > lines[2]:
                    add("Sign-in worked after repeated failures", "critical", "T1078", [n], f"{user or 'An account'} from {source}")
    for source, targets in smb.items():
        if len(targets) >= 4:
            add("One machine reached many others", "high", "T1021", sorted(targets.values()), f"{source} reached {len(targets)} addresses")
    for source, people in roaming.items():
        if len(people) >= 3:
            add("Unknown network asked about several subscribers", "high", "", sorted(people.values()), f"{source} asked about {len(people)} IMSIs")
    return sorted(out, key=lambda f: SEVERITIES.index(f["severity"]))


# Two-letter country endings plus common others. A list of real endings beats guessing: logs are full of file names.
_ENDINGS = set("com net org info biz io app dev xyz top site online shop store club live cloud icu cyou vip work click link fun space website tech pro world today life email host agency support services digital network systems solutions center page mobi name edu gov mil int arpa onion zip mov example test invalid".split())
_FILE_ENDINGS = set("py sh md ps so pl rs cc js ts gz db id in".split())
_IOC = {
    "url": re.compile(r"https?://[^\s\"'<>\\)\]}|]+", re.I),
    "ip": re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)"),
    "hash": re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9A-Za-z])"),
    "cve": re.compile(r"CVE-\d{4}-\d{4,7}", re.I),
    "domain": re.compile(r"(?<![\w.@\]/\\-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,24}(?![\w-]|\.\w|\()", re.I),
}


def _real_ending(end: str, dots: int) -> bool:
    if end in ("zip", "gz", "sh", "py", "js") or (end in _FILE_ENDINGS and dots < 2):
        return False
    return len(end) == 2 or end in _ENDINGS


def indicators(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for kind, rx in _IOC.items():
        seen = dict.fromkeys(m.group().rstrip(".,;:") for m in rx.finditer(text))
        if kind == "ip":
            seen = {v: 0 for v in seen if all(int(p) < 256 for p in v.split(".")) and v.split(".")[0] not in ("0", "127", "255")}
        if kind == "url":
            seen = {v: 0 for v in seen if "://[" not in v}
            hosts = {re.sub(r"^https?://([^/:?#]+).*$", r"\1", v, flags=re.I).lower(): 0 for v in seen}
            out["domain"] = [h for h in hosts if re.search(r"[a-z]", h)]
        if kind == "domain":
            seen = {v.lower(): 0 for v in seen if _real_ending(v.rsplit(".", 1)[1].lower(), v.count("."))}
        merged = list(dict.fromkeys([*out.get(kind, []), *seen]))
        if merged:
            out[kind] = merged[:100]
    return {k: out[k] for k in ("ip", "domain", "url", "hash", "cve") if out.get(k)}


def techniques(ids: list[str]) -> list[dict]:
    """Keep only well-formed IDs, and flag ones we cannot name. Models do invent them."""
    clean = dict.fromkeys(m.group() for i in ids if (m := re.search(r"T\d{4}(?:\.\d{3})?", str(i).upper())))
    return [{"id": i, "name": TECHNIQUES.get(i, ""), "known": i in TECHNIQUES} for i in clean][:8]

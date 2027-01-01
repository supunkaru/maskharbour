"""Identifiers by region.

LABELLED rules need a word such as "ssn" beside the value and mask it even if the check digit is
wrong. SHAPED rules work with no label, so they need a distinctive layout or a check digit.
"""

import re

from . import checksums as ck

REGIONS = {
    "AU": "Australia", "US": "United States", "UK": "United Kingdom", "CA": "Canada", "NZ": "New Zealand",
    "EU": "European Union", "IN": "India", "LK": "Sri Lanka", "SG": "Singapore", "JP": "Japan",
    "KR": "South Korea", "AE": "United Arab Emirates", "BR": "Brazil", "ZA": "South Africa",
}  # fmt: skip
L, R = r"(?<![\w.\-])", r"(?![\w\-]|\.\d)"
_MCC = {
    "AU": "505", "US": "31[0-6]", "UK": "23[45]", "CA": "302", "NZ": "530", "IN": "40[45]", "LK": "413",
    "SG": "525", "JP": "44[01]", "KR": "450", "AE": "424", "BR": "724", "ZA": "655",
    "EU": "(?:20[2468]|21[46]|22[268]|23[028]|24[04678]|26[028]|27[028]|28[04]|29[3])",
}  # fmt: skip

_UPI = (
    "ybl|ibl|axl|upi|paytm|ptsbi|ptaxis|ptyes|pthdfc|apl|yapl|rapl|ok(?:axis|hdfcbank|icici|sbi)|wa(?:axis|hdfcbank|icici|sbi)"
    "|axisbank|hdfcbank|icici|sbi|kotak|yesbank|idfcbank|barodampay|postbank|airtel|freecharge|ikwik|jupiteraxis|naviaxis"
)

def labelled(labels: str, value: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![A-Za-z])(?i:{labels})(?![a-z]|[A-Z]{{2}})[^\d\n]{{0,20}}?(?P<v>{value})(?![A-Za-z0-9])")

def coded(labels: str, value: str) -> re.Pattern[str]:
    """For values that contain letters: only separators may sit between label and value."""
    return re.compile(
        rf"(?<![A-Za-z])(?i:{labels})(?i:[ _-]?(?:number|no|id|code))?[\"']?[\s:=#\"']{{1,5}}(?P<v>{value})(?![A-Za-z0-9])"
    )

def shaped(value: str) -> re.Pattern[str]:
    return re.compile(rf"{L}{value}{R}")

LABELLED: dict[str, list[tuple[str, re.Pattern[str]]]] = {
    "AU": [
        ("TFN", labelled(r"tfn|tax[ _-]?file(?:[ _-]?(?:number|no))?", r"\d(?:[ .-]?\d){7,8}")),
        ("MEDICARE", labelled(r"medicare(?:[ _-]?(?:number|card|no|irn))*", r"\d(?:[ -]?\d){9,10}")),
        ("ABN", labelled(r"abn|australian business number", r"\d(?:[ -]?\d){10}")),
        ("ACN", labelled(r"acn|australian company number", r"\d(?:[ -]?\d){8}")),
    ],
    "US": [
        ("SSN", labelled(r"ssn|social[ _-]?security(?:[ _-]?(?:number|no))?|itin", r"\d{3}[ -]?\d{2}[ -]?\d{4}")),
        ("HEALTH_ID", labelled(r"npi", r"\d{10}")),
        ("HEALTH_ID", coded(r"mbi|medicare beneficiary", r"[1-9][A-Z][A-Z0-9]\d-?[A-Z][A-Z0-9]\d-?[A-Z]{2}\d{2}")),
    ],
    "UK": [
        ("HEALTH_ID", labelled(r"nhs(?:[ _-]?(?:number|no))?", r"\d{3}[ -]?\d{3}[ -]?\d{4}")),
        ("BANK", labelled(r"sort[ _-]?code", r"\d{2}[ -]?\d{2}[ -]?\d{2}")),
    ],
    "CA": [("SIN", labelled(r"sin|social insurance(?: number)?", r"\d{3}[ -]?\d{3}[ -]?\d{3}"))],
    "NZ": [
        ("TAX_ID", labelled(r"ird(?:[ _-]?(?:number|no))?", r"\d{2,3}[ -]?\d{3}[ -]?\d{3}")),
        ("HEALTH_ID", coded(r"nhi", r"[A-HJ-NP-Z]{3}(?:\d{4}|\d{2}[A-Z]{2})")),
    ],
    "EU": [
        ("TAX_ID", labelled(r"steuer-?id(?:entifikationsnummer|nr)?|idnr", r"\d{2}[ ]?\d{3}[ ]?\d{3}[ ]?\d{3}")),
        ("NATIONAL_ID", labelled(r"bsn|burgerservicenummer", r"\d{8,9}")),
        ("NATIONAL_ID", labelled(r"pesel", r"\d{11}")),
        ("NATIONAL_ID", labelled(r"personnummer", r"\d{6,8}[-+]?\d{4}")),
        ("NATIONAL_ID", coded(r"pps(?:n)?", r"\d{7}[A-Wa-w][A-Ia-i]?")),
        ("TAX_ID", coded(r"vat", r"[A-Z]{2}[0-9A-Z]{8,12}")),
    ],
    "IN": [("AADHAAR", labelled(r"aadh?aar|uidai", r"\d{4}[ -]?\d{4}[ -]?\d{4}"))],
    "LK": [("NATIONAL_ID", labelled(r"nic(?:[ _-]?(?:number|no))?", r"\d{12}|\d{9}[VvXx]"))],
    "SG": [("NATIONAL_ID", coded(r"nric|fin", r"[STFGM]\d{7}[A-Z]"))],
    "JP": [("NATIONAL_ID", labelled(r"my[ _-]?number|kojin bango", r"\d{4}[ -]?\d{4}[ -]?\d{4}"))],
    "KR": [("NATIONAL_ID", labelled(r"rrn|resident registration", r"\d{6}-?\d{7}"))],
    "AE": [("NATIONAL_ID", labelled(r"emirates[ _-]?id|eid", r"784-?\d{4}-?\d{7}-?\d"))],
    "BR": [("TAX_ID", labelled(r"cpf", r"\d{3}\.?\d{3}\.?\d{3}-?\d{2}"))],
    "ZA": [("NATIONAL_ID", labelled(r"(?:rsa|sa)[ _-]?id(?:[ _-]?(?:number|no))?|id number", r"\d{13}"))],
}

SHAPED: dict[str, list[tuple[str, re.Pattern[str], object]]] = {
    "AU": [
        ("TFN", shaped(r"\d{3}[ -]\d{3}[ -]\d{3}"), ck.tfn),
        ("ACN", shaped(r"\d{3}[ -]\d{3}[ -]\d{3}"), ck.acn),
        ("MEDICARE", shaped(r"\d{4}[ -]\d{5}[ -]\d(?:[ /-]\d)?"), ck.medicare),
        ("ABN", shaped(r"\d{2} \d{3} \d{3} \d{3}"), ck.abn),
        ("ABN", shaped(r"[1-9]\d{10}"), ck.abn),
        ("PHONE", re.compile(r"(?<![\w.\-+])(?:\+?61[ -]?(?:\(0\)[ -]?)?4|\(?04)(?:[ )-]{0,2}\d){8}(?![\w-])"), None),
        ("PHONE", re.compile(r"(?<![\w.\-+])(?:\(0[2378]\) ?|0[2378][ -])\d{4}[ -]?\d{4}(?![\w-])"), None),
    ],
    "US": [
        ("SSN", shaped(r"\d{3}-\d{2}-\d{4}"), ck.ssn),
        ("PHONE", re.compile(r"(?<![\w.\-+])(?:1[ .-])?(?:\([2-9]\d\d\) ?|[2-9]\d\d[.-])[2-9]\d\d[ .-]\d{4}(?![\w-]|\.\d)"), None),
    ],
    "UK": [
        ("HEALTH_ID", shaped(r"\d{3}[ -]\d{3}[ -]\d{4}"), ck.nhs),
        ("NATIONAL_ID", shaped(r"[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]"), None),
        ("PHONE", re.compile(r"(?<![\w.\-+])07\d{3} ?\d{3} ?\d{3}(?![\w-])"), None),
        ("PHONE", re.compile(r"(?<![\w.\-+])(?:\(02\d\) ?|02\d[ -])\d{4}[ -]?\d{4}(?![\w-])"), None),
        ("PHONE", re.compile(r"(?<![\w.\-+])(?:\(01\d1\) ?|\(011\d\) ?|(?:01\d1|011\d|0[38]\d\d)[ -])\d{3}[ -]\d{4}(?![\w-])"), None),
        ("PHONE", re.compile(r"(?<![\w.\-+])(?:\(01\d{3}\) ?|01\d{3}[ -])\d{3}[ -]?\d{3}(?![\w-])"), None),
    ],
    "CA": [("SIN", shaped(r"\d{3}[ -]\d{3}[ -]\d{3}"), ck.luhn9)],
    "EU": [
        ("NATIONAL_ID", shaped(r"(?:\d{8}|[XYZ]\d{7})[A-HJ-NP-TV-Z]"), ck.dni),
        ("NATIONAL_ID", shaped(r"[12] ?\d{2} ?(?:0[1-9]|1[0-2]) ?(?:\d{2}|2[AB]) ?\d{3} ?\d{3} ?\d{2}"), ck.nir),
        ("TAX_ID", shaped(r"[A-Z]{6}\d{2}[A-EHLMPR-T]\d{2}[A-Z]\d{3}[A-Z]"), None),
    ],
    "IN": [
        ("AADHAAR", shaped(r"[2-9]\d{3}[ -]\d{4}[ -]\d{4}"), ck.aadhaar),
        ("TAX_ID", shaped(r"[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]"), None),
        # UPI payment IDs: a mobile number or a name, then @ and the bank or app, with no dot.
        ("BANK", re.compile(r"(?<![\w.+-])(?:91)?[6-9]\d{9}@[A-Za-z][A-Za-z0-9]{1,20}(?![\w-]|\.\w)"), None),
        ("BANK", re.compile(rf"(?<![\w.+-])[\w.-]{{2,64}}@(?i:{_UPI})(?![\w-]|\.\w)"), None),
    ],
    "LK": [("NATIONAL_ID", shaped(r"\d{9}[VvXx]"), None)],
    "SG": [("NATIONAL_ID", shaped(r"[STFG]\d{7}[A-Z]"), ck.nric)],
    "KR": [("NATIONAL_ID", shaped(r"\d{2}(?:0[1-9]|1[0-2])[0-3]\d-[1-8]\d{6}"), None)],
    "AE": [("NATIONAL_ID", shaped(r"784-\d{4}-\d{7}-\d"), None)],
    "BR": [("TAX_ID", shaped(r"\d{3}\.\d{3}\.\d{3}-\d{2}"), ck.cpf)],
}
for _code, _mcc in _MCC.items():

    SHAPED.setdefault(_code, []).append(("IMSI", shaped(rf"{_mcc}\d{{12}}"), None))

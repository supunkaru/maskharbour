"""Compliance presets: stricter masking rules, and a map from controls to live checks.

MaskHarbour can support a control. It cannot make an organisation compliant, so every framework also
lists the work that stays with people.
"""

from __future__ import annotations

from dataclasses import dataclass, field

ORDER = {"keep": 0, "mask": 1, "redact": 2, "block": 3}
_PERSONAL = ("USER", "PERSON", "PHONE", "ADDRESS", "DOB", "PASSPORT", "LICENCE", "BANK", "SSN", "SIN",
             "NATIONAL_ID", "TAX_ID", "HEALTH_ID", "AADHAAR", "TFN", "MEDICARE", "IBAN", "IMSI", "IMEI",
             "MAC", "GEO", "VEHICLE", "PUB_IP")  # fmt: skip


@dataclass(frozen=True)
class Control:
    ref: str
    text: str
    checks: tuple[str, ...]


@dataclass(frozen=True)
class Framework:
    name: str
    about: str
    source: str
    actions: dict[str, str] = field(default_factory=dict)
    controls: tuple[Control, ...] = ()
    yours: tuple[str, ...] = ()


C = Control
FRAMEWORKS: dict[str, Framework] = {
    "hipaa": Framework(
        "HIPAA", "US health information. Masks the text identifiers named in the Safe Harbor list, public IPs included.",
        "https://www.hhs.gov/hipaa/for-professionals/special-topics/de-identification",
        {k: "mask" for k in (*_PERSONAL, "HEALTH_DATE", "POSTCODE", "CARD")},
        (
            C("164.514(b)(2)", "Identifiers are hidden before text reaches the model", ("personal_masked", "names")),
            C("164.312(a)(2)(i)", "Every person has their own account", ("accounts",)),
            C("164.312(a)(2)(iii)", "Idle sessions are closed", ("idle",)),
            C("164.312(a)(2)(iv)", "Stored values are encrypted", ("encryption",)),
            C("164.312(b)", "Activity is recorded", ("audit",)),
            C("164.312(d)", "People prove who they are", ("mfa",)),
            C("164.312(e)(1)", "Data is protected in transit", ("tls", "llm_transport")),
        ),
        (
            "Have an expert or your privacy officer confirm de-identification. Masking here can be reversed, so masked logs may still be protected health information.",
            "Sign a business associate agreement with any remote AI provider before you send logs to it.",
            "Check free text, dates and links by eye. Safe Harbor covers items that patterns cannot reliably find.",
            "Keep required documentation for six years.",
        ),
    ),
    "pci": Framework(
        "PCI DSS 4.0.1", "Payment cards. Card numbers and security codes are destroyed on arrival, never stored.",
        "https://www.pcisecuritystandards.org/document_library/",
        {"CARD": "redact", "SAD": "redact", "IBAN": "mask", "BANK": "mask", "PERSON": "mask"},
        (
            C("3.2.1", "Data is kept only as long as needed", ("retention",)),
            C("3.3.1", "Security codes and track data are never stored", ("sad",)),
            C("3.4.1 / 3.5.1", "Full card numbers are never shown or stored", ("card",)),
            C("4.2.1", "Data is encrypted in transit", ("tls", "llm_transport")),
            C("8.2.1", "Every person has their own account", ("accounts",)),
            C("8.2.8", "Idle sessions close within 15 minutes", ("idle",)),
            C("8.3.4", "Accounts lock after repeated wrong passwords", ("lockout",)),
            C("8.3.6", "Passwords have at least 12 characters", ("password",)),
            C("8.4.2", "Two-factor sign-in is required", ("mfa",)),
            C("10.2 / 10.3", "Activity is recorded and tampering is detectable", ("audit",)),
        ),
        (
            "Find out why card numbers are in your logs, and stop it at the source.",
            "Confirm scope with your assessor. A system that receives card data is in scope even if it destroys it.",
            "Keep audit logs for 12 months and review them.",
        ),
    ),
    "soc2": Framework(
        "SOC 2", "Trust Services Criteria for security and confidentiality.",
        "https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services", {},
        (
            C("CC6.1", "Access is restricted and stored data is encrypted", ("accounts", "mfa", "encryption")),
            C("CC6.3", "Access follows roles", ("roles",)),
            C("CC6.7", "Data is protected in transit", ("tls", "llm_transport")),
            C("CC7.2", "Activity is recorded for review", ("audit",)),
            C("C1.1", "Confidential data is identified and protected", ("personal_masked",)),
            C("C1.2", "Confidential data is deleted on schedule", ("retention",)),
        ),
        (
            "SOC 2 is an auditor's report on your organisation over time. No tool can hold it for you.",
            "Write the policies, review access regularly, and keep evidence that you did.",
        ),
    ),
    "iso27001": Framework(
        "ISO/IEC 27001:2022", "Information security management, Annex A controls.",
        "https://www.iso.org/standard/27001", {},
        (
            C("A.5.15", "Access follows roles", ("accounts", "roles")),
            C("A.5.34", "Personal data is protected", ("personal_masked",)),
            C("A.8.5", "Sign-in is secure", ("mfa", "lockout", "password")),
            C("A.8.10", "Data is deleted when no longer needed", ("retention",)),
            C("A.8.11", "Data is masked", ("personal_masked", "names")),
            C("A.8.12", "Data leakage is prevented", ("llm_transport",)),
            C("A.8.15", "Activity is logged and logs are protected", ("audit",)),
            C("A.8.24", "Cryptography is used", ("encryption", "tls")),
        ),
        ("Run the management system itself: scope, risk assessment, Statement of Applicability and internal audit.",),
    ),
    "gdpr": Framework(
        "GDPR", "EU and UK personal data. Public IPs are masked because they can identify a person.",
        "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
        {k: "mask" for k in _PERSONAL},
        (
            C("Art. 5(1)(c)", "Only the data that is needed is used", ("personal_masked",)),
            C("Art. 5(1)(e)", "Data is not kept longer than needed", ("retention",)),
            C("Art. 25", "Protection is on by default", ("personal_masked", "names")),
            C("Art. 32", "Pseudonymisation, encryption and access control", ("encryption", "mfa", "tls", "audit")),
        ),
        (
            "Masked logs are still personal data, because the vault can reverse them.",
            "Record a lawful basis, and do a DPIA if the risk is high.",
            "Sign a processing agreement with any remote AI provider, and check transfers outside the EU or UK.",
        ),
    ),
    "ccpa": Framework(
        "CCPA / CPRA", "Personal information of California residents.", "https://oag.ca.gov/privacy/ccpa",
        {k: "mask" for k in _PERSONAL},
        (
            C("1798.100(c)", "Use and retention stay proportionate", ("personal_masked", "retention")),
            C("1798.100(e)", "Reasonable security is in place", ("encryption", "mfa", "audit")),
            C("1798.105", "Data can be deleted", ("retention",)),
        ),
        ("Handle consumer requests and notices, and sign service provider contracts.",),
    ),
    "au_privacy": Framework(
        "Australian Privacy Act", "Australian Privacy Principles, with TFNs destroyed on arrival.",
        "https://www.oaic.gov.au/privacy/australian-privacy-principles",
        {"TFN": "redact", "MEDICARE": "mask", **{k: "mask" for k in _PERSONAL if k not in ("PUB_IP", "TFN")}},
        (
            C("APP 6", "Personal data is not disclosed to the model", ("personal_masked", "names")),
            C("APP 8", "Overseas disclosure is controlled", ("llm_local",)),
            C("APP 11.1", "Data is secured", ("encryption", "mfa", "audit", "tls")),
            C("APP 11.2", "Data is destroyed when no longer needed", ("retention",)),
        ),
        ("Keep your privacy policy current, and have a plan for the Notifiable Data Breaches scheme.",),
    ),
    "nist_csf": Framework(
        "NIST CSF 2.0", "Cybersecurity Framework outcomes.", "https://www.nist.gov/cyberframework", {},
        (
            C("PR.AA-01", "Identities are managed", ("accounts",)),
            C("PR.AA-03", "Users are authenticated", ("mfa", "password")),
            C("PR.AA-05", "Permissions follow roles", ("roles",)),
            C("PR.DS-01", "Stored data is protected", ("encryption",)),
            C("PR.DS-02", "Data in transit is protected", ("tls", "llm_transport")),
            C("PR.PS-04", "Log records are kept", ("audit",)),
        ),
        ("Set a target profile, and cover the Govern, Identify, Respond and Recover functions.",),
    ),
}  # fmt: skip


def strictest(base: dict[str, str], frameworks: list[str]) -> dict[str, str]:
    """A framework can make a rule stricter. It can never loosen one."""
    out = dict(base)
    for name in frameworks:
        for kind, action in FRAMEWORKS[name].actions.items():
            if ORDER[action] > ORDER[out.get(kind, "keep")]:
                out[kind] = action
    return out


def assess(frameworks: list[str], checks: dict[str, tuple[bool, str]]) -> list[dict]:
    out = []
    for key in frameworks:
        f = FRAMEWORKS[key]
        controls = [
            {"ref": c.ref, "text": c.text, "ok": all(checks[x][0] for x in c.checks),
             "checks": [{"ok": checks[x][0], "text": checks[x][1]} for x in c.checks]}
            for c in f.controls
        ]  # fmt: skip
        out.append({
            "key": key, "name": f.name, "about": f.about, "source": f.source, "controls": controls,
            "met": sum(c["ok"] for c in controls), "yours": list(f.yours),
        })  # fmt: skip
    return out

"""Mask, restore and analyse. This is the class to import from other tools."""

import ipaddress
from collections import Counter
from dataclasses import dataclass, field

from .checksums import digits
from .config import Settings, load
from .detect import Detector, Finding
from .llm import LLM, ask_all
from .tokens import STRICT, Restored, restore
from .vault import Case, MemoryCase, Vault

_DIGIT_KINDS = {"TFN", "MEDICARE", "ABN", "ACN", "CARD", "IMSI", "IMEI", "ICCID", "BANK", "LICENCE",
                "SSN", "SIN", "AADHAAR"}  # fmt: skip


class LeakGuardError(RuntimeError):
    """The masked text still looked sensitive, so it was not released."""


@dataclass
class Masked:
    case_id: str
    text: str
    counts: dict[str, int] = field(default_factory=dict)


@dataclass
class Analysis:
    case_id: str
    masked_text: str
    masked_answer: dict
    answer: dict
    counts: dict[str, int]
    unknown_tokens: list[str]
    blocked_in_links: list[str]
    model: str


def _key(f: Finding) -> str:
    """Different spellings of one value share a token."""
    if f.kind in _DIGIT_KINDS:
        return digits(f.value)
    if f.kind == "PHONE":
        n = digits(f.value)
        if n.startswith("610"):
            n = "61" + n[3:]
        return "61" + n[1:] if n.startswith("0") and len(n) == 10 else n
    if f.kind in ("INT_IP", "PUB_IP"):
        return str(ipaddress.ip_address(f.value))
    if f.kind == "MAC":
        return "".join(c for c in f.value.lower() if c.isalnum())
    if f.kind in ("LITERAL", "ENCODED"):
        return f.value
    return f.value.casefold()


class Shield:
    def __init__(self, settings: Settings | None = None):
        self.settings = settings or load()
        self.detector = Detector(self.settings)
        self.vault = Vault(self.settings.path, self.settings.ttl_hours)
        self.vault.purge()

    def _token(self, case: Case | MemoryCase, f: Finding) -> str:
        if self.settings.action(f.kind) in ("redact", "block"):
            return f"[{f.kind}_REDACTED]"
        network = None
        if f.kind == "INT_IP":
            ip = ipaddress.ip_address(f.value)
            network = str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False))
        return case.token(f.kind, _key(f), f.value, network)

    def _mask(
        self, case: Case | MemoryCase, text: str, own_tokens: bool = False, hide: tuple = (), show: tuple = (), rules_first: bool = False
    ) -> tuple[str, Counter]:
        """rules_first: give the language model text that is already masked. Much faster on a large file."""
        if len(text) > self.settings.max_chars:
            raise ValueError(f"Text is longer than {self.settings.max_chars} characters")
        issued = case.values()
        known = list(issued.values())
        counts: Counter = Counter()
        protected = (
            [m.span() for m in STRICT.finditer(text) if m.group() in issued or m.group().endswith("_REDACTED]")] if own_tokens else []
        )
        # Pass 1 masks. Later passes re-scan the result and must find nothing left.
        for turn in range(5 if rules_first else 4):
            names = not rules_first or turn > 0
            findings = self.detector.detect(text, known, protected, hide, show, names)
            if not findings:
                if not names:
                    continue
                return text, counts
            out, pos, spans = [], 0, []
            length = 0
            edits = [(f.start, f.end, f) for f in findings] + [(s, e, None) for s, e in protected]
            for start, end, f in sorted(edits, key=lambda x: x[0]):
                piece = text[pos:start]
                token = self._token(case, f) if f else text[start:end]
                out += [piece, token]
                length += len(piece)
                spans.append((length, length + len(token)))
                length += len(token)
                pos = end
                if f:
                    counts[f.kind] += 1
            text = "".join(out) + text[pos:]
            protected = spans
            known = list(case.values().values())
        raise LeakGuardError("Masked text still looked sensitive, so it was blocked")

    def mask(self, text: str, case_id: str | None = None, owner: str = "local") -> Masked:
        with self.vault.case(case_id, owner) as case:
            masked, counts = self._mask(case, text)
            return Masked(case.id, masked, dict(counts))

    def restore(
        self, text: str, case_id: str, owner: str = "local", trusted: bool = False
    ) -> Restored:
        with self.vault.case(case_id, owner) as case:
            return restore(text, {t: v for t, (_, v) in case.values().items()}, trusted)

    def analyze(
        self, text: str, question: str = "", case_id: str | None = None, owner: str = "local"
    ) -> Analysis:
        LLM(self.settings).close()  # checks the destination before any work is done
        with self.vault.case(case_id, owner) as case:
            masked, counts = self._mask(case, text)
            masked_q, q_counts = self._mask(case, question, own_tokens=True)
            # Only tokens this request sent may come back as real values.
            sent = {m.group() for m in STRICT.finditer(masked + "\n" + masked_q)}
            values = {t: v for t, (_, v) in case.values().items() if t in sent}
            cid = case.id
        # The database lock is released before the slow LLM call.
        raw = ask_all(self.settings, masked, masked_q)
        answer, unknown, blocked = restore_tree(raw, values)
        return Analysis(
            cid, masked, raw, answer, dict(counts + q_counts),
            unknown, blocked, self.settings.llm_model,
        )  # fmt: skip


def restore_tree(node, values: dict[str, str]) -> tuple:
    """Restore every string in an LLM answer. Returns it with unknown and link-blocked tokens."""
    unknown: set[str] = set()
    blocked: set[str] = set()

    def walk(x):
        if isinstance(x, str):
            r = restore(x, values)
            unknown.update(r.unknown)
            blocked.update(r.blocked_in_links)
            return r.text
        if isinstance(x, list):
            return [walk(i) for i in x]
        if isinstance(x, dict):
            return {k: walk(v) for k, v in x.items()}
        return x

    return walk(node), sorted(unknown), sorted(blocked)

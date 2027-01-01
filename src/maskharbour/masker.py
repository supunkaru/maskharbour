"""Hide sensitive values, and put them back. The class to import from other tools."""

import ipaddress
import json
import re
from collections import Counter
from collections.abc import Mapping

from .checksums import digits
from .config import Settings
from .detect import Detector, Finding
from .tokens import STRICT, Restored, restore
from .vault import Case, MemoryCase

_DIGIT_KINDS = {"TFN", "MEDICARE", "ABN", "ACN", "CARD", "IMSI", "IMEI", "ICCID", "BANK", "LICENCE", "SSN", "SIN", "AADHAAR"}


class Refused(ValueError):
    """The message was not sent. The text is safe to show."""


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
    # People see their own text again, so names keep the exact spelling they typed.
    return f.value


class Masker:
    def __init__(self, settings: Settings):
        self.settings = settings.for_chat()
        self.detector = Detector(self.settings)

    def _token(self, case: Case | MemoryCase, f: Finding) -> str:
        action = self.settings.action(f.kind)
        if action == "block":
            raise Refused(f"Not sent: it contains a type that is not allowed here ({f.kind.lower().replace('_', ' ')})")
        if action == "redact":
            return f"[{f.kind}_REDACTED]"
        network = None
        if f.kind == "INT_IP":
            ip = ipaddress.ip_address(f.value)
            network = str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False))
        return case.token(f.kind, _key(f), f.value, network)

    def mask(self, case: Case | MemoryCase, text: str, own_tokens: bool = False, hide: tuple = (), show: tuple = ()) -> tuple[str, Counter]:
        """own_tokens: leave tokens this case already issued. Anywhere else, text that looks like one is hidden as forged."""
        if len(text) > self.settings.max_chars:
            raise Refused(f"That is longer than {self.settings.max_chars:,} characters")
        issued = case.values()
        known = list(issued.values())
        # What someone chose to hide stays hidden for the rest of the chat.
        hide = (*hide, *(v for k, v in known if k == "CUSTOM"))
        counts: Counter = Counter()
        protected = [m.span() for m in STRICT.finditer(text) if m.group() in issued or m.group().endswith("_REDACTED]")] if own_tokens else []
        # Pass 1 masks. Later passes re-scan the result and must find nothing left.
        for _ in range(4):
            found = self.detector.detect(text, known, protected, hide, show)
            if not found:
                return text, counts
            out, pos, spans, length = [], 0, [], 0
            edits = [(f.start, f.end, f) for f in found] + [(s, e, None) for s, e in protected]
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
        raise Refused("Not sent: the masked text still looked sensitive")


def plain(case: Case | MemoryCase) -> dict[str, str]:
    return {t: v for t, (_, v) in case.values().items()}


class StreamRestorer:
    """Restore text that arrives in pieces.

    A token or a link can be cut in half between two pieces, so text is held back until the
    part before it is complete. The result is the same as restoring the whole text at once.
    """

    def __init__(self, values: Mapping[str, str]):
        self._values, self._held = values, ""
        self.blocked: list[str] = []

    def _cut(self) -> int:
        text = self._held
        cut = max(text.rfind(c) for c in " \n\t\r") + 1
        if not cut:
            # Languages without spaces: safe to go on if nothing here can start a token or a link.
            if not re.search(r"[\[\\(/]|www", text, re.I) and (m := re.match(r".*[^\x00-\x7f]", text, re.S)):
                return m.end()
            return 0
        while cut:
            head = text[:cut]
            opened = head.rfind("[")
            link = head.rfind("](")
            if opened >= 0 and "]" not in head[opened:] and cut - opened < 80:
                at = opened
            elif link >= 0 and not re.search(r"[)\n]", head[link:]):
                at = link
            else:
                return cut
            # Go back to the start of the word, so the start of a link is never sent without its end.
            cut = max(text.rfind(c, 0, at) for c in " \n\t\r") + 1
        return 0

    def feed(self, piece: str) -> str:
        self._held += piece
        cut = self._cut()
        done, self._held = self._held[:cut], self._held[cut:]
        return self._restore(done)

    def close(self) -> str:
        done, self._held = self._held, ""
        return self._restore(done)

    def _restore(self, text: str) -> str:
        r: Restored = restore(text, self._values)
        self.blocked += r.blocked_in_links
        return r.text


def mask_json(value: object, mask) -> object:
    """Mask inside JSON. Labels sit beside values there, so it is masked as one text."""
    if isinstance(value, str | int | float | bool) or value is None:
        return mask(value) if isinstance(value, str) else value
    for ready in (value, _numbers_as_text(value)):
        try:
            return json.loads(mask(json.dumps(ready, ensure_ascii=False)))
        except json.JSONDecodeError:
            continue  # a bare number became a token, so quote the numbers and try again
    raise Refused("Not sent: a tool message could not be masked safely")


def _numbers_as_text(value: object) -> object:
    if isinstance(value, dict):
        return {k: _numbers_as_text(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_numbers_as_text(v) for v in value]
    return str(value) if isinstance(value, int | float) and not isinstance(value, bool) else value


def restore_json(value: object, values: Mapping[str, str]) -> object:
    if isinstance(value, dict):
        return {k: restore_json(v, values) for k, v in value.items()}
    if isinstance(value, list):
        return [restore_json(v, values) for v in value]
    return restore(value, values).text if isinstance(value, str) else value

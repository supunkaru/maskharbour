"""Token syntax, and safe restoration of tokens in text an LLM wrote."""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from .config import TYPES

_KINDS = "|".join(sorted(TYPES, key=len, reverse=True))
_KINDS_LOOSE = _KINDS.replace("_", r"\\?[_ -]")
_SEP = r"\\?[_ -]"
_BODY = rf"(?:{_KINDS_LOOSE}){_SEP}\d+(?:{_SEP}NET{_SEP}[A-Z]+)?"

# Exactly what the masker writes.
STRICT = re.compile(rf"\[(?:{_KINDS})_(?:\d+(?:_NET_[A-Z]+)?|REDACTED)\]")
# What an LLM tends to turn that into: lower case, spaces, escapes, or no brackets.
LOOSE = re.compile(
    rf"\\\[\s*{_BODY}\s*\\\]|\[\s*{_BODY}\s*\]"
    rf"|(?<![\w\[])(?-i:(?:{_KINDS})_\d+(?:_NET_[A-Z]+)?)(?![\w\]])",
    re.IGNORECASE,
)
_LINK = re.compile(r"(?:[a-z][a-z0-9+.-]*:)?//\S+|www\.\S+|\]\([^)\n]*\)", re.IGNORECASE)
_HOST_TOKEN = r"\[(?:HOST|DOMAIN|INT_IP)_\d+(?:_NET_[A-Z]+)?\]"  # noqa: S105
# A link is only safe to restore if its whole host is one of our internal tokens.
_INTERNAL_LINK = re.compile(
    rf"(?:\]\()?(?:https?|ftp|smb|ssh|ldap)://{_HOST_TOKEN}(?:\.{_HOST_TOKEN})*(?::\d+)?(?=[/?#\s)\"',;]|$)",
    re.IGNORECASE,
)


def canonical(raw: str) -> str:
    inner = raw.replace("\\", "").strip("[] \t")
    return "[" + re.sub(r"[ -]", "_", inner).upper() + "]"


@dataclass
class Restored:
    text: str
    restored: int = 0
    unknown: list[str] = field(default_factory=list)
    blocked_in_links: list[str] = field(default_factory=list)


def restore(text: str, values: Mapping[str, str], trusted: bool = False) -> Restored:
    """Put real values back, in a single pass.

    `values` holds only tokens the caller may see. Tokens inside links to other hosts stay
    masked: otherwise an injected prompt could make the LLM build a link that leaks data.
    Set `trusted` only for text the masker produced itself, never for LLM output.
    """
    unsafe = [] if trusted else [
        m.span() for m in _LINK.finditer(text) if not _INTERNAL_LINK.match(text, m.start())
    ]
    blocked = bytearray(len(text))
    for a, b in unsafe:
        blocked[a:b] = b"\1" * (b - a)
    out = Restored(text="")

    def swap(m: re.Match[str]) -> str:
        token = canonical(m.group())
        if token not in values:
            out.unknown.append(token)
            return m.group()
        if blocked.find(1, m.start(), m.end()) >= 0:
            out.blocked_in_links.append(token)
            return m.group()
        out.restored += 1
        return values[token]

    out.text = LOOSE.sub(swap, text)
    return out

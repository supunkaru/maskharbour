"""Turn an uploaded log file into lines of text, without loading all of it into memory."""

import csv
import gzip
import io
import json
import re
import zlib
from collections import deque
from collections.abc import Iterable, Iterator
from contextlib import suppress
from typing import BinaryIO


class FileError(ValueError):
    pass


KINDS = (".log", ".txt", ".csv", ".json", ".jsonl", ".ndjson", ".xml", ".cef", ".evtx", ".gz")


_BOILERPLATE = {"Keywords", "Version", "Task", "Opcode", "Level", "Correlation", "Execution", "Security", "EventRecordID", "TimeCreated", "#attributes"}


def _flatten(node: object, name: str = "") -> list[str]:
    if isinstance(node, dict):
        if set(node) == {"#attributes", "#text"}:
            return _flatten(node["#text"], name)
        return [x for k, v in node.items() if k not in _BOILERPLATE for x in _flatten(v, name if k == "#text" else k)]
    if isinstance(node, list):
        node = " ".join(str(x) for x in node)
    text = " ".join(str(node).split()) if node is not None else ""
    if text in ("", "-"):
        return []
    return [f'{name}="{text}"' if re.search(r"[^\w.:$-]", text) else f"{name}={text}"]


def _evtx(fh: BinaryIO) -> Iterator[str]:
    """One short line per event: time, event ID, then the fields that hold a value."""
    from evtx import PyEvtxParser

    try:
        for record in PyEvtxParser(fh).records_json():
            event = json.loads(record["data"]).get("Event", {})
            system = event.get("System", {})
            when = system.get("TimeCreated", {}).get("#attributes", {}).get("SystemTime", "")
            provider = system.pop("Provider", {}).get("#attributes", {}).get("Name", "")
            yield " ".join([when[:23], f"Provider={provider}", *_flatten(event)])
    except (RuntimeError, OSError, json.JSONDecodeError, AttributeError):
        raise FileError("That does not look like a valid Windows event log") from None


class _Unpacked(io.RawIOBase):
    """Stops a small gzip file that unpacks to a huge one."""

    def __init__(self, fh: BinaryIO, limit: int):
        self._gz, self._limit, self._size = gzip.GzipFile(fileobj=fh), limit, 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, at: int, whence: int = 0) -> int:
        self._size = self._gz.seek(at, whence)
        return self._size

    def tell(self) -> int:
        return self._gz.tell()

    def readinto(self, out) -> int:
        data = self._gz.read(len(out))
        self._size += len(data)
        if self._size > self._limit:
            raise FileError("That file is too large when unpacked. Split it first.")
        out[: len(data)] = data
        return len(data)


def _rows(text: io.TextIOWrapper) -> Iterator[str]:
    """Turn CSV rows into name="value" pairs, so a bare username is recognised by its column."""
    try:
        style = csv.Sniffer().sniff(text.read(20_000), delimiters=",;\t|")
        text.seek(0)
        rows = csv.reader(text, style)
        head = [h.strip() for h in next(rows, [])]
        good = len(head) >= 2 and all(re.fullmatch(r"[A-Za-z][\w .()/-]{0,60}", h) for h in head)
        count = 0
        for r in rows if good else ():
            good = not r or len(r) == len(head)
            count += bool(r)
            if not good:
                break
    except csv.Error:
        good = count = 0
    text.seek(0)
    if not good or not count:
        yield from text
        return
    rows = csv.reader(text, style)
    next(rows)
    for r in rows:
        if r:
            yield " ".join(f'{h}="{v.strip()}"' for h, v in zip(head, r, strict=True) if v.strip()).replace("\n", " ")


def _records(text: str) -> Iterator[str]:
    """One line for each record of a JSON export. Many ".json" logs are really one object per line, so those stay as they are."""
    read, blank = json.JSONDecoder().raw_decode, re.compile(r"[\s,]*")
    at = blank.match(text).end()
    try:
        if text[at : at + 1] == "[":
            at = blank.match(text, at + 1).end()
            while at < len(text) and text[at] != "]":
                item, at = read(text, at)
                yield json.dumps(item, ensure_ascii=False)
                at = blank.match(text, at).end()
            return
        item = json.loads(text[at:])
        lists = [v for v in item.values() if isinstance(v, list)] if isinstance(item, dict) else []
        items = lists[0] if len(lists) == 1 and len(item) <= 5 else [item]  # {"events": [...]} style exports
    except (ValueError, RecursionError):
        yield from text[at:].split("\n")
        return
    for item in items:
        yield json.dumps(item, ensure_ascii=False)


def _read(low: str, fh: BinaryIO, limit: int) -> Iterator[str]:
    raw = fh
    if low.endswith(".gz"):
        raw, low = io.BufferedReader(_Unpacked(fh, limit)), low[:-3]
        if low.endswith(".gz"):
            raise FileError("Nested gzip files are not supported")
    if low.endswith(".evtx"):
        yield from _evtx(raw if raw is fh else io.BytesIO(raw.read()))
        return
    start = raw.read(4096)
    raw.seek(0)
    wide = start[:2] in (b"\xff\xfe", b"\xfe\xff")
    if b"\0" in start and not wide:
        raise FileError("That looks like a binary file, not a log")
    text = io.TextIOWrapper(raw, "utf-16" if wide else "utf-8-sig", errors="replace", newline="\n")
    try:
        yield from _records(text.read()) if low.endswith(".json") else _rows(text) if low.endswith(".csv") else text
    finally:
        with suppress(ValueError):
            text.detach()  # the caller closes its own file


def lines(name: str, fh: BinaryIO, limit: int) -> Iterator[str]:
    """Every line of the file, without blank lines at the start or end. The limit is for unpacked bytes."""
    low = name.lower()
    if not low.endswith(KINDS):
        raise FileError(f"Use one of these file types: {', '.join(KINDS)}")
    blanks, begun = 0, False
    try:
        for line in _read(low, fh, limit):
            line = line.rstrip("\r\n")
            if not line.strip():
                blanks += begun
                continue
            yield from [""] * blanks
            blanks, begun = 0, True
            yield line
    except (OSError, EOFError, zlib.error):
        raise FileError("That file is damaged") from None
    if not begun:
        raise FileError("That file has no text in it")


def newest(source: Iterable[str], limit: int) -> tuple[str, int, int]:
    """The newest lines that fit, how many there are, and how many the file has."""
    keep: deque[str] = deque()
    size = total = 0
    for line in source:
        keep.append(line)
        total += 1
        size += len(line) + 1
        while size > limit + 1:
            size -= len(keep.popleft()) + 1
    if not keep:
        raise FileError(f"One line is longer than the limit of {limit:,} characters")
    return "\n".join(keep), len(keep), total

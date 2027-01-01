"""Encrypted backups: both databases and the master key in one file.

The file is sealed with a passphrase (scrypt, then AES-256-GCM in numbered pieces), so a changed,
shortened or reordered file is refused. Without the passphrase nobody can open it, its owner included.
"""

import hashlib
import io
import json
import os
import re
import secrets
import sqlite3
import struct
import tempfile
import time
import zipfile
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import __version__

MAGIC, PIECE = b"MASKHARBOUR-BACKUP-1\n", 1 << 20
NAME = re.compile(r"maskharbour-\d{8}-\d{6}\.mhb")
DATABASES = ("app.db", "vault.db")


class BackupError(RuntimeError):
    """The message is safe to show."""


def check_passphrase(p: str) -> None:
    if len(p) < 12:
        raise BackupError("Use a backup passphrase of at least 12 characters")


def _key(passphrase: str, salt: bytes) -> AESGCM:
    return AESGCM(hashlib.scrypt(passphrase.encode(), salt=salt, n=2**16, r=8, p=1, maxmem=2**27, dklen=32))


def _snapshot(source: Path) -> bytes:
    """A consistent copy, even while the server is writing."""
    with tempfile.TemporaryDirectory(dir=source.parent) as d:
        with closing(sqlite3.connect(source, timeout=30)) as a, closing(sqlite3.connect(Path(d) / "copy")) as b:
            a.backup(b)
        return (Path(d) / "copy").read_bytes()


def create(data: Path, master: bytes, folder: Path, passphrase: str, keep: int = 0) -> Path:
    check_passphrase(passphrase)
    try:
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        files = {n: _snapshot(data / n) for n in DATABASES} | {"master.key": master}
        about = {"version": __version__, "created": time.time(), "sha256": {n: hashlib.sha256(b).hexdigest() for n, b in files.items()}}
        plain = io.BytesIO()
        with zipfile.ZipFile(plain, "w", zipfile.ZIP_DEFLATED) as z:
            for n, b in files.items():
                z.writestr(n, b)
            z.writestr("about.json", json.dumps(about))
        raw, salt = plain.getvalue(), secrets.token_bytes(16)
        aes = _key(passphrase, salt)
        target = folder / time.strftime("maskharbour-%Y%m%d-%H%M%S.mhb")
        part = target.with_suffix(".part")
        with os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
            fh.write(MAGIC + salt)
            pieces = range(0, len(raw), PIECE)
            for i, at in enumerate(pieces):
                last = i == len(pieces) - 1
                fh.write(aes.encrypt(bytes(7) + struct.pack(">IB", i, last), raw[at : at + PIECE], MAGIC))
            fh.flush()
            os.fsync(fh.fileno())
        opened(part, passphrase)  # a backup that cannot be read back is not a backup
        part.replace(target)
    except (OSError, sqlite3.Error) as exc:
        raise BackupError(f"The backup could not be written ({getattr(exc, 'strerror', None) or type(exc).__name__})") from None
    if keep:
        for old in sorted((p for p in folder.iterdir() if NAME.fullmatch(p.name)), reverse=True)[keep:]:
            old.unlink(missing_ok=True)
    return target


def opened(path: Path, passphrase: str) -> tuple[dict, dict[str, bytes]]:
    """Check every part of a backup. Returns what it says about itself, and its files."""
    raw = path.read_bytes()
    if not raw.startswith(MAGIC):
        raise BackupError("That is not a MaskHarbour backup")
    at = len(MAGIC) + 16
    aes, out, i, size = _key(passphrase, raw[len(MAGIC) : at]), [], 0, PIECE + 16
    if at >= len(raw):
        raise BackupError("The backup is incomplete")
    while at < len(raw):
        last = at + size >= len(raw)
        try:
            out.append(aes.decrypt(bytes(7) + struct.pack(">IB", i, last), raw[at : at + size], MAGIC))
        except InvalidTag:
            raise BackupError("Wrong passphrase, or the file is damaged") from None
        at, i = at + size, i + 1
    try:
        with zipfile.ZipFile(io.BytesIO(b"".join(out))) as z:
            about = json.loads(z.read("about.json"))
            files = {n: z.read(n) for n in (*DATABASES, "master.key")}
    except (zipfile.BadZipFile, KeyError, ValueError):
        raise BackupError("The backup is damaged") from None
    if any(hashlib.sha256(b).hexdigest() != about["sha256"].get(n) for n, b in files.items()):
        raise BackupError("The backup is damaged")
    return about, files


def listing(folder: Path) -> list[dict]:
    if not folder.is_dir():
        return []
    rows = [p for p in folder.iterdir() if NAME.fullmatch(p.name)]
    return [{"name": p.name, "size": p.stat().st_size, "at": p.stat().st_mtime} for p in sorted(rows, reverse=True)]


def find(folder: Path, name: str) -> Path:
    if not NAME.fullmatch(name) or not (folder / name).is_file():
        raise BackupError("No such backup")
    return folder / name


def restore(path: Path, passphrase: str, data: Path) -> Path | None:
    """Put a backup in place. What was there is moved aside, not deleted. Returns where."""
    _, files = opened(path, passphrase)
    aside = None
    if data.exists() and any((data / n).exists() for n in files):
        aside = data.with_name(data.name + time.strftime(".before-restore-%Y%m%d-%H%M%S"))
        aside.mkdir(mode=0o700)
        for p in list(data.iterdir()):
            if p.name.startswith(("app.db", "vault.db", "master.key")):
                p.rename(aside / p.name)
    data.mkdir(parents=True, exist_ok=True, mode=0o700)
    _put(data, files)
    return aside


def _put(data: Path, files: dict[str, bytes]) -> None:
    for old in ("app.db", "vault.db"):  # leftovers of an old database would be read into the new one
        for end in ("-wal", "-shm"):
            (data / (old + end)).unlink(missing_ok=True)
    for n, b in files.items():
        part = data / (n + ".part")
        with os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
            fh.write(b)
        part.replace(data / n)


def _in_use(data: Path) -> bool:
    """setup.sh and a first start make empty databases. Those may be replaced, an account may not."""
    if not (data / "app.db").exists():
        return (data / "vault.db").exists() and _count(data / "vault.db", "cases") > 0
    return _count(data / "app.db", "users") > 0


def _count(path: Path, table: str) -> int:
    try:
        with closing(sqlite3.connect(path, timeout=30)) as db:
            return db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # noqa: S608
    except sqlite3.Error:
        return 1  # not readable, so leave it alone


def import_logshield(source: Path, data: Path) -> None:
    """Copy LogShield's data. LogShield keeps its own, and may even be running."""
    if _in_use(data):
        raise BackupError(f"{data} already has an account. Import only works on a fresh installation")
    if not (source / "master.key").is_file() or not (source / "app.db").is_file():
        raise BackupError(f"No LogShield data in {source}")
    files = {n: _snapshot(source / n) for n in DATABASES} | {"master.key": (source / "master.key").read_bytes()}
    data.mkdir(parents=True, exist_ok=True, mode=0o700)
    _put(data, files)

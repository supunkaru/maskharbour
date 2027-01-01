"""Encrypted token vault.

Values are sealed with AES-256-GCM under a key derived per case. Lookups use an HMAC, so the
database never holds a plain value or a plain hash that could be brute forced without the key.
"""

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases(
  id TEXT PRIMARY KEY, owner TEXT NOT NULL, salt BLOB NOT NULL,
  created REAL NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS tokens(
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, n INTEGER NOT NULL, token TEXT NOT NULL,
  lookup BLOB NOT NULL, nonce BLOB NOT NULL, sealed BLOB NOT NULL,
  PRIMARY KEY(case_id, token), UNIQUE(case_id, kind, lookup));
"""


class CaseNotFound(KeyError):
    pass


class VaultError(RuntimeError):
    pass


def letters(n: int) -> str:
    out = ""
    while n:
        n, r = divmod(n - 1, 26)
        out = chr(65 + r) + out
    return out


def _load_key(folder: Path) -> bytes:
    if raw := os.environ.get("MASKHARBOUR_MASTER_KEY"):
        try:
            key = bytes.fromhex(raw)
        except ValueError:
            key = b""
        if len(key) != 32:
            raise VaultError("MASKHARBOUR_MASTER_KEY must be 64 hex characters")
        return key
    path = folder / "master.key"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(secrets.token_bytes(32))
    except FileExistsError:
        pass
    key = path.read_bytes()
    if len(key) != 32:
        raise VaultError(f"{path} is damaged")
    return key


class Case:
    """One open case inside one database transaction."""

    def __init__(self, db: sqlite3.Connection, case_id: str, salt: bytes, master: bytes):
        self.db, self.id = db, case_id
        okm = HKDF(hashes.SHA256(), 64, salt, b"logshield/v1/"  # unchanged, so LogShield data can be brought over
                    + case_id.encode()).derive(master)
        self._aes, self._mac = AESGCM(okm[:32]), okm[32:]

    def _open(self, token: str, nonce: bytes, sealed: bytes) -> str:
        try:
            return self._aes.decrypt(nonce, sealed, token.encode()).decode()
        except InvalidTag:
            raise VaultError("Vault entry failed its integrity check") from None

    def token(self, kind: str, key: str, value: str, network: str | None = None) -> str:
        """Return the token for a value, creating it the first time it is seen."""
        lookup = hmac.new(self._mac, f"{kind}\0{key}".encode(), hashlib.sha256).digest()
        row = self.db.execute(
            "SELECT token FROM tokens WHERE case_id=? AND kind=? AND lookup=?",
            (self.id, kind, lookup),
        ).fetchone()
        if row:
            return row[0]
        n = self.db.execute(
            "SELECT COALESCE(MAX(n),0)+1 FROM tokens WHERE case_id=? AND kind=?", (self.id, kind)
        ).fetchone()[0]
        if kind == "NET":
            token = letters(n)
        elif network:
            token = f"[{kind}_{n}_NET_{self.token('NET', network, network)}]"
        else:
            token = f"[{kind}_{n}]"
        nonce = secrets.token_bytes(12)
        sealed = self._aes.encrypt(nonce, value.encode(), token.encode())
        self.db.execute(
            "INSERT INTO tokens VALUES(?,?,?,?,?,?,?)",
            (self.id, kind, n, token, lookup, nonce, sealed),
        )
        return token

    def values(self) -> dict[str, tuple[str, str]]:
        """token -> (kind, real value)"""
        rows = self.db.execute(
            "SELECT token,kind,nonce,sealed FROM tokens WHERE case_id=? AND kind<>'NET'", (self.id,)
        )
        return {t: (k, self._open(t, nonce, sealed)) for t, k, nonce, sealed in rows}

    def networks(self) -> dict[str, str]:
        """letter -> network"""
        rows = self.db.execute("SELECT token,nonce,sealed FROM tokens WHERE case_id=? AND kind='NET' ORDER BY n", (self.id,))
        return {t: self._open(t, nonce, sealed) for t, nonce, sealed in rows}


class Vault:
    def __init__(self, folder: Path, ttl_hours: float = 24.0):
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._master = _load_key(folder)
        self.master = self._master
        self._path = folder / "vault.db"
        self._ttl = ttl_hours * 3600
        with self._db() as db:
            db.executescript(_SCHEMA)
        self._path.chmod(0o600)

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self._path, timeout=30, isolation_level=None)
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA secure_delete=ON")
            yield db
        finally:
            db.close()

    @contextmanager
    def case(self, case_id: str | None, owner: str) -> Iterator[Case]:
        """Open a case (or create one when case_id is None). Rolls back on any error."""
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                now = time.time()
                if case_id is None:
                    case_id, salt = secrets.token_hex(16), secrets.token_bytes(32)
                    db.execute(
                        "INSERT INTO cases VALUES(?,?,?,?,?)",
                        (case_id, owner, salt, now, now + self._ttl),
                    )
                else:
                    row = db.execute(
                        "SELECT salt FROM cases WHERE id=? AND owner=? AND expires>?",
                        (case_id, owner, now),
                    ).fetchone()
                    if not row:
                        raise CaseNotFound(case_id)
                    salt = row[0]
                yield Case(db, case_id, salt, self._master)
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def info(self, case_id: str, owner: str) -> dict:
        with self.case(case_id, owner) as case:
            created, expires = case.db.execute(
                "SELECT created,expires FROM cases WHERE id=?", (case_id,)
            ).fetchone()
            counts = dict(
                case.db.execute(
                    "SELECT kind,COUNT(*) FROM tokens WHERE case_id=? AND kind<>'NET' GROUP BY kind",
                    (case_id,),
                )
            )
        return {"case_id": case_id, "created": created, "expires": expires, "counts": counts}

    def delete(self, case_id: str, owner: str) -> bool:
        with self._db() as db:
            return bool(
                db.execute("DELETE FROM cases WHERE id=? AND owner=?", (case_id, owner)).rowcount
            )

    def delete_owner(self, owner: str) -> int:
        with self._db() as db:
            return db.execute("DELETE FROM cases WHERE owner=?", (owner,)).rowcount

    def ids(self) -> set[str]:
        with self._db() as db:
            return {r[0] for r in db.execute("SELECT id FROM cases WHERE expires>?", (time.time(),))}

    def purge(self) -> int:
        with self._db() as db:
            return db.execute("DELETE FROM cases WHERE expires<=?", (time.time(),)).rowcount


class MemoryCase:
    """The same tokens with nothing written to disk. The gateway uses one for each request."""

    def __init__(self) -> None:
        self._tokens: dict[tuple[str, str], str] = {}
        self._values: dict[str, tuple[str, str]] = {}
        self._n: Counter = Counter()

    def token(self, kind: str, key: str, value: str, network: str | None = None) -> str:
        if found := self._tokens.get((kind, key)):
            return found
        self._n[kind] += 1
        n = self._n[kind]
        if kind == "NET":
            token = letters(n)
        else:
            token = f"[{kind}_{n}_NET_{self.token('NET', network, network)}]" if network else f"[{kind}_{n}]"
            self._values[token] = (kind, value)
        self._tokens[kind, key] = token
        return token

    def values(self) -> dict[str, tuple[str, str]]:
        return dict(self._values)

    def adopt(self, token: str, kind: str, key: str, value: str) -> None:
        """Keep using a token that another case already gave this value."""
        self._tokens[kind, key] = token
        if kind == "NET":
            self._n[kind] += 1
            return
        self._values[token] = (kind, value)
        self._n[kind] = max(self._n[kind], int(re.search(r"\d+", token).group()))

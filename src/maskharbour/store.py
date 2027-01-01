"""Application database: accounts, sessions, cases, events, sources, settings and audit log.

Anything that could hold log content or credentials is sealed with AES-256-GCM first.
"""

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .vault import VaultError

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, role TEXT NOT NULL, password TEXT NOT NULL,
  must_change INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, totp BLOB, totp_step INTEGER DEFAULT 0,
  recovery TEXT NOT NULL DEFAULT '[]', fails INTEGER NOT NULL DEFAULT 0, locked REAL NOT NULL DEFAULT 0,
  created REAL NOT NULL, last_login REAL);
CREATE TABLE IF NOT EXISTS sessions(
  id BLOB PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  stage TEXT NOT NULL, tries INTEGER NOT NULL DEFAULT 0, pending BLOB, created REAL NOT NULL, seen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS api_tokens(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  hash BLOB NOT NULL UNIQUE, scope TEXT NOT NULL, source_id INTEGER REFERENCES sources(id) ON DELETE CASCADE,
  created REAL NOT NULL, last_used REAL);
CREATE TABLE IF NOT EXISTS cases(
  id TEXT PRIMARY KEY, title TEXT NOT NULL, owner INTEGER, shared INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL, status TEXT NOT NULL, review BLOB, created REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS analyses(
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE, status TEXT NOT NULL,
  progress TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '',
  verdict TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT '', counts TEXT NOT NULL,
  body BLOB NOT NULL, answer BLOB, created REAL NOT NULL, finished REAL);
CREATE TABLE IF NOT EXISTS sources(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, type TEXT NOT NULL, config BLOB NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, cursor TEXT NOT NULL DEFAULT '', case_id TEXT, case_day TEXT,
  last_run REAL, last_error TEXT NOT NULL DEFAULT '', total INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE, received REAL NOT NULL,
  severity TEXT NOT NULL DEFAULT '', finding TEXT NOT NULL DEFAULT '', line BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS events_new ON events(source_id, id DESC);
CREATE TABLE IF NOT EXISTS platforms(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL, config BLOB NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, models TEXT NOT NULL DEFAULT '[]', created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS chats(
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, title BLOB NOT NULL,
  show BLOB NOT NULL, model TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY, chat_id TEXT NOT NULL REFERENCES chats(id) ON DELETE CASCADE, role TEXT NOT NULL,
  body BLOB NOT NULL, model TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created REAL NOT NULL);
CREATE INDEX IF NOT EXISTS messages_chat ON messages(chat_id, id);
CREATE TABLE IF NOT EXISTS usage(day TEXT NOT NULL, slug TEXT NOT NULL, way TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY(day, slug, way));
CREATE TABLE IF NOT EXISTS masked(day TEXT NOT NULL, area TEXT NOT NULL, kind TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY(day, area, kind));
CREATE TABLE IF NOT EXISTS sso_links(link BLOB PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS destinations(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, type TEXT NOT NULL, config BLOB NOT NULL, level TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, last_sent REAL, last_error TEXT NOT NULL DEFAULT '', created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS hidden(day TEXT NOT NULL, kind TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY(day, kind));
CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, at REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  detail TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_head(one INTEGER PRIMARY KEY CHECK(one=1), id INTEGER NOT NULL, mac TEXT NOT NULL);
"""


class Store:
    def __init__(self, folder: Path, master: bytes):
        okm = HKDF(hashes.SHA256(), 64, None, b"logshield/app/v2").derive(master)
        self._aes, self._mac = AESGCM(okm[:32]), okm[32:]
        self._path = folder / "app.db"
        self._audit_lock = threading.Lock()
        self.on_audit = lambda actor, action: None  # set by the service, to forward the audit log
        setup = sqlite3.connect(self._path, timeout=30)
        setup.execute("PRAGMA journal_mode=WAL")
        setup.executescript(_SCHEMA)
        if not setup.execute("SELECT 1 FROM masked LIMIT 1").fetchone():  # counts from LogShield had no area
            setup.execute("INSERT INTO masked SELECT day,'logs',kind,n FROM hidden")
            setup.commit()
        setup.close()
        self._path.chmod(0o600)

    @contextmanager
    def db(self) -> Iterator[sqlite3.Connection]:
        """One transaction: commits on success, rolls back on error."""
        db = sqlite3.connect(self._path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA secure_delete=ON")
            db.execute("BEGIN")
            yield db
            if db.in_transaction:
                db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def all(self, sql: str, *args) -> list[dict]:
        with self.db() as db:
            return [dict(r) for r in db.execute(sql, args)]

    def one(self, sql: str, *args) -> dict | None:
        rows = self.all(sql, *args)
        return rows[0] if rows else None

    def run(self, sql: str, *args) -> int:
        """Run one statement. Returns the new row ID for INSERT, otherwise the rows changed."""
        with self.db() as db:
            cur = db.execute(sql, args)
            return cur.lastrowid if sql.lstrip().upper().startswith("INSERT") else cur.rowcount

    # -- sealing -----------------------------------------------------------------

    def seal(self, value: object, label: str) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + self._aes.encrypt(nonce, json.dumps(value).encode(), label.encode())

    def open(self, blob: bytes, label: str):
        try:
            return json.loads(self._aes.decrypt(blob[:12], blob[12:], label.encode()))
        except InvalidTag:
            raise VaultError("Stored data failed its integrity check") from None

    def digest(self, value: str) -> bytes:
        return hmac.new(self._mac, value.encode(), hashlib.sha256).digest()

    # -- settings ----------------------------------------------------------------

    def settings(self) -> dict:
        return {r["name"]: self.open(r["value"], "setting:" + r["name"]) for r in self.all("SELECT * FROM settings")}

    def save_settings(self, values: dict) -> None:
        with self.db() as db:
            for name, value in values.items():
                db.execute(
                    "INSERT INTO settings VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                    (name, self.seal(value, "setting:" + name)),
                )

    # -- audit log ---------------------------------------------------------------

    def _link(self, previous: str, at: float, actor: str, action: str, detail: str) -> str:
        return hmac.new(self._mac, json.dumps([previous, at, actor, action, detail]).encode(), hashlib.sha256).hexdigest()

    def audit(self, actor: str, action: str, **detail) -> None:
        """Add a line. Each line is chained to the one before it, so edits and deletions show."""
        with self._audit_lock, self.db() as db:
            db.execute("COMMIT")
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT id,hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            n, previous = (row["id"] + 1, row["hash"]) if row else (1, "")
            at, text = round(time.time(), 3), json.dumps(detail, sort_keys=True)
            link = self._link(previous, at, actor, action, text)
            db.execute("INSERT INTO audit VALUES(?,?,?,?,?,?)", (n, at, actor, action, text, link))
            db.execute(
                "INSERT INTO audit_head VALUES(1,?,?) ON CONFLICT(one) DO UPDATE SET id=excluded.id, mac=excluded.mac",
                (n, self.digest(f"{n}:{link}").hex()),
            )
        self.on_audit(actor, action)

    def verify_audit(self) -> tuple[bool, str]:
        with self.db() as db:
            previous, last = "", 0
            for r in db.execute("SELECT * FROM audit ORDER BY id"):
                if r["id"] != last + 1 or self._link(previous, r["at"], r["actor"], r["action"], r["detail"]) != r["hash"]:
                    return False, f"Audit log was changed at line {last + 1}"
                previous, last = r["hash"], r["id"]
            head = db.execute("SELECT * FROM audit_head").fetchone()
        if last and (not head or head["id"] != last or head["mac"] != self.digest(f"{last}:{previous}").hex()):
            return False, "Lines are missing from the end of the audit log"
        return True, f"Audit log is intact, {last} lines"

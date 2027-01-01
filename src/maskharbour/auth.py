"""Accounts, passwords, two-factor codes, sessions and API tokens."""

import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import time
from dataclasses import dataclass

import segno

from .store import Store

ROLES = ("admin", "analyst", "member", "auditor")
MAX_FAILS, LOCK_SECONDS = 5, 30 * 60
SESSION_SECONDS, TICKET_SECONDS = 12 * 3600, 300
_SCRYPT = {"n": 2**15, "r": 8, "p": 1, "maxmem": 2**26}
_COMMON = ("password", "qwerty", "123456", "letmein", "welcome", "admin", "maskharbour")


class AuthError(Exception):
    """Sign-in or permission problem. The message is safe to show."""


@dataclass
class Session:
    token: str
    user_id: int
    name: str
    role: str
    stage: str  # code (needs a 2FA code), password, enroll or full


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return salt.hex() + ":" + hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT).hex()


def check_password(password: str, stored: str) -> bool:
    salt, _, want = stored.partition(":")
    got = hashlib.scrypt(password.encode()[:1024], salt=bytes.fromhex(salt), **_SCRYPT).hex()
    return hmac.compare_digest(got, want)


def password_problem(password: str, name: str) -> str | None:
    low = password.lower()
    if len(password) < 12:
        return "Use at least 12 characters"
    if len(password) > 256:
        return "Use at most 256 characters"
    if len(set(low)) < 5 or (name and name.lower() in low) or any(low.strip("0123456789!@#$%") == c for c in _COMMON):
        return "That password is too easy to guess"
    if not (re.search(r"\d", password) and re.search(r"[A-Za-z]", password)):
        return "Use both letters and numbers"
    return None


def totp(secret: bytes, step: int) -> str:
    """RFC 6238: SHA-1, 30 seconds, 6 digits, which every authenticator app supports."""
    mac = hmac.new(secret, struct.pack(">Q", step), "sha1").digest()
    at = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000:06}"


def match_totp(secret: bytes, code: str, last_step: int) -> int | None:
    """Return the matching step. A step works once, so a code seen by someone else is useless."""
    now = int(time.time() // 30)
    for step in (now, now - 1, now + 1):
        if step > last_step and hmac.compare_digest(totp(secret, step), code):
            return step
    return None


class Auth:
    def __init__(self, store: Store):
        self.store = store
        self.setup_code = None if self.has_users() else secrets.token_urlsafe(16)
        self._dummy = hash_password(secrets.token_hex(16))

    def has_users(self) -> bool:
        return self.store.one("SELECT 1 FROM users LIMIT 1") is not None

    # -- accounts ----------------------------------------------------------------

    def create_user(self, name: str, password: str, role: str, must_change: bool) -> int:
        if not re.fullmatch(r"[A-Za-z0-9][\w.@-]{1,63}", name):
            raise AuthError("Use 2 to 64 letters, digits, dots, dashes or @ for the username")
        if role not in ROLES:
            raise AuthError("Unknown role")
        if problem := password_problem(password, name):
            raise AuthError(problem)
        if self.store.one("SELECT 1 FROM users WHERE name=?", name):
            raise AuthError("That username is taken")
        return self.store.run(
            "INSERT INTO users(name,role,password,must_change,created) VALUES(?,?,?,?,?)",
            name, role, hash_password(password), int(must_change), time.time(),
        )  # fmt: skip

    def first_admin(self, code: str, name: str, password: str) -> None:
        if not self.setup_code or not hmac.compare_digest(code.strip().encode(), self.setup_code.encode()):
            raise AuthError("That setup code is not right. Copy it from the terminal where MaskHarbour started.")
        self.create_user(name, password, "admin", False)
        self.setup_code = None

    def set_password(self, user_id: int, password: str, must_change: bool = False) -> None:
        user = self._user(user_id)
        if problem := password_problem(password, user["name"]):
            raise AuthError(problem)
        self.store.run(
            "UPDATE users SET password=?,must_change=?,fails=0,locked=0 WHERE id=?",
            hash_password(password), int(must_change), user_id,
        )  # fmt: skip

    def _user(self, user_id: int) -> dict:
        if not (user := self.store.one("SELECT * FROM users WHERE id=?", user_id)):
            raise AuthError("No such user")
        return user

    def update_user(self, user_id: int, role: str | None, disabled: bool | None) -> None:
        user = self._user(user_id)
        role = role or user["role"]
        disabled = user["disabled"] if disabled is None else int(disabled)
        if role not in ROLES:
            raise AuthError("Unknown role")
        if user["role"] == "admin" and (role != "admin" or disabled) and self._admins() <= 1:
            raise AuthError("There must be at least one active admin")
        self.store.run("UPDATE users SET role=?,disabled=? WHERE id=?", role, disabled, user_id)
        if disabled or role != user["role"]:
            self.end_sessions(user_id)

    def _admins(self) -> int:
        return self.store.one("SELECT COUNT(*) n FROM users WHERE role='admin' AND disabled=0")["n"]

    def delete_user(self, user_id: int) -> None:
        if self._user(user_id)["role"] == "admin" and self._admins() <= 1:
            raise AuthError("There must be at least one active admin")
        self.store.run("DELETE FROM users WHERE id=?", user_id)

    # -- sign-in -----------------------------------------------------------------

    def start_full(self, user: dict) -> Session:
        """Sign in someone the single sign-on provider has already checked."""
        return self._start(user, "full")

    def login(self, name: str, password: str, require_mfa: bool, admins_only: bool = False) -> Session:
        user = self.store.one("SELECT * FROM users WHERE name=?", name)
        now = time.time()
        # Always do the slow hash, so timing does not reveal which usernames exist.
        good = check_password(password, user["password"] if user else self._dummy)
        if not user or user["disabled"] or user["locked"] > now or not good:
            if user and not user["disabled"] and user["locked"] <= now:
                self._failed(user["id"])
            raise AuthError("Wrong username or password, or the account is locked for 30 minutes")
        if admins_only and user["role"] != "admin":
            raise AuthError("Use single sign-on. Only admins can sign in with a password here")
        if user["totp"]:
            return self._start(user, "code")  # failures are cleared only after the second step
        return self._start(user, self._next_stage(user, require_mfa))

    def _failed(self, user_id: int) -> None:
        with self.store.db() as db:
            db.execute("UPDATE users SET fails=fails+1 WHERE id=?", (user_id,))
            db.execute(
                "UPDATE users SET locked=?,fails=0 WHERE id=? AND fails>=?",
                (time.time() + LOCK_SECONDS, user_id, MAX_FAILS),
            )

    @staticmethod
    def _next_stage(user: dict, require_mfa: bool) -> str:
        return "password" if user["must_change"] else "enroll" if require_mfa and not user["totp"] else "full"

    def _start(self, user: dict, stage: str) -> Session:
        token, now = secrets.token_urlsafe(32), time.time()
        self.store.run(
            "INSERT INTO sessions(id,user_id,stage,created,seen) VALUES(?,?,?,?,?)",
            self.store.digest(token), user["id"], stage, now, now,
        )  # fmt: skip
        if stage == "full":
            self.store.run("UPDATE users SET fails=0,last_login=? WHERE id=?", now, user["id"])
        return Session(token, user["id"], user["name"], user["role"], stage)

    def session(self, token: str, idle_minutes: int, touch: bool = True) -> Session | None:
        if not token:
            return None
        key, now = self.store.digest(token), time.time()
        row = self.store.one(
            "SELECT s.*,u.name,u.role,u.disabled FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=?", key
        )
        if not row:
            return None
        limit = SESSION_SECONDS if row["stage"] == "full" else TICKET_SECONDS * 2
        if row["disabled"] or now - row["created"] > limit or now - row["seen"] > idle_minutes * 60:
            self.store.run("DELETE FROM sessions WHERE id=?", key)
            return None
        if touch:
            self.store.run("UPDATE sessions SET seen=? WHERE id=?", now, key)
        return Session(token, row["user_id"], row["name"], row["role"], row["stage"])

    def advance(self, s: Session, require_mfa: bool) -> Session:
        """Move to the next step with a new session ID, so an old one cannot be reused."""
        self.logout(s.token)
        user = self._user(s.user_id)
        return self._start(user, self._next_stage(user, require_mfa))

    def logout(self, token: str) -> None:
        self.store.run("DELETE FROM sessions WHERE id=?", self.store.digest(token))

    def end_sessions(self, user_id: int, keep: str = "") -> None:
        self.store.run("DELETE FROM sessions WHERE user_id=? AND id<>?", user_id, self.store.digest(keep))

    def purge(self) -> None:
        self.store.run("DELETE FROM sessions WHERE created<?", time.time() - SESSION_SECONDS)

    # -- two-factor --------------------------------------------------------------

    def verify_code(self, user_id: int, code: str) -> str:
        """Check a code from the app, or a one-time recovery code. Returns which kind it was."""
        user = self._user(user_id)
        if user["locked"] > time.time():
            raise AuthError("The account is locked for 30 minutes")
        code = re.sub(r"[\s-]", "", code).lower()
        if user["totp"] and re.fullmatch(r"\d{6}", code):
            secret = bytes.fromhex(self.store.open(user["totp"], f"totp:{user_id}"))
            step = match_totp(secret, code, user["totp_step"])
            # The WHERE clause makes two requests with one code race safely.
            if step and self.store.run("UPDATE users SET totp_step=? WHERE id=? AND totp_step<?", step, user_id, step):
                return "app"
        elif len(code) == 16:
            with self.store.db() as db:
                db.execute("COMMIT")
                db.execute("BEGIN IMMEDIATE")
                left = json.loads(db.execute("SELECT recovery FROM users WHERE id=?", (user_id,)).fetchone()[0])
                mark = self.store.digest(f"recovery:{user_id}:{code}").hex()
                if mark in left:
                    left.remove(mark)
                    db.execute("UPDATE users SET recovery=? WHERE id=?", (json.dumps(left), user_id))
                    return "recovery"
        self._failed(user_id)
        raise AuthError("That code is not right, or it was already used")

    def start_enroll(self, s: Session) -> dict:
        secret = secrets.token_bytes(20)
        self.store.run(
            "UPDATE sessions SET pending=? WHERE id=?", self.store.seal(secret.hex(), "pending"), self.store.digest(s.token)
        )
        text = base64.b32encode(secret).decode()
        uri = f"otpauth://totp/MaskHarbour:{s.name}?secret={text}&issuer=MaskHarbour"
        return {"secret": text, "qr": segno.make(uri, error="m").svg_data_uri(scale=5, border=2, dark="#000", light="#fff")}

    def confirm_enroll(self, s: Session, code: str) -> list[str]:
        row = self.store.one("SELECT pending FROM sessions WHERE id=?", self.store.digest(s.token))
        if not row or not row["pending"]:
            raise AuthError("Start again to get a new QR code")
        secret = self.store.open(row["pending"], "pending")
        step = match_totp(bytes.fromhex(secret), re.sub(r"\s", "", code), 0)
        if not step:
            raise AuthError("That code is not right. Check that your phone's clock is set automatically.")
        codes = [secrets.token_hex(8) for _ in range(10)]
        marks = [self.store.digest(f"recovery:{s.user_id}:{c}").hex() for c in codes]
        self.store.run(
            "UPDATE users SET totp=?,totp_step=?,recovery=? WHERE id=?",
            self.store.seal(secret, f"totp:{s.user_id}"), step, json.dumps(marks), s.user_id,
        )  # fmt: skip
        self.store.run("UPDATE sessions SET pending=NULL WHERE id=?", self.store.digest(s.token))
        return ["-".join(c[i : i + 4] for i in range(0, 16, 4)) for c in codes]

    def reset_mfa(self, user_id: int) -> None:
        self._user(user_id)
        self.store.run("UPDATE users SET totp=NULL,totp_step=0,recovery='[]',fails=0,locked=0 WHERE id=?", user_id)
        self.end_sessions(user_id)

    # -- API tokens --------------------------------------------------------------

    def create_token(self, user_id: int, name: str, scope: str, source_id: int | None = None) -> str:
        token = "mh_" + secrets.token_urlsafe(32)
        self.store.run(
            "INSERT INTO api_tokens(name,user_id,hash,scope,source_id,created) VALUES(?,?,?,?,?,?)",
            name.strip()[:80] or "token", user_id, self.store.digest(token), scope, source_id, time.time(),
        )  # fmt: skip
        return token

    def check_token(self, token: str, scope: str) -> dict | None:
        row = self.store.one(
            "SELECT t.*,u.name user_name,u.role FROM api_tokens t JOIN users u ON u.id=t.user_id "
            "WHERE t.hash=? AND t.scope=? AND u.disabled=0", self.store.digest(token), scope,
        )  # fmt: skip
        if row:
            self.store.run("UPDATE api_tokens SET last_used=? WHERE id=?", time.time(), row["id"])
        return row

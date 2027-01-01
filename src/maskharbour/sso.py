"""Single sign-on with OpenID Connect: Microsoft Entra, Google, Okta, Keycloak and others.

Uses the authorization code flow with PKCE, state and nonce. People are matched by the provider's
permanent ID, never by email alone, so nobody can take over an account by claiming its address.
"""

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from urllib.parse import urlencode

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from .auth import Auth, AuthError, Session, hash_password
from .config import Settings
from .store import Store

transport: httpx.BaseTransport | None = None  # replaced in tests


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _raw(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _number(text: str) -> int:
    return int.from_bytes(_raw(text), "big")


def _fetch(method: str, url: str, **kw) -> dict:
    if not url.startswith("https://"):
        raise AuthError("The sign-in provider must use https")
    try:
        with httpx.Client(timeout=15, transport=transport, follow_redirects=False) as c:
            reply = c.request(method, url, **kw)
        if reply.status_code != 200:
            raise AuthError(f"The sign-in provider answered HTTP {reply.status_code}. Check the client ID, secret and redirect address")
        return reply.json()
    except (httpx.HTTPError, ValueError):
        raise AuthError("The sign-in provider could not be reached") from None


def ready(s: Settings) -> bool:
    return bool(s.sso_issuer and s.sso_client_id and s.public_url)


def discover(s: Settings) -> dict:
    if re.search(r"microsoftonline\.com/(?:common|organizations|consumers)\b", s.sso_issuer):
        raise AuthError("Use your own tenant's address, not a shared Microsoft one. Otherwise anyone with a Microsoft account could try to sign in")
    d = _fetch("GET", s.sso_issuer + "/.well-known/openid-configuration")
    if str(d.get("issuer", "")).rstrip("/") != s.sso_issuer:
        raise AuthError("The provider's issuer does not match the address in Settings")
    if not all(isinstance(d.get(k), str) for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")):
        raise AuthError("The provider's settings are incomplete")
    return d


def redirect_uri(s: Settings) -> str:
    return s.public_url + "/sso/callback"


def start(s: Settings) -> tuple[str, dict]:
    """The address to send the browser to, and what must be remembered until it comes back."""
    d = discover(s)
    keep = {"state": secrets.token_urlsafe(24), "nonce": secrets.token_urlsafe(24), "verifier": secrets.token_urlsafe(48), "at": time.time()}
    ask = {
        "response_type": "code", "client_id": s.sso_client_id, "redirect_uri": redirect_uri(s), "scope": "openid email profile",
        "state": keep["state"], "nonce": keep["nonce"], "code_challenge": _b64(hashlib.sha256(keep["verifier"].encode()).digest()), "code_challenge_method": "S256",
    }  # fmt: skip
    return d["authorization_endpoint"] + ("&" if "?" in d["authorization_endpoint"] else "?") + urlencode(ask), keep


def finish(s: Settings, keep: dict, state: str, code: str) -> dict:
    """Exchange the code and return the checked claims."""
    if not state or not hmac.compare_digest(state.encode(), keep["state"].encode()) or time.time() - keep["at"] > 600:
        raise AuthError("That sign-in took too long or came from another window. Start again")
    d = discover(s)
    body = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri(s), "client_id": s.sso_client_id, "code_verifier": keep["verifier"]}
    if s.sso_client_secret:
        body["client_secret"] = s.sso_client_secret
    token = _fetch("POST", d["token_endpoint"], data=body).get("id_token")
    if not isinstance(token, str):
        raise AuthError("The sign-in provider sent no ID token")
    return verify(token, _fetch("GET", d["jwks_uri"]).get("keys", []), str(d["issuer"]), s.sso_client_id, keep["nonce"])


def verify(token: str, keys: list[dict], issuer: str, client_id: str, nonce: str) -> dict:
    bad = AuthError("The sign-in provider's answer could not be trusted")
    try:
        head64, body64, sig64 = token.split(".")
        head, claims, sig, signed = json.loads(_raw(head64)), json.loads(_raw(body64)), _raw(sig64), f"{head64}.{body64}".encode()
        kind = {"RS256": "RSA", "ES256": "EC"}[head["alg"]]  # only these: never "none", never a shared secret
        match = [k for k in keys if k.get("kty") == kind and k.get("use", "sig") == "sig" and ("kid" not in head or k.get("kid") == head["kid"])]
        if len(match) != 1:
            raise bad
        k = match[0]
        if kind == "RSA":
            n = _number(k["n"])
            if n.bit_length() < 2048:
                raise bad
            rsa.RSAPublicNumbers(_number(k["e"]), n).public_key().verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            if k.get("crv") != "P-256" or len(sig) != 64:
                raise bad
            pair = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            ec.EllipticCurvePublicNumbers(_number(k["x"]), _number(k["y"]), ec.SECP256R1()).public_key().verify(pair, signed, ec.ECDSA(hashes.SHA256()))
        aud, now = claims["aud"], time.time()
        aud = aud if isinstance(aud, list) else [aud]
        good = (
            claims["iss"] == issuer and client_id in aud and (len(aud) == 1 or claims.get("azp") == client_id)
            and claims["exp"] > now - 60 and claims.get("iat", now) < now + 60 and claims.get("nbf", 0) < now + 60
            and hmac.compare_digest(str(claims.get("nonce", "")).encode(), nonce.encode()) and isinstance(claims["sub"], str) and claims["sub"]
        )  # fmt: skip
    except (ValueError, KeyError, TypeError, AttributeError, InvalidSignature):
        raise bad from None
    if not good:
        raise bad
    return claims


def sign_in(s: Settings, store: Store, auth: Auth, claims: dict) -> tuple[Session, bool]:
    """Find or create the person. Returns the session, and whether the account is new."""
    link = store.digest(f"sso:{claims['iss']}:{claims['sub']}")
    row = store.one("SELECT u.* FROM sso_links l JOIN users u ON u.id=l.user_id WHERE l.link=?", link)
    new = False
    if not row:
        email = str(claims.get("email") or claims.get("preferred_username") or "").strip().lower()
        allowed = {d.lower().lstrip("@") for d in s.sso_domains}
        if not re.fullmatch(r"[a-z0-9][a-z0-9._%+-]{0,40}@[a-z0-9.-]{3,}", email) or len(email) > 64 or "+" in email or "%" in email:
            raise AuthError("The sign-in provider did not send a usable email address")
        if claims.get("email_verified") in (False, "false"):
            raise AuthError("Your email address is not verified at the sign-in provider")
        if email.split("@")[1] not in allowed:
            raise AuthError("Your email domain is not allowed here. Ask an admin")
        if store.one("SELECT 1 FROM users WHERE name=?", email):
            raise AuthError("An account with that name already exists with a password. Ask an admin to remove it first")
        uid = store.run("INSERT INTO users(name,role,password,must_change,created) VALUES(?,?,?,0,?)", email, s.sso_role, hash_password(secrets.token_hex(32)), time.time())
        store.run("INSERT INTO sso_links VALUES(?,?)", link, uid)
        row, new = store.one("SELECT * FROM users WHERE id=?", uid), True
    if row["disabled"]:
        raise AuthError("That account is turned off")
    return auth.start_full(row), new

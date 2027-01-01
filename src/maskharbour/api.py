"""HTTP API, gateway and web page."""

import csv
import io
import json
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Annotated
from urllib.parse import quote

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __released__, __version__, backup, connectors, files, gateway, outbound, platforms, report, sso
from .auth import AuthError, Session, check_password
from .backup import BackupError
from .compliance import FRAMEWORKS
from .config import ACTIONS, CHAT_ACTIONS, CHAT_DEFAULTS, TYPES, ConfigError, Settings, load
from .connectors import ConnectorError
from .detect import DetectionError
from .engine import LeakGuardError
from .llm import LLMError, is_local
from .masker import Refused
from .platforms import PlatformError
from .regions import REGIONS
from .service import OWNER, Denied, Service
from .vault import CaseNotFound, VaultError

STATIC = Path(__file__).parent / "static"
Text = Annotated[str, Field(min_length=1)]
ChatId = Annotated[str | None, Field(pattern=r"^[0-9a-f]{32}$")]
Words = Annotated[list[Annotated[str, Field(max_length=500)]], Field(max_length=200)]
CaseId = Annotated[str | None, Field(pattern=r"^[0-9a-f]{32}$")]


class Login(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class Setup(Login):
    code: str = Field(max_length=64)


class Code(BaseModel):
    code: str = Field(max_length=32)


class NewPassword(BaseModel):
    current: str = Field("", max_length=256)
    password: str = Field(max_length=256)


class Reenroll(BaseModel):
    password: str = Field(max_length=256)
    code: str = Field(max_length=32)


class Preview(BaseModel):
    text: Text
    case_id: CaseId = None
    hide: list[Annotated[str, Field(max_length=500)]] = Field([], max_length=100)
    show: list[Annotated[str, Field(max_length=60)]] = Field([], max_length=100)
    reset: bool = False


class FileMask(BaseModel):
    case_id: CaseId = None


class Analyze(BaseModel):
    text: Text
    case_id: CaseId = None
    title: str = Field("", max_length=200)
    question: str = Field("", max_length=2000)
    filename: str = Field("", max_length=200)
    use_ai: bool = True
    model: str = Field("", max_length=200)


class EventsIn(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)
    question: str = Field("", max_length=2000)
    use_ai: bool = True
    model: str = Field("", max_length=200)


class CasePatch(BaseModel):
    status: str | None = Field(None, pattern="^(open|closed)$")
    shared: bool | None = None


class ChatPreview(BaseModel):
    text: str = Field(min_length=1)
    chat_id: ChatId = None
    hide: Words = []
    show: Words = []


class Send(ChatPreview):
    model: str = Field(max_length=200)


class PlatformIn(BaseModel):
    kind: str = Field("", max_length=20)
    name: str = Field("", max_length=40)
    url: str = Field("", max_length=300)
    key: str = Field("", max_length=1000)
    accept: bool = False


class Switch(BaseModel):
    enabled: bool


class DestinationIn(BaseModel):
    name: str = Field(max_length=60)
    type: str = ""
    config: dict[str, str] = {}
    level: str = "high"
    enabled: bool = True


class UserIn(Login):
    role: str


class UserPatch(BaseModel):
    role: str | None = None
    disabled: bool | None = None
    password: str | None = Field(None, max_length=256)
    reset_mfa: bool = False


class SourceIn(BaseModel):
    name: str = Field(max_length=60)
    type: str = ""
    config: dict[str, str] = {}
    enabled: bool = True


class TokenIn(BaseModel):
    name: str = Field(max_length=80)
    scope: str = Field("api", pattern="^(api|gateway|metrics)$")


class V1(BaseModel):
    text: Text
    case_id: CaseId = None
    question: str = Field("", max_length=2000)
    trusted: bool = False


def create_app(settings: Settings | None = None, exposure: str = "local", syslog_host: str = "127.0.0.1") -> FastAPI:
    svc = Service(settings or load(), exposure, syslog_host)
    auth, store, ai = svc.auth, svc.store, svc.private
    max_body, max_file = max(svc.settings.max_chars * 6 + 20_000, 25_000_000), svc.settings.max_file_mb * 1_000_000
    secure = exposure in ("tls", "proxy")
    cookie = "__Host-maskharbour" if secure else "maskharbour"
    hash_slots = threading.BoundedSemaphore(4)  # each password check uses 32 MB
    attempts: dict[str, deque] = defaultdict(deque)

    @asynccontextmanager
    async def life(_: FastAPI):
        svc.start()
        yield
        svc.close()

    app = FastAPI(title="MaskHarbour", version=__version__, docs_url=None, redoc_url=None, openapi_url=None, lifespan=life)
    app.state.service = svc
    # Stops other websites reaching a local copy through DNS rebinding.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=svc.settings.allowed_hosts)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.method in ("POST", "PUT", "PATCH"):
            size = request.headers.get("content-length", "")
            if not size.isdigit():
                return JSONResponse({"detail": "Content-Length is required"}, 411)
            file = request.url.path == "/api/upload"
            if int(size) > (max_file if file else max_body):
                return JSONResponse({"detail": f"That file is over {max_file // 1_000_000} MB. Split it, or raise max_file_mb in config.toml" if file else "That is too large"}, 413)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
            "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        if secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    # -- who is asking -----------------------------------------------------------

    def current(request: Request) -> Session:
        # Browsers cannot add this header from another site, so it blocks forged requests.
        if request.method != "GET" and request.headers.get("x-maskharbour") != "1":
            raise HTTPException(403, "Missing X-MaskHarbour header")
        touch = request.headers.get("x-background") != "1"
        s = auth.session(request.cookies.get(cookie, ""), svc.settings.idle_minutes, touch)
        if not s:
            raise HTTPException(401, "Sign in to continue")
        return s

    def full(s: Annotated[Session, Depends(current)]) -> Session:
        if s.stage != "full":
            raise HTTPException(401, "Finish signing in first")
        return s

    def need(*roles: str):
        def check(s: Annotated[Session, Depends(full)]) -> Session:
            if s.role not in roles:
                raise HTTPException(403, "Your role does not allow this")
            return s

        return check

    Any_ = Annotated[Session, Depends(full)]
    Step = Annotated[Session, Depends(current)]
    Analyst = Annotated[Session, Depends(need("admin", "analyst"))]
    Person = Annotated[Session, Depends(need("admin", "analyst", "member"))]
    Watcher = Annotated[Session, Depends(need("admin", "analyst", "auditor"))]
    Admin = Annotated[Session, Depends(need("admin"))]
    Auditor = Annotated[Session, Depends(need("admin", "auditor"))]

    def bearer(request: Request, scope: str) -> dict:
        kind, _, token = request.headers.get("authorization", "").partition(" ")
        row = auth.check_token(token.strip(), scope) if kind.lower() in ("bearer", "splunk") else None
        if not row:
            raise HTTPException(401, "Missing or wrong API token")
        return row

    def api_user(request: Request) -> dict:
        row = bearer(request, "api")
        if row["role"] not in ("admin", "analyst"):
            raise HTTPException(403, "Your role does not allow this")
        return row

    Api = Annotated[dict, Depends(api_user)]

    def gate_user(request: Request) -> dict:
        kind, _, token = request.headers.get("authorization", "").partition(" ")
        token = token if kind.lower() == "bearer" else request.headers.get("x-api-key", "")
        row = auth.check_token(token.strip(), "gateway") if token else None
        if not row or row["role"] == "auditor":
            raise HTTPException(401, "Missing or wrong MaskHarbour gateway token")
        return row

    Gate = Annotated[dict, Depends(gate_user)]

    def throttle(request: Request, limit: int = 20) -> None:
        who, now = f"{limit} {request.client.host if request.client else ''}", time.time()
        q = attempts[who]
        while q and q[0] < now - 60:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(429, "Too many attempts. Wait a minute.")
        q.append(now)
        if len(attempts) > 5000:
            attempts.clear()

    def set_cookie(response: Response, s: Session) -> dict:
        response.set_cookie(cookie, s.token, httponly=True, samesite="strict", secure=secure, path="/")
        return {"stage": s.stage, "user": s.name, "role": s.role}

    # -- errors ------------------------------------------------------------------

    def reply_error(request: Request, code: int, text: str) -> JSONResponse:
        if request.url.path in ("/v1/models", "/v1/messages", "/v1/chat/completions"):  # the shape OpenAI and Anthropic clients expect
            return JSONResponse({"type": "error", "error": {"type": "invalid_request_error" if code < 500 else "api_error", "message": text}}, code)
        return JSONResponse({"detail": text}, code)

    def fail(code: int, text: str = ""):
        async def handler(request: Request, exc: Exception):
            return reply_error(request, code, text or str(exc))

        return handler

    for error, code, text in (
        (CaseNotFound, 404, "Case not found or expired"), (LLMError, 502, ""), (AuthError, 400, ""), (Denied, 403, ""),
        (LeakGuardError, 422, "Blocked: the masked text still looked sensitive"), (ConnectorError, 400, ""),
        (DetectionError, 500, "Detection failed, so nothing was saved or sent"), (ConfigError, 400, ""),
        (VaultError, 500, "The vault could not be read"), (Refused, 422, ""), (BackupError, 400, ""), (ValueError, 400, ""),
    ):  # fmt: skip
        app.add_exception_handler(error, fail(code, text))

    @app.exception_handler(PlatformError)
    async def platform_failed(request: Request, exc: PlatformError):
        return reply_error(request, exc.status, str(exc))

    @app.exception_handler(HTTPException)
    async def refused(request: Request, exc: HTTPException):
        return reply_error(request, exc.status_code, str(exc.detail))

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, exc: RequestValidationError):
        # The default reply repeats the input, which may be sensitive.
        parts = [f"{'.'.join(map(str, e['loc'][1:]))}: {e['msg']}" for e in exc.errors()]
        return JSONResponse({"detail": "; ".join(parts)}, 422)

    # -- sign-in -----------------------------------------------------------------

    @app.get("/health")
    def health():
        return {"status": "ok", "version": __version__}

    @app.get("/api/session")
    def session(request: Request):
        s = auth.session(request.cookies.get(cookie, ""), svc.settings.idle_minutes)
        return {"setup": not auth.has_users(), "stage": s.stage if s else "", "user": s.name if s else "",
                "role": s.role if s else "", "version": __version__, "sso": sso.ready(svc.settings), "sso_only": svc.settings.sso_only}  # fmt: skip

    def _same_site(request: Request) -> None:
        if request.headers.get("x-maskharbour") != "1":
            raise HTTPException(403, "Missing X-MaskHarbour header")

    @app.post("/api/setup")
    def setup(body: Setup, request: Request, response: Response):
        _same_site(request)
        throttle(request)
        auth.first_admin(body.code, body.username, body.password)
        store.audit(body.username, "setup")
        return login(body, request, response)

    @app.post("/api/login")
    def login(body: Login, request: Request, response: Response):
        _same_site(request)
        throttle(request)
        try:
            with hash_slots:
                s = auth.login(body.username, body.password, svc.settings.require_mfa, svc.settings.sso_only)
        except AuthError:
            store.audit("anonymous", "login.failed", username=body.username[:64])
            raise
        if s.stage != "code":
            store.audit(s.name, "login.password_ok" if s.stage != "full" else "login")
        return set_cookie(response, s)

    @app.post("/api/login/code")
    def login_code(body: Code, s: Step, request: Request, response: Response):
        throttle(request)
        if s.stage != "code":
            raise HTTPException(400, "No code is needed right now")
        try:
            how = auth.verify_code(s.user_id, body.code)
        except AuthError:
            store.audit(s.name, "login.code_failed")
            raise
        store.audit(s.name, "login", second_factor=how)
        return set_cookie(response, auth.advance(s, svc.settings.require_mfa))

    @app.post("/api/password")
    def password(body: NewPassword, s: Step, request: Request, response: Response):
        throttle(request)
        if s.stage not in ("password", "full"):
            raise HTTPException(401, "Finish signing in first")
        user = store.one("SELECT password FROM users WHERE id=?", s.user_id)
        with hash_slots:
            if s.stage == "full" and not check_password(body.current, user["password"]):
                raise AuthError("Your current password is not right")
            if check_password(body.password, user["password"]):
                raise AuthError("Choose a password you are not already using")
            auth.set_password(s.user_id, body.password)
        auth.end_sessions(s.user_id, s.token)
        store.audit(s.name, "password.changed")
        return set_cookie(response, auth.advance(s, svc.settings.require_mfa))

    @app.post("/api/mfa/start")
    def mfa_start(s: Step):
        # Someone who already has 2FA must prove it again before replacing it, see /api/mfa/replace.
        if s.stage != "enroll" and not (s.stage == "full" and not _has_mfa(s)):
            raise HTTPException(403, "Two-factor sign-in is already on")
        return auth.start_enroll(s)

    def _has_mfa(s: Session) -> bool:
        return bool(store.one("SELECT totp FROM users WHERE id=?", s.user_id)["totp"])

    @app.post("/api/mfa/confirm")
    def mfa_confirm(body: Code, s: Step, request: Request, response: Response):
        throttle(request)
        if s.stage not in ("enroll", "full"):
            raise HTTPException(401, "Finish signing in first")
        codes = auth.confirm_enroll(s, body.code)
        auth.end_sessions(s.user_id, s.token)
        store.audit(s.name, "mfa.enabled")
        return {**set_cookie(response, auth.advance(s, svc.settings.require_mfa)), "recovery": codes}

    @app.post("/api/mfa/replace")
    def mfa_replace(body: Reenroll, s: Any_, request: Request):
        throttle(request)
        with hash_slots:
            if not check_password(body.password, store.one("SELECT password FROM users WHERE id=?", s.user_id)["password"]):
                raise AuthError("Your password is not right")
        auth.verify_code(s.user_id, body.code)
        store.audit(s.name, "mfa.replace_started")
        return auth.start_enroll(s)

    @app.post("/api/logout")
    def logout(s: Step, response: Response):
        auth.logout(s.token)
        response.delete_cookie(cookie, path="/", secure=secure, httponly=True, samesite="strict")
        return {}

    @app.post("/api/logout-others")
    def logout_others(s: Any_):
        auth.end_sessions(s.user_id, s.token)
        store.audit(s.name, "sessions.ended")
        return {}

    sso_cookie = cookie + "-sso"

    @app.get("/sso/start", include_in_schema=False)
    def sso_start(request: Request):
        throttle(request, 120)
        if not sso.ready(svc.settings):
            raise HTTPException(404, "Single sign-on is not set up")
        where, keep = sso.start(svc.settings)
        reply = RedirectResponse(where, 303)
        # Lax, because the browser comes back from another site.
        reply.set_cookie(sso_cookie, store.seal(keep, "sso").hex(), max_age=600, httponly=True, samesite="lax", secure=secure, path="/")
        return reply

    @app.get("/sso/callback", include_in_schema=False)
    def sso_callback(request: Request, state: str = "", code: str = "", error: str = ""):
        throttle(request, 120)
        reply = RedirectResponse("/", 303)
        reply.delete_cookie(sso_cookie, path="/", secure=secure, httponly=True, samesite="lax")
        try:
            if not sso.ready(svc.settings):
                raise AuthError("Single sign-on is not set up")
            if error or not code:
                raise AuthError("The sign-in was cancelled or refused")
            try:
                keep = store.open(bytes.fromhex(request.cookies.get(sso_cookie, "")), "sso")
            except (ValueError, VaultError):
                raise AuthError("That sign-in took too long or came from another window. Start again") from None
            s, new = sso.sign_in(svc.settings, store, auth, sso.finish(svc.settings, keep, state, code))
        except AuthError as exc:
            store.audit("anonymous", "sso.failed", reason=str(exc))
            reply.headers["location"] = "/#/sso-error/" + quote(str(exc))
            return reply
        store.audit(s.name, "login", second_factor="single sign-on", new_account=new)
        set_cookie(reply, s)
        return reply

    # -- overview ----------------------------------------------------------------

    @app.get("/api/stats")
    def stats(s: Watcher, days: int = 30):
        if days not in (7, 30, 90):
            raise ValueError("days must be 7, 30 or 90")
        return svc.stats(days)

    @app.get("/metrics", include_in_schema=False)
    def metrics(request: Request):
        bearer(request, "metrics")
        return PlainTextResponse(svc.metrics(), media_type="text/plain; version=0.0.4")

    @app.get("/api/meta")
    def meta(s: Any_):
        cfg = svc.settings
        user = store.one("SELECT totp IS NOT NULL mfa,recovery FROM users WHERE id=?", s.user_id)
        return {
            "version": __version__, "released": __released__, "allow_remote": cfg.allow_remote_llm, "model": cfg.llm_platform or cfg.llm_model, "via_sso": bool(store.one("SELECT 1 FROM sso_links WHERE user_id=?", s.user_id)), "backup_ready": bool(cfg.backup_passphrase), "last_backup": max((b["at"] for b in backup.listing(svc.backup_folder)), default=0) if s.role == "admin" else 0, "local_llm": is_local(cfg.llm_url), "ner": svc.shield.detector.ner_active,
            "max_chars": cfg.max_chars, "max_file_mb": cfg.max_file_mb, "days": round(cfg.ttl_hours / 24), "regions": REGIONS, "types": [t for t in TYPES if t not in ("EMAIL", "ORG")], "actions": ACTIONS, "chat_types": TYPES, "chat_actions": CHAT_ACTIONS, "chat_defaults": CHAT_DEFAULTS, "chat_max": ai.settings.max_chars,
            "platforms": ai.list_platforms(), "kinds": {k: {"name": v[0], "url": v[1], "needs_key": v[3], "note": v[4], "warning": platforms.WARNINGS.get(k, "")} for k, v in platforms.KINDS.items()},
            "destination_types": {k: {"name": v[0], "about": v[1], "fields": v[2]} for k, v in outbound.TYPES.items()},
            "effective": {k: cfg.action(k) for k in TYPES}, "source_types": {k: {"name": v[0], "about": v[1], "fields": v[2]} for k, v in connectors.TYPES.items()},
            "frameworks": {k: {"name": f.name, "about": f.about} for k, f in FRAMEWORKS.items()}, "file_types": files.KINDS,
            "mfa": bool(user["mfa"]), "recovery_left": user["recovery"].count(",") + 1 if len(user["recovery"]) > 2 else 0,
            "domains_set": bool(set(cfg.internal_domains) - {"yourcompany.com"}),
        }  # fmt: skip

    @app.get("/api/dashboard")
    def dashboard(s: Watcher):
        return svc.dashboard(s)

    # -- cases -------------------------------------------------------------------

    @app.post("/api/upload")
    async def upload(request: Request, name: str, s: Analyst):
        name = Path(name).name[:200]
        job = svc.files.new(s.user_id, name, int(request.headers["content-length"]))

        def read() -> tuple[str, int, int]:
            with open(job.raw, "rb") as fh:
                return files.newest(files.lines(name, fh, max_file), svc.settings.max_chars)

        whole = True
        try:
            with open(job.raw, "wb") as fh:
                async for piece in request.stream():
                    fh.write(piece)
            text, shown, total = await run_in_threadpool(read)
            whole = shown == total
        finally:
            if whole:  # it fits on the page, or it failed
                svc.files.remove(job)
        return {"name": name, "text": text, "shown": shown, "lines": total, "file_id": None if whole else job.id}

    @app.post("/api/files/{file_id}/mask")
    def file_mask(file_id: str, body: FileMask, s: Analyst):
        svc.mask_file(s, file_id, body.case_id)
        store.audit(s.name, "file.masked", file=file_id[:8])
        return {}

    @app.get("/api/files/{file_id}")
    def file_state(file_id: str, s: Analyst):
        return svc.files.get(s.user_id, file_id).view()

    @app.get("/api/files/{file_id}/download")
    def file_download(file_id: str, s: Analyst):
        job = svc.files.get(s.user_id, file_id)
        if job.state != "done":
            raise files.FileError("That file is not ready yet")
        store.audit(s.name, "file.downloaded", file=file_id[:8])
        return FileResponse(job.out, media_type="text/plain; charset=utf-8", filename="masked-logs.txt")

    @app.delete("/api/files/{file_id}")
    def file_delete(file_id: str, s: Analyst):
        svc.files.remove(svc.files.get(s.user_id, file_id))
        return {}

    @app.post("/api/preview")
    def preview(body: Preview, s: Analyst):
        out = svc.preview(s, body.text, body.case_id, body.hide, body.show, body.reset)
        if body.show or body.hide:
            store.audit(s.name, "review", case=out["case_id"], revealed=len(body.show), hidden=len(body.hide))
        return out

    @app.post("/api/analyses")
    def analyses(body: Analyze, s: Analyst):
        out = svc.analyze(s, body.text, body.case_id, body.title, body.question, body.use_ai, body.filename, body.model)
        store.audit(s.name, "analysis.created", case=out["case_id"], ai=body.use_ai, model=body.model or "default")
        return out

    @app.post("/api/analyses/{analysis_id}/cancel")
    def cancel(analysis_id: int, s: Analyst):
        svc.cancel(s, analysis_id)
        return {}

    @app.get("/api/cases")
    def cases(s: Analyst):
        return svc.list_cases(s)

    @app.get("/api/cases/{case_id}")
    def case(case_id: str, s: Analyst, request: Request):
        out = svc.case_view(s, case_id)
        if request.headers.get("x-background") != "1":
            store.audit(s.name, "case.viewed", case=case_id)
        return out

    @app.patch("/api/cases/{case_id}")
    def case_patch(case_id: str, body: CasePatch, s: Analyst):
        row = svc.case(s, case_id)
        if body.shared is not None and s.role != "admin" and row["owner"] != s.user_id:
            raise Denied("Only the owner or an admin can share a case")
        status = body.status or row["status"]
        shared = row["shared"] if body.shared is None else int(body.shared)
        store.run("UPDATE cases SET status=?,shared=?,updated=? WHERE id=?", status, shared, time.time(), case_id)
        store.audit(s.name, "case.updated", case=case_id, status=status, shared=bool(shared))
        return {}

    @app.delete("/api/cases/{case_id}")
    def case_delete(case_id: str, s: Analyst):
        svc.delete_case(s, case_id)
        store.audit(s.name, "case.deleted", case=case_id)
        return {}

    def _file(text: str, name: str, fmt: str) -> Response:
        if fmt == "html":
            text, kind = report.to_html(text), "text/html"
        else:
            fmt, kind = "md", "text/markdown"
        return Response(text, media_type=kind, headers={"Content-Disposition": f'attachment; filename="{name}.{fmt}"'})

    @app.get("/api/cases/{case_id}/report")
    def case_report(case_id: str, s: Analyst, format: str = "md", real: bool = False):
        data = svc.case_view(s, case_id)
        if not data["analyses"]:
            raise CaseNotFound(case_id)
        store.audit(s.name, "report.exported", case=case_id, real_values=real)
        return _file(report.case_markdown(data, real), f"case-{case_id[:8]}", format)

    # -- events and sources ------------------------------------------------------

    @app.get("/api/events")
    def events(s: Analyst, source: int | None = None, flagged: bool = False, before: int | None = None, q: str = ""):
        return svc.events(source, flagged, before, q[:200])

    @app.post("/api/events/analyze")
    def events_analyze(body: EventsIn, s: Analyst):
        out = svc.analyze_events(s, body.ids, body.question, body.use_ai, body.model)
        store.audit(s.name, "analysis.created", case=out["case_id"], ai=body.use_ai, model=body.model or "default", events=len(body.ids))
        return out

    @app.get("/api/sources")
    def sources(s: Analyst):
        if s.role == "admin":
            return svc.sources()
        return [{**x, "config": {}} for x in svc.sources()]

    @app.post("/api/sources")
    def source_new(body: SourceIn, s: Admin):
        sid = svc.save_source(None, body.name, body.type, body.config, body.enabled)
        store.audit(s.name, "source.created", name=body.name, type=body.type)
        token = auth.create_token(s.user_id, f"Source {body.name}", "ingest", sid) if body.type == "http" else ""
        return {"id": sid, "token": token}

    @app.put("/api/sources/{source_id}")
    def source_edit(source_id: int, body: SourceIn, s: Admin):
        svc.save_source(source_id, body.name, body.type, body.config, body.enabled)
        store.audit(s.name, "source.updated", name=body.name, enabled=body.enabled)
        return {}

    @app.post("/api/sources/{source_id}/token")
    def source_token(source_id: int, s: Admin):
        row = store.one("SELECT name FROM sources WHERE id=? AND type='http'", source_id)
        if not row:
            raise ConnectorError("Only HTTP collectors use a token")
        store.run("DELETE FROM api_tokens WHERE source_id=?", source_id)
        store.audit(s.name, "source.token_replaced", name=row["name"])
        return {"token": auth.create_token(s.user_id, f"Source {row['name']}", "ingest", source_id)}

    @app.post("/api/sources/{source_id}/test")
    def source_test(source_id: int, s: Admin):
        return {"events": svc.test_source(source_id)}

    @app.delete("/api/sources/{source_id}")
    def source_delete(source_id: int, s: Admin):
        svc.delete_source(source_id)
        store.audit(s.name, "source.deleted", id=source_id)
        return {}

    async def _push(request: Request, body: bytes) -> int:
        row = await run_in_threadpool(bearer, request, "ingest")
        if body[:2] == b"\x1f\x8b" or request.headers.get("content-encoding", "").lower() in ("gzip", "deflate"):
            body = await run_in_threadpool(connectors.unzip, body, max_body)
        lines = connectors.parse_push(body)
        if len(lines) > 5000:
            raise HTTPException(413, "Send at most 5000 events at a time")
        return await run_in_threadpool(svc.ingest, row["source_id"], lines)

    @app.post("/ingest")
    async def push(request: Request):
        return {"accepted": await _push(request, await request.body())}

    # Same paths as Splunk's HTTP Event Collector, so existing forwarders work unchanged.
    @app.post("/services/collector")
    @app.post("/services/collector/event")
    @app.post("/services/collector/event/1.0")
    @app.post("/services/collector/raw")
    @app.post("/services/collector/raw/1.0")
    async def hec(request: Request):
        await _push(request, await request.body())
        return {"text": "Success", "code": 0}

    @app.get("/services/collector/health")
    @app.get("/services/collector/health/1.0")
    def hec_health():
        return {"text": "HEC is healthy", "code": 17}

    # -- private AI ----------------------------------------------------------------

    @app.get("/api/chats")
    def chats(s: Person):
        return ai.list_chats(s)

    @app.get("/api/chats/{chat_id}")
    def chat(chat_id: str, s: Person):
        return ai.view_chat(s, chat_id)

    @app.delete("/api/chats/{chat_id}")
    def chat_delete(chat_id: str, s: Person):
        ai.delete_chat(s, chat_id)
        store.audit(s.name, "chat.deleted", chat=chat_id)
        return {}

    @app.post("/api/chats/preview")
    def chat_preview(body: ChatPreview, s: Person):
        return ai.preview(s, body.chat_id, body.text, body.hide, body.show)

    @app.post("/api/chats/send")
    async def send(body: Send, s: Person):
        steps = ai.send(s, body.chat_id, body.text, body.model, body.hide, body.show)
        first = await anext(steps)  # problems before this point become a normal error reply
        store.audit(s.name, "chat.sent", chat=first["chat_id"], model=body.model, hidden=first["count"], revealed=len(body.show))

        async def rows():
            yield json.dumps(first) + "\n"
            async for step in steps:
                yield json.dumps(step) + "\n"

        return StreamingResponse(rows(), media_type="application/x-ndjson")

    @app.get("/api/platforms")
    def platform_list(s: Admin):
        return ai.list_platforms(everything=True)

    @app.post("/api/platforms")
    async def platform_new(body: PlatformIn, s: Admin):
        out = await ai.save_platform(body.model_dump())
        store.audit(s.name, "platform.connected", platform=out["slug"])
        return out

    @app.put("/api/platforms/{platform_id}")
    async def platform_edit(platform_id: int, body: PlatformIn, s: Admin):
        out = await ai.save_platform(body.model_dump(), platform_id)
        store.audit(s.name, "platform.changed", platform=out["slug"], new_key=bool(body.key.strip()))
        return out

    @app.patch("/api/platforms/{platform_id}")
    def platform_switch(platform_id: int, body: Switch, s: Admin):
        store.run("UPDATE platforms SET enabled=? WHERE id=?", int(body.enabled), platform_id)
        store.audit(s.name, "platform.on" if body.enabled else "platform.off", id=platform_id)
        return {}

    @app.delete("/api/platforms/{platform_id}")
    def platform_delete(platform_id: int, s: Admin):
        store.run("DELETE FROM platforms WHERE id=?", platform_id)
        store.audit(s.name, "platform.removed", id=platform_id)
        return {}

    # -- alert destinations and backups --------------------------------------------

    @app.get("/api/destinations")
    def destinations(s: Admin):
        return svc.outbound.list()

    @app.post("/api/destinations")
    def destination_new(body: DestinationIn, s: Admin):
        new_id = svc.outbound.save(None, body.name, body.type, body.config, body.level, body.enabled)
        store.audit(s.name, "destination.created", name=body.name, type=body.type)
        return {"id": new_id}

    @app.put("/api/destinations/{dest_id}")
    def destination_edit(dest_id: int, body: DestinationIn, s: Admin):
        svc.outbound.save(dest_id, body.name, body.type, body.config, body.level, body.enabled)
        store.audit(s.name, "destination.changed", name=body.name)
        return {}

    @app.delete("/api/destinations/{dest_id}")
    def destination_delete(dest_id: int, s: Admin):
        store.run("DELETE FROM destinations WHERE id=?", dest_id)
        store.audit(s.name, "destination.deleted", id=dest_id)
        return {}

    @app.post("/api/destinations/{dest_id}/test")
    def destination_test(dest_id: int, s: Admin):
        svc.outbound.test(dest_id)
        store.audit(s.name, "destination.tested", id=dest_id)
        return {}

    @app.post("/api/report")
    def report_now(s: Admin):
        sent = svc.send_report()
        store.audit(s.name, "report.sent", destinations=sent)
        if not sent:
            raise ConnectorError("Nothing was sent. Add an email destination, or check the error beside it")
        return {"sent": sent}

    @app.get("/api/backups")
    def backups(s: Admin):
        return {"folder": str(svc.backup_folder), "files": backup.listing(svc.backup_folder)}

    @app.post("/api/backups")
    def backup_new(s: Admin):
        out = svc.backup_now()
        store.audit(s.name, "backup.created", file=out["name"])
        return out

    @app.post("/api/backups/{name}/check")
    def backup_check(name: str, s: Admin):
        about, _ = backup.opened(backup.find(svc.backup_folder, name), svc.settings.backup_passphrase)
        store.audit(s.name, "backup.checked", file=name)
        return {"version": about["version"], "created": about["created"]}

    @app.get("/api/backups/{name}")
    def backup_get(name: str, s: Admin):
        path = backup.find(svc.backup_folder, name)
        store.audit(s.name, "backup.downloaded", file=name)
        return FileResponse(path, media_type="application/octet-stream", filename=name)

    @app.delete("/api/backups/{name}")
    def backup_delete(name: str, s: Admin):
        backup.find(svc.backup_folder, name).unlink()
        store.audit(s.name, "backup.deleted", file=name)
        return {}

    @app.post("/api/sso/check")
    def sso_check(s: Admin):
        if not sso.ready(svc.settings):
            raise ConfigError("Fill in the issuer, client ID and public address first, and save")
        sso.discover(svc.settings)
        return {"redirect": sso.redirect_uri(svc.settings)}

    # -- compliance, users, audit, settings --------------------------------------

    @app.get("/api/compliance")
    def compliance_view(s: Any_):
        return svc.compliance()

    @app.get("/api/compliance/report")
    def compliance_report(s: Any_, format: str = "md"):
        store.audit(s.name, "compliance.exported")
        return _file(report.compliance_markdown(svc.compliance()), "maskharbour-compliance", format)

    @app.get("/api/audit")
    def audit(s: Auditor, before: int | None = None):
        ok, text = store.verify_audit()
        rows = store.all("SELECT id,at,actor,action,detail FROM audit WHERE ? IS NULL OR id<? ORDER BY id DESC LIMIT 200", before, before)
        return {"ok": ok, "status": text, "rows": rows}

    @app.get("/api/audit/export")
    def audit_export(s: Auditor, format: str = "csv"):
        rows = store.all("SELECT id,at,actor,action,detail,hash FROM audit ORDER BY id")
        store.audit(s.name, "audit.exported", format=format, lines=len(rows))
        name = f'attachment; filename="maskharbour-audit.{"json" if format == "json" else "csv"}"'
        if format == "json":
            return Response(json.dumps(rows), media_type="application/json", headers={"Content-Disposition": name})
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["id", "time_utc", "who", "action", "detail", "hash"])
        for x in rows:
            cells = [x["id"], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(x["at"])), x["actor"], x["action"], x["detail"], x["hash"]]
            # A spreadsheet runs text that starts with these signs.
            w.writerow(["'" + c if isinstance(c, str) and c[:1] in "=+-@\t\r" else c for c in cells])
        return Response(out.getvalue(), media_type="text/csv", headers={"Content-Disposition": name})

    @app.get("/api/users")
    def users(s: Admin):
        return store.all(
            "SELECT id,name,role,disabled,must_change,totp IS NOT NULL mfa,id IN (SELECT user_id FROM sso_links) sso,locked>? locked,last_login FROM users ORDER BY name", time.time()
        )

    @app.post("/api/users")
    def user_new(body: UserIn, s: Admin):
        with hash_slots:
            auth.create_user(body.username, body.password, body.role, True)
        store.audit(s.name, "user.created", user=body.username, role=body.role)
        return {}

    @app.patch("/api/users/{user_id}")
    def user_edit(user_id: int, body: UserPatch, s: Admin):
        name = (store.one("SELECT name FROM users WHERE id=?", user_id) or {}).get("name", "")
        if user_id == s.user_id and (body.password or body.reset_mfa):
            raise AuthError("Use the Account page to change your own sign-in")
        if body.role is not None or body.disabled is not None:
            auth.update_user(user_id, body.role, body.disabled)
        if body.password:
            with hash_slots:
                auth.set_password(user_id, body.password, must_change=True)
            auth.end_sessions(user_id)
        if body.reset_mfa:
            auth.reset_mfa(user_id)
        changed = sorted(k for k, v in body.model_dump().items() if v not in (None, False) or (k == "disabled" and v is False))
        store.audit(s.name, "user.updated", user=name, changed=changed)
        return {}

    @app.delete("/api/users/{user_id}")
    def user_delete(user_id: int, s: Admin):
        if user_id == s.user_id:
            raise AuthError("You cannot delete your own account")
        name = (store.one("SELECT name FROM users WHERE id=?", user_id) or {}).get("name", "")
        # Their cases stay with the team until they expire.
        store.run("UPDATE cases SET shared=1,owner=NULL WHERE owner=?", user_id)
        auth.delete_user(user_id)
        svc.shield.vault.delete_owner(f"user:{user_id}")
        store.audit(s.name, "user.deleted", user=name)
        return {}

    @app.get("/api/settings")
    def settings_get(s: Admin):
        return svc.public_settings()

    @app.put("/api/settings")
    def settings_put(body: dict, s: Admin):
        changed = svc.save_settings(body)
        store.audit(s.name, "settings.changed", names=changed)
        return svc.public_settings()

    @app.get("/api/models")
    def models(s: Admin):
        cfg = svc.settings
        if cfg.llm_provider != "ollama" or not is_local(cfg.llm_url):
            return {"ok": False, "models": [], "text": "Model list is only available for a local Ollama"}
        try:
            reply = httpx.get(cfg.llm_url.rstrip("/") + "/api/tags", timeout=5, trust_env=False)
            return {"ok": True, "models": [m["name"] for m in reply.json()["models"]], "text": "Ollama is running"}
        except (httpx.HTTPError, ValueError, KeyError):
            return {"ok": False, "models": [], "text": "Ollama did not answer. Start it with: ollama serve"}

    def scopes(role: str) -> tuple[str, ...]:
        return {"admin": ("api", "gateway", "metrics"), "analyst": ("api", "gateway"), "member": ("gateway",), "auditor": ("metrics",)}[role]

    @app.get("/api/tokens")
    def tokens(s: Any_):
        return store.all("SELECT id,name,scope,created,last_used FROM api_tokens WHERE user_id=? AND source_id IS NULL ORDER BY id", s.user_id)

    @app.post("/api/tokens")
    def token_new(body: TokenIn, s: Any_):
        if body.scope not in scopes(s.role):
            raise HTTPException(403, "Your role does not allow this")
        store.audit(s.name, "token.created", name=body.name, scope=body.scope)
        return {"token": auth.create_token(s.user_id, body.name, body.scope)}

    @app.delete("/api/tokens/{token_id}")
    def token_delete(token_id: int, s: Any_):
        store.run("DELETE FROM api_tokens WHERE id=? AND user_id=? AND source_id IS NULL", token_id, s.user_id)
        store.audit(s.name, "token.deleted", id=token_id)
        return {}

    # -- API for other tools -----------------------------------------------------

    def v1_owner(row: dict) -> str:
        return f"api:{row['user_id']}"

    @app.post("/v1/mask")
    def v1_mask(body: V1, row: Api):
        out = svc.shield.mask(body.text, body.case_id, v1_owner(row))
        svc._count(out.counts)
        store.audit(row["user_name"], "api.mask", case=out.case_id)
        return asdict(out)

    @app.post("/v1/restore")
    def v1_restore(body: V1, row: Api):
        if not body.case_id:
            raise ValueError("case_id is required")
        store.audit(row["user_name"], "api.restore", case=body.case_id)
        return asdict(svc.shield.restore(body.text, body.case_id, v1_owner(row), body.trusted))

    @app.post("/v1/analyze")
    def v1_analyze(body: V1, row: Api):
        out = svc.shield.analyze(body.text, body.question, body.case_id, v1_owner(row))
        svc._count(out.counts)
        store.audit(row["user_name"], "api.analyze", case=out.case_id)
        return asdict(out)

    # -- the gateway ---------------------------------------------------------------

    def prepare(raw: bytes, row: dict, build) -> tuple:
        ai.limit(row["user_id"])
        try:
            body = json.loads(raw)
        except ValueError:
            raise Refused("The body is not valid JSON") from None
        if not isinstance(body, dict) or not isinstance(body.get("model"), str):
            raise Refused("model is required")
        platform, model = ai.find_model(body["model"])
        safe, values, hidden = gateway.hide(ai.masker, body, build)
        ai.count(platform.slug, "gateway", hidden)
        hidden = sum(hidden.values())
        store.audit(row["user_name"], "gateway", model=body["model"], hidden=hidden, token=row["name"])
        return platform, {**safe, "model": model}, values, body["model"], hidden

    async def stream(steps, hidden: int, named: bool):
        """Server-sent events. An error in the middle is sent as an event, as the platforms do."""
        first = await anext(steps, None)

        async def rows():
            def line(d: dict) -> str:
                return (f"event: {d['type']}\n" if named else "") + f"data: {json.dumps(d, ensure_ascii=False)}\n\n"

            try:
                if first is not None:
                    yield line(first)
                async for step in steps:
                    yield line(step)
            except (PlatformError, ValueError, KeyError) as exc:
                text = str(exc) if isinstance(exc, PlatformError) else "The answer could not be read"
                yield line({"type": "error", "error": {"type": "api_error", "message": text}})
            if not named:
                yield "data: [DONE]\n\n"

        return StreamingResponse(rows(), media_type="text/event-stream", headers={"X-MaskHarbour-Hidden": str(hidden)})

    @app.get("/v1/models")
    def v1_models(row: Gate):
        names = [f"{p['slug']}/{m}" for p in ai.list_platforms() for m in p["models"]]
        return {"object": "list", "data": [{"id": n, "object": "model", "created": 0, "owned_by": n.split("/")[0]} for n in names]}

    @app.post("/v1/chat/completions")
    async def v1_chat(request: Request, row: Gate, response: Response):
        platform, body, values, name, hidden = await run_in_threadpool(prepare, await request.body(), row, gateway.openai_request)
        wait = svc.settings.llm_timeout
        response.headers["X-MaskHarbour-Hidden"] = str(hidden)
        if platform.style == "anthropic":
            steps = gateway.converted_stream(platform, body["model"], body, values, name, wait)
            if body.get("stream"):
                return await stream(steps, hidden, named=False)
            text, reason = "", "stop"
            async for step in steps:
                choice = step["choices"][0]
                text += choice["delta"].get("content", "")
                reason = choice["finish_reason"] or reason
            return {"id": "chatcmpl-maskharbour", "object": "chat.completion", "created": int(time.time()), "model": name,
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": reason}]}  # fmt: skip
        if body.get("stream"):
            return await stream(gateway.openai_stream(platform, body, values, name, wait), hidden, named=False)
        path = "/v1/chat/completions" if platform.style == "ollama" else "/chat/completions"
        async with platforms.call(platform, "POST", path, body, wait) as reply:
            return gateway.openai_reply(json.loads(await reply.aread()), values, name)

    @app.post("/v1/messages")
    async def v1_messages(request: Request, row: Gate, response: Response):
        platform, body, values, name, hidden = await run_in_threadpool(prepare, await request.body(), row, gateway.anthropic_request)
        if platform.style != "anthropic":
            raise Refused("This address is for Claude models. Use /v1/chat/completions for the others.")
        response.headers["X-MaskHarbour-Hidden"] = str(hidden)
        if body.get("stream"):
            return await stream(gateway.anthropic_stream(platform, body, values, name, svc.settings.llm_timeout), hidden, named=True)
        async with platforms.call(platform, "POST", "/messages", body, svc.settings.llm_timeout) as reply:
            return gateway.anthropic_reply(json.loads(await reply.aread()), values, name)

    @app.get("/", include_in_schema=False)
    def page():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


__all__ = ["OWNER", "create_app"]

"""Private AI: chat, connected platforms and the counts the gateway needs."""

from __future__ import annotations

import json
import re
import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator
from typing import TYPE_CHECKING

from starlette.concurrency import run_in_threadpool

from . import platforms
from .auth import Session
from .gateway import NOTE
from .masker import Masker, Refused, StreamRestorer, plain
from .platforms import KINDS, Platform, PlatformError
from .tokens import STRICT, restore
from .vault import CaseNotFound, Vault

if TYPE_CHECKING:
    from .service import Service

SYSTEM = "You are a helpful assistant. " + NOTE


class _Undo(Exception):
    """Raised to leave the vault as it was."""


class PrivateAI:
    def __init__(self, svc: Service):
        self.svc, self.store = svc, svc.store
        self._recent: dict[int, deque] = defaultdict(deque)
        self.apply()

    def apply(self) -> None:
        self.masker = Masker(self.svc.settings)
        self.settings = self.masker.settings

    @property
    def vault(self) -> Vault:
        return self.svc.shield.vault

    def purge(self) -> None:
        alive = self.vault.ids()
        for r in self.store.all("SELECT id FROM chats"):
            if r["id"] not in alive:
                self.store.run("DELETE FROM chats WHERE id=?", r["id"])

    def count(self, slug: str, way: str, counts: dict | None = None) -> None:
        self.svc.count(counts or {}, way)
        self.store.run("INSERT INTO usage VALUES(?,?,?,1) ON CONFLICT(day,slug,way) DO UPDATE SET n=n+1", time.strftime("%Y-%m-%d"), slug, way)

    def limit(self, user_id: int) -> None:
        q, now = self._recent[user_id], time.time()
        while q and q[0] < now - 60:
            q.popleft()
        if len(q) >= self.settings.requests_per_minute:
            raise PlatformError("You have sent too many requests in one minute. Wait a little.", 429)
        q.append(now)

    # -- platforms -----------------------------------------------------------------

    def _platform(self, row: dict) -> Platform:
        config = self.store.open(row["config"], "platform")
        return Platform(row["kind"], row["slug"], row["name"], config["url"], config["key"])

    def list_platforms(self, everything: bool = False) -> list[dict]:
        out = []
        for r in self.store.all("SELECT * FROM platforms WHERE enabled=1 OR ? ORDER BY id", int(everything)):
            p = self._platform(r)
            row = {"slug": r["slug"], "name": r["name"], "kind": r["kind"], "models": platforms.usable(r["kind"], json.loads(r["models"])), "local": platforms.is_local(p.url)}
            out.append({**row, "id": r["id"], "url": p.url, "enabled": r["enabled"], "has_key": bool(p.key)} if everything else row)
        return out

    async def save_platform(self, body: dict, platform_id: int | None = None) -> dict:
        """Check the connection first, so a wrong key is found now and not in the middle of a chat."""
        row = self.store.one("SELECT * FROM platforms WHERE id=?", platform_id) if platform_id else None
        if platform_id and not row:
            raise PlatformError("No such platform", 404)
        kind = row["kind"] if row else body["kind"]
        if kind not in KINDS:
            raise PlatformError("Unknown platform", 400)
        name, url, _, needs_key, _ = KINDS[kind]
        old = self._platform(row) if row else None
        if kind in platforms.WARNINGS and not old and not body.get("accept"):
            raise PlatformError("Read the warning and tick the box first", 400)
        if kind in ("ollama", "other"):
            url = await run_in_threadpool(platforms.check_url, body.get("url") or (old.url if old else url))
        if kind == "other":
            name = (body.get("name") or (old.name if old else "")).strip()[:40]
            if not name:
                raise PlatformError("Give it a name", 400)
        slug = row["slug"] if row else re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") if kind == "other" else kind
        # A key belongs to one address. It is never sent to a new one.
        key = body.get("key", "").strip() or (old.key if old and old.url == url else "")
        if needs_key and not key:
            raise PlatformError("Paste an API key", 400)
        if not row and (not slug or self.store.one("SELECT 1 FROM platforms WHERE slug=?", slug)):
            raise PlatformError("That platform is already connected" if slug else "Use letters or digits in the name", 400)
        p = Platform(kind, slug, name, url, key)
        found = await platforms.models(p)
        if not found:
            raise PlatformError("Connected, but it has no chat models" + (". Run: ollama pull llama3.2" if kind == "ollama" else ""), 400)
        sealed = self.store.seal({"url": url, "key": key}, "platform")
        if row:
            self.store.run("UPDATE platforms SET name=?,config=?,models=? WHERE id=?", name, sealed, json.dumps(found), platform_id)
        else:
            self.store.run("INSERT INTO platforms(kind,slug,name,config,models,created) VALUES(?,?,?,?,?,?)", kind, slug, name, sealed, json.dumps(found), time.time())
        return {"slug": slug, "models": len(found)}

    def find_model(self, name: str) -> tuple[Platform, str]:
        """ "claude/some-model" picks the platform by the part before the first slash."""
        slug, _, model = name.partition("/")
        row = self.store.one("SELECT * FROM platforms WHERE slug=? AND enabled=1", slug)
        if not row or model not in json.loads(row["models"]):
            raise PlatformError("Unknown model. Use one from the model list, such as claude/model-name", 404)
        return self._platform(row), model

    # -- chats -----------------------------------------------------------------------

    def _chat(self, who: Session, chat_id: str) -> dict:
        row = self.store.one("SELECT * FROM chats WHERE id=? AND user_id=?", chat_id, who.user_id)
        if not row:
            raise CaseNotFound(chat_id)
        return row

    @staticmethod
    def _owner(who: Session) -> str:
        return f"user:{who.user_id}"

    def list_chats(self, who: Session) -> list[dict]:
        out = []
        for r in self.store.all("SELECT * FROM chats WHERE user_id=? ORDER BY updated DESC LIMIT 100", who.user_id):
            try:
                with self.vault.case(r["id"], self._owner(who)) as case:
                    title = restore(self.store.open(r["title"], "title:" + r["id"]), plain(case), trusted=True).text
            except CaseNotFound:
                continue  # expired, and about to be cleared
            out.append({"id": r["id"], "title": title, "model": r["model"], "updated": r["updated"]})
        return out

    def view_chat(self, who: Session, chat_id: str) -> dict:
        row = self._chat(who, chat_id)
        with self.vault.case(chat_id, self._owner(who)) as case:
            values = plain(case)
        rows = []
        for m in self.store.all("SELECT * FROM messages WHERE chat_id=? ORDER BY id", chat_id):
            masked = self.store.open(m["body"], "message:" + chat_id)
            real = restore(masked, values, trusted=m["role"] == "user").text
            rows.append({"role": m["role"], "text": real, "masked": masked, "model": m["model"], "note": m["note"], "at": m["created"]})
        return {"id": chat_id, "model": row["model"], "messages": rows}

    def delete_chat(self, who: Session, chat_id: str) -> None:
        self._chat(who, chat_id)
        self.vault.delete(chat_id, self._owner(who))
        self.store.run("DELETE FROM chats WHERE id=?", chat_id)

    def _mask(self, who: Session, chat_id: str | None, text: str, hide: list[str], show: list[str], keep: bool) -> tuple:
        """Mask a new message. With keep=False nothing is stored, but the tokens are the ones that would be used."""
        shown = self.store.open(self._chat(who, chat_id)["show"], "show:" + chat_id) if chat_id else []
        hide = [h.strip() for h in hide if len(h.strip()) >= 2]
        if any(STRICT.search(h) for h in hide):
            raise Refused("Select only text that is still visible, without any token in it")
        low = {h.casefold() for h in hide}
        shown = [v for v in dict.fromkeys([*shown, *show]) if v.casefold() not in low]
        result: tuple = ()
        try:
            with self.vault.case(chat_id, self._owner(who)) as case:
                masked, counts = self.masker.mask(case, text, hide=tuple(hide), show=tuple(shown))
                result = case.id, masked, counts, plain(case), shown
                if not keep:
                    raise _Undo
        except _Undo:
            pass
        return result

    def preview(self, who: Session, chat_id: str | None, text: str, hide: list[str], show: list[str]) -> dict:
        _, masked, counts, values, _ = self._mask(who, chat_id, text, hide, show, keep=False)
        used = {m.group() for m in STRICT.finditer(masked)}
        return {"masked": masked, "count": sum(counts.values()), "values": {t: values[t] for t in used if t in values}}

    async def send(self, who: Session, chat_id: str | None, text: str, model: str, hide: list[str], show: list[str]) -> AsyncIterator[dict]:
        """Yields the start, pieces of the answer, and the end. A failed message leaves nothing behind."""
        self.limit(who.user_id)
        platform, name = self.find_model(model)
        new = chat_id is None
        chat_id, masked, counts, values, shown = await run_in_threadpool(self._mask, who, chat_id, text, hide, show, True)
        now = time.time()
        if new:
            title = " ".join(masked.split())
            cut = title if len(title) <= 60 else title[:60].rsplit(" ", 1)[0] + "…"  # cut after masking, and never inside a token
            self.store.run("INSERT INTO chats VALUES(?,?,?,?,?,?,?)", chat_id, who.user_id, self.store.seal(cut, "title:" + chat_id),
                           self.store.seal(shown, "show:" + chat_id), model, now, now)  # fmt: skip
        else:
            self.store.run("UPDATE chats SET model=?,show=?,updated=? WHERE id=?", model, self.store.seal(shown, "show:" + chat_id), now, chat_id)
        history = [{"role": m["role"], "content": self.store.open(m["body"], "message:" + chat_id)}
                   for m in self.store.all("SELECT role,body FROM messages WHERE chat_id=? ORDER BY id", chat_id)]  # fmt: skip
        mine = self._add(chat_id, "user", masked, "")
        self.count(platform.slug, "chat", counts)
        r, answer, note, state = StreamRestorer(values), "", "", "stopped"
        try:
            yield {"type": "start", "chat_id": chat_id, "masked": masked, "count": sum(counts.values())}
            async for kind, piece in platforms.chat(platform, name, SYSTEM, [*history, {"role": "user", "content": masked}],
                                                    self.settings.llm_timeout, self.settings.ollama_context):  # fmt: skip
                if kind == "text":
                    answer += piece
                    out = r.feed(piece)
                else:
                    out = r.close()
                    note = "The answer reached the length limit and was cut off." if piece == "length" else ""
                if out:
                    yield {"type": "text", "text": out}
            if not answer.strip():
                raise PlatformError(f"{platform.name} sent an empty answer. Try again or use another model.")
            if r.blocked:
                note = "A hidden value was inside a web link, so it was not restored there."
            self._add(chat_id, "assistant", answer, model, note)
            state = "saved"
            yield {"type": "done", "masked": answer, "note": note}
        except (PlatformError, ValueError) as exc:
            state = "failed"
            text = str(exc) if isinstance(exc, PlatformError) else "The answer could not be read"
            yield {"type": "error", "detail": text}
        finally:
            if state == "stopped" and answer.strip():
                self._add(chat_id, "assistant", answer, model, "Stopped early.")
            elif state != "saved":
                self._forget(who, chat_id, mine, new)

    def _add(self, chat_id: str, role: str, text: str, model: str, note: str = "") -> int:
        return self.store.run("INSERT INTO messages(chat_id,role,body,model,note,created) VALUES(?,?,?,?,?,?)",
                              chat_id, role, self.store.seal(text, "message:" + chat_id), model, note, time.time())  # fmt: skip

    def _forget(self, who: Session, chat_id: str, message_id: int, new: bool) -> None:
        if new:
            self.vault.delete(chat_id, self._owner(who))
            self.store.run("DELETE FROM chats WHERE id=?", chat_id)
        else:
            self.store.run("DELETE FROM messages WHERE id=?", message_id)

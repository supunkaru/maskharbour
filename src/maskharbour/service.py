"""The application: cases, analyses, incoming events, settings and compliance checks."""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields, replace
from pathlib import Path

from . import backup, bigfile, compliance, connectors
from .auth import Auth, Session
from .bigfile import BigFiles
from .config import DEFAULT_ACTIONS, ConfigError, Settings
from .connectors import ConnectorError, Syslog
from .detect import DetectionError
from .engine import LeakGuardError, Shield, restore_tree
from .llm import LLMError, ask_all, is_local
from .outbound import Outbound
from .platforms import Platform, PlatformError
from .private import PrivateAI
from .rules import SEVERITIES, correlates, findings, indicators, techniques
from .store import Store
from .tokens import STRICT, restore
from .vault import CaseNotFound, MemoryCase, VaultError

log = logging.getLogger("maskharbour")
OWNER = "app"
EDITABLE = (
    "internal_domains", "internal_networks", "custom_terms", "directory_text", "regions", "frameworks", "actions",
    "ttl_hours", "llm_provider", "llm_url", "llm_model", "llm_api_key", "llm_timeout", "llm_context", "llm_max_parts",
    "llm_think", "allow_remote_llm", "require_mfa", "idle_minutes", "webhook_url", "llm_platform", "chat_actions", "ollama_context",
    "requests_per_minute", "backup_dir", "backup_every", "backup_keep", "backup_passphrase", "report_every", "public_url",
    "sso_issuer", "sso_client_id", "sso_client_secret", "sso_domains", "sso_role", "sso_only",
)  # fmt: skip
SECRET_SETTINGS = ("llm_api_key", "webhook_url", "backup_passphrase", "sso_client_secret")
EVERY = {"daily": 86_400, "weekly": 7 * 86_400}
_PERSONAL = [k for k in DEFAULT_ACTIONS if k not in ("PUB_IP", "HEALTH_DATE", "POSTCODE", "LITERAL", "ENCODED", "CUSTOM")]


def shorten(masked: str, size: int = 90) -> str:
    """Shorten masked text without cutting a token in half."""
    if len(masked) <= size:
        return masked
    for m in STRICT.finditer(masked):
        if m.start() < size < m.end():
            size = m.start()
    return masked[:size].rstrip() + "…"


class Denied(Exception):
    pass


class Service:
    def __init__(self, base: Settings, exposure: str = "local", syslog_host: str = "127.0.0.1"):
        self.base, self.exposure, self.syslog_host = base, exposure, syslog_host
        self.shield = Shield(base)
        self.store = Store(base.path, self.shield.vault.master)
        self.outbound = Outbound(self.store)
        self.store.on_audit = self.outbound.audit
        self.private: PrivateAI | None = None
        self._backup_lock = threading.Lock()
        self._apply(self._build(self.store.settings()))
        self.private = PrivateAI(self)
        self.auth = Auth(self.store)
        self.files = BigFiles(base.path / "files")
        self._wake, self._stop = threading.Event(), threading.Event()
        self._cancelled: set[int] = set()
        self._ingest_lock = threading.Lock()
        self._recent_lock = threading.Lock()
        self._recent: dict[int, tuple[str, list]] = {}
        self._alerted: dict[tuple, float] = {}
        self._syslog: dict[int, tuple[str, Syslog]] = {}
        self.store.run("UPDATE analyses SET status='failed',error='MaskHarbour was restarted' WHERE status IN('queued','running')")

    # -- settings ----------------------------------------------------------------

    def _build(self, saved: dict) -> Shield:
        known = {f.name for f in fields(Settings)}
        settings = replace(self.base, **{k: v for k, v in saved.items() if k in known})
        if settings.llm_platform:
            settings = self._use_platform(settings)
        return Shield(settings)

    def _use_platform(self, s: Settings) -> Settings:
        """Log analysis can use a platform that is already connected, so its key is kept in one place."""
        slug, _, model = s.llm_platform.partition("/")
        row = self.store.one("SELECT * FROM platforms WHERE slug=? AND enabled=1", slug)
        if not row or not model:
            return replace(s, llm_url="http://127.0.0.1:9", llm_model=s.llm_platform)  # nothing listens there, so analysis stops with an error
        c = self.store.open(row["config"], "platform")
        style = Platform(row["kind"], slug, row["name"], c["url"]).style
        return replace(s, llm_provider=style, llm_url=c["url"], llm_model=model, llm_api_key=c["key"])

    def _apply(self, shield: Shield) -> None:
        self.shield = shield
        if self.private:
            self.private.apply()

    @property
    def settings(self) -> Settings:
        return self.shield.settings

    def public_settings(self) -> dict:
        s = self.settings
        out = {k: getattr(s, k) for k in EDITABLE}
        for k in SECRET_SETTINGS:
            out[k] = "********" if out[k] else ""
        saved = self.store.settings()
        for k in ("llm_provider", "llm_url", "llm_model"):  # what was typed, not what a platform filled in
            out[k] = saved.get(k, getattr(self.base, k))
        out["llm_api_key"] = "********" if saved.get("llm_api_key", self.base.llm_api_key) else ""
        return out

    def save_settings(self, values: dict) -> list[str]:
        if unknown := set(values) - set(EDITABLE):
            raise ConfigError(f"Unknown settings: {', '.join(sorted(unknown))}")
        # A saved key belongs to one address. If the address changes, the key must be typed again.
        for where, key in (("llm_url", "llm_api_key"), ("sso_issuer", "sso_client_secret")):
            if values.get(key) == "********" and str(values.get(where, getattr(self.settings, where))).rstrip("/") != str(self.store.settings().get(where, getattr(self.base, where))).rstrip("/"):
                values[key] = ""
        values = {k: v for k, v in values.items() if not (k in SECRET_SETTINGS and v == "********")}
        if values.get("backup_passphrase"):
            backup.check_passphrase(values["backup_passphrase"])
        for k, v in values.items():
            now = getattr(self.base, k)
            if isinstance(now, bool) != isinstance(v, bool) or not isinstance(v, int | float if isinstance(now, int | float) else type(now)):
                raise ConfigError(f"{k} has the wrong type")
            if isinstance(now, int) and not isinstance(now, bool):
                values[k] = int(v)
            if isinstance(v, list) and not all(isinstance(x, str) for x in v):
                raise ConfigError(f"{k} must be a list of words")
        if values.get("ttl_hours") is not None and not 24 <= values["ttl_hours"] <= 24 * 3650:
            raise ConfigError("Keep cases for 1 to 3650 days")
        for k, low, high in (("llm_context", 2048, 1_000_000), ("llm_timeout", 10, 7200), ("llm_max_parts", 1, 200)):
            if k in values and not low <= values[k] <= high:
                raise ConfigError(f"{k} must be from {low} to {high}")
        if values.get("webhook_url"):
            connectors.check_url(values["webhook_url"])
        shield = self._build({**self.store.settings(), **values})  # raises before anything is saved
        if shield.settings.backup_every != "off" and not shield.settings.backup_passphrase:
            raise ConfigError("Set a backup passphrase first")
        if shield.settings.sso_only and not (shield.settings.sso_issuer and shield.settings.sso_client_id and shield.settings.public_url):
            raise ConfigError("Finish the single sign-on settings before you require it")
        changed = [k for k, v in values.items() if getattr(self.settings, k) != v]
        self.store.save_settings(values)
        self._apply(shield)
        return changed

    # -- cases -------------------------------------------------------------------

    def case(self, who: Session, case_id: str) -> dict:
        row = self.store.one("SELECT * FROM cases WHERE id=?", case_id)
        if not row or who.role == "auditor" or not (who.role == "admin" or row["shared"] or row["owner"] == who.user_id):
            raise CaseNotFound(case_id)
        return row

    def preview(self, who: Session, text: str, case_id: str | None, hide: list[str], show: list[str], reset: bool) -> dict:
        """Mask text for review. The analyst can hide more values, or reveal some."""
        if case_id and self.case(who, case_id)["source"] != "manual":
            raise Denied("Events from a source are already masked")
        shield, now = self.shield, time.time()
        with shield.vault.case(case_id, OWNER) as case:
            review = {"hide": [], "show": []}
            if case_id and not reset:
                blob = self.case(who, case_id)["review"]
                review = self.store.open(blob, f"review:{case_id}") if blob else review
            values = {t: v for t, (_, v) in case.values().items()}
            shown = [values[t] for t in show if t in values and not t.startswith("[LITERAL")]
            hide = [h.strip() for h in hide if len(h.strip()) >= 2]
            if any(STRICT.search(h) for h in hide):
                raise ValueError("Select only text that is still visible, without any token in it")
            low_hide, low_show = {h.casefold() for h in hide}, {v.casefold() for v in shown}
            review = {
                "hide": [*(h for h in review["hide"] if h.casefold() not in low_show), *hide][-500:],
                "show": [*(v for v in review["show"] if v.casefold() not in low_hide), *shown][-500:],
            }
            masked, counts = shield._mask(case, text, hide=tuple(review["hide"]), show=tuple(review["show"]))
            cid = case.id
        blob = self.store.seal(review, f"review:{cid}")
        if case_id:
            self.store.run("UPDATE cases SET review=?,updated=? WHERE id=?", blob, now, cid)
        else:
            self.store.run(
                "INSERT INTO cases VALUES(?,?,?,0,'manual','draft',?,?,?)", cid, "Draft", who.user_id, blob, now, now
            )
        return {
            "case_id": cid, "text": masked, "counts": dict(counts), "hidden": len(review["hide"]), "shown": len(review["show"]),
            "findings": findings(masked), "indicators": indicators(masked),
        }  # fmt: skip

    def mask_file(self, who: Session, file_id: str, case_id: str | None) -> None:
        """Mask a whole uploaded file, with the choices the analyst already made on the page."""
        job, hide, show, tokens = self.files.get(who.user_id, file_id), (), (), MemoryCase()
        if case_id:
            blob = self.case(who, case_id)["review"]
            review = self.store.open(blob, f"review:{case_id}") if blob else {"hide": [], "show": []}
            hide, show = tuple(review["hide"]), tuple(review["show"])
            with self.shield.vault.case(case_id, OWNER) as case:
                tokens = bigfile.seed(case)
        self.files.start(job, self.settings, tokens, hide, show)

    def analyze(self, who: Session, text: str, case_id: str | None, title: str, question: str, use_ai: bool, filename: str, model: str = "") -> dict:
        """Mask the text again on the server, save it, and queue it for the model."""
        p = self.preview(who, text, case_id, [], [], False)
        cid = p["case_id"]
        if use_ai:
            self._check_llm(model)
        with self.shield.vault.case(cid, OWNER) as case:
            masked_q, _ = self.shield._mask(case, question, own_tokens=True)
        # Mask first, shorten second. Cutting a name in half would hide it from the detector.
        title = title.strip() or filename or (p["findings"][0]["title"] if p["findings"] else text.strip().split("\n")[0])
        with self.shield.vault.case(cid, OWNER) as case:
            title, _ = self.shield._mask(case, title, own_tokens=True)
        title = shorten(title)
        self.store.run("UPDATE cases SET title=?,status='open',updated=? WHERE id=?", title, time.time(), cid)
        self._count(p["counts"])
        return {"case_id": cid, "analysis_id": self._queue(cid, p["text"], masked_q, p["counts"], use_ai, model)}

    def analyze_events(self, who: Session, ids: list[int], question: str, use_ai: bool, model: str = "") -> dict:
        marks = ",".join("?" * len(ids))
        rows = self.store.all(f"SELECT * FROM events WHERE id IN ({marks}) ORDER BY id", *ids)  # noqa: S608
        if not rows:
            raise ValueError("Choose at least one event")
        if len({r["case_id"] for r in rows}) > 1:
            raise ValueError("Choose events from one source and one day, because tokens differ between cases")
        cid = rows[0]["case_id"]
        self.case(who, cid)
        if use_ai:
            self._check_llm(model)
        text = "\n".join(self.store.open(r["line"], "event") for r in rows)
        with self.shield.vault.case(cid, OWNER) as case:
            masked_q, _ = self.shield._mask(case, question, own_tokens=True)
        return {"case_id": cid, "analysis_id": self._queue(cid, text, masked_q, {}, use_ai, model)}

    def engine(self, model: str) -> Settings:
        """Settings for one analysis: the default model, or "platform/model" when someone picked another."""
        if not model:
            return self.settings
        s = self._use_platform(replace(self.settings, llm_platform=model))
        if not is_local(s.llm_url):
            s = replace(s, llm_context=max(s.llm_context, 32_768))  # online models read far more than a small local one
        return s

    def _check_llm(self, model: str = "") -> None:
        if model:
            self.private.find_model(model)
        s = self.engine(model)
        if not is_local(s.llm_url) and not s.allow_remote_llm:
            raise LLMError("That AI is not on your network. An admin must first allow online AI for logs, in Settings, AI for logs.")

    def _queue(self, cid: str, masked: str, question: str, counts: dict, use_ai: bool, model: str = "") -> int:
        found = findings(masked)
        body = {"text": masked, "question": question, "findings": found, "indicators": indicators(masked), "model": model}
        severity = found[0]["severity"] if found else ""
        aid = self.store.run(
            "INSERT INTO analyses(case_id,status,counts,body,created,severity,model) VALUES(?,?,?,?,?,?,?)",
            cid, "queued" if use_ai else "done", json.dumps(counts), self.store.seal(body, "body"), time.time(),
            severity, (model or self.settings.llm_platform or self.settings.llm_model) if use_ai else "",
        )  # fmt: skip
        self.store.run("UPDATE cases SET updated=? WHERE id=?", time.time(), cid)
        self._wake.set()
        return aid

    def _count(self, counts: dict) -> None:
        self.count(counts, "logs")

    def count(self, counts: dict, area: str) -> None:
        with self.store.db() as db:
            for kind, n in counts.items():
                db.execute(
                    "INSERT INTO masked VALUES(?,?,?,?) ON CONFLICT(day,area,kind) DO UPDATE SET n=n+excluded.n",
                    (time.strftime("%Y-%m-%d"), area, kind, n),
                )

    def list_cases(self, who: Session) -> list[dict]:
        rows = self.store.all(
            "SELECT c.id,c.title,c.source,c.status,c.shared,c.owner,c.created,c.updated,u.name owner_name,"
            "a.verdict,a.severity,a.status state FROM cases c LEFT JOIN users u ON u.id=c.owner "
            "LEFT JOIN analyses a ON a.id=(SELECT MAX(id) FROM analyses WHERE case_id=c.id) "
            "WHERE c.status<>'draft' AND (a.id IS NOT NULL) ORDER BY c.updated DESC LIMIT 500"
        )
        return [r for r in rows if who.role == "admin" or r["shared"] or r["owner"] == who.user_id]

    def case_view(self, who: Session, case_id: str) -> dict:
        row = self.case(who, case_id)
        with self.shield.vault.case(case_id, OWNER) as case:
            values = {t: v for t, (_, v) in case.values().items()}
        runs = [self._view(a, values) for a in self.store.all("SELECT * FROM analyses WHERE case_id=? ORDER BY id DESC", case_id)]
        keep = ("id", "title", "source", "status", "shared", "created", "updated")
        return {**{k: row[k] for k in keep}, "title_real": restore_tree(row["title"], values)[0], "analyses": runs,
                "mine": row["owner"] == who.user_id or who.role == "admin"}  # fmt: skip

    def _view(self, a: dict, values: dict[str, str]) -> dict:
        body = self.store.open(a["body"], "body")
        sent = {m.group() for m in STRICT.finditer(body["text"] + body["question"])}
        allowed = {t: v for t, v in values.items() if t in sent}


        out = {k: a[k] for k in ("id", "status", "progress", "error", "model", "verdict", "severity", "created", "finished")}
        out |= {
            "counts": json.loads(a["counts"]), "text": body["text"], "question": body["question"],
            "text_real": restore(body["text"], allowed, trusted=True).text,
            "findings": body["findings"], "findings_real": restore_tree(body["findings"], allowed)[0],
            "indicators": body["indicators"], "answer": None,
            # A framework may hide public IPs from the AI. The analyst still needs them.
            "indicators_real": indicators(
                restore(body["text"], {t: v for t, v in allowed.items() if t.startswith("[PUB_IP")}, trusted=True).text
            ),
        }  # fmt: skip
        if a["answer"]:
            answer = self.store.open(a["answer"], f"answer:{a['id']}")
            out["answer"] = answer
            out["answer_real"], out["unknown_tokens"], out["blocked_in_links"] = restore_tree(answer, allowed)
            out["techniques"] = techniques(answer["techniques"] + [f["technique"] for f in body["findings"]])
        else:
            out["techniques"] = techniques([f["technique"] for f in body["findings"]])
        return out

    def delete_case(self, who: Session, case_id: str) -> None:
        row = self.case(who, case_id)
        if who.role != "admin" and row["owner"] != who.user_id:
            raise Denied("Only an admin can delete a shared case")
        self.store.run("DELETE FROM cases WHERE id=?", case_id)
        self.shield.vault.delete(case_id, OWNER)

    def cancel(self, who: Session, analysis_id: int) -> None:
        row = self.store.one("SELECT * FROM analyses WHERE id=?", analysis_id)
        if not row:
            raise CaseNotFound(str(analysis_id))
        self.case(who, row["case_id"])
        self._cancelled.add(analysis_id)
        self.store.run(
            "UPDATE analyses SET status='cancelled',finished=? WHERE id=? AND status IN('queued','running')", time.time(), analysis_id
        )

    # -- background work ---------------------------------------------------------

    def start(self) -> None:
        self.files.clear()
        for target in (self._work, self._poll, self._housekeeping):
            threading.Thread(target=target, daemon=True, name=target.__name__).start()
        self.outbound.start()
        self.sync_syslog()

    def close(self) -> None:
        self._stop.set()
        self.files.clear()
        self.outbound.close()
        self._wake.set()
        for _, listener in self._syslog.values():
            listener.close()
        self._syslog.clear()

    def _work(self) -> None:
        while not self._stop.is_set():
            job = self.store.one("SELECT * FROM analyses WHERE status='queued' ORDER BY id LIMIT 1")
            if not job:
                self._wake.wait(5)
                self._wake.clear()
                continue
            self.run_job(job)

    def run_job(self, job: dict) -> None:
        aid = job["id"]
        if not self.store.run("UPDATE analyses SET status='running' WHERE id=? AND status='queued'", aid):
            return

        def progress(done: int, total: int) -> None:
            if aid in self._cancelled:
                raise LLMError("Cancelled")
            self.store.run("UPDATE analyses SET progress=? WHERE id=?", f"Part {done + 1} of {total}" if total > 1 else "", aid)

        try:
            body = self.store.open(job["body"], "body")
            model = body.get("model", "")
            if model:
                self.private.find_model(model)  # it may have been removed since
            s = self.engine(model)
            self.private.count((model or s.llm_platform).partition("/")[0] or s.llm_model, "logs")
            answer = ask_all(s, body["text"], body["question"], progress)
            worst = [answer["severity"], *(f["severity"] for f in body["findings"][:1])]
            severity = min(worst, key=SEVERITIES.index)
            done = self.store.run(
                "UPDATE analyses SET status='done',verdict=?,severity=?,answer=?,finished=? WHERE id=? AND status='running'",
                answer["verdict"], severity, self.store.seal(answer, f"answer:{aid}"), time.time(), aid,
            )  # fmt: skip
            if done and answer["verdict"] == "malicious":
                self._alert("MaskHarbour: An analysis found malicious activity", {"case": job["case_id"], "severity": severity})
        except Exception as exc:
            text = str(exc) if isinstance(exc, LLMError | VaultError | PlatformError) else f"Something went wrong ({type(exc).__name__})"
            self.store.run(
                "UPDATE analyses SET status='failed',error=?,finished=? WHERE id=? AND status='running'", text, time.time(), aid
            )
        self._cancelled.discard(aid)

    def _alert(self, text: str, extra: dict) -> None:
        """Alerts carry no log content, because the places they go are outside the vault."""
        self.outbound.alert(text.removeprefix("MaskHarbour: "), extra["severity"], **{k: v for k, v in extra.items() if k != "severity"})
        if self.settings.webhook_url:
            try:
                connectors.notify(self.settings.webhook_url, text, extra)
            except ConnectorError as exc:
                self.store.audit("system", "webhook.failed", reason=str(exc))

    def _housekeeping(self) -> None:
        while not self._stop.is_set():
            self.purge()
            for _ in range(60):
                self.on_schedule()
                if self._stop.wait(60):
                    return

    def purge(self) -> None:
        self.shield.vault.purge()
        alive = self.shield.vault.ids()
        old_draft = time.time() - 86400
        for r in self.store.all("SELECT id,status,updated FROM cases"):
            if r["id"] not in alive or (r["status"] == "draft" and r["updated"] < old_draft):
                self.store.run("DELETE FROM cases WHERE id=?", r["id"])
                self.shield.vault.delete(r["id"], OWNER)
        self.files.purge()
        self.private.purge()
        self.auth.purge()

    # -- backups and reports -----------------------------------------------------

    @property
    def backup_folder(self) -> Path:
        return Path(self.settings.backup_dir).expanduser() if self.settings.backup_dir else self.settings.path / "backups"

    def backup_now(self) -> dict:
        s = self.settings
        if not s.backup_passphrase:
            raise backup.BackupError("Set a backup passphrase first")
        with self._backup_lock:
            path = backup.create(s.path, self.shield.vault.master, self.backup_folder, s.backup_passphrase, s.backup_keep)
        return {"name": path.name, "size": path.stat().st_size}

    def on_schedule(self, now: float | None = None) -> None:
        now, s = now or time.time(), self.settings
        state = self.store.settings().get("_schedule", {})
        if s.backup_every in EVERY and now - state.get("backup_tried", 0) > 3600:
            newest = max((b["at"] for b in backup.listing(self.backup_folder)), default=0)
            if now - newest > EVERY[s.backup_every] - 60:
                self._note(state, backup_tried=now)
                try:
                    self.store.audit("system", "backup.created", file=self.backup_now()["name"])
                except backup.BackupError as exc:
                    self.store.audit("system", "backup.failed", reason=str(exc))
                    self.outbound.alert("The scheduled backup failed", "high", kind="system")
        if s.report_every in EVERY:
            local = time.localtime(now)
            due = local.tm_hour >= 8 and (s.report_every == "daily" or local.tm_wday == 0)
            if due and state.get("report_day") != time.strftime("%Y-%m-%d", local):
                self._note(state, report_day=time.strftime("%Y-%m-%d", local))
                self.send_report()

    def _note(self, state: dict, **new) -> None:
        state.update(new)
        self.store.save_settings({"_schedule": state})

    def send_report(self) -> int:
        days = 7 if self.settings.report_every == "weekly" else 1
        d = self.stats(days)
        rows = [("Events checked", f"{d['events']:,}"), ("Events flagged", f"{d['flagged']:,}"), ("Cases marked malicious", f"{d['verdicts'].get('malicious', 0):,}"),
                ("Private values hidden", f"{d['hidden']:,}"), ("AI requests", f"{d['requests']:,}")]  # fmt: skip
        rows += [(f"Finding: {f['name']}", f"{f['n']:,}") for f in d["findings"][:5]]
        return self.outbound.report(f"MaskHarbour summary, last {'7 days' if days == 7 else 'day'}", rows, "Counts only. Open MaskHarbour for the details.")

    # -- sources -----------------------------------------------------------------

    def sources(self) -> list[dict]:
        out = []
        for r in self.store.all("SELECT * FROM sources ORDER BY name"):
            config = self.store.open(r["config"], "source")
            secret = {f[0] for f in connectors.TYPES[r["type"]][2] if f[3]}
            r["config"] = {k: ("********" if k in secret and v else v) for k, v in config.items()}
            out.append({k: r[k] for k in ("id", "name", "type", "config", "enabled", "last_run", "last_error", "total")})
        return out

    def save_source(self, source_id: int | None, name: str, kind: str, config: dict, enabled: bool) -> int:
        name = name.strip()[:60]
        if not name:
            raise ConnectorError("Give the source a name")
        old = self.store.one("SELECT * FROM sources WHERE id=?", source_id) if source_id else None
        if source_id and not old:
            raise ConnectorError("No such source")
        if old:
            kind, saved = old["type"], self.store.open(old["config"], "source")
            # A saved secret must not follow a changed address to another server.
            moved = "url" in saved and config.get("url") != saved["url"]
            for k, v in config.items():
                if v == "********":
                    if moved:
                        raise ConnectorError("Enter the password or token again, because the address changed")
                    config[k] = saved.get(k, "")
        blob = self.store.seal(connectors.check_config(kind, config), "source")
        if self.store.one("SELECT 1 FROM sources WHERE name=? AND id<>?", name, source_id or 0):
            raise ConnectorError("That name is taken")
        if old:
            self.store.run("UPDATE sources SET name=?,config=?,enabled=?,last_error='' WHERE id=?", name, blob, int(enabled), source_id)
        else:
            source_id = self.store.run(
                "INSERT INTO sources(name,type,config,enabled,created) VALUES(?,?,?,?,?)", name, kind, blob, int(enabled), time.time()
            )
        self.sync_syslog()
        return source_id

    def delete_source(self, source_id: int) -> None:
        self.store.run("DELETE FROM sources WHERE id=?", source_id)
        self.sync_syslog()

    def test_source(self, source_id: int) -> int:
        r = self.store.one("SELECT * FROM sources WHERE id=?", source_id)
        if not r or r["type"] not in connectors._PULL:
            raise ConnectorError("This source waits for events, so there is nothing to test from here")
        lines, _ = connectors.pull(r["type"], self.store.open(r["config"], "source"), "")
        return len(lines)

    def sync_syslog(self) -> None:
        want = {}
        for r in self.store.all("SELECT * FROM sources WHERE type='syslog' AND enabled=1"):
            want[r["id"]] = self.store.open(r["config"], "source")
        for sid, (key, listener) in list(self._syslog.items()):
            if sid not in want or json.dumps(want[sid]) != key:
                listener.close()
                del self._syslog[sid]
        for sid, cfg in want.items():
            if sid not in self._syslog:
                try:
                    listener = Syslog(self.syslog_host, int(cfg["port"]), cfg["allow"], lambda lines, sid=sid: self._deliver(sid, lines),
                                      lambda n, sid=sid: self.store.audit("system", "syslog.dropped", source=sid, events=n))
                    self._syslog[sid] = (json.dumps(cfg), listener)
                    self.store.run("UPDATE sources SET last_error='' WHERE id=? AND last_error LIKE 'Port %'", sid)
                except OSError as exc:
                    self.store.run("UPDATE sources SET last_error=? WHERE id=?", f"Port {cfg['port']} could not be opened ({exc.strerror})", sid)

    def _deliver(self, source_id: int, lines: list[str]) -> None:
        try:
            self.ingest(source_id, lines)
        except Exception as exc:
            self.store.run("UPDATE sources SET last_error=? WHERE id=?", f"Events were dropped ({type(exc).__name__})", source_id)

    def _poll(self) -> None:
        while not self._stop.wait(60):
            rows = self.store.all("SELECT * FROM sources WHERE enabled=1 AND type IN('splunk','elastic','sentinel')")
            if rows:  # side by side, so a slow server does not hold up the others
                with ThreadPoolExecutor(min(8, len(rows))) as pool:
                    list(pool.map(self.poll_source, rows))

    def poll_source(self, r: dict) -> None:
        try:
            config, cursor, note = self.store.open(r["config"], "source"), r["cursor"], ""
            for _ in range(5):  # catch up when Elastic has more than one batch waiting
                lines, cursor = connectors.pull(r["type"], config, cursor)
                if lines:
                    self.ingest(r["id"], lines)
                if json.loads(cursor).get("full"):
                    note = f"More than {connectors.WINDOW} events matched, so some were missed. Use a narrower query"
                # Move on only after the events are safely stored.
                self.store.run("UPDATE sources SET cursor=?,last_run=?,last_error=? WHERE id=?", cursor, time.time(), note, r["id"])
                if r["type"] != "elastic" or len(lines) < connectors.BATCH:
                    break
        except Exception as exc:
            text = str(exc) if isinstance(exc, ConnectorError) else f"Something went wrong ({type(exc).__name__})"
            self.store.run("UPDATE sources SET last_run=?,last_error=? WHERE id=?", time.time(), text, r["id"])

    def ingest(self, source_id: int, lines: list[str]) -> int:
        """Mask events on arrival. The original text is never written to disk."""
        lines = [x.replace("\n", " ").replace("\r", " ")[:20_000] for x in lines if x.strip()]
        total = 0
        for i in range(0, len(lines), 200):
            total += self._ingest(source_id, lines[i : i + 200])
        return total

    def _ingest(self, source_id: int, lines: list[str]) -> int:
        with self._ingest_lock:  # one case per source per day keeps tokens consistent
            src = self.store.one("SELECT * FROM sources WHERE id=?", source_id)
            if not src or not src["enabled"]:
                raise ConnectorError("This source is turned off")
            day, now, shield = connectors.today(), time.time(), self.shield
            cid = src["case_id"] if src["case_day"] == day and src["case_id"] in shield.vault.ids() else None
            with shield.vault.case(cid, OWNER) as case:
                masked, counts = shield._mask(case, "\n".join(lines))
                rows = masked.split("\n")
                if len(rows) != len(lines):  # a value spanned lines, so go one at a time
                    rows, counts = [], Counter()
                    for line in lines:
                        one, c = shield._mask(case, line)
                        rows.append(one.replace("\n", " "))
                        counts += c
                new, cid = cid is None, case.id
            if new:
                self.store.run(
                    "INSERT INTO cases VALUES(?,?,NULL,1,?,'open',NULL,?,?)", cid, f"{src['name']}, {day}", src["name"], now, now
                )
                self.store.run("UPDATE sources SET case_id=?,case_day=? WHERE id=?", cid, day, source_id)
        with self._recent_lock:
            found = self._store_events(source_id, cid, rows, now)
        with self.store.db() as db:
            db.execute("UPDATE sources SET total=total+?,last_run=?,last_error='' WHERE id=?", (len(rows), now, source_id))
        self._count(counts)
        serious = [f for f in found if f["severity"] in ("critical", "high") and self._first_alert(source_id, f, now)]
        if serious:
            self._alert(f"MaskHarbour: {serious[0]['title']} from {src['name']}", {"severity": serious[0]["severity"], "source": src["name"], "count": len(serious)})
        return len(rows)

    def _store_events(self, source_id: int, cid: str, rows: list[str], now: float) -> list[dict]:
        """Check new events together with the last ten minutes, so an attack that arrives slowly still adds up."""
        case, old = self._recent.get(source_id, ("", []))
        old = [e for e in old if e[0] > now - 600] if case == cid else []  # tokens differ between cases
        found = [f for f in findings("\n".join([e[1] for e in old] + rows), keep=None) if max(f["lines"]) > len(old)]
        flags: dict[int, dict] = {}
        for f in found:
            for n in f["lines"]:
                flags.setdefault(n, f)
        with self.store.db() as db:
            for n, e in enumerate(old, 1):
                if n in flags:
                    db.execute("UPDATE events SET severity=?,finding=? WHERE id=? AND severity=''", (flags[n]["severity"], flags[n]["title"], e[2]))
            for n, row in enumerate(rows, len(old) + 1):
                f = flags.get(n, {})
                done = db.execute(
                    "INSERT INTO events(source_id,case_id,received,severity,finding,line) VALUES(?,?,?,?,?,?)",
                    (source_id, cid, now, f.get("severity", ""), f.get("title", ""), self.store.seal(row, "event")),
                )
                if correlates(row):
                    old.append((now, row, done.lastrowid))
        self._recent[source_id] = (cid, old[-1000:])
        return found

    def _first_alert(self, source_id: int, f: dict, now: float) -> bool:
        """One alert per problem and address every 15 minutes, not one per event."""
        key = (source_id, f["title"], f["detail"].rsplit(" ", 1)[-1])
        self._alerted = {k: t for k, t in self._alerted.items() if t > now - 900}
        return self._alerted.setdefault(key, now) == now

    def events(self, source_id: int | None, flagged: bool, before: int | None, search: str) -> list[dict]:
        rows = self.store.all(
            "SELECT e.*,s.name source FROM events e JOIN sources s ON s.id=e.source_id "
            "WHERE (? IS NULL OR e.source_id=?) AND (?=0 OR e.severity<>'') AND (? IS NULL OR e.id<?) ORDER BY e.id DESC LIMIT ?",
            source_id, source_id, int(flagged), before, before, 5000 if search else 200,
        )  # fmt: skip
        out = []
        for r in rows:
            line = self.store.open(r["line"], "event")
            if not search or search.lower() in line.lower():
                out.append({**{k: r[k] for k in ("id", "source", "case_id", "received", "severity", "finding")}, "line": line})
            if len(out) == 200:
                break
        return out

    # -- overview ----------------------------------------------------------------

    def stats(self, days: int) -> dict:
        """Counts for the charts. No names, addresses or log text."""
        now = time.time()
        names = [time.strftime("%Y-%m-%d", time.localtime(now - i * 86_400)) for i in reversed(range(days))]
        before = time.strftime("%Y-%m-%d", time.localtime(now - (2 * days - 1) * 86_400))
        area = {d: {"logs": 0, "chat": 0, "gateway": 0} for d in names}
        kinds: Counter = Counter()
        old_hidden = 0
        for r in self.store.all("SELECT * FROM masked WHERE day>=?", before):
            if r["day"] in area:
                area[r["day"]][r["area"]] = area[r["day"]].get(r["area"], 0) + r["n"]
                kinds[r["kind"]] += r["n"]
            else:
                old_hidden += r["n"]
        start = time.mktime(time.strptime(names[0], "%Y-%m-%d"))
        levels = {d: dict.fromkeys(("critical", "high", "medium", "low"), 0) for d in names}
        events = 0
        for r in self.store.all("SELECT date(received,'unixepoch','localtime') day,severity,COUNT(*) n FROM events WHERE received>=? GROUP BY 1,2", start):
            events += r["n"]
            if r["severity"] in ("critical", "high", "medium", "low") and r["day"] in levels:
                levels[r["day"]][r["severity"]] += r["n"]
        found = self.store.all("SELECT finding name,severity,COUNT(*) n FROM events WHERE severity<>'' AND received>=? GROUP BY finding ORDER BY n DESC LIMIT 8", start)
        old = self.store.one("SELECT COUNT(*) n,COALESCE(SUM(severity<>''),0) f FROM events WHERE received>=? AND received<?", start - days * 86_400, start)
        verdicts = {r["verdict"]: r["n"] for r in self.store.all(
            "SELECT verdict,COUNT(*) n FROM (SELECT verdict FROM analyses WHERE id IN (SELECT MAX(id) FROM analyses WHERE verdict<>'' AND created>=? GROUP BY case_id)) GROUP BY verdict", start)}  # fmt: skip
        used = self.store.all("SELECT u.slug,COALESCE(p.name,u.slug) name,SUM(u.n) n FROM usage u LEFT JOIN platforms p ON p.slug=u.slug WHERE u.day>=? GROUP BY u.slug ORDER BY n DESC LIMIT 8", names[0])
        before_used = self.store.one("SELECT COALESCE(SUM(n),0) n FROM usage WHERE day>=? AND day<?", before, names[0])["n"]
        sources = self.store.all("SELECT s.name,COUNT(*) n FROM events e JOIN sources s ON s.id=e.source_id WHERE e.received>=? GROUP BY s.id ORDER BY n DESC LIMIT 8", start)
        requests = sum(u["n"] for u in used)
        # Compare only with an earlier period that is complete: long enough ago to exist, and not yet deleted.
        first = self.store.one("SELECT MIN(day) d FROM (SELECT day FROM masked UNION ALL SELECT day FROM usage)")["d"] or "9"
        whole, kept = first <= before, first <= before and self.settings.ttl_hours / 24 >= 2 * days
        return {
            "days": names, "areas": [area[d] for d in names], "levels": [levels[d] for d in names], "kinds": [{"name": k, "n": n} for k, n in kinds.most_common(8)],
            "findings": found, "verdicts": verdicts, "platforms": used, "sources": sources, "events": events, "hidden": sum(kinds.values()),
            "flagged": sum(sum(v.values()) for v in levels.values()), "requests": requests,
            "before": {"events": old["n"] if kept else 0, "flagged": old["f"] if kept else 0, "hidden": old_hidden if whole else 0, "requests": before_used if whole else 0},
        }  # fmt: skip

    def metrics(self) -> str:
        """For Prometheus."""
        one = lambda sql, *a: self.store.one(sql, *a)["n"]  # noqa: E731
        rows = [
            ("events_total", "counter", "Events received since installation", one("SELECT COALESCE(SUM(total),0) n FROM sources")),
            ("values_hidden_total", "counter", "Private values hidden", one("SELECT COALESCE(SUM(n),0) n FROM masked")),
            ("ai_requests_total", "counter", "Chat and gateway requests", one("SELECT COALESCE(SUM(n),0) n FROM usage")),
            ("flagged_events_stored", "gauge", "Stored events with a finding", one("SELECT COUNT(*) n FROM events WHERE severity<>''")),
            ("analyses_waiting", "gauge", "Analyses waiting for the AI", one("SELECT COUNT(*) n FROM analyses WHERE status IN('queued','running')")),
            ("sources_failing", "gauge", "Log sources with an error", one("SELECT COUNT(*) n FROM sources WHERE enabled=1 AND last_error<>''")),
            ("destinations_failing", "gauge", "Alert destinations with an error", one("SELECT COUNT(*) n FROM destinations WHERE enabled=1 AND last_error<>''")),
            ("audit_intact", "gauge", "1 if the audit log is intact", int(self.store.verify_audit()[0])),
            ("last_backup_timestamp_seconds", "gauge", "Time of the newest backup, 0 if none", int(max((b["at"] for b in backup.listing(self.backup_folder)), default=0))),
        ]  # fmt: skip
        return "".join(f"# HELP maskharbour_{n} {h}\n# TYPE maskharbour_{n} {t}\nmaskharbour_{n} {v}\n" for n, t, h, v in rows)

    def dashboard(self, who: Session) -> dict:
        days = connectors.days_back(14)
        by_day: dict[str, int] = dict.fromkeys(days, 0)
        kinds: Counter = Counter()
        for r in self.store.all("SELECT day,kind,SUM(n) n FROM masked WHERE day>=? GROUP BY day,kind", days[0]):
            by_day[r["day"]] = by_day.get(r["day"], 0) + r["n"]
            kinds[r["kind"]] += r["n"]
        cases = [] if who.role == "auditor" else self.list_cases(who)
        flagged = self.store.all(
            "SELECT finding,severity,COUNT(*) n,MAX(received) last FROM events WHERE severity<>'' AND received>? "
            "GROUP BY finding,severity ORDER BY n DESC LIMIT 8", time.time() - 7 * 86400,
        )  # fmt: skip
        flagged.sort(key=lambda f: SEVERITIES.index(f["severity"]))
        return {
            "days": [{"day": d, "n": by_day[d]} for d in days], "kinds": kinds.most_common(10), "cases": cases[:8],
            "open": sum(c["status"] == "open" for c in cases), "malicious": sum(c["verdict"] == "malicious" for c in cases),
            "events": self.store.one("SELECT COUNT(*) n FROM events WHERE received>?", time.time() - 86400)["n"],
            "waiting": self.store.one("SELECT COUNT(*) n FROM analyses WHERE status IN('queued','running')")["n"],
            "hidden": sum(kinds.values()), "flagged": flagged,
            "sources": [{k: s[k] for k in ("name", "type", "enabled", "last_run", "last_error", "total")} for s in self.sources()],
        }  # fmt: skip

    def checks(self) -> dict[str, tuple[bool, str]]:
        s = self.settings
        loose = [k for k in _PERSONAL if s.action(k) == "keep"]
        users = self.store.all("SELECT totp IS NOT NULL OR id IN (SELECT user_id FROM sso_links) ok FROM users WHERE disabled=0")
        enrolled = sum(u["ok"] for u in users)
        local, days = is_local(s.llm_url), s.ttl_hours / 24
        return {
            "personal_masked": (not loose, "All personal data types are hidden" if not loose else f"Left visible: {', '.join(loose)}"),
            "names": (self.shield.detector.ner_active, "Name detection model is " + ("on" if self.shield.detector.ner_active else "missing")),
            "accounts": (True, "Everyone signs in with their own account"),
            "roles": (True, "Admin, analyst, member and auditor roles are enforced"),
            "mfa": (s.require_mfa and enrolled == len(users), f"{enrolled} of {len(users)} active users have two-factor sign-in or single sign-on" + ("" if s.require_mfa else ", and it is not required")),
            "password": (True, "Passwords need 12 characters with letters and numbers"),
            "lockout": (True, "Five wrong attempts lock an account for 30 minutes"),
            "idle": (s.idle_minutes <= 15, f"Idle sessions close after {s.idle_minutes} minutes"),
            "encryption": (True, "Values, cases and credentials are stored with AES-256-GCM"),
            "audit": self.store.verify_audit(),
            "tls": {"tls": (True, "The web page uses HTTPS"), "proxy": (True, "HTTPS is handled by your proxy. Check that it is on"),
                    "local": (True, "The web page is only reachable from this computer")}.get(self.exposure, (False, "The web page does not use HTTPS")),
            "llm_transport": (local or s.llm_url.startswith("https://"), "The AI service is on your network" if local else "The AI service is remote"),
            "llm_local": (local, "The AI service is on your network" if local else "The AI service is outside your network"),
            "retention": (days <= 365, f"Cases are deleted after {days:.0f} days"),
            "card": (s.action("CARD") == "redact", "Card numbers are destroyed on arrival" if s.action("CARD") == "redact" else "Card numbers are kept in the vault"),
            "sad": (s.action("SAD") == "redact", "Security codes and track data are destroyed on arrival" if s.action("SAD") == "redact" else "Security codes are not destroyed"),
        }  # fmt: skip

    def compliance(self) -> list[dict]:
        return compliance.assess(self.settings.frameworks, self.checks())


__all__ = ["DetectionError", "LeakGuardError", "Service", "Denied"]

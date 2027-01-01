"""Send alerts to other systems. An alert says what kind of problem was found, never who or where."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import queue
import smtplib
import socket
import ssl
import threading
import time
from email.message import EmailMessage

import httpx

from . import __version__
from .connectors import ConnectorError, check_url, notify
from .platforms import is_local
from .store import Store

log = logging.getLogger("maskharbour")
LEVELS = ("critical", "high", "medium", "low", "info")
# type: name, about, fields of (key, label, hint, secret, options)
TYPES: dict[str, tuple[str, str, tuple]] = {
    "email": ("Email", "Alerts and summary reports by email, through any SMTP server.", (
        ("host", "SMTP server", "Such as smtp.gmail.com or smtp.office365.com", False, None), ("port", "Port", "587 for STARTTLS, 465 for TLS", False, None),
        ("security", "Encryption", "", False, ("starttls", "tls", "none")), ("username", "Username", "Leave empty if the server needs none", False, None),
        ("password", "Password", "Gmail and Microsoft 365 may need an app password", True, None), ("sender", "From address", "", False, None), ("to", "Send to", "Separate addresses with commas", False, None))),
    "chat": ("Slack, Teams, Discord or Mattermost", "A message in a channel, through an incoming webhook.", (("url", "Webhook address", "", True, None),)),
    "webhook": ("Signed webhook", "JSON to your own service, such as a SOAR, n8n or Zapier.", (
        ("url", "Address", "", False, None), ("secret", "Signing secret", "Used for the X-MaskHarbour-Signature header", True, None))),
    "pagerduty": ("PagerDuty", "Opens an incident for the person on call.", (("key", "Integration key", "From an Events API v2 integration", True, None),)),
    "jira": ("Jira", "Creates an issue in a Jira Cloud project.", (
        ("url", "Jira address", "Such as https://your-team.atlassian.net", False, None), ("email", "Account email", "", False, None), ("token", "API token", "", True, None),
        ("project", "Project key", "Such as SOC", False, None), ("issue_type", "Issue type", "Such as Task", False, None))),
    "servicenow": ("ServiceNow", "Creates an incident.", (
        ("url", "Instance address", "Such as https://yourcompany.service-now.com", False, None), ("username", "Username", "", False, None), ("password", "Password", "", True, None))),
    "thehive": ("TheHive", "Creates an alert in TheHive 5.", (("url", "Address", "", False, None), ("key", "API key", "", True, None))),
    "syslog": ("Syslog or SIEM", "CEF events to any SIEM, such as Wazuh, Splunk, QRadar or Sentinel.", (
        ("host", "Server", "", False, None), ("port", "Port", "Usually 514, or 6514 with TLS", False, None), ("transport", "Transport", "", False, ("udp", "tcp", "tls")),
        ("audit", "Also send the audit log", "", False, ("no", "yes")))),
    "hec": ("Splunk HEC", "Events to a Splunk HTTP Event Collector.", (
        ("url", "Collector address", "Such as https://splunk:8088", False, None), ("token", "HEC token", "", True, None), ("audit", "Also send the audit log", "", False, ("no", "yes")))),
}  # fmt: skip
OPTIONAL = {"username", "password", "secret"}
_SEVERITY = {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}


def check_config(kind: str, config: dict, old: dict | None = None) -> dict:
    if kind not in TYPES:
        raise ConnectorError("Unknown destination type")
    out = {}
    for key, label, _, secret, options in TYPES[kind][2]:
        value = str(config.get(key, "")).strip()
        if secret and value == "********" and old:
            # A saved secret stays with the server it was given for.
            same = all(str(config.get(k, "")).strip() == old.get(k) for k in ("url", "host") if k in old and k != key)
            value = old.get(key, "") if same else ""
        if options:
            value = value or options[0]
            if value not in options:
                raise ConnectorError(f"{label} must be one of: {', '.join(options)}")
        if not value and not (kind in ("email", "webhook") and key in OPTIONAL):
            raise ConnectorError(f"{label} is required")
        if "\n" in value or "\r" in value or "\0" in value:
            raise ConnectorError(f"{label} must be one line")
        out[key] = value
    if "url" in out:
        check_url(out["url"])
        out["url"] = out["url"].rstrip("/")
    if "port" in out and not (out["port"].isdigit() and 0 < int(out["port"]) < 65536):
        raise ConnectorError("Port must be a number from 1 to 65535")
    if kind == "email":
        if out["security"] == "none" and not is_local(f"http://{out['host']}"):
            raise ConnectorError("Unencrypted email is allowed only to a server on your own network")
        if any("@" not in a for a in [out["sender"], *_list(out["to"])]):
            raise ConnectorError("Use full email addresses")
    return out


def _list(text: str) -> list[str]:
    return [x.strip() for x in text.split(",") if x.strip()]


def cef(e: dict) -> str:
    head = lambda t: str(t).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")  # noqa: E731
    ext = lambda t: str(t).replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ")  # noqa: E731
    fields = {"rt": int(e["at"] * 1000), "cat": e["kind"], "msg": e["title"], "cs1Label": "source", "cs1": e.get("source", ""), "cnt": e.get("count", 1), "externalId": e.get("case", "")}
    return (f"CEF:0|MaskHarbour|MaskHarbour|{__version__}|{head(e['kind'])}|{head(e['title'])}|{_SEVERITY[e['severity']]}|"
            + " ".join(f"{k}={ext(v)}" for k, v in fields.items() if v != ""))  # fmt: skip


def _tls(host: str) -> ssl.SSLContext:
    return ssl.create_default_context()


def send_email(c: dict, subject: str, text: str, page: str = "") -> None:
    m = EmailMessage()
    m["Subject"], m["From"], m["To"] = subject.replace("\n", " ")[:200], c["sender"], ", ".join(_list(c["to"]))
    m.set_content(text)
    if page:
        m.add_alternative(page, subtype="html")
    kind = smtplib.SMTP_SSL if c["security"] == "tls" else smtplib.SMTP
    extra = {"context": _tls(c["host"])} if c["security"] == "tls" else {}
    try:
        with kind(c["host"], int(c["port"]), timeout=20, **extra) as smtp:
            if c["security"] == "starttls":
                smtp.starttls(context=_tls(c["host"]))
            if c["username"]:
                smtp.login(c["username"], c["password"])
            smtp.send_message(m)
    except smtplib.SMTPAuthenticationError:
        raise ConnectorError("The email server refused the username or password. Gmail and Microsoft 365 often need an app password") from None
    except smtplib.SMTPNotSupportedError:
        raise ConnectorError("The email server does not offer that encryption or sign-in. Try another port") from None
    except smtplib.SMTPException as exc:
        raise ConnectorError(f"The email server refused the message ({type(exc).__name__})") from None
    except ssl.SSLCertVerificationError:
        raise ConnectorError("The email server's certificate is not trusted") from None
    except (OSError, UnicodeError) as exc:
        raise ConnectorError(f"Could not reach the email server ({type(exc).__name__}). Check the address, port and encryption") from None


def _post(url: str, body: dict | bytes, transport: httpx.BaseTransport | None = None, **kw) -> None:
    try:
        with httpx.Client(timeout=15, transport=transport, follow_redirects=False) as client:
            reply = client.post(url, **({"content": body} if isinstance(body, bytes) else {"json": body}), **kw)
    except httpx.HTTPError as exc:
        raise ConnectorError(f"Could not connect ({type(exc).__name__})") from None
    if reply.status_code in (401, 403):
        raise ConnectorError(f"The service refused the credentials (HTTP {reply.status_code})")
    if reply.status_code >= 300:
        raise ConnectorError(f"The service answered HTTP {reply.status_code}")


def _syslog(c: dict, line: str) -> None:
    data = f"<132>1 {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} maskharbour maskharbour - - - {line}".encode()
    address = (c["host"], int(c["port"]))
    try:
        if c["transport"] == "udp":
            family, _, _, _, where = socket.getaddrinfo(*address, type=socket.SOCK_DGRAM)[0]
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.sendto(data[:8000], where)
            return
        with socket.create_connection(address, timeout=15) as raw:
            s = _tls(c["host"]).wrap_socket(raw, server_hostname=c["host"]) if c["transport"] == "tls" else raw
            s.sendall(b"%d " % len(data) + data)
            if s is not raw:
                s.close()
    except (OSError, UnicodeError) as exc:
        raise ConnectorError(f"Could not reach the syslog server ({type(exc).__name__})") from None


def deliver(kind: str, c: dict, e: dict, transport: httpx.BaseTransport | None = None) -> None:
    title, body = f"MaskHarbour: {e['title']}", {"product": "MaskHarbour", "version": __version__, **e}
    text = f"{e['title']}\nSeverity: {e['severity']}" + "".join(f"\n{k.capitalize()}: {e[k]}" for k in ("source", "count", "case") if e.get(k)) + "\n\nOpen MaskHarbour to see the details. This message holds no log text."
    if kind == "email":
        send_email(c, f"[{e['severity'].upper()}] {title}", text)
    elif kind == "chat":
        notify(c["url"], f"{title} ({e['severity']})", {"severity": e["severity"]}, transport)
    elif kind == "webhook":
        raw, now = json.dumps(body).encode(), str(int(time.time()))
        sign = {"X-MaskHarbour-Timestamp": now, "X-MaskHarbour-Signature": "sha256=" + hmac.new(c["secret"].encode(), now.encode() + b"." + raw, hashlib.sha256).hexdigest()} if c["secret"] else {}
        _post(c["url"], raw, transport, headers={"Content-Type": "application/json", **sign})
    elif kind == "pagerduty":
        level = {"high": "error", "medium": "warning", "low": "warning"}.get(e["severity"], e["severity"])
        _post("https://events.pagerduty.com/v2/enqueue", {"routing_key": c["key"], "event_action": "trigger", "dedup_key": f"{e['title']}:{e.get('source', '')}"[:255],
              "payload": {"summary": title[:1024], "source": e.get("source") or "MaskHarbour", "severity": level, "custom_details": body}}, transport)  # fmt: skip
    elif kind == "jira":
        doc = {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": text}]}]}
        _post(c["url"] + "/rest/api/3/issue", {"fields": {"project": {"key": c["project"]}, "issuetype": {"name": c["issue_type"]}, "summary": f"{title} ({e['severity']})"[:250], "description": doc}},
              transport, auth=(c["email"], c["token"]))  # fmt: skip
    elif kind == "servicenow":
        rank = {"critical": "1", "high": "1", "medium": "2"}.get(e["severity"], "3")
        _post(c["url"] + "/api/now/table/incident", {"short_description": title[:160], "description": text, "impact": rank, "urgency": rank, "category": "security"}, transport, auth=(c["username"], c["password"]))
    elif kind == "thehive":
        rank = {"critical": 4, "high": 3, "medium": 2}.get(e["severity"], 1)
        _post(c["url"] + "/api/v1/alert", {"type": "maskharbour", "source": "MaskHarbour", "sourceRef": f"{e.get('case') or 'event'}-{int(e['at'] * 1000)}", "title": title, "description": text, "severity": rank},
              transport, headers={"Authorization": f"Bearer {c['key']}"})  # fmt: skip
    elif kind == "syslog":
        _syslog(c, cef(e))
    elif kind == "hec":
        _post(c["url"] + "/services/collector/event", {"time": e["at"], "source": "maskharbour", "sourcetype": "maskharbour:" + e["kind"], "event": body}, transport, headers={"Authorization": f"Splunk {c['token']}"})


class Outbound:
    """Keeps destinations, and sends in the background so that a slow service never delays log handling."""

    def __init__(self, store: Store):
        self.store, self._q = store, queue.Queue(maxsize=2000)
        self._stop = threading.Event()
        self.transport: httpx.BaseTransport | None = None  # replaced in tests
        self.waits = (0, 5, 30)

    def start(self) -> None:
        threading.Thread(target=self._work, daemon=True, name="outbound").start()

    def close(self) -> None:
        self._stop.set()

    def list(self) -> list[dict]:
        out = []
        for r in self.store.all("SELECT * FROM destinations ORDER BY name"):
            secret = {f[0] for f in TYPES[r["type"]][2] if f[3]}
            config = {k: "********" if k in secret and v else v for k, v in self.store.open(r["config"], "destination").items()}
            out.append({**{k: r[k] for k in ("id", "name", "type", "level", "enabled", "last_sent", "last_error")}, "config": config})
        return out

    def save(self, dest_id: int | None, name: str, kind: str, config: dict, level: str, enabled: bool) -> int:
        name = name.strip()[:60]
        if not name:
            raise ConnectorError("Give the destination a name")
        if level not in LEVELS:
            raise ConnectorError("Unknown severity")
        row = self.store.one("SELECT * FROM destinations WHERE id=?", dest_id) if dest_id else None
        if dest_id and not row:
            raise ConnectorError("No such destination")
        if self.store.one("SELECT 1 FROM destinations WHERE name=? AND id<>?", name, dest_id or 0):
            raise ConnectorError("That name is taken")
        kind = row["type"] if row else kind
        sealed = self.store.seal(check_config(kind, config, self.store.open(row["config"], "destination") if row else None), "destination")
        if row:
            self.store.run("UPDATE destinations SET name=?,config=?,level=?,enabled=?,last_error='' WHERE id=?", name, sealed, level, int(enabled), dest_id)
            return dest_id
        return self.store.run("INSERT INTO destinations(name,type,config,level,enabled,created) VALUES(?,?,?,?,?,?)", name, kind, sealed, level, int(enabled), time.time())

    def test(self, dest_id: int) -> None:
        r = self.store.one("SELECT * FROM destinations WHERE id=?", dest_id)
        if not r:
            raise ConnectorError("No such destination")
        self._try(r, {"at": time.time(), "kind": "test", "title": "Test alert. Everything works.", "severity": "info", "source": "MaskHarbour"})

    def alert(self, title: str, severity: str, kind: str = "finding", **extra) -> None:
        e = {"at": time.time(), "kind": kind, "title": title, "severity": severity, **extra}
        for r in self.store.all("SELECT * FROM destinations WHERE enabled=1"):
            if LEVELS.index(severity) <= LEVELS.index(r["level"]):
                self._put(r["id"], e)

    def audit(self, actor: str, action: str) -> None:
        for r in self.store.all("SELECT * FROM destinations WHERE enabled=1 AND type IN('syslog','hec')"):
            if self.store.open(r["config"], "destination").get("audit") == "yes":
                self._put(r["id"], {"at": time.time(), "kind": "audit", "title": action, "severity": "info", "source": actor})

    def _put(self, dest_id: int, e: dict) -> None:
        try:
            self._q.put_nowait((dest_id, e))
        except queue.Full:
            log.warning("An alert was dropped, because too many are waiting")

    def _work(self) -> None:
        while not self._stop.is_set():
            try:
                dest_id, e = self._q.get(timeout=1)
            except queue.Empty:
                continue
            self.send(dest_id, e)

    def send(self, dest_id: int, e: dict) -> bool:
        for wait in self.waits:
            if self._stop.wait(wait):
                return False
            row = self.store.one("SELECT * FROM destinations WHERE id=? AND enabled=1", dest_id)
            if not row:
                return False
            try:
                self._try(row, e)
                return True
            except ConnectorError:
                continue
        return False

    def _try(self, row: dict, e: dict) -> None:
        try:
            deliver(row["type"], self.store.open(row["config"], "destination"), e, self.transport)
        except ConnectorError as exc:
            self.store.run("UPDATE destinations SET last_error=? WHERE id=?", str(exc), row["id"])
            raise
        self.store.run("UPDATE destinations SET last_sent=?,last_error='' WHERE id=?", time.time(), row["id"])

    def report(self, subject: str, rows: list[tuple[str, str]], note: str) -> int:
        """Send a summary to every email destination. Returns how many were sent."""
        text = subject + "\n\n" + "\n".join(f"{a}: {b}" for a, b in rows) + f"\n\n{note}"
        cells = "".join(f'<tr><td style="padding:7px 18px 7px 0;border-bottom:1px solid #dde4e0">{html.escape(a)}</td><td style="padding:7px 0;border-bottom:1px solid #dde4e0"><b>{html.escape(b)}</b></td></tr>' for a, b in rows)
        page = f'<div style="font:15px/1.5 Segoe UI,Arial,sans-serif;color:#15201c;max-width:560px"><h2 style="font-size:20px">{html.escape(subject)}</h2><table style="border-collapse:collapse;width:100%">{cells}</table><p style="color:#50605a">{html.escape(note)}</p></div>'
        sent = 0
        for r in self.store.all("SELECT * FROM destinations WHERE enabled=1 AND type='email'"):
            try:
                send_email(self.store.open(r["config"], "destination"), subject, text, page)
                self.store.run("UPDATE destinations SET last_sent=?,last_error='' WHERE id=?", time.time(), r["id"])
                sent += 1
            except ConnectorError as exc:
                self.store.run("UPDATE destinations SET last_error=? WHERE id=?", str(exc), r["id"])
        return sent

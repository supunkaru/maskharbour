"""Bring events in from a SIEM, and send alerts out."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import queue
import re
import socket
import socketserver
import ssl
import threading
import time
import zlib
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlsplit

import httpx

from .llm import is_local

# type: (name, how it works, fields). A field is (key, label, required, secret).
TYPES = {
    "http": ("HTTP collector", "Splunk forwarders, Fluent Bit, Vector, Logstash or any script sends events here", []),
    "syslog": ("Syslog", "Firewalls, switches and servers send syslog over UDP and TCP", [
        ("port", "Port, 1024 or higher", True, False), ("allow", "Sender addresses, separated by commas", True, False)]),
    "splunk": ("Splunk", "Runs a saved search through the Splunk REST API", [
        ("url", "Management address, such as https://splunk:8089", True, False), ("token", "Bearer token", True, True),
        ("query", "Search, such as index=main sourcetype=linux_secure", True, False), ("ca", "CA certificate (PEM), if self-signed", False, False)]),
    "elastic": ("Elastic, OpenSearch or Wazuh", "Reads new documents from an index", [
        ("url", "Address, such as https://elastic:9200", True, False), ("index", "Index pattern: wazuh-findings-v5-* for Wazuh 5, wazuh-alerts-* for Wazuh 4", True, False),
        ("api_key", "API key (Elastic)", False, True), ("username", "Username (OpenSearch, Wazuh)", False, False),
        ("password", "Password", False, True), ("time_field", "Time field, @timestamp if empty", False, False),
        ("query", "Query string, all if empty", False, False), ("ca", "CA certificate (PEM), if self-signed", False, False)]),
    "sentinel": ("Microsoft Sentinel", "Runs a KQL query on a Log Analytics workspace", [
        ("tenant", "Tenant ID", True, False), ("client_id", "App (client) ID", True, False),
        ("client_secret", "Client secret", True, True), ("workspace", "Workspace ID", True, False),
        ("query", "KQL, such as SecurityEvent | where EventID == 4625", True, False)]),
}  # fmt: skip
BATCH = 500
MAX_BACK = 86_400  # after a long stop, start again from one day ago
WINDOW = 5000  # rows read from Splunk and Sentinel each time, most of them already seen


class ConnectorError(RuntimeError):
    pass


def check_config(kind: str, config: dict) -> dict:
    if kind not in TYPES:
        raise ConnectorError("Unknown source type")
    out = {}
    for key, label, required, _ in TYPES[kind][2]:
        value = str(config.get(key, "")).strip()
        if required and not value:
            raise ConnectorError(f"Fill in: {label}")
        out[key] = value
    if "url" in out:
        check_url(out["url"])
    if kind == "syslog":
        if not out["port"].isdigit() or not 1024 <= int(out["port"]) <= 65535:
            raise ConnectorError("Use a port from 1024 to 65535")
        try:
            for a in out["allow"].split(","):
                ipaddress.ip_network(a.strip())
        except ValueError:
            raise ConnectorError("Sender addresses must look like 10.0.0.5 or 10.0.0.0/24") from None
    if kind == "sentinel":
        for key in ("tenant", "client_id", "workspace"):
            if not re.fullmatch(r"[0-9a-fA-F-]{36}", out[key]):
                raise ConnectorError(f"{key} must be an ID such as 11111111-2222-3333-4444-555555555555")
    if out.get("ca"):
        try:
            ssl.create_default_context(cadata=out["ca"])
        except (ssl.SSLError, ValueError):
            raise ConnectorError("The CA certificate is not valid PEM") from None
    return out


def check_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username:
        raise ConnectorError("Use an address such as https://server:9200, with no username in it")
    if parts.hostname.startswith("169.254.") or parts.hostname.lower() in ("metadata.google.internal", "[fd00:ec2::254]"):
        raise ConnectorError("That address is reserved")
    if parts.scheme == "http" and not is_local(url):
        raise ConnectorError("Use https for servers outside your own network")


def _client(config: dict, transport: httpx.BaseTransport | None) -> httpx.Client:
    # Certificates are always checked. A private CA can be added, but checking cannot be turned off.
    verify: ssl.SSLContext | bool = True
    if config.get("ca"):
        verify = ssl.create_default_context(cadata=config["ca"])
        verify.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN  # the server's own certificate may be pasted
        verify.verify_flags &= ~ssl.VERIFY_X509_STRICT  # Python 3.13 rejects many home-made CAs otherwise
    return httpx.Client(timeout=60, verify=verify, transport=transport, follow_redirects=False)


def _ok(reply: httpx.Response) -> httpx.Response:
    code = reply.status_code
    if code == 200:
        return reply
    if m := re.search(r"AADSTS(\d+)", reply.text[:5000]):
        why = _ENTRA.get(m[1], "Microsoft Entra refused the sign-in")
        raise ConnectorError(f"{why} (AADSTS{m[1]})")
    raise ConnectorError({
        400: "The server did not accept the query or settings (HTTP 400)", 401: "The server refused the credentials (HTTP 401)",
        403: "The credentials work, but may not read this data (HTTP 403)", 429: "The server asked MaskHarbour to slow down (HTTP 429)",
        404: "Not found. Check the address, index or workspace ID (HTTP 404)",
    }.get(code, f"The server answered HTTP {code}"))  # fmt: skip


_ENTRA = {
    "7000215": "The client secret is wrong. Use its Value, not its Secret ID", "7000222": "The client secret has expired",
    "700016": "The client ID was not found in this tenant", "90002": "The tenant ID was not found", "900023": "The tenant ID is not valid",
}  # fmt: skip


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _window(cursor: str, late: int) -> tuple[float, float, Counter]:
    """Events can be indexed minutes after they happen, so each read goes back `late` seconds."""
    end = round(time.time() - 5, 3)
    if not cursor:
        return end - 900, end, Counter()
    state = json.loads(cursor)
    if not isinstance(state, dict):  # versions before 2.0.3 stored only a time
        return max(float(state), end - MAX_BACK), end, Counter()
    return max(state["at"] - late, end - MAX_BACK), end, Counter(state["seen"])


def _unseen(lines: list[str], end: float, seen: Counter, secret: str) -> tuple[list[str], str]:
    """Drop what the last read returned. Only keyed hashes are kept, never the text."""
    now: Counter = Counter()
    fresh = []
    for line in lines:
        key = hmac.new(secret.encode(), line.encode(), hashlib.sha256).hexdigest()[:20]
        now[key] += 1
        if now[key] > seen[key]:  # counted, so two identical events are both kept
            fresh.append(line)
    return fresh, json.dumps({"at": end, "seen": now, "full": len(lines) >= WINDOW})


def _splunk(c: httpx.Client, cfg: dict, cursor: str) -> tuple[list[str], str]:
    start, end, seen = _window(cursor, 600)
    query = cfg["query"] if cfg["query"].lstrip().startswith(("search ", "|")) else "search " + cfg["query"]
    ask = {"search": f"{query} | head {WINDOW}", "earliest_time": start, "latest_time": end, "output_mode": "json", "preview": "false"}
    for path in ("/services/search/v2/jobs/export", "/services/search/jobs/export"):  # the second is for Splunk before 9.0.1
        reply = c.post(cfg["url"].rstrip("/") + path, headers={"Authorization": f"Bearer {cfg['token']}"}, data=ask)
        if reply.status_code != 404:
            break
    _ok(reply)
    lines = []
    for row in reply.text.splitlines():
        item = json.loads(row) if row.strip() else {}
        if any(m.get("type") in ("FATAL", "ERROR") for m in item.get("messages") or []):
            raise ConnectorError("Splunk could not run the search. Try it in Splunk first")
        if (result := item.get("result")) and not item.get("preview"):
            lines.append(result.get("_raw") or json.dumps(result, ensure_ascii=False))
    return _unseen(lines, end, seen, cfg["token"])


LATE_MS = 10 * 60 * 1000


def _elastic(c: httpx.Client, cfg: dict, cursor: str) -> tuple[list[str], str]:
    """Read new documents. Some arrive late with an older time: a Wazuh 5 finding carries the time
    of its event. So the last ten minutes are read again each time, minus what was already seen."""
    state = json.loads(cursor) if cursor else {"at": int(time.time() * 1000) - 900_000, "seen": {}}
    field = cfg.get("time_field") or "@timestamp"
    since = max(state["at"] - (LATE_MS if cursor else 0), int(time.time() - MAX_BACK) * 1000)
    must: list[dict] = [{"range": {field: {"gte": since, "format": "epoch_millis"}}}]
    if cfg.get("query"):
        must.append({"query_string": {"query": cfg["query"]}})
    query: dict = {"bool": {"filter": must}}
    if state["seen"]:
        query["bool"]["must_not"] = [{"ids": {"values": list(state["seen"])}}]
    headers = {"Authorization": f"ApiKey {cfg['api_key']}"} if cfg.get("api_key") else {}
    auth = (cfg["username"], cfg["password"]) if cfg.get("username") else None
    reply = _ok(c.post(
        f"{cfg['url'].rstrip('/')}/{quote(cfg['index'], safe='*,-_.')}/_search", headers=headers, auth=auth,
        json={"size": BATCH, "sort": [{field: {"order": "asc", "unmapped_type": "date"}}], "query": query},
    ))  # fmt: skip
    hits, seen = reply.json()["hits"]["hits"], dict(state["seen"])
    for h in hits:
        at = int(h["sort"][0])
        seen[h["_id"]] = at // 1_000_000 if at > 10**15 else at  # date_nanos fields sort in nanoseconds
    newest = max([state["at"], *seen.values()])
    newest = min(newest, int(time.time() * 1000))  # a wrong clock must not skip everything after it
    seen = {k: v for k, v in seen.items() if v >= newest - LATE_MS}
    return [json.dumps(h["_source"], ensure_ascii=False) for h in hits], json.dumps({"at": newest, "seen": seen})


def _sentinel(c: httpx.Client, cfg: dict, cursor: str) -> tuple[list[str], str]:
    start, end, seen = _window(cursor, 1800)
    token = _ok(c.post(
        f"https://login.microsoftonline.com/{cfg['tenant']}/oauth2/v2.0/token",
        data={"grant_type": "client_credentials", "client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
              "scope": "https://api.loganalytics.io/.default"},
    )).json()["access_token"]  # fmt: skip
    table = _ok(c.post(
        f"https://api.loganalytics.io/v1/workspaces/{cfg['workspace']}/query", headers={"Authorization": f"Bearer {token}"},
        json={"query": f"{cfg['query'].rstrip().rstrip(';')}\n| take {WINDOW}", "timespan": f"{_iso(start)}/{_iso(end)}"},
    )).json()["tables"][0]  # fmt: skip
    names = [col["name"] for col in table["columns"]]
    lines = [
        json.dumps({k: v for k, v in zip(names, row, strict=False) if v not in (None, "")}, ensure_ascii=False)
        for row in table["rows"]
    ]
    return _unseen(lines, end, seen, cfg["client_secret"])


_PULL = {"splunk": _splunk, "elastic": _elastic, "sentinel": _sentinel}


def pull(kind: str, config: dict, cursor: str, transport: httpx.BaseTransport | None = None) -> tuple[list[str], str]:
    """Fetch new events. Returns them with the cursor for next time."""
    try:
        with _client(config, transport) as client:
            return _PULL[kind](client, config, cursor)
    except httpx.HTTPError as exc:
        if "mismatch" in str(exc) or "not valid for" in str(exc):
            raise ConnectorError("The server's certificate is for another name. Use the name or address written in it") from None
        if "CERTIFICATE_VERIFY_FAILED" in str(exc):
            raise ConnectorError("The server's certificate is not trusted. Paste its CA certificate into this source") from None
        raise ConnectorError(f"Could not connect ({type(exc).__name__}). Check the address, port and firewall") from None
    except (KeyError, IndexError, ValueError, TypeError):
        raise ConnectorError("The server sent an answer MaskHarbour does not understand") from None


def unzip(body: bytes, limit: int) -> bytes:
    """Many forwarders compress. The limit stops a small file from unpacking into a huge one."""
    try:
        d = zlib.decompressobj(47)  # gzip or zlib
        out = d.decompress(body, limit + 1)
    except zlib.error:
        raise ConnectorError("The compressed body could not be read") from None
    if len(out) > limit:
        raise ConnectorError("That is too large once unpacked")
    if not d.eof:
        raise ConnectorError("The compressed body is incomplete")
    return out


def parse_push(body: bytes) -> list[str]:
    """Read a push body: Splunk HEC events, JSON lines, a JSON array, or plain lines."""
    text = body.decode("utf-8", errors="replace").strip()
    decoder, at, items = json.JSONDecoder(), 0, []
    if text[:1] in "{[":
        try:
            while at < len(text):
                item, at = decoder.raw_decode(text, at)
                items += item if isinstance(item, list) else [item]
                while at < len(text) and text[at] in " \r\n\t,":
                    at += 1
        except json.JSONDecodeError:
            items = []
    if not items:
        return [x for x in text.splitlines() if x.strip()]
    out = []
    for item in items:
        if isinstance(item, dict) and "event" in item and set(item) <= {"event", "time", "host", "source", "sourcetype", "index", "fields"}:
            event = item["event"]
            if isinstance(event, dict):
                event = {**({"host": item["host"]} if "host" in item else {}), **event}
            elif "host" in item:
                event = f"host={item['host']} {event}"
            item = event
        out.append(item if isinstance(item, str) else json.dumps(item, ensure_ascii=False))
    return [x.replace("\n", " ") for x in out if x.strip()]


def frame(buf: bytes) -> tuple[int, int] | None:
    """Where the first whole message is. RFC 6587 allows a length in front, or a newline behind."""
    if m := re.match(rb"(\d{1,5}) (?=<)", buf):
        end = m.end() + int(m[1])
        return (m.end(), end) if len(buf) >= end else None
    if re.fullmatch(rb"\d{1,5} ?", buf):
        return None  # the rest of the length may still be on its way
    at = buf.find(b"\n")
    return (0, at) if at >= 0 else (0, 65_536) if len(buf) > 65_536 else None


class Syslog:
    """UDP and TCP listener. Syslog has no passwords, so only listed senders are accepted."""

    def __init__(self, host: str, port: int, allow: str, deliver, lost=lambda n: None):
        nets = [ipaddress.ip_network(a.strip()) for a in allow.split(",")]
        self._q: queue.Queue[str] = queue.Queue(maxsize=20_000)
        self._stop = threading.Event()
        self._dropped, self._lost = 0, lost
        q = self._q

        def allowed(address: str) -> bool:
            return any(ipaddress.ip_address(address) in n for n in nets)

        def put(line: bytes) -> None:
            text = line.decode("utf-8", errors="replace").strip("\0\r\n ")
            if text:
                try:
                    q.put_nowait(text.replace("\n", " "))
                except queue.Full:
                    self._dropped += 1

        class Udp(socketserver.BaseRequestHandler):
            def handle(self):
                if allowed(self.client_address[0]):
                    put(self.request[0])

        class Tcp(socketserver.BaseRequestHandler):
            def handle(self):
                if not allowed(self.client_address[0]):
                    return
                self.request.settimeout(3600)  # quiet devices keep the connection open
                buf = b""
                try:
                    while chunk := self.request.recv(65_536):
                        buf += chunk
                        while (cut := frame(buf)) is not None:
                            put(buf[cut[0] : cut[1]])
                            buf = buf[cut[1] :].lstrip(b"\r\n\0")
                except OSError:
                    pass
                put(buf)

        class TcpServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._servers = [socketserver.UDPServer((host, port), Udp)]
        self._servers[0].socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4_000_000)  # room for bursts
        try:
            self._servers.append(TcpServer((host, port), Tcp))
        except OSError:
            self._servers[0].server_close()
            raise
        for s in self._servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        threading.Thread(target=self._flush, args=(deliver,), daemon=True).start()

    def _flush(self, deliver) -> None:
        while not self._stop.wait(1):
            lines = []
            while len(lines) < 5000 and not self._q.empty():
                lines.append(self._q.get())
            if lines:
                deliver(lines)
            if self._dropped:
                n, self._dropped = self._dropped, 0
                self._lost(n)

    def close(self) -> None:
        self._stop.set()
        for s in self._servers:
            s.shutdown()
            s.server_close()


def notify(url: str, text: str, extra: dict, transport: httpx.BaseTransport | None = None) -> None:
    """Post an alert in the form each chat tool accepts."""
    check_url(url)
    host = (urlsplit(url).hostname or "").lower()
    body: dict = {"text": text, **extra}
    if host.endswith((".logic.azure.com", ".powerplatform.com", ".powerautomate.com", ".webhook.office.com")):  # Teams needs a card
        card = {"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "version": "1.4",
                "body": [{"type": "TextBlock", "text": text, "wrap": True}]}  # fmt: skip
        body = {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}
    elif host == "hooks.slack.com":
        body = {"text": text}
    elif host.endswith(("discord.com", "discordapp.com")):
        body = {"content": text}
    try:
        with httpx.Client(timeout=10, transport=transport, follow_redirects=False) as c:
            if c.post(url, json=body).status_code >= 300:
                raise ConnectorError("The webhook did not accept the message")
    except httpx.HTTPError as exc:
        raise ConnectorError(f"Could not reach the webhook ({type(exc).__name__})") from None


def today() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def days_back(n: int) -> list[str]:
    now = datetime.now()
    return [(now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(n - 1, -1, -1)]

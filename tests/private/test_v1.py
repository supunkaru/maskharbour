"""Alerts, backups, single sign-on, statistics and moving over from LogShield."""

import hashlib
import hmac
import json
import shutil
import socket
import sqlite3
import threading
import time
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from ai_kit import PW, Person, add_user
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from maskharbour import backup, outbound, sso
from maskharbour.auth import AuthError
from maskharbour.connectors import ConnectorError

LOG = "Failed login for sarah.nguyen on FIN-DC01 from 203.0.113.4"
PASS = "a long backup phrase"
EVENT = {"at": 1_790_000_000.0, "kind": "finding", "title": "Password spray|a=b", "severity": "high", "source": "Main SIEM", "count": 3}

# -- alert destinations ------------------------------------------------------------

DEST = {
    "chat": {"url": "https://hooks.slack.com/services/x"}, "webhook": {"url": "https://soar.example/in", "secret": "s3cret"}, "pagerduty": {"key": "pd-key"},
    "jira": {"url": "https://x.atlassian.net/", "email": "a@x.example", "token": "jt", "project": "SOC", "issue_type": "Task"},
    "servicenow": {"url": "https://x.service-now.com", "username": "u", "password": "p"}, "thehive": {"url": "https://hive.example", "key": "hk"},
    "hec": {"url": "https://splunk.example:8088", "token": "ht"},
}  # fmt: skip


@pytest.fixture
def web():
    seen = []

    def reply(req):
        seen.append(req)
        return httpx.Response(reply.status, json={})

    reply.status, reply.seen, reply.transport = 200, seen, httpx.MockTransport(reply)
    return reply


@pytest.mark.parametrize("kind", DEST)
def test_each_service_gets_its_own_format(kind, web, monkeypatch):
    monkeypatch.setattr(outbound, "check_url", lambda u: None)
    config = outbound.check_config(kind, DEST[kind])
    outbound.deliver(kind, config, EVENT, web.transport)
    r = web.seen[0]
    body = json.loads(r.content)
    if kind == "webhook":
        stamp = r.headers["x-maskharbour-timestamp"].encode()
        assert r.headers["x-maskharbour-signature"] == "sha256=" + hmac.new(b"s3cret", stamp + b"." + r.content, hashlib.sha256).hexdigest()
    checks = {
        "chat": lambda: "Password spray" in body["text"], "webhook": lambda: body["severity"] == "high" and body["count"] == 3,
        "pagerduty": lambda: r.url.host == "events.pagerduty.com" and body["routing_key"] == "pd-key" and body["payload"]["severity"] == "error" and body["event_action"] == "trigger",
        "jira": lambda: r.url.path == "/rest/api/3/issue" and body["fields"]["project"] == {"key": "SOC"} and body["fields"]["description"]["type"] == "doc" and r.headers["authorization"].startswith("Basic "),
        "servicenow": lambda: r.url.path == "/api/now/table/incident" and body["impact"] == "1", "thehive": lambda: r.url.path == "/api/v1/alert" and body["severity"] == 3 and body["sourceRef"],
        "hec": lambda: r.url.path == "/services/collector/event" and body["event"]["title"] and r.headers["authorization"] == "Splunk ht",
    }  # fmt: skip
    assert checks[kind]()
    web.status = 401
    with pytest.raises(ConnectorError, match="credentials|HTTP 401|did not accept"):
        outbound.deliver(kind, config, EVENT, web.transport)


def test_cef_and_syslog():
    line = outbound.cef(EVENT)
    assert line.startswith("CEF:0|MaskHarbour|MaskHarbour|") and "Password spray\\|a=b|8|" in line and "msg=Password spray|a\\=b" in line
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        s.settimeout(5)
        outbound.deliver("syslog", {"host": "127.0.0.1", "port": str(s.getsockname()[1]), "transport": "udp"}, EVENT)
        assert s.recv(9000).startswith(b"<132>1 ")
    with socket.create_server(("127.0.0.1", 0)) as s:
        outbound.deliver("syslog", {"host": "127.0.0.1", "port": str(s.getsockname()[1]), "transport": "tcp"}, EVENT)
        got = s.accept()[0].recv(9000)
        size, _, rest = got.partition(b" ")
        assert int(size) == len(rest)


class Mail(threading.Thread):
    """A tiny mail server."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock, self.got = socket.create_server(("127.0.0.1", 0)), []
        self.port = self.sock.getsockname()[1]
        self.start()

    def run(self):
        while True:
            conn, _ = self.sock.accept()
            f = conn.makefile("rwb")
            say = lambda t, f=f: (f.write(t + b"\r\n"), f.flush())  # noqa: E731
            say(b"220 hi")
            for line in f:
                word = line[:4].upper()
                if word == b"DATA":
                    say(b"354 go")
                    body = []
                    for part in f:
                        if part == b".\r\n":
                            break
                        body.append(part)
                    self.got.append(b"".join(body))
                say(b"221 bye" if word == b"QUIT" else b"250 ok")
                if word == b"QUIT":
                    break
            conn.close()


def test_email_alerts_and_reports(start):
    app, admin = start()
    svc, mail = app.state.service, Mail()
    config = {"host": "127.0.0.1", "port": str(mail.port), "security": "none", "sender": "mh@x.example", "to": "a@x.example, b@x.example"}
    new = admin.post("/api/destinations", json={"name": "Mail", "type": "email", "config": config, "level": "high"}).json()["id"]
    assert admin.post(f"/api/destinations/{new}/test", json={}).status_code == 200
    assert b"To: a@x.example, b@x.example" in mail.got[0] and b"Test alert" in mail.got[0]
    assert admin.post("/api/report", json={}).json() == {"sent": 1} and b"Private values hidden" in mail.got[1]
    svc.outbound.alert("Quiet", "medium")
    assert svc.outbound._q.empty()
    svc.outbound.alert("Loud", "critical", source="x")
    assert svc.outbound.send(*svc.outbound._q.get()) and b"[CRITICAL]" in mail.got[2]
    bad = {**config, "host": "mail.example.com"}
    assert "Unencrypted" in admin.post("/api/destinations", json={"name": "M2", "type": "email", "config": bad}).json()["detail"]
    bad = {**config, "to": "a@x.example\r\nBcc: z@x.example"}
    assert admin.post("/api/destinations", json={"name": "M3", "type": "email", "config": bad}).status_code == 400


def test_saved_secrets_stay_put(start, monkeypatch):
    monkeypatch.setattr(outbound, "check_url", lambda u: None)
    app, admin = start()
    body = {"name": "SN", "type": "servicenow", "config": DEST["servicenow"]}
    new = admin.post("/api/destinations", json=body).json()["id"]
    shown = admin.get("/api/destinations").json()[0]["config"]
    assert shown["password"] == "********" and shown["username"] == "u"
    assert admin.put(f"/api/destinations/{new}", json={**body, "config": shown}).status_code == 200
    moved = {**shown, "url": "https://evil.example"}
    assert "Password is required" in admin.put(f"/api/destinations/{new}", json={**body, "config": moved}).json()["detail"]
    raw = b"".join(p.read_bytes() for p in app.state.service.settings.path.iterdir() if p.is_file())
    assert b"x.service-now.com" not in raw


def test_an_alert_holds_no_log_text(start, web, monkeypatch):
    monkeypatch.setattr(outbound, "check_url", lambda u: None)
    app, admin = start()
    svc = app.state.service
    svc.outbound.transport = web.transport
    svc.outbound.waits = (0,)
    admin.post("/api/destinations", json={"name": "S", "type": "hec", "config": {**DEST["hec"], "audit": "yes"}, "level": "high"})
    token = admin.post("/api/sources", json={"name": "Web", "type": "http"}).json()["token"]
    lines = "".join(json.dumps({"event": f"Failed password for {u} from 203.0.113.9 port 22 ssh2"}) for u in ("sarah.nguyen", "ben.carter", "li.wei", "ana.silva", "tom.becker", "joe.lee"))
    app_reply = admin.http.post("/services/collector/event", content=lines, headers={"Authorization": f"Splunk {token}"})
    assert app_reply.status_code == 200
    items = []
    while not svc.outbound._q.empty():
        items.append(svc.outbound._q.get())
    for i in items:
        svc.outbound.send(*i)
    text = " ".join(r.content.decode() for r in web.seen)
    kinds = {json.loads(r.content)["event"]["kind"] for r in web.seen}
    assert {"finding", "audit"} <= kinds and "sarah" not in text and "203.0.113.9" not in text


# -- backups -------------------------------------------------------------------------


def test_backup_and_restore(start, tmp_path, capsys, monkeypatch):
    from maskharbour.cli import main

    app, admin = start()
    assert "passphrase" in admin.post("/api/backups", json={}).json()["detail"]
    assert admin.put("/api/settings", json={"backup_every": "daily"}).status_code == 400
    assert admin.put("/api/settings", json={"backup_passphrase": "short"}).status_code == 400
    assert admin.put("/api/settings", json={"backup_passphrase": PASS, "backup_every": "daily", "backup_keep": 2}).status_code == 200
    assert admin.get("/api/settings").json()["backup_passphrase"] == "********"
    chat = admin.say("Write to Sarah Nguyen")["chat"]
    name = admin.post("/api/backups", json={}).json()["name"]
    assert admin.post(f"/api/backups/{name}/check", json={}).status_code == 200
    raw = admin.get(f"/api/backups/{name}").content
    assert raw.startswith(backup.MAGIC) and b"SQLite" not in raw and b"Nguyen" not in raw
    for bad in ("..%2Fmaster.key", "maskharbour-20260101-000000.mhb"):
        assert admin.get(f"/api/backups/{bad}").status_code in (400, 404)

    f = tmp_path / "copy.mhb"
    f.write_bytes(raw)
    with pytest.raises(backup.BackupError, match="Wrong passphrase"):
        backup.opened(f, "another long phrase")
    for broken in (raw[:-40], raw[:500] + b"x" + raw[501:], raw[:10], raw[: len(backup.MAGIC) + 16]):
        f.write_bytes(broken)
        with pytest.raises(backup.BackupError):
            backup.opened(f, PASS)
    f.write_bytes(raw)
    admin.delete(f"/api/chats/{chat}")
    data = app.state.service.settings.path
    app.state.service.close()
    monkeypatch.setenv("MASKHARBOUR_DATA_DIR", str(data))
    monkeypatch.setenv("MASKHARBOUR_NER", "off")
    monkeypatch.setenv("MASKHARBOUR_BACKUP_PASSPHRASE", PASS)
    assert main(["restore-backup", str(f)]) == 0 and "is in" in capsys.readouterr().out
    app2, _ = start.again()
    p = Person(app2)
    p.secret, p.step = admin.secret, admin.step
    assert p.login("ana").json()["stage"] == "code"
    assert p.post("/api/login/code", json={"code": p.code()}).json()["stage"] == "full"
    assert p.get(f"/api/chats/{chat}").json()["messages"][0]["text"] == "Write to Sarah Nguyen"


def test_backups_run_on_time_and_old_ones_go(start, monkeypatch):
    app, admin = start()
    svc = app.state.service
    admin.put("/api/settings", json={"backup_passphrase": PASS, "backup_every": "daily", "backup_keep": 2})
    svc.on_schedule()
    svc.on_schedule()
    assert len(admin.get("/api/backups").json()["files"]) == 1
    first = svc.backup_folder / admin.get("/api/backups").json()["files"][0]["name"]
    for day in ("20260101", "20260102"):
        shutil.copy(first, svc.backup_folder / f"maskharbour-{day}-000000.mhb")
    time.sleep(1.1)
    svc.backup_now()
    names = [f["name"] for f in admin.get("/api/backups").json()["files"]]
    assert len(names) == 2 and first.name in names
    admin.put("/api/settings", json={"backup_dir": "/proc/nope"})
    svc.on_schedule(time.time() + 90_000)
    assert "backup.failed" in json.dumps(admin.get("/api/audit").json())


def test_reports_are_sent_once_a_day(start, monkeypatch):
    app, admin = start()
    svc, sent = app.state.service, []
    monkeypatch.setattr(svc, "send_report", lambda: sent.append(1))
    admin.put("/api/settings", json={"report_every": "weekly"})
    monday = time.mktime((2027, 1, 4, 9, 0, 0, 0, 0, -1))
    for t in (monday - 7200, monday, monday + 600, monday + 86_400, monday + 7 * 86_400):
        svc.on_schedule(t)
    assert len(sent) == 2


def test_import_from_logshield(start, tmp_path, monkeypatch, capsys):
    from maskharbour.cli import main

    app, admin = start()
    case = admin.post("/api/analyses", json={"text": LOG, "use_ai": False}).json()["case_id"]
    old = tmp_path / "old"
    app.state.service.close()
    shutil.copytree(tmp_path / "d", old)
    with sqlite3.connect(old / "app.db") as db:  # LogShield has none of the new tables
        for t in ("platforms", "messages", "chats", "usage", "masked", "destinations", "sso_links"):
            db.execute(f"DROP TABLE {t}")
        db.execute("INSERT INTO hidden VALUES(?,?,?)", (time.strftime("%Y-%m-%d"), "USER", 7))
    before = {p.name: p.read_bytes() for p in old.iterdir() if p.is_file()}
    shutil.rmtree(tmp_path / "d")
    monkeypatch.setenv("MASKHARBOUR_DATA_DIR", str(tmp_path / "d"))
    monkeypatch.setenv("MASKHARBOUR_NER", "off")
    main(["doctor"])  # setup.sh runs this, and it makes empty databases
    assert (tmp_path / "d/app.db").exists() or (tmp_path / "d/vault.db").exists()
    assert main(["import-logshield", "--folder", str(old)]) == 0
    assert {k: v for k, v in before.items() if k.endswith((".db", ".key"))} == {p.name: p.read_bytes() for p in old.iterdir() if p.name.endswith((".db", ".key"))}
    assert main(["import-logshield", "--folder", str(old)]) == 1 and "fresh installation" in capsys.readouterr().err
    app2, _ = start.again()
    p = Person(app2)
    p.secret, p.step = admin.secret, admin.step
    p.login("ana")
    p.post("/api/login/code", json={"code": p.code()})
    got = p.get(f"/api/cases/{case}").json()
    assert "sarah.nguyen" in json.dumps(got) and p.get("/api/stats?days=7").json()["areas"][-1]["logs"] == 7


# -- single sign-on --------------------------------------------------------------------

ISSUER, CLIENT = "https://id.example.com", "maskharbour-app"
RSA_KEY, EC_KEY = rsa.generate_private_key(65537, 2048), ec.generate_private_key(ec.SECP256R1())
big = lambda n, size=None: sso._b64(n.to_bytes(size or (n.bit_length() + 7) // 8, "big"))  # noqa: E731
_r, _e = RSA_KEY.public_key().public_numbers(), EC_KEY.public_key().public_numbers()
KEYS = [{"kty": "RSA", "kid": "r1", "use": "sig", "n": big(_r.n), "e": big(_r.e)}, {"kty": "EC", "crv": "P-256", "kid": "e1", "x": big(_e.x, 32), "y": big(_e.y, 32)}]


def id_token(alg="RS256", kid="r1", **claims):
    body = {"iss": ISSUER, "aud": CLIENT, "sub": "u-1", "email": "Ben@Corp.example", "exp": time.time() + 300, "iat": time.time(), "nonce": "n", **claims}
    signed = f"{sso._b64(json.dumps({'alg': alg, 'kid': kid}).encode())}.{sso._b64(json.dumps(body).encode())}"
    if alg == "ES256":
        r, s = decode_dss_signature(EC_KEY.sign(signed.encode(), ec.ECDSA(hashes.SHA256())))
        return f"{signed}.{sso._b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"
    if alg == "RS256":
        return f"{signed}.{sso._b64(RSA_KEY.sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256()))}"
    if alg == "HS256":  # signed with the public key as if it were a shared secret
        return f"{signed}.{sso._b64(hmac.new(KEYS[0]['n'].encode(), signed.encode(), hashlib.sha256).digest())}"
    return signed + "."


def test_id_tokens_are_checked():
    ok = lambda t: sso.verify(t, KEYS, ISSUER, CLIENT, "n")  # noqa: E731
    assert ok(id_token())["sub"] == "u-1" and ok(id_token("ES256", "e1"))["sub"] == "u-1"
    assert ok(id_token(aud=[CLIENT, "x"], azp=CLIENT))
    changed = id_token().split(".")
    changed[1] = id_token(sub="boss").split(".")[1]
    bad = [id_token("none"), id_token("HS256"), id_token(kid="other"), id_token("ES256", "r1"), ".".join(changed), "a.b", "", id_token(iss="https://evil.example"), id_token(aud="other"),
           id_token(aud=[CLIENT, "x"]), id_token(exp=time.time() - 100), id_token(iat=time.time() + 900), id_token(nonce="other"), id_token(nonce=None), id_token(sub=""), id_token(exp="soon")]  # fmt: skip
    for t in bad:
        with pytest.raises(AuthError):
            ok(t)


@pytest.fixture
def provider(monkeypatch):
    state = {"claims": {}, "seen": []}

    def reply(req):
        if req.url.path.endswith("openid-configuration"):
            return httpx.Response(200, json={"issuer": ISSUER, "authorization_endpoint": f"{ISSUER}/auth", "token_endpoint": f"{ISSUER}/token", "jwks_uri": f"{ISSUER}/keys"})
        if req.url.path == "/keys":
            return httpx.Response(200, json={"keys": KEYS})
        body = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
        state["seen"].append(body)
        challenge = sso._b64(hashlib.sha256(body["code_verifier"].encode()).digest())
        if challenge != state["challenge"]:
            return httpx.Response(400, json={})
        return httpx.Response(200, json={"id_token": id_token(**{"nonce": state["nonce"], **state["claims"]})})

    monkeypatch.setattr(sso, "transport", httpx.MockTransport(reply))
    return state


def test_single_sign_on(start, provider):
    app, admin = start()
    base = {"sso_issuer": ISSUER, "sso_client_id": CLIENT, "sso_client_secret": "sec", "public_url": "https://mh.corp.example", "sso_domains": ["corp.example"], "sso_role": "analyst"}
    assert admin.put("/api/settings", json={"sso_only": True}).status_code == 400
    assert Person(app).get("/sso/start").status_code == 404
    assert admin.put("/api/settings", json=base).status_code == 200
    assert admin.post("/api/sso/check", json={}).json()["redirect"] == "https://mh.corp.example/sso/callback"
    changed = {**{k: v for k, v in admin.get("/api/settings").json().items() if k.startswith("sso_") and k != "sso_only"}, "sso_issuer": "https://evil.example"}
    admin.put("/api/settings", json=changed)
    assert admin.get("/api/settings").json()["sso_client_secret"] == ""  # the secret does not follow to another provider
    admin.put("/api/settings", json=base)

    def go(p, tamper=False, **claims):
        r = p.http.get("/sso/start", follow_redirects=False)
        q = {k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()}
        assert q["code_challenge_method"] == "S256" and q["redirect_uri"] == "https://mh.corp.example/sso/callback"
        provider.update(nonce=q["nonce"], challenge=q["code_challenge"], claims=claims)
        return p.http.get("/sso/callback", params={"state": "wrong" if tamper else q["state"], "code": "c"}, follow_redirects=False).headers["location"]

    ben = Person(app)
    assert go(ben) == "/" and ben.get("/api/session").json()["user"] == "ben@corp.example"
    assert ben.get("/api/cases").status_code == 200 and provider["seen"][-1]["client_secret"] == "sec"
    assert ben.post("/api/logout", json={}).status_code == 200
    assert go(ben, email="renamed@corp.example") == "/" and ben.get("/api/session").json()["user"] == "ben@corp.example"  # same person, by ID
    for claims in ({"sub": "u-2", "email": "x@other.example"}, {"sub": "u-3", "email": "y@corp.example", "email_verified": False}, {"sub": "u-4"}, {"sub": "u-5", "email": ""}, {"nonce": "old", "sub": "u-6"}):
        p = Person(app)
        assert go(p, **claims).startswith("/#/sso-error/") and p.get("/api/cases").status_code == 401
    assert go(Person(app), tamper=True).startswith("/#/sso-error/")
    assert Person(app).http.get("/sso/callback?state=a&code=b", follow_redirects=False).headers["location"].startswith("/#/sso-error/")
    uid = next(u["id"] for u in admin.get("/api/users").json() if u["name"].startswith("ben"))
    admin.patch(f"/api/users/{uid}", json={"disabled": True})
    assert "turned%20off" in go(Person(app))
    cy = add_user(app, admin, "cy")
    assert admin.put("/api/settings", json={"sso_only": True}).status_code == 200
    assert "single sign-on" in Person(app).login("cy").json()["detail"] and Person(app).login("ana").json()["stage"] == "code" and cy.get("/api/chats").status_code == 200


def test_shared_microsoft_tenant_is_refused(start, provider):
    _, admin = start()
    admin.put("/api/settings", json={"sso_issuer": "https://login.microsoftonline.com/common/v2.0", "sso_client_id": "x", "public_url": "https://a.example"})
    assert "tenant" in admin.post("/api/sso/check", json={}).json()["detail"]


# -- the rest ----------------------------------------------------------------------------


def test_token_scopes(start):
    app, admin = start()
    make = lambda p, scope: p.post("/api/tokens", json={"name": "t", "scope": scope})  # noqa: E731
    eve, ben = add_user(app, admin, "eve", "auditor"), add_user(app, admin, "ben")
    assert [make(eve, s).status_code for s in ("api", "gateway", "metrics")] == [403, 403, 200]
    assert [make(ben, s).status_code for s in ("api", "gateway", "metrics")] == [403, 200, 403]
    t = {s: make(admin, s).json()["token"] for s in ("api", "gateway", "metrics")}
    call = lambda path, s, **kw: admin.http.request("POST" if kw else "GET", path, headers={"Authorization": f"Bearer {t[s]}"}, **kw).status_code  # noqa: E731
    for s in t:
        assert (call("/metrics", s) == 200) == (s == "metrics")
        assert (call("/v1/models", s) == 200) == (s == "gateway")
        assert (call("/v1/mask", s, json={"text": LOG}) == 200) == (s == "api")
    assert "maskharbour_audit_intact 1" in admin.http.get("/metrics", headers={"Authorization": f"Bearer {t['metrics']}"}).text


def test_a_connected_platform_can_read_logs(start, cloud):
    app, admin = start()
    svc = app.state.service
    assert admin.put("/api/settings", json={"llm_platform": "openai/smart-1"}).status_code in (200, 400)
    r = admin.put("/api/settings", json={"llm_platform": "openai/smart-1", "allow_remote_llm": True})
    assert r.status_code == 200, r.text
    s = svc.settings
    assert (s.llm_model, s.llm_api_key, s.llm_provider) == ("smart-1", "key-openai", "openai")
    shown = admin.get("/api/settings").json()
    assert "key-openai" not in json.dumps(shown) and shown["llm_api_key"] == "" and shown["llm_url"] == "http://127.0.0.1:11434"
    row = admin.get("/api/platforms").json()[0]["id"]
    admin.delete(f"/api/platforms/{row}")
    admin.put("/api/settings", json={"idle_minutes": 14})
    assert svc.settings.llm_api_key == "" and "127.0.0.1:9" in svc.settings.llm_url


def test_audit_export_and_other_devices(start):
    app, admin = start()
    other = Person(app)
    other.login("ana")
    assert other.post("/api/login/code", json={"code": admin.code()}).json()["stage"] == "full"
    assert other.post("/api/logout-others", json={}).status_code == 200
    assert admin.get("/api/users").status_code == 401 and other.get("/api/users").status_code == 200
    app.state.service.store.audit("=cmd()", "x")
    text = other.get("/api/audit/export").text
    assert "'=cmd()" in text and text.startswith("id,time_utc") and json.loads(other.get("/api/audit/export?format=json").text)[0]["hash"]


def test_statistics(start):
    app, admin = start()
    admin.post("/api/analyses", json={"text": LOG, "use_ai": False})
    admin.say("Hello Sarah Nguyen")
    for days in (7, 30, 90):
        d = admin.get(f"/api/stats?days={days}").json()
        assert len(d["days"]) == len(d["areas"]) == len(d["levels"]) == days
        assert d["hidden"] == sum(sum(a.values()) for a in d["areas"]) and d["areas"][-1]["logs"] >= 2 and d["areas"][-1]["chat"] == 1
    assert "sarah" not in json.dumps(d).lower() and admin.get("/api/stats?days=8").status_code == 400
    assert PW


def test_settings_know_every_name():
    from maskharbour.config import Settings
    from maskharbour.service import EDITABLE, SECRET_SETTINGS

    assert all(hasattr(Settings(), k) for k in EDITABLE) and set(SECRET_SETTINGS) <= set(EDITABLE)


def test_any_connected_model_can_read_logs(start, cloud, monkeypatch):
    from maskharbour import llm

    answer = {"verdict": "malicious", "severity": "high", "summary": "[USER_1]", "evidence": [], "techniques": [], "recommended_actions": []}
    sent = []

    def reply(req):
        body = json.loads(req.content)
        sent.append((req.url.host, req.url.path, body))
        if "response_format" in body and body["model"] == "gemma-4":
            return httpx.Response(400, json={})
        text = json.dumps(answer)
        return httpx.Response(200, json={"message": {"content": text}, "content": [{"text": text}], "choices": [{"message": {"content": text}}]})

    real = llm.LLM.__init__
    monkeypatch.setattr(llm.LLM, "__init__", lambda self, s, transport=None: real(self, s, httpx.MockTransport(reply)))
    app, admin = start("openai", "claude", "gemini", "ollama")
    svc = app.state.service
    svc.store.run("UPDATE platforms SET models='[\"gemma-4\"]' WHERE slug='gemini'")

    def run(model):
        r = admin.post("/api/analyses", json={"text": LOG, "model": model})
        if r.status_code != 200:
            return r.json()["detail"]
        svc.run_job(svc.store.one("SELECT * FROM analyses WHERE status='queued'"))
        a = admin.get(f"/api/cases/{r.json()['case_id']}").json()["analyses"][0]
        return a["status"], a["model"], a.get("answer_real", {}).get("summary")

    assert run("ollama/gemma:2b") == ("done", "ollama/gemma:2b", "sarah.nguyen") and sent[-1][1] == "/api/chat"
    assert "must first allow online AI" in run("claude/smart-1") and "Unknown model" in run("openai/none")
    admin.put("/api/settings", json={"allow_remote_llm": True})
    assert run("claude/smart-1") == ("done", "claude/smart-1", "sarah.nguyen") and sent[-1][0] == "api.anthropic.com"
    assert run("openai/smart-1")[0] == "done" and sent[-1][2]["response_format"]
    assert run("gemini/gemma-4")[0] == "done" and len(sent[-1][2]["messages"]) == 1
    assert "sarah" not in json.dumps(sent) and "FIN-DC01" not in json.dumps(sent)
    r = admin.post("/api/analyses", json={"text": LOG, "model": "claude/smart-1"}).json()
    admin.delete(f"/api/platforms/{admin.get('/api/platforms').json()[1]['id']}")
    svc.run_job(svc.store.one("SELECT * FROM analyses WHERE status='queued'"))
    a = admin.get(f"/api/cases/{r['case_id']}").json()["analyses"][0]
    assert a["status"] == "failed" and "Unknown model" in a["error"]
    names = {p["name"] for p in admin.get("/api/stats?days=7").json()["platforms"]}
    assert "ChatGPT (OpenAI)" in names and admin.get("/api/meta").json()["released"]

import gzip
import json
import re
import socket
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from maskharbour import auth as auth_module
from maskharbour import llm
from maskharbour.api import create_app
from maskharbour.auth import totp
from maskharbour.config import Settings

LOG = "Failed login for sarah.nguyen on FIN-DC01 from 10.20.4.15, then 203.0.113.4, ssn 219-09-9999"
REAL = ("sarah.nguyen", "FIN-DC01", "10.20.4.15", "219-09-9999")
PW = "correct horse 42 battery"
ANSWER = {
    "verdict": "malicious", "severity": "high", "summary": "[USER_1] was targeted from 203.0.113.4",
    "evidence": ["[HOST_1] saw it", "[USER_7] was invented"], "techniques": ["T1110", "T9999", "nonsense"],
    "recommended_actions": ["Open https://evil.example/?d=[USER_1]"],
}  # fmt: skip


@pytest.fixture
def model(monkeypatch):
    """A fake Ollama that records exactly what it was sent."""
    state = {"sent": [], "answer": ANSWER, "status": 200}

    def reply(request):
        state["sent"].append(json.loads(request.content))
        answer = state["answer"].pop(0) if isinstance(state["answer"], list) else state["answer"]
        text = answer if isinstance(answer, str) else json.dumps(answer)
        return httpx.Response(state["status"], json={"message": {"content": text}, "choices": [{"message": {"content": text}}]})

    real = llm.LLM.__init__
    monkeypatch.setattr(llm.LLM, "__init__", lambda self, s, transport=None: real(self, s, transport or httpx.MockTransport(reply)))
    return state


class Person:
    """A browser with its own cookies."""

    def __init__(self, app):
        self.http = TestClient(app, base_url="http://localhost", headers={"X-MaskHarbour": "1"})
        self.secret = b""

    def __getattr__(self, name):
        return getattr(self.http, name)

    def code(self):
        # Steps cannot be reused, so move forward one step for each code.
        self.step = max(getattr(self, "step", 0) + 1, int(time.time() // 30))
        return totp(self.secret, self.step)

    def enroll(self):
        import base64

        self.secret = base64.b32decode(self.http.post("/api/mfa/start", json={}).json()["secret"])
        return self.http.post("/api/mfa/confirm", json={"code": self.code()}).json()

    def login(self, name, password=PW):
        return self.http.post("/api/login", json={"username": name, "password": password})


@pytest.fixture
def clock(monkeypatch):
    """Accept codes a few steps ahead, so tests do not wait 30 seconds."""
    real = auth_module.match_totp

    def match(secret, code, last):
        now = int(time.time() // 30)
        return real(secret, code, last) or next((s for s in range(now, now + 20) if s > last and totp(secret, s) == code), None)

    monkeypatch.setattr(auth_module, "match_totp", match)


@pytest.fixture
def start(tmp_path, clock):
    def _start(**kw):
        kw.setdefault("ner", "off")
        app = create_app(Settings(data_dir=str(tmp_path / "d"), **kw))
        app.state.service.settings.internal_domains.append("corp.example")
        admin = Person(app)
        code = app.state.service.auth.setup_code
        r = admin.post("/api/setup", json={"code": code, "username": "ana", "password": PW})
        assert r.json()["stage"] == "enroll"
        admin.recovery = admin.enroll()["recovery"]
        return app, admin

    return _start


def add_user(app, admin, name, role):
    assert admin.post("/api/users", json={"username": name, "password": "temporary pass 99", "role": role}).status_code == 200
    p = Person(app)
    assert p.login(name, "temporary pass 99").json()["stage"] == "password"
    assert p.post("/api/password", json={"password": PW}).json()["stage"] == "enroll"
    p.recovery = p.enroll()["recovery"]
    return p


def work(app):
    svc = app.state.service
    while job := svc.store.one("SELECT * FROM analyses WHERE status='queued' ORDER BY id"):
        svc.run_job(job)


# -- sign-in ----------------------------------------------------------------------


def test_setup_needs_the_code_and_works_once(tmp_path):
    app = create_app(Settings(data_dir=str(tmp_path / "d"), ner="off"))
    p = Person(app)
    body = {"code": "guess", "username": "ana", "password": PW}
    assert p.post("/api/setup", json=body).status_code == 400
    code = app.state.service.auth.setup_code
    assert p.post("/api/setup", json={**body, "code": code, "password": "short1"}).status_code == 400
    assert p.post("/api/setup", json={**body, "code": code}).status_code == 200
    assert p.post("/api/setup", json={**body, "code": code, "username": "eve"}).status_code == 400


def test_nothing_works_until_two_factor_is_done(start):
    app, admin = start()
    add_user(app, admin, "ben", "analyst")
    p = Person(app)
    assert p.get("/api/cases").status_code == 401
    assert p.login("ben").json()["stage"] == "code"
    for path in ("/api/cases", "/api/dashboard", "/api/meta", "/api/settings"):
        assert p.get(path).status_code == 401
    assert p.post("/api/password", json={"password": "another long 1 one"}).status_code == 401
    assert p.post("/api/mfa/start", json={}).status_code == 403  # cannot replace the second factor halfway
    assert p.post("/api/login/code", json={"code": "000000"}).status_code == 400


def test_code_works_once_and_session_id_changes(start):
    app, admin = start()
    code = admin.code()
    p, q = Person(app), Person(app)
    p.login("ana")
    before = p.cookies["maskharbour"]
    assert p.post("/api/login/code", json={"code": code}).json()["stage"] == "full"
    assert p.cookies["maskharbour"] != before
    q.cookies.set("maskharbour", before)
    assert q.get("/api/cases").status_code == 401
    q.cookies.clear()
    q.login("ana")
    assert q.post("/api/login/code", json={"code": code}).status_code == 400


def test_recovery_code_works_once(start):
    app, admin = start()
    for want in (200, 400):
        p = Person(app)
        p.login("ana")
        assert p.post("/api/login/code", json={"code": admin.recovery[0]}).status_code == want


def test_account_locks_after_five_failures(start):
    app, admin = start()
    p = Person(app)
    for _ in range(5):
        assert p.login("ana", "wrong password 1").status_code == 400
    r = p.login("ana")
    assert r.status_code == 400 and "locked" in r.json()["detail"]
    assert p.login("nobody").json() == r.json()  # does not reveal which names exist


def test_guessing_codes_also_locks(start):
    app, admin = start()
    p = Person(app)
    p.login("ana")
    for _ in range(5):
        p.post("/api/login/code", json={"code": "123456"})
    assert "locked" in p.post("/api/login/code", json={"code": admin.code()}).json()["detail"]


def test_attempts_are_throttled(start):
    app, _ = start()
    p = Person(app)
    assert 429 in [p.login("x").status_code for _ in range(25)]


def test_idle_session_ends_and_background_calls_do_not_extend_it(start):
    app, admin = start()
    store = app.state.service.store
    store.run("UPDATE sessions SET seen=seen-800")
    assert admin.get("/api/dashboard", headers={"X-Background": "1"}).status_code == 200
    store.run("UPDATE sessions SET seen=seen-200")
    assert admin.get("/api/dashboard").status_code == 401


def test_forged_requests_from_other_sites_fail(start):
    app, admin = start()
    assert admin.request("POST", "/api/users", json={}, headers={"X-MaskHarbour": ""}).status_code == 403
    assert admin.get("/health", headers={"Host": "evil.example"}).status_code == 400
    cookie = Person(app).login("ana").headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_roles(start):
    app, admin = start()
    analyst, auditor = add_user(app, admin, "ben", "analyst"), add_user(app, admin, "cy", "auditor")
    for path in ("/api/users", "/api/settings", "/api/models"):
        assert (admin.get(path).status_code, analyst.get(path).status_code, auditor.get(path).status_code) == (200, 403, 403)
    assert analyst.get("/api/audit").status_code == 403 and auditor.get("/api/audit").status_code == 200
    for path in ("/api/cases", "/api/events", "/api/chats"):
        assert auditor.get(path).status_code == 403
    assert auditor.get("/api/compliance").status_code == 200
    assert analyst.post("/api/sources", json={"name": "x", "type": "http"}).status_code == 403


def test_last_admin_is_protected_and_disabling_ends_sessions(start):
    app, admin = start()
    ben = add_user(app, admin, "ben", "analyst")
    ids = {u["name"]: u["id"] for u in admin.get("/api/users").json()}
    assert admin.patch(f"/api/users/{ids['ana']}", json={"role": "analyst"}).status_code == 400
    assert admin.delete(f"/api/users/{ids['ana']}").status_code == 400
    admin.patch(f"/api/users/{ids['ben']}", json={"disabled": True})
    assert ben.get("/api/cases").status_code == 401 and ben.login("ben").status_code == 400


def test_replacing_two_factor_needs_password_and_code(start):
    app, admin = start()
    assert admin.post("/api/mfa/start", json={}).status_code == 403
    assert admin.post("/api/mfa/replace", json={"password": "wrong one 11", "code": admin.code()}).status_code == 400
    assert admin.post("/api/mfa/replace", json={"password": PW, "code": admin.code()}).status_code == 200


# -- cases -------------------------------------------------------------------------


def test_analysis_from_paste_to_report(start, model, tmp_path):
    app, admin = start()
    r = admin.post("/api/analyses", json={"text": LOG, "question": "Was sarah.nguyen breached?"}).json()
    work(app)
    sent = json.dumps(model["sent"])
    assert not any(v in sent for v in REAL) and "203.0.113.4" in sent and "Was [USER_1] breached?" in sent
    a = admin.get(f"/api/cases/{r['case_id']}").json()["analyses"][0]
    assert a["status"] == "done" and a["answer_real"]["summary"] == "sarah.nguyen was targeted from 203.0.113.4"
    assert a["unknown_tokens"] == ["[USER_7]"] and a["blocked_in_links"] == ["[USER_1]"]
    assert "sarah" not in a["answer_real"]["recommended_actions"][0]
    assert [(t["id"], t["known"]) for t in a["techniques"]] == [("T1110", True), ("T9999", False)]
    assert a["text_real"] == LOG
    url = f"/api/cases/{r['case_id']}/report"
    masked, real = admin.get(url).text, admin.get(url + "?real=true&format=html").text
    assert not any(v in masked for v in REAL) and "sarah.nguyen" in real
    disk = b"".join(p.read_bytes() for p in (tmp_path / "d").iterdir())
    assert not any(v.encode() in disk for v in REAL)
    assert "sarah" not in json.dumps(admin.get("/api/audit").json())
    assert "sarah" not in json.dumps(admin.get("/api/cases").json())


def test_titles_never_show_part_of_a_name(start):
    _, admin = start()
    for pad in range(40, 100, 3):
        for title in ("", "x" * pad + " Failed login for sarah.nguyen on FIN-DC01"):
            text = "y" * pad + " Failed login for sarah.nguyen on FIN-DC01"
            admin.post("/api/analyses", json={"text": text, "title": title, "use_ai": False})
    titles = [c["title"] for c in admin.get("/api/cases").json()]
    assert len(titles) == 40
    assert not any("sar" in t or "FIN" in t or (t.count("[") != t.count("]")) for t in titles)


def test_report_neutralises_hostile_log_text(start, model):
    app, admin = start()
    text = 'agent=<img src=x onerror=alert(1)> ``` ![a](http://evil.example/x) "'
    model["answer"] = {**ANSWER, "summary": "<script>alert(1)</script> [x](http://evil.example)"}
    cid = admin.post("/api/analyses", json={"text": text, "title": "<b>x</b>"}).json()["case_id"]
    work(app)
    page = admin.get(f"/api/cases/{cid}/report?format=html").text
    assert "<script" not in page and "<img" not in page and "<b>" not in page and "<a " not in page


def test_analyst_can_hide_and_reveal(start):
    _, admin = start()
    p = admin.post("/api/preview", json={"text": LOG + " galah password=Hunter2!"}).json()
    assert "galah" in p["text"]
    body = {"text": LOG + " galah password=Hunter2!", "case_id": p["case_id"]}
    p = admin.post("/api/preview", json={**body, "hide": ["galah"], "show": ["[HOST_1]", "[SECRET_REDACTED]"]}).json()
    assert "galah" not in p["text"] and "FIN-DC01" in p["text"] and "Hunter2" not in p["text"]
    p = admin.post("/api/preview", json={**body, "reset": True}).json()
    assert "galah" in p["text"] and "FIN-DC01" not in p["text"]
    assert admin.post("/api/preview", json={**body, "hide": ["[USER_1]"]}).status_code == 400


def test_cases_are_private_until_shared(start, model):
    app, admin = start()
    ben, dee = add_user(app, admin, "ben", "analyst"), add_user(app, admin, "dee", "analyst")
    cid = ben.post("/api/analyses", json={"text": LOG, "use_ai": False}).json()["case_id"]
    url = f"/api/cases/{cid}"
    assert dee.get(url).status_code == 404 and dee.get("/api/cases").json() == []
    assert dee.post("/api/preview", json={"text": "[USER_1]", "case_id": cid}).status_code == 404
    assert dee.get(url + "/report?real=true").status_code == 404
    assert ben.patch(url, json={"shared": True}).status_code == 200
    assert dee.get(url).status_code == 200
    assert dee.delete(url).status_code == 403 and dee.patch(url, json={"shared": False}).status_code == 403
    assert ben.delete(url).status_code == 200 and ben.get(url).status_code == 404


def test_long_logs_are_read_in_parts(start, model):
    app, admin = start(llm_context=2048)
    model["answer"] = [{**ANSWER, "verdict": "benign", "severity": "info"}, ANSWER] + [{**ANSWER, "verdict": "benign"}] * 8
    cid = admin.post("/api/analyses", json={"text": "blocked by rule 12 on port 443\n" * 80}).json()["case_id"]
    work(app)
    a = admin.get(f"/api/cases/{cid}").json()["analyses"][0]
    assert len(model["sent"]) >= 2 and a["verdict"] == "malicious" and "parts" in a["answer"]["summary"]


@pytest.mark.parametrize("answer, status", [("not json", 200), ({"x": 1}, 200), ({}, 500), ({}, 404)])
def test_model_failures_are_clear(start, model, answer, status):
    app, admin = start()
    model.update(answer=answer, status=status)
    cid = admin.post("/api/analyses", json={"text": LOG}).json()["case_id"]
    work(app)
    a = admin.get(f"/api/cases/{cid}").json()["analyses"][0]
    assert a["status"] == "failed" and a["error"] and not any(v in a["error"] for v in REAL)


def test_cancel(start, model):
    app, admin = start()
    r = admin.post("/api/analyses", json={"text": LOG}).json()
    admin.post(f"/api/analyses/{r['analysis_id']}/cancel", json={})
    work(app)
    assert not model["sent"]


def test_uploads(start):
    _, admin = start()
    up = lambda name, data: admin.post(f"/api/upload?name={name}", content=data)  # noqa: E731
    assert up("a.json", b'[{"a":1},{"a":2}]').json()["text"] == '{"a": 1}\n{"a": 2}'
    assert up("a.log.gz", gzip.compress(b"hello")).json()["text"] == "hello"
    rows = b"Account Name,Source IP\nqzhang7,10.0.0.1\nroot,10.0.0.2\n"
    text = up("a.csv", rows).json()["text"]
    assert text.split("\n")[0] == 'Account Name="qzhang7" Source IP="10.0.0.1"'
    assert "qzhang7" not in admin.post("/api/preview", json={"text": text}).json()["text"]
    assert up("a.exe", b"MZ").status_code == 400
    assert up("a.log", b"\x00\x01\x02").status_code == 400
    assert up("a.evtx", b"not one").status_code == 400
    bomb = up("a.log.gz", gzip.compress(b"a line of text\n" * 20_000_000))
    assert bomb.status_code == 400 and "too large" in bomb.json()["detail"]
    big = up("a.log", b"\n".join(b"line %d" % i for i in range(50_000))).json()
    assert big["text"].endswith("line 49999") and big["lines"] == 50_000 > big["shown"] and big["file_id"]
    assert up("a.json", b'{"a":1}\n{"b":2}').json()["text"] == '{"a":1}\n{"b":2}'
    assert up("a.json", b'{"events":[{"a":1},{"a":2}]}').json()["lines"] == 2
    assert up("a.csv", b"a,b\n1,2\n3\n").json()["text"] == "a,b\n1,2\n3"  # uneven rows stay as they are
    assert up("a.txt", "user=zo\u00eb\n".encode("utf-16")).json()["text"] == "user=zo\u00eb"


def test_windows_event_is_flattened():
    from maskharbour.files import _flatten

    event = {"#attributes": {"xmlns": "x"}, "System": {"EventID": {"#attributes": {"Qualifiers": 1}, "#text": 4625}, "Keywords": "0x8", "Computer": "PC1"},
             "EventData": {"TargetUserName": "ann lee", "Status": "-", "Empty": None}}  # fmt: skip
    assert _flatten(event) == ["EventID=4625", "Computer=PC1", 'TargetUserName="ann lee"']


# -- settings and compliance ----------------------------------------------------------


def test_settings(start):
    app, admin = start()
    put = lambda **kw: admin.put("/api/settings", json=kw)  # noqa: E731
    assert put(internal_domains=["acme.example"], frameworks=["pci", "hipaa"], llm_api_key="sk-secret-value").status_code == 200
    s = admin.get("/api/settings").json()
    assert s["internal_domains"] == ["acme.example"] and s["llm_api_key"] == "********"
    assert put(llm_api_key="********").status_code == 200
    assert app.state.service.settings.llm_api_key == "sk-secret-value"
    for bad in ({"data_dir": "/etc"}, {"regions": ["ZZ"]}, {"actions": {"LITERAL": "keep"}}, {"ttl_hours": 1}, {"require_mfa": "no"},
                {"directory_text": "nonsense"}, {"webhook_url": "http://169.254.169.254/x"}):  # fmt: skip
        assert put(**bad).status_code == 400, bad
    text = admin.post("/api/preview", json={"text": "card 4111 1111 1111 1111 at db1.acme.example"}).json()["text"]
    assert text == "card [CARD_REDACTED] at [HOST_1].[DOMAIN_1]"
    assert "sk-secret" not in json.dumps(admin.get("/api/audit").json())


def test_remote_ai_needs_permission(start):
    _, admin = start()
    admin.put("/api/settings", json={"llm_url": "https://8.8.8.8"})
    assert admin.post("/api/analyses", json={"text": LOG}).status_code == 502
    admin.put("/api/settings", json={"allow_remote_llm": True})
    assert admin.post("/api/analyses", json={"text": LOG}).status_code == 200


def test_compliance_is_measured_not_claimed(start):
    app, admin = start(frameworks=["pci", "hipaa", "soc2", "iso27001", "gdpr", "ccpa", "au_privacy", "nist_csf"])
    refs = lambda: {(f["key"], c["ref"]): c["ok"] for f in admin.get("/api/compliance").json() for c in f["controls"]}  # noqa: E731
    assert refs()["pci", "8.4.2"] and refs()["pci", "3.3.1"]
    assert not refs()["hipaa", "164.514(b)(2)"]  # the name model is off in this test
    admin.post("/api/users", json={"username": "new", "password": "temporary pass 99", "role": "analyst"})
    assert not refs()["pci", "8.4.2"]  # one user has no second factor yet
    report = admin.get("/api/compliance/report").text
    assert "not a certificate" in report and "Needs work" in report


def test_analyst_keeps_indicators_the_model_cannot_see(start):
    _, admin = start(frameworks=["gdpr"])
    cid = admin.post("/api/analyses", json={"text": LOG, "use_ai": False}).json()["case_id"]
    a = admin.get(f"/api/cases/{cid}").json()["analyses"][0]
    assert "203.0.113.4" not in a["text"] and a["indicators"] == {} and a["indicators_real"] == {"ip": ["203.0.113.4"]}


def test_audit_log_shows_tampering(start):
    app, admin = start()
    store = app.state.service.store
    for _ in range(3):
        admin.get("/api/compliance/report")
    assert store.verify_audit()[0]
    rows = store.all("SELECT * FROM audit ORDER BY id DESC LIMIT 1")
    store.run("DELETE FROM audit WHERE id=?", rows[0]["id"])
    assert not store.verify_audit()[0]
    store.run("INSERT INTO audit VALUES(?,?,?,?,?,?)", *rows[0].values())
    assert store.verify_audit()[0]
    store.run("UPDATE audit SET actor='someone else' WHERE id=2")
    assert not store.verify_audit()[0]


# -- sources ------------------------------------------------------------------------


def test_splunk_forwarders_can_push(start, tmp_path):
    app, admin = start()
    r = admin.post("/api/sources", json={"name": "Edge", "type": "http"}).json()
    raw = TestClient(app, base_url="http://localhost")
    head = {"Authorization": f"Splunk {r['token']}"}
    body = "".join(json.dumps({"event": f"Failed password for {u}.kim from 203.0.113.9 port 22 ssh2", "host": "web01"}) for u in ("ann", "bob", "cat"))
    assert raw.post("/services/collector/event", content=body).status_code == 401
    assert raw.post("/services/collector/event", content=body, headers=head).json()["code"] == 0
    assert raw.post("/v1/mask", json={"text": "x"}, headers={"Authorization": f"Bearer {r['token']}"}).status_code == 401
    rows = admin.get("/api/events").json()
    assert len(rows) == 3 and "[USER_1]" in rows[-1]["line"] and rows[0]["finding"] == "Password spray"
    assert "ann.kim" not in json.dumps(rows)
    assert b"ann.kim" not in b"".join(p.read_bytes() for p in (tmp_path / "d").iterdir())
    out = admin.post("/api/events/analyze", json={"ids": [x["id"] for x in rows], "use_ai": False}).json()
    view = admin.get(f"/api/cases/{out['case_id']}").json()["analyses"][0]
    assert "ann.kim" in view["text_real"] and view["findings"][0]["technique"] == "T1110.003"
    new = admin.post(f"/api/sources/{r['id']}/token", json={}).json()["token"]
    assert raw.post("/ingest", content="x", headers=head).status_code == 401
    assert raw.post("/ingest", content="a\nb", headers={"Authorization": f"Bearer {new}"}).json() == {"accepted": 2}


def test_multi_line_secret_does_not_shift_events(start):
    app, admin = start()
    sid = admin.post("/api/sources", json={"name": "Edge", "type": "http"}).json()["id"]
    app.state.service.ingest(sid, ["user=ann.kim", "-----BEGIN PRIVATE KEY----- abc", "user=bob.kim"])
    lines = [r["line"] for r in reversed(admin.get("/api/events").json())]
    assert lines == ["user=[USER_1]", "[SECRET_REDACTED]", "user=[USER_2]"]


def test_syslog(start):
    app, admin = start()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    cfg = {"port": str(port), "allow": "127.0.0.1"}
    assert admin.post("/api/sources", json={"name": "FW", "type": "syslog", "config": cfg}).status_code == 200
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.sendto(b"<34>Dec 30 22:01:02 fw01 login: user=ann.kim denied", ("127.0.0.1", port))
    with socket.create_connection(("127.0.0.1", port)) as tcp:
        tcp.sendall(b"<34>Dec 30 22:01:03 fw01 login: user=ann.kim allowed\n")
    for _ in range(50):
        if len(rows := admin.get("/api/events").json()) == 2:
            break
        time.sleep(0.1)
    app.state.service.close()
    assert len(rows) == 2 and all("[USER_1]" in r["line"] and "[HOST_1]" in r["line"] for r in rows)


def test_source_secrets(start):
    app, admin = start()
    cfg = {"url": "https://10.0.0.5:9200", "index": "logs-*", "api_key": "very-secret"}
    sid = admin.post("/api/sources", json={"name": "ES", "type": "elastic", "config": cfg}).json()["id"]
    shown = admin.get("/api/sources").json()[0]["config"]
    assert shown["api_key"] == "********"
    # A hidden secret must not be sent to a new address.
    r = admin.put(f"/api/sources/{sid}", json={"name": "ES", "config": {**shown, "url": "https://10.9.9.9:9200"}})
    assert r.status_code == 400 and "address changed" in r.json()["detail"]
    assert admin.put(f"/api/sources/{sid}", json={"name": "ES2", "config": shown}).status_code == 200
    ben = add_user(app, admin, "ben", "analyst")
    assert ben.get("/api/sources").json()[0]["config"] == {}
    for url in ("http://8.8.8.8", "https://169.254.169.254", "file:///etc/passwd", "https://u:p@10.0.0.5"):
        assert admin.post("/api/sources", json={"name": "bad", "type": "elastic", "config": {**cfg, "url": url}}).status_code == 400


def test_api_for_other_tools(start, model):
    app, admin = start()
    ben = add_user(app, admin, "ben", "analyst")
    tokens = [{"Authorization": f"Bearer {p.post('/api/tokens', json={'name': 't'}).json()['token']}"} for p in (admin, ben)]
    raw = TestClient(app, base_url="http://localhost")
    assert raw.post("/v1/mask", json={"text": LOG}).status_code == 401
    out = raw.post("/v1/mask", json={"text": LOG}, headers=tokens[0]).json()
    assert not any(v in out["text"] for v in REAL)
    body = {"text": out["text"], "case_id": out["case_id"]}
    assert raw.post("/v1/restore", json=body, headers=tokens[1]).status_code == 404
    assert raw.post("/v1/restore", json=body, headers=tokens[0]).json()["text"] == LOG
    assert raw.post("/v1/analyze", json={"text": LOG}, headers=tokens[0]).json()["answer"]["verdict"] == "malicious"
    assert raw.get("/api/cases", headers=tokens[0]).status_code == 401


def test_errors_do_not_repeat_the_input(start):
    _, admin = start()
    r = admin.post("/api/preview", json={"text": LOG, "case_id": "bad"})
    assert r.status_code == 422 and not any(v in r.text for v in REAL)
    assert admin.post("/api/preview", json={"text": "a" * 200_001}).status_code == 400


def test_page_is_locked_down(start):
    app, admin = start()
    page = admin.get("/")
    assert "script-src 'self'" in page.headers["content-security-policy"] and not re.search(r"<script>|style=", page.text)
    for f in ("app.js", "pages.js", "ui.js"):
        js = admin.get(f"/static/{f}").text
        assert "innerHTML" not in js and "insertAdjacentHTML" not in js


def test_expired_cases_disappear(start, model):
    app, admin = start()
    cid = admin.post("/api/analyses", json={"text": LOG, "use_ai": False}).json()["case_id"]
    svc = app.state.service
    with svc.shield.vault._db() as db:
        db.execute("UPDATE cases SET expires=1")
    svc.purge()
    assert admin.get(f"/api/cases/{cid}").status_code == 404 and svc.store.one("SELECT COUNT(*) n FROM analyses")["n"] == 0


def test_slow_attack_adds_up_and_alerts_once(start, monkeypatch):
    """Each event arrives alone, as with syslog or a one-minute poll."""
    app, admin = start()
    svc, sent = app.state.service, []
    monkeypatch.setattr(svc, "_alert", lambda text, extra: sent.append(text))
    sid = admin.post("/api/sources", json={"name": "FW", "type": "http"}).json()["id"]
    for u in ("ann", "bob", "cat", "dan", "eve"):
        svc.ingest(sid, [f"Failed password for {u}.kim from 203.0.113.9 port 22 ssh2", "backup finished"])
    svc.ingest(sid, ["Accepted password for eve.kim from 203.0.113.9 port 22 ssh2"])
    rows = admin.get("/api/events").json()
    assert sum(r["finding"] == "Password spray" for r in rows) == 5
    assert rows[0]["finding"] == "Sign-in worked after repeated failures"
    assert all(not r["finding"] for r in rows if "backup" in r["line"])
    assert sent == ["MaskHarbour: Password spray from FW", "MaskHarbour: Sign-in worked after repeated failures from FW"]


def test_compressed_push(start):
    import gzip

    app, admin = start()
    r = admin.post("/api/sources", json={"name": "Edge", "type": "http"}).json()
    raw = TestClient(app, base_url="http://localhost")
    head = {"Authorization": f"Splunk {r['token']}", "Content-Encoding": "gzip"}
    assert raw.post("/services/collector/event", content=gzip.compress(b'{"event":"user=ann.kim"}'), headers=head).json()["code"] == 0
    assert admin.get("/api/events").json()[0]["line"] == "user=[USER_1]"
    assert raw.post("/services/collector/raw/1.0", content=b"\x1f\x8bbad", headers=head).status_code == 400
    assert raw.get("/services/collector/health/1.0").status_code == 200


def test_sources_are_read_side_by_side(start, monkeypatch):
    from maskharbour import connectors

    app, admin = start()
    svc, calls = app.state.service, []
    cfg = {"url": "https://10.0.0.5:9200", "index": "x"}
    sid = admin.post("/api/sources", json={"name": "ES", "type": "elastic", "config": cfg}).json()["id"]
    batches = [["a"] * connectors.BATCH, ["b"]]
    monkeypatch.setattr(connectors, "pull", lambda k, c, cur: (calls.append(cur) or batches[len(calls) - 1], json.dumps({"n": len(calls)})))
    svc.poll_source(svc.store.one("SELECT * FROM sources WHERE id=?", sid))
    assert calls == ["", '{"n": 1}'] and admin.get("/api/sources").json()[0]["total"] == connectors.BATCH + 1


def test_port_error_clears_when_the_port_opens(start):
    app, admin = start()
    svc = app.state.service
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        cfg = {"port": str(s.getsockname()[1]), "allow": "127.0.0.1"}
        admin.post("/api/sources", json={"name": "FW", "type": "syslog", "config": cfg})
        assert "could not be opened" in admin.get("/api/sources").json()[0]["last_error"]
    svc.sync_syslog()
    assert admin.get("/api/sources").json()[0]["last_error"] == ""
    svc.close()


def test_second_copy_stops_before_touching_the_data(tmp_path, monkeypatch, capsys):
    from maskharbour.cli import main

    monkeypatch.setenv("MASKHARBOUR_DATA_DIR", str(tmp_path / "d"))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        assert main(["serve", "--port", str(s.getsockname()[1])]) != 0
    assert "already running" in capsys.readouterr().err
    assert not (tmp_path / "d" / "app.db").exists()

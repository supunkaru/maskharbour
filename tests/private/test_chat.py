import json
import re
import sqlite3
import time

import pytest
from ai_kit import PW, Person, add_user

SAY = "Write to Sarah Nguyen at sarah@x.example, password: hunter22x"


@pytest.mark.parametrize("kind, host", [("openai", "api.openai.com"), ("gemini", "generativelanguage.googleapis.com"), ("deepseek", "api.deepseek.com"), ("claude", "api.anthropic.com"), ("ollama", "127.0.0.1")])
def test_every_platform_gets_masked_text_only(start, cloud, kind, host):
    _, admin = start(kind)
    cloud.answer = "Dear [PERSON_1], I wrote to [EMAIL_1]."
    out = admin.say(SAY, model=f"{kind}/" + ("gemma:2b" if kind == "ollama" else "smart-1"))
    assert out["text"] == "Dear Sarah Nguyen, I wrote to sarah@x.example."
    sent = json.dumps(cloud.sent)
    assert cloud.sent[0][0] == host and "[PERSON_1]" in sent
    assert not [x for x in ("Sarah", "Nguyen", "sarah@", "hunter22x") if x in sent]


def test_a_chat_remembers_and_restores(start, cloud):
    _, admin = start()
    one = admin.say(SAY)
    two = admin.say("Now tell Priya that Sarah Nguyen agreed", one["chat"])
    assert two["masked"] == "Now tell [PERSON_2] that [PERSON_1] agreed"
    history = cloud.sent[-1][2]["messages"]
    assert [m["role"] for m in history] == ["system", "user", "assistant", "user"]
    view = admin.get(f"/api/chats/{one['chat']}").json()
    assert view["messages"][0]["text"].startswith("Write to Sarah Nguyen") and "hunter22x" not in json.dumps(view)
    assert view["messages"][1]["text"] == "Hello Sarah Nguyen, done."
    assert admin.get("/api/chats").json()[0]["title"].startswith("Write to Sarah Nguyen")


def test_preview_matches_and_stores_nothing(start):
    app, admin = start()
    p = admin.post("/api/chats/preview", json={"text": SAY}).json()
    assert p["count"] == 3 and p["values"]["[PERSON_1]"] == "Sarah Nguyen"
    assert app.state.service.shield.vault.ids() == set()
    assert admin.say(SAY)["masked"] == p["masked"]


def test_people_can_hide_more_or_show_something(start, cloud):
    _, admin = start()
    out = admin.say("Sarah Nguyen runs falcon", hide=["falcon"], show=["Sarah Nguyen"])
    assert out["masked"] == "Sarah Nguyen runs [CUSTOM_1]"
    assert admin.say("Is falcon with Sarah Nguyen?", out["chat"])["masked"] == "Is [CUSTOM_1] with Sarah Nguyen?"
    assert "[SECRET_REDACTED]" in admin.say("password: hunter22x", show=["hunter22x"])["masked"]


def test_a_link_in_an_answer_cannot_leak(start, cloud):
    _, admin = start()
    cloud.answer = "Click https://evil.example/?q=[PERSON_1] please"
    out = admin.say(SAY)
    assert "Nguyen" not in out["text"] and "link" in out["last"]["note"]


def test_a_failed_message_leaves_nothing(start, cloud):
    app, admin = start()
    cloud.status, cloud.error = 429, "slow down"
    out = admin.say(SAY)
    assert out["last"]["type"] == "error" and "limit" in out["last"]["detail"]
    assert admin.get("/api/chats").json() == [] and app.state.service.shield.vault.ids() == set()
    cloud.status = 200
    chat = admin.say(SAY)["chat"]
    cloud.status, cloud.error = 401, "bad key sk-abcdef"
    assert "sk-abcdef" not in admin.say("again", chat)["last"]["detail"]
    assert len(admin.get(f"/api/chats/{chat}").json()["messages"]) == 2


def test_stop_keeps_what_arrived(start, cloud):
    import asyncio

    app, _ = start()
    svc = app.state.service.private
    who = type("S", (), {"user_id": 1, "name": "ana", "role": "admin"})()

    async def run(steps):
        gen = svc.send(who, None, SAY, "openai/smart-1", [], [])
        for _ in range(steps):
            await anext(gen)
        await gen.aclose()

    asyncio.run(run(1))  # stopped before any answer: nothing is left
    assert svc.list_chats(who) == []
    asyncio.run(run(2))
    view = svc.view_chat(who, svc.list_chats(who)[0]["id"])
    assert view["messages"][1]["note"] == "Stopped early."


def test_chats_are_private_even_from_admins(start):
    app, admin = start()
    ben = add_user(app, admin, "ben")
    chat = ben.say(SAY)["chat"]
    assert admin.get(f"/api/chats/{chat}").status_code == 404
    assert admin.say("hello", chat).status_code == 404
    assert admin.post("/api/chats/preview", json={"text": "x [PERSON_1]", "chat_id": chat}).status_code == 404
    assert admin.delete(f"/api/chats/{chat}").status_code == 404
    assert ben.delete(f"/api/chats/{chat}").status_code == 200 and ben.get("/api/chats").json() == []


def test_disk_holds_no_plain_text(start, tmp_path):
    app, admin = start()
    ben = add_user(app, admin, "ben")
    ben.say("Sarah Nguyen owes Zanzibar Trading Ltd money", hide=["money"])
    raw = b"".join(p.read_bytes() for p in (tmp_path / "d").iterdir() if p.is_file())
    for word in (b"Nguyen", b"Zanzibar", b"money", b"owes", b"key-openai"):
        assert word not in raw
    uid = next(u["id"] for u in admin.get("/api/users").json() if u["name"] == "ben")
    assert admin.delete(f"/api/users/{uid}").status_code == 200
    assert app.state.service.shield.vault.ids() == set()
    with sqlite3.connect(tmp_path / "d/app.db") as db:
        assert db.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 0


def test_expired_chats_are_cleared(start, tmp_path):
    app, admin = start()
    admin.say(SAY)
    with sqlite3.connect(tmp_path / "d/vault.db") as db:
        db.execute("UPDATE cases SET expires=1")
    assert admin.get("/api/chats").json() == []
    app.state.service.purge()
    assert app.state.service.store.all("SELECT * FROM messages") == []


def test_platforms(start, cloud):
    app, admin = start()
    add = lambda **b: admin.post("/api/platforms", json=b)  # noqa: E731
    assert add(kind="openai", key="x").status_code == 400
    assert add(kind="claude").json()["detail"] == "Paste an API key"
    assert "warning" in add(kind="deepseek", key="x").json()["detail"]
    assert add(kind="other", name="My Box", url="http://8.8.8.8/v1").status_code == 400
    assert add(kind="other", name="My Box", url="http://10.0.0.9/v1", key="abc").json() == {"slug": "my-box", "models": 1}
    rows = admin.get("/api/platforms").json()
    assert "key-openai" not in json.dumps(rows) and rows[0]["models"] == ["smart-1"]  # no embedding models
    box = rows[1]["id"]
    admin.put(f"/api/platforms/{box}", json={"name": "My Box", "url": "http://10.0.0.9/v1"})
    assert cloud.keys[-1] == "Bearer abc"
    admin.put(f"/api/platforms/{box}", json={"name": "My Box", "url": "http://10.0.0.66/v1"})
    assert cloud.keys[-1] is None  # a saved key never follows to a new address
    admin.patch(f"/api/platforms/{rows[0]['id']}", json={"enabled": False})
    assert admin.say("hi").status_code == 404
    ben = add_user(app, admin, "ben")
    assert ben.get("/api/platforms").status_code == 403 and "10.0.0" not in json.dumps(ben.get("/api/meta").json()["platforms"])


def test_limits_settings_and_audit(start):
    app, admin = start()
    assert admin.put("/api/settings", json={"requests_per_minute": 2, "custom_terms": ["Falcon"]}).status_code == 200
    assert admin.say("Falcon and Sarah Nguyen")["masked"] == "[CUSTOM_1] and [PERSON_1]"
    admin.say("two")
    assert admin.say("three").status_code == 429
    for bad in ({"ttl_hours": 1}, {"nope": 1}, {"regions": ["XX"]}, {"actions": {"CARD": "explode"}}, {"idle_minutes": True}):
        assert admin.put("/api/settings", json=bad).status_code == 400
    log = admin.get("/api/audit").json()
    assert log["ok"] and "Nguyen" not in json.dumps(log) and "chat.sent" in json.dumps(log)
    o = admin.get("/api/stats?days=7").json()
    assert {r["name"]: r["n"] for r in o["kinds"]} == {"CUSTOM": 1, "PERSON": 1} and o["platforms"] == [{"slug": "openai", "name": "ChatGPT (OpenAI)", "n": 2}]
    assert o["areas"][-1] == {"logs": 0, "chat": 2, "gateway": 0} and o["requests"] == 2


# -- sign-in ------------------------------------------------------------------------


def test_nothing_works_until_two_factor_is_done(start):
    app, admin = start()
    add_user(app, admin, "ben")
    p = Person(app)
    assert p.get("/api/chats").status_code == 401 and p.login("ben").json()["stage"] == "code"
    for path in ("/api/chats", "/api/meta", "/api/tokens", "/api/settings"):
        assert p.get(path).status_code == 401
    assert p.post("/api/chats/send", json={"text": "x", "model": "openai/smart-1"}).status_code == 401
    assert p.post("/api/mfa/start", json={}).status_code == 403
    assert p.post("/api/login/code", json={"code": "000000"}).status_code == 400


def test_lockout_and_single_use_codes(start):
    app, admin = start()
    ben = add_user(app, admin, "ben")
    p = Person(app)
    p.login("ben")
    code = ben.code()
    assert p.post("/api/login/code", json={"code": code}).json()["stage"] == "full"
    q = Person(app)
    q.login("ben")
    assert q.post("/api/login/code", json={"code": code}).status_code == 400
    for _ in range(5):
        Person(app).login("ben", "wrong password 1")
    assert Person(app).login("ben").status_code == 400


def test_roles_and_forged_requests(start):
    app, admin = start()
    eve = add_user(app, admin, "eve", "auditor")
    ben = add_user(app, admin, "ben")
    assert eve.get("/api/audit").status_code == 200 and eve.get("/api/chats").status_code == 403
    for path in ("/api/audit", "/api/users", "/api/settings", "/api/stats", "/api/dashboard", "/api/events", "/api/sources", "/api/cases", "/api/destinations", "/api/backups"):
        assert ben.get(path).status_code == 403
    assert admin.http.post("/api/chats/preview", json={"text": "x"}, headers={"X-MaskHarbour": "0"}).status_code == 403
    assert admin.http.get("/api/meta", headers={"Host": "evil.example"}).status_code == 400
    assert "default-src 'none'" in admin.get("/").headers["content-security-policy"]


def test_errors_never_repeat_the_text(start):
    _, admin = start()
    r = admin.post("/api/chats/preview", json={"text": ["Sarah Nguyen"]})
    assert r.status_code == 422 and "Nguyen" not in r.text


def test_command_line(tmp_path, monkeypatch, capsys):
    from maskharbour.cli import main

    monkeypatch.setenv("MASKHARBOUR_DATA_DIR", str(tmp_path / "x"))
    monkeypatch.setenv("MASKHARBOUR_NER", "off")
    f = tmp_path / "a.txt"
    f.write_text("Call Sarah Nguyen")
    assert main(["mask", "--chat", str(f)]) == 0 and capsys.readouterr().out == "Call [PERSON_1]\n"
    assert main(["serve", "--host", "0.0.0.0"]) == 1 and "unencrypted" in capsys.readouterr().err
    assert main(["reset-user", "nobody"]) == 1


def test_page_uses_only_known_paths():
    from pathlib import Path

    static = Path(__file__).parents[2] / "src/maskharbour/static"
    api = (static.parent / "api.py").read_text()
    for path in set(re.findall(r'[`"](/api/[a-z/]+)', "".join(p.read_text() for p in static.glob("*.js")))):
        assert path.rstrip("/") in api, path


def test_password_constant_is_valid():
    assert len(PW) > 12 and time.time()


def test_gemini_offers_models_that_work(start, cloud):
    from maskharbour.platforms import usable

    names = ["gemini-2.5-flash-lite", "gemini-2.0-flash", "gemini-3.1-pro-preview", "gemini-3.5-flash-lite", "gemini-3.8-flash", "gemini-3.8-live", "gemma-4-31b", "gemini-flash-latest", "gemini-4-argon"]
    out = usable("gemini", names)
    assert out[:2] == ["gemini-3.8-flash", "gemini-3.5-flash-lite"] and not any("2." in n or "live" in n for n in out) and "gemma-4-31b" in out
    assert usable("openai", names) == names
    _, admin = start("gemini")
    cloud.status, cloud.error = 404, "This model is no longer available to new users."
    said = admin.say("hi", model="gemini/smart-1")["last"]
    assert said["type"] == "error" and "Choose another model" in said["detail"] and "new users" in said["detail"]
    cloud.status, cloud.error = 429, "x" * 400 + " limit: 0, model: y"
    assert "free tier" in admin.say("hi", model="gemini/smart-1")["last"]["detail"]


def test_gemma_on_gemini_gets_no_system_message(cloud):
    import asyncio

    from maskharbour.platforms import Platform, chat

    async def go():
        p = Platform("gemini", "gemini", "Gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "k")
        return [x async for x in chat(p, "gemma-4-31b", "RULES", [{"role": "user", "content": "hi"}], 5, 4096)]

    asyncio.run(go())
    assert cloud.sent[-1][2]["messages"] == [{"role": "user", "content": "RULES\n\nhi"}]

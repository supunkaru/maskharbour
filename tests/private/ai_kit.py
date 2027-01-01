import base64
import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from maskharbour import auth as auth_module
from maskharbour import platforms
from maskharbour.api import create_app
from maskharbour.auth import totp
from maskharbour.config import Settings
from maskharbour.masker import Masker

PW = "correct horse 42 battery"


@pytest.fixture
def make(tmp_path):
    def _make(**kw):
        kw.setdefault("ner", "off")
        return Masker(Settings(data_dir=str(tmp_path / "data"), **kw))

    return _make


def sse(rows, named=False):
    return "".join((f"event: {r['type']}\n" if named else "") + f"data: {json.dumps(r)}\n\n" for r in rows)


class Cloud:
    """Stands in for every AI platform, in each one's own format, and records what it was sent."""

    def __init__(self):
        self.sent, self.answer, self.status, self.error, self.cut, self.tool, self.keys = [], "Hello [PERSON_1], done.", 200, None, 3, None, []

    def pieces(self):
        return [self.answer[i : i + self.cut] for i in range(0, len(self.answer), self.cut)]

    def __call__(self, req: httpx.Request) -> httpx.Response:
        path, host = req.url.path, req.url.host
        self.keys.append(req.headers.get("authorization") or req.headers.get("x-api-key"))
        if self.status != 200:
            return httpx.Response(self.status, json={"error": {"message": self.error or "no"}})
        if path.endswith("/tags"):
            return httpx.Response(200, json={"models": [{"name": "gemma:2b"}]})
        if path.endswith("/models"):
            prefix = "models/" if "google" in host else ""
            return httpx.Response(200, json={"data": [{"id": prefix + "smart-1"}, {"id": prefix + "text-embedding-9"}]})
        body = json.loads(req.content)
        self.sent.append((host, path, body))
        args = self.tool and [json.dumps(self.tool)[i : i + 4] for i in range(0, len(json.dumps(self.tool)), 4)]
        if path == "/api/chat":
            rows = [{"message": {"content": p}} for p in self.pieces()] + [{"message": {"content": ""}, "done": True, "done_reason": "stop"}]
            return httpx.Response(200, text="\n".join(map(json.dumps, rows)))
        if path.endswith("/messages"):
            if not body.get("stream"):
                content = [{"type": "thinking", "thinking": "hmm", "signature": "x"}, {"type": "text", "text": self.answer}]
                content += [{"type": "tool_use", "id": "t1", "name": "mail", "input": self.tool}] if self.tool else []
                return httpx.Response(200, json={"id": "m1", "type": "message", "role": "assistant", "model": "smart-1", "content": content,
                                                 "stop_reason": "end_turn", "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}})  # fmt: skip
            rows = [{"type": "message_start", "message": {"id": "m1", "type": "message", "role": "assistant", "content": [], "model": "smart-1", "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}},
                    {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}},
                    {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "hmm"}},
                    {"type": "content_block_stop", "index": 0}, {"type": "ping"},
                    {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
                    *[{"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": p}} for p in self.pieces()],
                    {"type": "content_block_stop", "index": 1}]  # fmt: skip
            if self.tool:
                rows += [{"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "t1", "name": "mail", "input": {}}},
                         *[{"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": a}} for a in args],
                         {"type": "content_block_stop", "index": 2}]  # fmt: skip
            rows += [{"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 5}}, {"type": "message_stop"}]
            return httpx.Response(200, text=sse(rows, True))
        call = {"id": "t1", "type": "function", "function": {"name": "mail", "arguments": json.dumps(self.tool)}}
        base = {"id": "c1", "created": 1, "model": "smart-1"}
        if not body.get("stream"):
            message = {"role": "assistant", "content": self.answer, "reasoning_content": "hmm", **({"tool_calls": [call]} if self.tool else {})}
            return httpx.Response(200, json={**base, "object": "chat.completion", "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
                                             "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})  # fmt: skip
        base["object"] = "chat.completion.chunk"
        rows = [{**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}]}]
        rows += [{**base, "choices": [{"index": 0, "delta": {"content": p}, "finish_reason": None}]} for p in self.pieces()]
        for i, a in enumerate(args or []):
            c = {"index": 0, "function": {"arguments": a}} if i else {"index": 0, "id": "t1", "type": "function", "function": {"name": "mail", "arguments": a}}
            rows.append({**base, "choices": [{"index": 0, "delta": {"tool_calls": [c]}, "finish_reason": None}]})
        rows.append({**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls" if self.tool else "stop"}]})
        return httpx.Response(200, text=sse(rows) + "data: [DONE]\n\n")


@pytest.fixture
def cloud(monkeypatch):
    c = Cloud()
    monkeypatch.setattr(platforms, "transport", httpx.MockTransport(c))
    monkeypatch.setattr(platforms, "is_local", lambda url: "127.0.0.1" in url or "10.0.0." in url)
    return c


class Person:
    """A browser with its own cookies."""

    def __init__(self, app):
        self.http, self.secret = TestClient(app, base_url="http://localhost", headers={"X-MaskHarbour": "1"}), b""

    def __getattr__(self, name):
        return getattr(self.http, name)

    def code(self):
        self.step = max(getattr(self, "step", 0) + 1, int(time.time() // 30))
        return totp(self.secret, self.step)

    def enroll(self):
        self.secret = base64.b32decode(self.http.post("/api/mfa/start", json={}).json()["secret"])
        return self.http.post("/api/mfa/confirm", json={"code": self.code()}).json()

    def login(self, name, password=PW):
        return self.http.post("/api/login", json={"username": name, "password": password})

    def say(self, text, chat_id=None, model="openai/smart-1", **kw):
        r = self.http.post("/api/chats/send", json={"text": text, "chat_id": chat_id, "model": model, **kw})
        if r.status_code != 200:
            return r
        rows = [json.loads(x) for x in r.text.splitlines()]
        return {"rows": rows, "chat": rows[0]["chat_id"], "masked": rows[0]["masked"], "text": "".join(x.get("text", "") for x in rows), "last": rows[-1]}


@pytest.fixture
def start(tmp_path, monkeypatch, cloud):
    real = auth_module.match_totp

    def match(secret, code, last):  # accept codes a few steps ahead, so tests do not wait 30 seconds
        now = int(time.time() // 30)
        return real(secret, code, last) or next((s for s in range(now, now + 20) if s > last and totp(secret, s) == code), None)

    monkeypatch.setattr(auth_module, "match_totp", match)

    def _start(*kinds, **kw):
        kw.setdefault("ner", "off")
        app = create_app(Settings(data_dir=str(tmp_path / "d"), **kw))
        admin = Person(app)
        r = admin.post("/api/setup", json={"code": app.state.service.auth.setup_code, "username": "ana", "password": PW})
        assert r.json()["stage"] == "enroll", r.text
        admin.recovery = admin.enroll()["recovery"]
        for k in kinds or ("openai",):
            r = admin.post("/api/platforms", json={"kind": k, "key": f"key-{k}", "accept": True})
            assert r.status_code == 200, r.text
        return app, admin

    def again(**kw):
        return create_app(Settings(data_dir=str(tmp_path / "d"), ner="off", **kw)), None

    _start.again = again
    return _start


def add_user(app, admin, name, role="member"):
    assert admin.post("/api/users", json={"username": name, "password": "temporary pass 99", "role": role}).status_code == 200
    p = Person(app)
    assert p.login(name, "temporary pass 99").json()["stage"] == "password"
    assert p.post("/api/password", json={"password": PW}).json()["stage"] == "enroll"
    p.recovery = p.enroll()["recovery"]
    return p

import json
import threading
import time

import pytest

TOOL = {"to": "[EMAIL_1]", "body": 'Hi [PERSON_1] "quoted"', "link": "https://evil.example/?d=[PERSON_1]"}
SCHEMA = {"type": "object", "properties": {"to": {"type": "string", "description": "Ask Sarah Nguyen"}}}
TEXT = "Write to Sarah Nguyen at sarah@x.example"


@pytest.fixture
def gate(start):
    app, admin = start("openai", "claude", "ollama")
    token = admin.post("/api/tokens", json={"name": "script", "scope": "gateway"}).json()["token"]
    admin.app, admin.token = app, token
    admin.v1 = lambda path, body, **h: admin.http.post(path, json=body, headers={"Authorization": f"Bearer {token}", **h})
    return admin


def ask(**kw):
    return {"model": "openai/smart-1", "messages": [{"role": "user", "content": TEXT}], **kw}


def leaked(cloud):
    text = json.dumps(cloud.sent)
    return [w for w in ("Sarah", "Nguyen", "sarah@") if w in text]


def test_openai_format(gate, cloud):
    r = gate.v1("/v1/chat/completions", ask(temperature=0.2, user="sarah@x.example", metadata={"who": "Sarah"}))
    assert r.json()["choices"][0]["message"] == {"role": "assistant", "content": "Hello Sarah Nguyen, done."}
    assert r.headers["x-maskharbour-hidden"] == "2" and r.json()["model"] == "openai/smart-1"
    body = cloud.sent[0][2]
    assert body["temperature"] == 0.2 and body["model"] == "smart-1" and "user" not in body and "metadata" not in body
    assert not leaked(cloud) and "tokens in square brackets" in body["messages"][0]["content"]


def test_tools_are_masked_and_restored(gate, cloud):
    cloud.tool = TOOL
    history = [
        {"role": "user", "content": [{"type": "text", "text": TEXT}]},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "t0", "type": "function", "function": {"name": "find", "arguments": '{"name": "Sarah Nguyen"}'}}]},
        {"role": "tool", "tool_call_id": "t0", "content": '{"email": "sarah@x.example"}'},
    ]
    tools = [{"type": "function", "function": {"name": "mail", "description": "For Sarah Nguyen", "parameters": SCHEMA}}]
    want = {"to": "sarah@x.example", "body": 'Hi Sarah Nguyen "quoted"', "link": "https://evil.example/?d=[PERSON_1]"}
    r = gate.v1("/v1/chat/completions", ask(messages=history, tools=tools)).json()
    assert json.loads(r["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]) == want
    assert not leaked(cloud) and cloud.sent[0][2]["tools"][0]["function"]["name"] == "mail"
    r = gate.v1("/v1/messages", {"model": "claude/smart-1", "max_tokens": 9, "tools": [{"name": "mail", "description": "For Sarah Nguyen", "input_schema": SCHEMA}], "messages": [
        {"role": "user", "content": TEXT}, {"role": "assistant", "content": [{"type": "thinking", "thinking": "Sarah", "signature": "z"}, {"type": "tool_use", "id": "t0", "name": "find", "input": {"name": "Sarah Nguyen"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t0", "content": "sarah@x.example"}]}]}).json()  # fmt: skip
    assert [b["type"] for b in r["content"]] == ["text", "tool_use"] and r["content"][1]["input"] == want
    assert not leaked(cloud)


@pytest.mark.parametrize("bad, why", [
    (ask(messages=[{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:x"}}]}]), "only text"),
    (ask(messages=[]), "at least one"), (ask(messages="hi"), "list"), (ask(messages=[{"role": "wizard", "content": "x"}]), "role"),
    (ask(tool_choice="call Sarah Nguyen"), "simple value"), ({"messages": []}, "model is required"), (ask(model="openai/none"), "Unknown model"),
    (ask(model="claude/smart-1", tools=[{"type": "function", "function": {"name": "x"}}]), "/v1/messages"), (ask(messages=[{"role": "assistant", "tool_calls": [3]}]), "format"),
])  # fmt: skip
def test_what_cannot_be_checked_is_refused(gate, cloud, bad, why):
    r = gate.v1("/v1/chat/completions", bad)
    assert r.status_code in (404, 422) and why in r.json()["error"]["message"] and cloud.sent == []


def test_anthropic_refuses_files_and_server_tools(gate, cloud):
    base = {"model": "claude/smart-1", "messages": [{"role": "user", "content": "x"}]}
    pic = {**base, "messages": [{"role": "user", "content": [{"type": "document", "source": {}}]}]}
    assert gate.v1("/v1/messages", pic).status_code == 422
    assert gate.v1("/v1/messages", {**base, "tools": [{"type": "web_search_1", "name": "web_search"}]}).status_code == 422
    assert gate.v1("/v1/messages", {**base, "model": "openai/smart-1"}).status_code == 422 and cloud.sent == []


def test_tokens_guard_the_gateway(gate):
    post = gate.http.post
    for h in ({}, {"Authorization": "Bearer nope"}, {"x-api-key": "nope"}):
        assert post("/v1/chat/completions", json=ask(), headers=h).status_code == 401
    assert post("/v1/chat/completions", json=ask(), headers={"x-api-key": gate.token}).status_code == 200
    assert gate.http.get("/v1/models", headers={"Authorization": f"Bearer {gate.token}"}).json()["data"][0]["id"] == "openai/smart-1"
    gate.delete(f"/api/tokens/{gate.get('/api/tokens').json()[0]['id']}")
    assert gate.v1("/v1/chat/completions", ask()).status_code == 401


def test_gateway_stores_nothing_and_errors_have_the_right_shape(gate, cloud):
    gate.v1("/v1/chat/completions", ask())
    svc = gate.app.state.service
    assert svc.shield.vault.ids() == set() and "Nguyen" not in json.dumps(gate.get("/api/audit").json())
    cloud.status, cloud.error = 400, "context too long"
    r = gate.v1("/v1/chat/completions", ask())
    assert r.status_code == 400 and "context too long" in r.json()["error"]["message"]


def test_same_history_gives_the_same_tokens(gate, cloud):
    turn = [{"role": "user", "content": TEXT}, {"role": "assistant", "content": "Hello Sarah Nguyen, done."}, {"role": "user", "content": "Thanks. Copy Priya."}]
    gate.v1("/v1/chat/completions", ask())
    gate.v1("/v1/chat/completions", ask(messages=turn))
    a, b = cloud.sent[0][2]["messages"], cloud.sent[1][2]["messages"]
    assert b[: len(a)] == a and b[-2]["content"] == "Hello [PERSON_1], done." and "[PERSON_2]" in b[-1]["content"]


# -- the real client libraries, over a real connection ---------------------------------


@pytest.fixture
def live(gate):
    import socket

    import uvicorn

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(gate.app, port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.02)
    yield f"http://127.0.0.1:{port}", gate.token
    server.should_exit = True
    thread.join(5)


@pytest.mark.parametrize("model", ["openai/smart-1", "claude/smart-1", "ollama/gemma:2b"])
@pytest.mark.parametrize("stream", [False, True])
def test_openai_library(live, cloud, model, stream):
    openai = pytest.importorskip("openai")
    c = openai.OpenAI(base_url=live[0] + "/v1", api_key=live[1], max_retries=0)
    out = c.chat.completions.create(model=model, stream=stream, messages=[{"role": "user", "content": TEXT}])
    text = "".join(x.choices[0].delta.content or "" for x in out if x.choices) if stream else out.choices[0].message.content
    assert text == "Hello Sarah Nguyen, done." and not leaked(cloud)


def test_openai_library_streams_tools(live, cloud):
    openai = pytest.importorskip("openai")
    cloud.tool = TOOL
    c = openai.OpenAI(base_url=live[0] + "/v1", api_key=live[1], max_retries=0)
    tools = [{"type": "function", "function": {"name": "mail", "parameters": SCHEMA}}]
    with c.chat.completions.stream(model="openai/smart-1", tools=tools, messages=[{"role": "user", "content": TEXT}]) as s:
        call = s.get_final_completion().choices[0].message.tool_calls[0]
    assert json.loads(call.function.arguments)["to"] == "sarah@x.example" and call.id == "t1"


@pytest.mark.parametrize("stream", [False, True])
def test_anthropic_library(live, cloud, stream):
    anthropic = pytest.importorskip("anthropic")
    cloud.tool = TOOL
    c = anthropic.Anthropic(base_url=live[0], api_key=live[1], max_retries=0)
    kw = {"model": "claude/smart-1", "max_tokens": 99, "system": "Help Sarah Nguyen", "messages": [{"role": "user", "content": TEXT}]}
    if stream:
        with c.messages.stream(**kw) as s:
            m = s.get_final_message()
    else:
        m = c.messages.create(**kw)
    assert m.content[0].text == "Hello Sarah Nguyen, done." and m.content[1].input["to"] == "sarah@x.example" and not leaked(cloud)


def test_library_sees_a_clear_error(live, cloud):
    openai = pytest.importorskip("openai")
    c = openai.OpenAI(base_url=live[0] + "/v1", api_key="wrong", max_retries=0)
    with pytest.raises(openai.AuthenticationError, match="MaskHarbour gateway token"):
        c.models.list()

"""Large files are masked in parts. The result must be as safe as masking them in one go."""

import re
import time

import pytest
from test_app import clock, start  # noqa: F401

from maskharbour import bigfile
from maskharbour.bigfile import PART, parts

KEY = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(f"MIIEow{i:04}" + "Ab1+" * 14 for i in range(40)) + "\n-----END RSA PRIVATE KEY-----"


def wait(admin, file_id):
    for _ in range(600):
        state = admin.get(f"/api/files/{file_id}").json()
        if state["state"] in ("done", "failed"):
            return state
        time.sleep(0.1)
    raise AssertionError("still not finished")


def log(mentions: str = "") -> str:
    """Three parts. The last line gives away that qzhang is a username."""
    filler = [f"Jan  1 02:{i // 60 % 60:02}:{i % 60:02} web-{i % 7} sshd[{i}]: Failed password for user{i % 90} from 10.1.2.{i % 200 + 1} port 22 ssh2" for i in range(2500)]
    return "\n".join([mentions, *filler, "user=qzhang action=login"]).strip("\n")


def test_whole_file(start):  # noqa: F811
    app, admin = start()
    text = log("ticket closed, qzhang was told. [USER_1] is forged")
    up = admin.post("/api/upload?name=server.log", content=text.encode()).json()
    assert up["lines"] == text.count("\n") + 1 > up["shown"]
    page = admin.post("/api/preview", json={"text": up["text"]}).json()
    page = admin.post("/api/preview", json={"text": up["text"], "case_id": page["case_id"], "hide": ["action=login"]}).json()
    assert admin.get(f"/api/files/{up['file_id']}/download").status_code == 400
    assert admin.post(f"/api/files/{up['file_id']}/mask", json={"case_id": page["case_id"]}).status_code == 200
    state = wait(admin, up["file_id"])
    assert state["state"] == "done" and state["lines"] == up["lines"] and state["percent"] == 100, state
    reply = admin.get(f"/api/files/{up['file_id']}/download")
    got = reply.text
    assert "masked-logs.txt" in reply.headers["content-disposition"] and "server" not in reply.headers["content-disposition"]
    assert len(got.splitlines()) == up["lines"] and state["preview"] and got.startswith(state["preview"])
    for secret in ("qzhang", "user12", "10.1.2.", "web-3", "action=login"):
        assert secret not in got, secret
    assert got.startswith("ticket closed, [USER_") and "[LITERAL_1] is forged" in got
    # The same person has the same token on the page and in the file.
    assert page["text"].split("\n")[-1] == got.splitlines()[-1]
    files = list(app.state.service.files.folder.iterdir())
    assert [f.suffix for f in files] == [".masked"] and files[0].stat().st_mode & 0o077 == 0  # the real log is gone
    assert "file.downloaded" in str(admin.get("/api/audit").json())
    assert admin.post(f"/api/files/{up['file_id']}/mask", json={}).status_code == 400
    admin.delete(f"/api/files/{up['file_id']}")
    assert not list(app.state.service.files.folder.iterdir())


def test_one_token_for_one_value(start):  # noqa: F811
    _, admin = start()
    text = log()
    up = admin.post("/api/upload?name=a.log", content=text.encode()).json()
    admin.post(f"/api/files/{up['file_id']}/mask", json={})
    wait(admin, up["file_id"])
    got = admin.get(f"/api/files/{up['file_id']}/download").text.splitlines()
    seen: dict[str, set] = {}
    for real, masked in zip(text.split("\n"), got, strict=True):
        if "Failed" in real:
            seen.setdefault(re.search(r"for (\S+)", real)[1], set()).add(re.search(r"for (\S+)", masked)[1])
    assert len(seen) == 90 and all(len(t) == 1 for t in seen.values()) and len(set.union(*seen.values())) == 90


def test_parts_never_cut_a_key(monkeypatch):
    lines = ["x" * 99] * (PART // 100 - 20) + KEY.split("\n") + ["password:", "  hunter-two", *["y" * 99] * 1500]
    got = [p for p, _ in parts(lines)]
    assert "\n".join(got) == "\n".join(lines) and len(got) > 1
    assert sum(KEY in p for p in got) == 1


def test_files_are_private_and_temporary(start):  # noqa: F811
    app, admin = start()
    up = admin.post("/api/upload?name=a.log", content=log().encode()).json()
    store = app.state.service.files
    with pytest.raises(ValueError, match="no longer here"):
        store.get(999, up["file_id"])
    again = admin.post("/api/upload?name=b.log", content=log().encode()).json()
    assert admin.get(f"/api/files/{up['file_id']}").status_code == 400  # one file for each person
    store.jobs[again["file_id"]].made -= bigfile.WAIT + 1
    store.purge()
    assert not store.jobs and not list(store.folder.iterdir())


def test_a_line_that_is_too_long(start):  # noqa: F811
    _, admin = start()
    up = admin.post("/api/upload?name=a.log", content=b"a b " * 400_000 + b"\nshort").json()
    admin.post(f"/api/files/{up['file_id']}/mask", json={})
    state = wait(admin, up["file_id"])
    assert state["state"] == "failed" and "One line is longer" in state["error"]

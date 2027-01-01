"""Attacks on the design itself."""

import sqlite3

import pytest

from maskharbour.config import ConfigError, Settings
from maskharbour.detect import DetectionError
from maskharbour.engine import LeakGuardError
from maskharbour.tokens import restore
from maskharbour.vault import CaseNotFound, VaultError

TFN = "123 456 782"


def test_same_value_same_token(shield):
    a = shield.mask("user=pchen from 10.1.1.5")
    b = shield.mask("user=PCHEN from 10.1.1.6", a.case_id)
    assert a.text == "user=[USER_1] from [INT_IP_1_NET_A]"
    assert b.text == "user=[USER_1] from [INT_IP_2_NET_A]"


@pytest.mark.parametrize("fake", ["[USER_1]", "[user 1]", r"\[USER\_1\]", "USER_1"])
def test_planted_token_does_not_become_a_real_value(shield, fake):
    first = shield.mask("user=pchen")
    out = shield.mask(f"agent says {fake}", first.case_id)
    back = shield.restore(out.text, out.case_id).text
    assert back == f"agent says {fake}"
    assert "pchen" not in back


def test_restored_value_is_not_expanded_again():
    assert restore("[CUSTOM_1]", {"[CUSTOM_1]": "[USER_1]", "[USER_1]": "pchen"}).text == "[USER_1]"


@pytest.mark.parametrize("form", ["[USER_1]", "[user_1]", "[USER 1]", r"\[USER\_1\]", "USER_1", "**[USER_1]**"])
def test_llm_spelling_is_tolerated(form):
    assert "pchen" in restore(form, {"[USER_1]": "pchen"}).text


def test_invented_token_is_reported():
    r = restore("[USER_9] did it", {"[USER_1]": "pchen"})
    assert r.text == "[USER_9] did it" and r.unknown == ["[USER_9]"]


@pytest.mark.parametrize(
    "link",
    [
        "https://evil.example/?d=[USER_1]", "![x](https://evil.example/[USER_1])", "//evil.example/[USER_1]",
        "https://[USER_1].evil.example/", "https://[HOST_1].evil.example/[USER_1]", "[a](x?d=[USER_1])",
        "www.evil.example/[USER_1]", "http://[HOST_1]@evil.example/[USER_1]",
    ],
)  # fmt: skip
def test_no_leak_through_links(link):
    r = restore(link, {"[USER_1]": "pchen", "[HOST_1]": "dc01"})
    assert "pchen" not in r.text and "dc01" not in r.text
    assert r.blocked_in_links


def test_internal_links_are_restored():
    values = {"[HOST_1]": "intranet", "[DOMAIN_1]": "acme.example", "[USER_1]": "pchen"}
    text = "see https://[HOST_1].[DOMAIN_1]/u/[USER_1]"
    assert restore(text, values).text == "see https://intranet.acme.example/u/pchen"


def test_cases_and_owners_are_separate(shield):
    a = shield.mask("user=pchen", owner="alice")
    b = shield.mask("user=mlopez", owner="bob")
    assert shield.restore("[USER_1]", b.case_id, "bob").text == "mlopez"
    for call in (shield.restore, shield.mask):
        with pytest.raises(CaseNotFound):
            call("[USER_1]", a.case_id, "bob")
    assert not shield.vault.delete(a.case_id, "bob")


def test_vault_holds_no_plain_text(shield, tmp_path):
    shield.mask(f"tfn {TFN} user=pchen password=Hunter2!")
    raw = b"".join(p.read_bytes() for p in (tmp_path / "data").iterdir())
    for value in (TFN, "123456782", "pchen", "Hunter2!"):
        assert value.encode() not in raw
    assert (tmp_path / "data/master.key").stat().st_mode & 0o077 == 0
    assert (tmp_path / "data/vault.db").stat().st_mode & 0o077 == 0


def test_swapped_vault_rows_are_rejected(shield, tmp_path):
    out = shield.mask("user=pchen host=dc01")
    with sqlite3.connect(tmp_path / "data/vault.db") as db:
        nonce, sealed = db.execute("SELECT nonce,sealed FROM tokens WHERE kind='USER'").fetchone()
        db.execute("UPDATE tokens SET nonce=?,sealed=? WHERE kind='HOST'", (nonce, sealed))
    with pytest.raises(VaultError):
        shield.restore("[HOST_1]", out.case_id)


def test_delete_and_expiry(make):
    s = make()
    out = s.mask("user=pchen")
    assert s.vault.delete(out.case_id, "local")
    with pytest.raises(CaseNotFound):
        s.restore("[USER_1]", out.case_id)
    old = make(ttl_hours=1e-9)
    out = old.mask("user=pchen")
    with pytest.raises(CaseNotFound):
        old.restore("[USER_1]", out.case_id)
    assert old.vault.purge() == 1


def test_detector_crash_blocks_and_hides_content(shield, monkeypatch):
    def boom(_):
        raise RuntimeError(TFN)

    monkeypatch.setattr(shield.detector, "_plain", boom)
    with pytest.raises(DetectionError) as err:
        shield.mask(TFN)
    assert TFN not in str(err.value)


def test_leak_guard_blocks_when_masking_does_not_settle(shield, monkeypatch):
    real = shield.detector.detect
    monkeypatch.setattr(shield.detector, "detect", lambda t, *_: real("user=pchen"))
    with pytest.raises(LeakGuardError):
        shield.mask("user=pchen")


def test_bad_settings_are_refused():
    for kw in ({"regions": ["XX"]}, {"frameworks": ["nope"]}, {"ner": "maybe"}, {"actions": {"TFN": "show"}}, {"ttl_hours": 0}):
        with pytest.raises(ConfigError):
            Settings(**kw)

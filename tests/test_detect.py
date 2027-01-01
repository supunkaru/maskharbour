import base64
import json
import time

import pytest

from maskharbour import checksums as ck
from maskharbour.config import ConfigError, Settings


def test_checksums():
    assert ck.tfn("123 456 782") and not ck.tfn("123 456 789")
    assert ck.abn("51 824 753 556") and not ck.abn("51 824 753 557")
    assert ck.acn("004 085 616") and not ck.acn("004 085 617")
    assert ck.medicare("2123 45670 1") and not ck.medicare("2123 45671 1")
    assert ck.luhn("4111 1111 1111 1111") and not ck.luhn("4111 1111 1111 1112")


@pytest.mark.parametrize(
    "text, secret",
    [
        ("Failed password for invalid user jsmith from 203.0.113.4 port 22", "jsmith"),
        (r'{"user":"ACME\\sarah.nguyen"}', "sarah.nguyen"),
        (r"C:\Users\pchen\AppData", "pchen"),
        ("mail for tom.lee@acme.example bounced", "tom.lee"),
        ("GET /?u=tom.lee%40acme.example", "tom.lee"),
        ("<Data Name='TargetUserName'>zmokoena</Data>", "zmokoena"),
        ('10.1.1.1 - zmokoena [30/Dec/2026:10:00:00 +1100] "GET /"', "zmokoena"),
        ("sid S-1-5-21-1004336348-1177238915-682003330-512", "S-1-5-21-1004336348-1177238915-682003330-512"),
        ("logon on DESKTOP-A1B2C3D", "DESKTOP-A1B2C3D"),
        ("query for db7.acme.example", "db7"),
        (r"open \\files01\hr$", "files01"),
        ("TFN: 123456789 (typo)", "123456789"),
        ("number 123 456 782 on file", "123 456 782"),
        ("medicare_number=21234567011", "21234567011"),
        ("ABN 51 824 753 556", "51 824 753 556"),
        ("call 0412 345 678", "0412 345 678"),
        ("call (02) 9374 4000", "(02) 9374 4000"),
        ("msisdn=61412345678", "61412345678"),
        ("supi=imsi-505013485739201", "505013485739201"),
        ("IMEI 490154203237518", "490154203237518"),
        ("card 4111 1111 1111 1111", "4111 1111 1111 1111"),
        ("born 17/01/1984", "17/01/1984"),
        ("src=10.2.3.4", "10.2.3.4"),
        ("src=fd12:3456::1", "fd12:3456::1"),
        ("mac 00:1a:2b:3c:4d:5e", "00:1a:2b:3c:4d:5e"),
        ("password=Hunter2!", "Hunter2!"),
        ("key AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ("mysql://app_rw:s3cr3tpw@10.0.0.5/db", "s3cr3tpw"),
        ("lives at 12 Wattle Street, Footscray VIC 3011", "12 Wattle Street, Footscray VIC 3011"),
        ("customer: Sarah O'Brien", "Sarah O'Brien"),
    ],
)
def test_hidden(shield, text, secret):
    out = shield.mask(text)
    assert secret not in out.text
    if "SECRET" not in out.counts:
        assert shield.restore(out.text, out.case_id, trusted=True).text == text


@pytest.mark.parametrize(
    "text",
    [
        "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "blocked 203.0.113.77 and http://evil.example/login for CVE-2026-1234",
        "2026-12-30T22:01:02Z order 123456789 epoch 1798600000",
        "Failed password for root from 203.0.113.4 port 22 ssh2",
        'TargetDomainName="NT AUTHORITY" TargetUserSid=S-1-5-18',
        r"NT AUTHORITY\SYSTEM ran C:\Windows\System32\cmd.exe",
        "bind 0.0.0.0 and 127.0.0.1, T1059.001, EventID 4625, SHA-256, UTF-8",
        "GET /a.php?id=1%27%20OR%201%3D1 HTTP/1.1",
    ],
)
def test_evidence_stays_visible(shield, text):
    assert shield.mask(text).text == text


def test_encoded_powershell_is_hidden(shield):
    blob = base64.b64encode("net user sarah.nguyen@acme.example".encode("utf-16-le")).decode()
    assert blob not in shield.mask(f"powershell -enc {blob}").text


def test_siem_alerts_hide_the_machine_name(shield):
    alert = {
        "agent": {"id": "001", "name": "galah-prod", "ip": "10.0.0.7"}, "manager": {"name": "quokka"},
        "rule": {"description": "sshd: attempt to log in", "level": 5}, "predecoder": {"hostname": "galah-prod"},
        "full_log": "Dec 31 00:40:00 numbat sshd[991]: Failed password for invalid user zq from 203.0.113.7 port 22 ssh2",
    }  # fmt: skip
    text = shield.mask(json.dumps(alert)).text
    for name in ("galah-prod", "quokka", "numbat", "10.0.0.7", " zq "):
        assert name not in text
    assert "sshd: attempt to log in" in text and "203.0.113.7" in text
    nested = '{"host": {"os": {"type": "linux"}, "name": "kookaburra"}, "wazuh": {"agent": {"name": "emu-1"}}}'
    text = shield.mask(nested).text
    assert "kookaburra" not in text and "emu-1" not in text and "linux" in text


def test_username_found_once_is_hidden_everywhere(shield):
    out = shield.mask("user=jqx7\nnote about JQX7 here")
    assert "jqx7" not in out.text.lower()


def test_directory_file(make, tmp_path):
    path = tmp_path / "dir.csv"
    path.write_text("# exported\nHOST,quokka\nPERSON,Thandiwe Mokoena\n")
    text = make(directory_file=str(path)).mask("Beacon from Quokka by Thandiwe Mokoena").text
    assert text == "Beacon from [HOST_1] by [PERSON_1]"
    path.write_text("oops\n")
    with pytest.raises(ConfigError):
        make(directory_file=str(path))


def test_custom_terms_and_actions(make):
    s = make(custom_terms=["Project Emu"], actions={"PUB_IP": "mask", "TFN": "redact"})
    out = s.mask("project emu from 203.0.113.9 tfn 123456782")
    assert out.text == "[CUSTOM_1] from [PUB_IP_1] tfn [TFN_REDACTED]"
    with pytest.raises(ConfigError):
        Settings(actions={"LITERAL": "keep"})


@pytest.mark.parametrize(
    "unit", ["a", "1", "1 ", "a.", "Aa ", "a_", "%41", ":", "a@", "\\a", "[USER_", "A-", "4 ", "QUFB", "x=", "://a:"]
)
def test_hostile_input_is_fast(shield, unit):
    text = (unit * 100_000)[:100_000]
    start = time.perf_counter()
    shield.detector.detect(text)
    assert time.perf_counter() - start < 6


@pytest.mark.parametrize("word", ["Replicator", "Microsoftwindowssecurityauditingprovider", "O'Brien-Smith", "McDonaldson", "AaAaAaAaAaAaAaAaAaAaAaAaAaAa"])
@pytest.mark.parametrize("tail", ["1", "@", ".x", "_", "\\", " Replicatorreplicatorreplicator1", '": "', "-"])
def test_long_words_do_not_freeze_the_scanner(shield, word, tail):
    start = time.perf_counter()
    for before in ("", "name=", "customer: ", "Dear ", "caller ", "signed by "):
        shield.detector.detect((before + word + tail + " ") * 200)
    assert time.perf_counter() - start < 5


def test_many_users_is_fast(shield):
    text = "".join(f"user=u{i}x from 10.{i % 250}.{i // 250}.1\n" for i in range(4000))
    start = time.perf_counter()
    out = shield.mask(text)
    assert out.counts["USER"] == 4000
    assert time.perf_counter() - start < 15


def test_name_model_finds_unlabelled_names(make):
    pytest.importorskip("spacy")
    pytest.importorskip("en_core_web_sm")
    s = make(ner="on")
    assert "Papadopoulos" not in s.mask("We spoke with Eleni Papadopoulos about the outage yesterday.").text


def test_ipv6_subnets(shield):
    text = shield.mask("fd12:3456::1 fd12:3456::2 fd12:9999::1").text
    assert text == "[INT_IP_1_NET_A] [INT_IP_2_NET_A] [INT_IP_3_NET_B]"

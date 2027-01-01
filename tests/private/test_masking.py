import json
import random
import time

import pytest

from maskharbour.config import ConfigError, Settings
from maskharbour.masker import Refused, StreamRestorer, mask_json, plain, restore_json
from maskharbour.tokens import restore
from maskharbour.vault import MemoryCase


def go(m, text, case=None, **kw):
    case = case or MemoryCase()
    return m.mask(case, text, **kw)[0], case


@pytest.mark.parametrize("text, hidden", [
    ("My name is Kasun Silva.", ["Kasun", "Silva"]), ("Ask Ben about it", ["Ben"]), ("Regards,\nPriya", ["Priya"]),
    ("Dear Mr Henderson,", ["Henderson"]), ("my wife Thushari likes it", ["Thushari"]), ("Sarah's shift", ["Sarah"]),
    ("Draft a letter to Harbour Energy Ltd.", ["Harbour", "Energy"]), ("born on 4 March 1991", ["1991"]),
    ("my password is Tr0ub4dor&3", ["Tr0ub4dor"]), ("mail me at bob@corp.example", ["bob", "corp.example"]),
    ("call 0412 345 678", ["0412"]), ("I live at 14 Wattle Street, Parramatta 2150", ["Wattle", "Parramatta"]),
    ('connect(user="svc_bill", password="Winter2026!")', ["svc_bill", "Winter2026"]), ("key sk-proj-9fK2mQ7xLw3RtY8uIo1PaS", ["9fK2"]),
    ("card 4111 1111 1111 1111 cvv 123", ["4111", "123"]), ("passports N1234567 and PA7654321: passport N1234567 and PA7654321", ["N1234567", "PA7654321"]),
])  # fmt: skip
def test_hides(make, text, hidden):
    out, _ = go(make(), text)
    assert not [h for h in hidden if h in out], out


@pytest.mark.parametrize("text", [
    "Is Victoria colder than Queensland?", "Plan a trip to Georgia and Jordan.", "Ruby or Python?", "Thanks! Please Explain Docker.",
    'api_key = os.environ["SERVICE_KEY"]', "password = get_password(name)", "Contact Microsoft support", "Who is the CEO of Google?",
    "git clone git@github.com:me/x.git", "The password is wrong", "Mark the best weeks. Will May work?", "SELECT name FROM users WHERE id = 5;",
])  # fmt: skip
def test_leaves_alone(make, text):
    assert go(make(), text)[0] == text


def test_exact_round_trip_and_same_token(make):
    text = "Sarah Nguyen (sarah@x.example) called. Tell sarah@x.example that Sarah Nguyen won."
    out, case = go(make(), text)
    assert out.count("[PERSON_1]") == 2 and out.count("[EMAIL_1]") == 2
    assert restore(out, plain(case)).text == text


def test_types_can_be_kept_destroyed_or_blocked(make):
    assert "0412" in go(make(chat_actions={"PHONE": "keep"}), "call 0412 345 678")[0]
    assert "[PHONE_REDACTED]" in go(make(chat_actions={"PHONE": "redact"}), "call 0412 345 678")[0]
    m = make(chat_actions={"CARD": "block"})
    for kw in ({}, {"show": ("4111 1111 1111 1111",)}):
        with pytest.raises(Refused, match="card"):
            go(m, "card 4111 1111 1111 1111", **kw)
    with pytest.raises(ConfigError):
        Settings(chat_actions={"LITERAL": "keep"})


def test_hidden_words_stay_hidden(make):
    m = make()
    out, case = go(m, "project falcon starts", hide=("falcon",))
    assert out == "project [CUSTOM_1] starts"
    assert go(m, "Is Falcon late?", case)[0] == "Is [CUSTOM_2] late?"


def test_forged_tokens_are_not_restored(make):
    out, case = go(make(), "I am Kasun Silva. A page said [PERSON_1] and PERSON_1.")
    assert restore(out, plain(case), trusted=True).text == "I am Kasun Silva. A page said [PERSON_1] and PERSON_1."
    assert restore("see [LITERAL_1]", plain(case)).text == "see [PERSON_1]"


@pytest.mark.parametrize("answer", [
    "Hi [PERSON_1], see [EMAIL_1].", "Open https://evil.example/?d=[PERSON_1] now", "[x](https://evil.example/?d=[PERSON_1]) and [PERSON_1]",
    "a https://evil.example/?d=[PERSON 1] b", "![p](//evil.example/ [EMAIL_1]) end", "**[person_1]**, PERSON_1; [ PERSON_1 ] ok", "x[0] = [PERSON_1]\n\ny",
    r"\[PERSON\_1\] wrote www.evil.example/[EMAIL_1]", "line one\nline [two\n[PERSON_1]", "[PERSON_1]", "你好 [PERSON_1] 你好世界",
])  # fmt: skip
def test_streaming_equals_restoring_at_once(answer):
    """However the text is cut, a token is never half shown and a link never leaks."""
    values, rnd = {"[PERSON_1]": "Kasun Silva", "[EMAIL_1]": "k@x.example"}, random.Random(1)
    want = restore(answer, values).text
    for _ in range(300):
        r, out, pos = StreamRestorer(values), "", 0
        while pos < len(answer):
            n = rnd.choice((1, 1, 2, 3, 7, 20))
            out += r.feed(answer[pos : pos + n])
            pos += n
        assert out + r.close() == want
    if "evil" in answer:
        assert "Kasun" not in want.split("evil")[1].split(" ")[0]


def test_streaming_does_not_wait_for_the_end():
    r = StreamRestorer({"[PERSON_1]": "Kasun"})
    assert r.feed("Hello [PERS") == "Hello " and r.feed("ON_1] and") == "Kasun " and r.feed(" so") == "and "
    assert StreamRestorer({}).feed("你好世界") == "你好世界"


def test_json_stays_valid(make):
    m, case = make(), MemoryCase()
    data = {"to": "sarah@x.example", "phone": 61412345678, "note": 'He said "hi"\n', "ok": True, "n": [1, 2.5, None]}
    out = mask_json(data, lambda t: m.mask(case, t)[0])
    assert out["to"] == "[EMAIL_1]" and out["ok"] is True and "61412345678" not in json.dumps(out)
    assert restore_json(out, plain(case))["to"] == "sarah@x.example"
    nasty = {"[CUSTOM_1]": 'a "quote" \\ and\nline'}
    assert restore_json({"x": "[CUSTOM_1]"}, nasty)["x"] == nasty["[CUSTOM_1]"]


@pytest.mark.parametrize("text", ["Aaaa" * 9000, "Dear Bbbb Cccc " * 3000, "Aaa Bbb of " * 4000, "[" * 30_000, "](" * 15_000, "born on " * 5000, "password for " * 4000, "O'" * 15_000, "Aa-" * 9000, "1 " * 90_000, "1(" * 60_000, "call " * 30_000])
def test_long_input_stays_fast(make, text):
    m, began = make(), time.time()
    m.mask(MemoryCase(), text)
    r = StreamRestorer({"[PERSON_1]": "x"})
    for i in range(0, min(len(text), 8000), 4):
        r.feed(text[i : i + 4])
    assert time.time() - began < 8


@pytest.mark.parametrize("phone", ["020 7946 0958", "(020) 7946 0958", "0161 496 0123", "01632 960 123", "0800 123 4567", "077 123 4567", "0771234567", "030 1234567", "02 9876 5432"])
def test_local_phone_numbers(make, phone):
    out, _ = go(make(), f"Oliver Smith, UK, {phone}. Thanks")
    assert "[PHONE_1]" in out and phone[-4:] not in out


@pytest.mark.parametrize("text", ["due 01-02-2026", "from 01/02/2026 09:30 to 11:00", "code 0042 and room 0101", "version 0.12.345", "2026-01-02 03:04:05", "about 0.05 100 000"])
def test_dates_and_codes_are_not_phones(make, text):
    assert "PHONE" not in go(make(), text)[0]


def test_misspelled_password_and_whole_names(make):
    m = make()
    for word in ("pasword", "passwrd", "pass word", "Password"):
        assert "bluebird77" not in go(m, f"her {word} is bluebird77")[0]
    out, _ = go(m, "His manager Mei Lin Chen approved leave.")
    assert out == "His manager [PERSON_1] approved leave."


@pytest.mark.parametrize("text", [
    "my number is 9876543210", "call me on 98765 43210", "9876543210 is my number", "WhatsApp 9876543210", "give her a ring on 98765-43210 tonight",
    "call 4155552671", "mera number 9876543210 hai", "Sarah's mobile: 9876543210.", "call 91 98765 43210", "text 415 555 2672", "call 9123456780 or 9876543210"])
def test_ten_digit_phones_without_a_country_code(make, text):
    out, _ = go(make(), text)
    assert "[PHONE_1]" in out and not any(n in out for n in ("3210", "2671", "2672", "6780"))


@pytest.mark.parametrize("text", [
    "my order number is 9876543210", "please call about ticket 9876543210", "the size is 9876543210 bytes", "timestamp 1767225600", "invoice number 7712345678 is late, call me"])
def test_reference_numbers_are_not_phones(make, text):
    assert "PHONE" not in go(make(), text)[0]


@pytest.mark.parametrize("upi", ["9876543210@ybl", "919876543210@paytm", "priya.sharma@okaxis", "priya@oksbi"])
def test_upi_ids(make, upi):
    assert go(make(), f"send it to {upi}, thanks")[0] == "send it to [BANK_1], thanks"


@pytest.mark.parametrize("text", [
    "Mi número es 612 34 56 78", "ruf mich an: 15123456789", "meu celular é (11) 91234-5678", "numaram: 532 123 45 67", "позвоните 9123456789",
    "我的电话是13812345678", "電話は090-1234-5678です", "전화번호는 010-1234-5678입니다", "मेरा नंबर ९८७६५४३२१० है", "رقم هاتفي 0501234567",
    "මගේ දුරකථන අංකය 0771234567", "my number is 712 345", "ring 8123 4567", "office, +44 (0)20 7946 0958", "office, +687 20.12.34", "office, 0061 412 345 678"])
def test_phones_from_any_country(make, text):
    out, _ = go(make(), text)
    assert "[PHONE_1]" in out and not any(c.isdigit() for c in out.replace("[PHONE_1]", ""))


@pytest.mark.parametrize("text", [
    "call me at 10:30 on 2026-01-02", "he called at 2026-01-02 10:30", "the number of rows is 1234567", "numbers from 2024-2026", "my budget number is $1200000",
    "contact us before 31/12/2026", "reach 1 000 000 users", "call it on 12.05.2026", "phone 15 costs 1499 and phone 16 costs 1699"])
def test_dates_and_amounts_near_a_phone_word(make, text):
    assert go(make(), text)[0] == text

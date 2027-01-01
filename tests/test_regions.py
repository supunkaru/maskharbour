import pytest

from maskharbour import checksums as ck
from maskharbour.compliance import FRAMEWORKS
from maskharbour.config import DEFAULT_ACTIONS, Settings


def test_check_digits():
    assert ck.nhs("943 476 5919") and not ck.nhs("943 476 5918")
    assert ck.luhn9("130 692 544") and not ck.luhn9("130 692 545")
    assert ck.aadhaar("2341 2341 2346") and not ck.aadhaar("2341 2341 2347")
    assert ck.iban("GB82WEST12345698765432") and not ck.iban("GB83WEST12345698765432")
    assert ck.nric("S1234567D") and not ck.nric("S1234567A")
    assert ck.cpf("529.982.247-25") and not ck.cpf("529.982.247-26")
    assert ck.dni("12345678Z") and ck.dni("X1234567L") and not ck.dni("12345678A")
    assert ck.ssn("219-09-9999") and not ck.ssn("000-12-3456")


@pytest.mark.parametrize(
    "text, secret, kind",
    [
        ("ssn=219099999", "219099999", "SSN"), ("found 219-09-9999 in export", "219-09-9999", "SSN"),
        ("call (415) 555-2671", "(415) 555-2671", "PHONE"), ("npi 1234567893", "1234567893", "HEALTH_ID"),
        ("NHS 943 476 5919", "943 476 5919", "HEALTH_ID"), ("NINO AB123456C", "AB123456C", "NATIONAL_ID"),
        ("sin: 130692544", "130692544", "SIN"), ("aadhaar 2341 2341 2346", "2341 2341 2346", "AADHAAR"),
        ("PAN ABCPE1234F", "ABCPE1234F", "TAX_ID"), ("NIC 912345678V", "912345678V", "NATIONAL_ID"),
        ("nric S1234567D", "S1234567D", "NATIONAL_ID"), ("cpf 529.982.247-25", "529.982.247-25", "TAX_ID"),
        ("pay DE89 3704 0044 0532 0130 00", "DE89 3704 0044 0532 0130 00", "IBAN"),
        ("MRN: MRN-0048291", "MRN-0048291", "HEALTH_ID"), ("id 784-1984-1234567-1", "784-1984-1234567-1", "NATIONAL_ID"),
        ("310150123456789 attach", "310150123456789", "IMSI"), ("cvv=123", "123", "SAD"),
        ("track ;4111111111111111=25121010000?", "4111111111111111", "SAD"),
        ("gps: -33.86882, 151.20929", "-33.86882, 151.20929", "GEO"), ("vin 1HGCM82633A004352", "1HGCM82633A004352", "VEHICLE"),
    ],
)  # fmt: skip
def test_worldwide_values_are_hidden(shield, text, secret, kind):
    out = shield.mask(text)
    assert secret not in out.text and kind in out.counts


@pytest.mark.parametrize("text", ["pinned 4821 items", "single 123456789 row", "admin 10.0.19041 build", "service restarted at 10:00"])
def test_ordinary_text_is_left_alone(shield, text):
    assert shield.mask(text).text == text


def test_turning_a_country_off(make):
    assert make(regions=["AU"]).mask("found 219-09-9999").text == "found 219-09-9999"
    assert "[TFN_1]" in make(regions=["AU"]).mask("TFN 123 456 782").text


def test_pci_never_stores_cards(make, tmp_path):
    s = make(frameworks=["pci"])
    out = s.mask("card 4111 1111 1111 1111 cvv 123")
    assert out.text == "card [CARD_REDACTED] cvv [SAD_REDACTED]"
    with s.vault.case(out.case_id, "local") as case:
        assert case.values() == {}


def test_hipaa_hides_dates_postcodes_and_public_ips(make):
    text = "admitted 12/03/2026 zip 60614 from 203.0.113.9"
    assert make().mask(text).text == text
    assert make(frameworks=["hipaa"]).mask(text).text == "admitted [HEALTH_DATE_1] zip [POSTCODE_1] from [PUB_IP_1]"


def test_framework_beats_a_weaker_choice():
    s = Settings(frameworks=["pci"], actions={"CARD": "keep", "PERSON": "redact"})
    assert s.action("CARD") == "redact" and s.action("PERSON") == "redact"
    for f in FRAMEWORKS.values():
        assert set(f.actions) <= set(DEFAULT_ACTIONS)

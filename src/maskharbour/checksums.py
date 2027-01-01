"""Check-digit rules for Australian and telco identifiers."""

import re

_TFN9 = (1, 4, 3, 7, 5, 8, 6, 9, 10)
_TFN8 = (10, 7, 8, 4, 6, 3, 5, 1)
_ABN = (10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19)
_ACN = (8, 7, 6, 5, 4, 3, 2, 1)
_MEDICARE = (1, 3, 7, 9, 1, 3, 7, 9)


def digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def _weighted(number: str, weights: tuple[int, ...]) -> int:
    return sum(int(d) * w for d, w in zip(number, weights, strict=False))


def tfn(value: str) -> bool:
    n = digits(value)
    if len(set(n)) == 1:
        return False
    if len(n) == 9:
        return _weighted(n, _TFN9) % 11 == 0
    return len(n) == 8 and _weighted(n, _TFN8) % 11 == 0


def abn(value: str) -> bool:
    n = digits(value)
    if len(n) != 11 or n[0] == "0":
        return False
    return _weighted(str(int(n[0]) - 1) + n[1:], _ABN) % 89 == 0


def acn(value: str) -> bool:
    n = digits(value)
    if len(n) != 9 or len(set(n)) == 1:
        return False
    return (10 - _weighted(n, _ACN) % 10) % 10 == int(n[8])


def medicare(value: str) -> bool:
    n = digits(value)
    if len(n) not in (10, 11) or n[0] not in "23456":
        return False
    return _weighted(n, _MEDICARE) % 10 == int(n[8])


def luhn(value: str) -> bool:
    n = digits(value)
    if len(n) < 12 or len(set(n)) == 1:
        return False
    total = 0
    for i, ch in enumerate(reversed(n)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def ssn(value: str) -> bool:
    n = digits(value)
    return len(n) == 9 and n[:3] not in ("000", "666") and n[0] != "9" and n[3:5] != "00" and n[5:] != "0000"


def luhn9(value: str) -> bool:
    """Canadian SIN: nine digits with a Luhn check digit."""
    n = digits(value)
    if len(n) != 9 or n[0] in "08" or len(set(n)) == 1:
        return False
    total = sum(int(d) if i % 2 == 0 else sum(divmod(int(d) * 2, 10)) for i, d in enumerate(n))
    return total % 10 == 0


def nhs(value: str) -> bool:
    n = digits(value)
    if len(n) != 10 or len(set(n)) == 1:
        return False
    check = 11 - sum(int(d) * w for d, w in zip(n, range(10, 1, -1), strict=False)) % 11
    return check != 10 and check % 11 == int(n[9])


_VD = ("0123456789", "1234067895", "2340178956", "3401289567", "4012395678",
       "5987604321", "6598710432", "7659821043", "8765932104", "9876543210")  # fmt: skip
_VP = ("0123456789", "1576283094", "5803796142", "8916043527", "9453126870", "4286573901", "2793806415", "7046913258")


def aadhaar(value: str) -> bool:
    n = digits(value)
    if len(n) != 12 or n[0] in "01":
        return False
    c = 0
    for i, d in enumerate(reversed(n)):
        c = int(_VD[c][int(_VP[i % 8][int(d)])])
    return c == 0


def iban(value: str) -> bool:
    v = re.sub(r"\s", "", value).upper()
    if not 15 <= len(v) <= 34:
        return False
    return int("".join(str(int(c, 36)) for c in v[4:] + v[:4])) % 97 == 1


def nric(value: str) -> bool:
    v = value.upper()
    total = sum(int(d) * w for d, w in zip(v[1:8], (2, 7, 6, 5, 4, 3, 2), strict=False))
    if v[0] in "TG":
        total += 4
    return v[8] == ("JZIHGFEDCBA" if v[0] in "ST" else "XWUTRQPNMLK")[total % 11]


def cpf(value: str) -> bool:
    n = digits(value)
    if len(n) != 11 or len(set(n)) == 1:
        return False
    for size in (9, 10):
        s = sum(int(d) * w for d, w in zip(n, range(size + 1, 1, -1), strict=False))
        if s * 10 % 11 % 10 != int(n[size]):
            return False
    return True


def dni(value: str) -> bool:
    v = value.upper()
    v = v.replace("X", "0", 1) if v[0] == "X" else v
    v = "1" + v[1:] if v[0] == "Y" else "2" + v[1:] if v[0] == "Z" else v
    return "TRWAGMYFPDXBNJZSQVHLCKE"[int(v[:8]) % 23] == v[8]


def nir(value: str) -> bool:
    v = re.sub(r"\s", "", value).upper().replace("2A", "19").replace("2B", "18")
    return v.isdigit() and len(v) == 15 and 97 - int(v[:13]) % 97 == int(v[13:])

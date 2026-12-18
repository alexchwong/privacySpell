"""Additional structured matches with offsets in the original text."""
from datetime import datetime
from ipaddress import ip_address
import re
from unicodedata import category

INTERNATIONAL = re.compile(
    r"(?<![\w+])\+(?:[1-9][0-9]{0,2}[ .-]?\(0\)[ .-]?[0-9]{1,15}|[1-9][0-9]{0,14})"
    r"(?:[ .-][0-9]{1,15}|[ .-]?\([0-9]{1,4}\)[ .-]?[0-9]{1,15}){0,7}"
    r"(?!\w|[ .-]?[0-9(])"
)
EXTENSION = re.compile(r" +(?:ext\.?|x|#) *[0-9]{1,6}(?!\w)", re.I)
CARD = re.compile(r"(?<!\d)(?:[0-9][ -]?){3,14}[0-9][ \t]*\r?\n[ \t]*"
                  r"[0-9](?:[ -]?[0-9]){3,14}(?!\d)")
ATOM_CHARS = r"\w!#$%&'*+/=?^_`{|}~\-"
ATOM = f"[{ATOM_CHARS}]+"
EMAIL = re.compile(rf"(?<![{ATOM_CHARS}.@])(?:{ATOM}(?:\.{ATOM})*|"
                   r'"(?:[^"\\\r\n]|\\.)+")@[\w-]+(?:\.[\w-]+)*\.[a-zA-Z]{2,}\b')
MIXED_IP = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,6}"
                      r"(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")
BIRTH_DATE = re.compile(
    r'(?:\b|_)(?:born(?: on)?|dob|date of birth|birth date)["\s:=]+'
    r'(?P<date>\d{4}年\d{1,2}月\d{1,2}日|\d{1,2}[./-]\d{1,2}[./-]\d{4}|'
    r'\d{4}-\d{2}-\d{2}|(?:19|20)\d{2})(?!\w|[./-]\d)', re.I
)
DATE_FORMATS = ("%Y年%m月%d日", "%d.%m.%Y", "%d/%m/%Y", "%m/%d/%Y", "%d-%m-%Y",
                "%Y-%m-%d", "%Y")


def normalize_separators(text):
    separators = {"Zs": " ", "Pd": "-"}
    return "".join(separators.get(category(char), char) for char in text)


def _luhn(text):
    digits = [int(char) for char in reversed(text) if char.isdecimal()]
    if not 13 <= len(digits) <= 19:
        return False
    doubled = [2 * n for n in digits[1::2]]
    return (sum(digits[::2]) + sum(n - 9 if n > 9 else n for n in doubled)) % 10 == 0


def _valid_date(text):
    for fmt in DATE_FORMATS:
        try:
            datetime.strptime(text, fmt)
            return True
        except ValueError:
            continue
    return False


def additional_matches(text, normalized):
    for match in INTERNATIONAL.finditer(normalized):
        digits = sum(c.isdecimal() for c in match[0].replace("(0)", ""))
        if 8 <= digits <= 15:
            yield (*match.span(), "telephone", 1.0, "rule")
    for match in CARD.finditer(normalized):
        if _luhn(match[0]):
            yield (*match.span(), "payment_card", 1.0, "rule")
    for match in EMAIL.finditer(text):
        yield (*match.span(), "email", 1.0, "rule")
    for match in MIXED_IP.finditer(text):
        try:
            ip_address(match[0])
        except ValueError:
            continue
        yield (*match.span(), "ip", 1.0, "rule")
    for match in BIRTH_DATE.finditer(text):
        if _valid_date(match["date"]):
            yield (*match.span("date"), "date of birth", 1.0, "rule")

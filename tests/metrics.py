"""Report exact character-span and category performance on synthetic data."""
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from privacyspell import scan
from privacyspell.gui import EXAMPLE

FIXTURES = [
    (EXAMPLE, [
        ("Jane Smith", "person"), ("Acme Research", "organization"),
        ("Sydney", "location"), ("12 King Street", "address"),
        ("3 February 1980", "date of birth"),
    ]),
    ("Jane Smith was born on 3 February 1980. Jane Smith joined Acme Research in Sydney.", [
        ("Jane Smith", "person"), ("3 February 1980", "date of birth"),
        ("Jane Smith", "person"), ("Acme Research", "organization"), ("Sydney", "location"),
    ]),
    ("Email jane@example.org or call +1 (415) 555-0123. IP 192.0.2.42 and card 4111 1111 1111 1111.", [
        ("jane@example.org", "email"), ("+1 (415) 555-0123", "telephone"),
        ("192.0.2.42", "ip"), ("4111 1111 1111 1111", "payment_card"),
    ]),
    ("Call +61 412 345 678. Address: 12 King Street, Sydney. IPv6: 2001:db8::1.", [
        ("+61 412 345 678", "telephone"), ("12 King Street, Sydney", "address"),
        ("2001:db8::1", "ip"),
    ]),
    ("Case files: 2026-12-17 and 2024-12-17. Reference 1234567.", []),
    ("The quick brown fox jumps over the lazy dog.", []),
    ("Project Orchid, file ZX-532.", [("Orchid", "literal"), ("ZX-532", "id")]),
    ("Sample [[0123456789abcdef0123456789abcdef_PERSON_1]]",
     [("[[0123456789abcdef0123456789abcdef_PERSON_1]]", "placeholder")]),
]


def measure():
    expected, found = set(), set()
    with TemporaryDirectory() as folder:
        rules = Path(folder) / "rules.json"
        rules.write_text(json.dumps({"include": ["Orchid"],
                                     "patterns": [{"category": "id", "regex": r"ZX-\d+"}]}))
        for i, (text, labels) in enumerate(FIXTURES):
            cursor = 0
            for value, label in labels:
                start = text.index(value, cursor)
                cursor = start + len(value)
                expected.add((i, start, cursor, label))
            for hit in scan(text, rules=rules):
                found.add((i, hit["start"], hit["end"], hit["category"]))
    print("Synthetic fixtures only. Ranges are half-open.")
    print("category labelled hits misses extras precision recall")
    gold, predicted, correct = (Counter(x[3] for x in entries)
                                for entries in (expected, found, expected & found))
    for key in sorted(gold.keys() | predicted.keys()):
        n, m, k = gold[key], predicted[key], correct[key]
        print(key, n, k, n - k, m - k, f"{k}/{m}" if m else "n/a", f"{k}/{n}" if n else "n/a")
    print("Missed", sorted(expected - found))
    print("Extra", sorted(found - expected))


if __name__ == "__main__":
    measure()

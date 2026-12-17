"""Strict original-text scoring. All ranges are half-open Unicode code points."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
CATEGORIES = dict(zip("poladetic", (
    "person", "organization", "location", "address", "date of birth",
    "email", "telephone", "ip", "payment_card")))
MARK = re.compile(r"\[([a-z])\|([^\[\]]+)\]")


def validate(text, spans):
    end = 0
    for a, b, c in spans:
        if type(a) is not int or type(b) is not int or not end <= a < b <= len(text):
            raise ValueError("Invalid, duplicate, overlapping or unsorted span")
        if c not in CATEGORIES.values():
            raise ValueError("Unknown category")
        end = b


def load():
    texts, gold = {}, {}
    for row in (ROOT / "cases.txt").read_text("utf8").splitlines():
        key, marked = row.split("|", 1)
        if key in texts:
            raise ValueError("Duplicate document")
        marked = marked.replace(r"\n", "\n").replace(r"\r", "\r")
        text, spans, pos = "", [], 0
        for m in MARK.finditer(marked):
            text += marked[pos:m.start()]
            spans.append((len(text), len(text)+len(m[2]), CATEGORIES[m[1]]))
            text += m[2]
            pos = m.end()
        text += marked[pos:]
        if re.search(r"\[[a-z]+\|", text):
            raise ValueError("Unparsed marker")
        validate(text, spans)
        texts[key], gold[key] = text, spans
    return texts, gold


def score(texts, gold, predictions):
    if texts.keys() != predictions.keys() or texts.keys() != gold.keys():
        raise ValueError("Document mismatch")
    tp = fp = full = partial = missed = excess = punctuation = 0
    for key, text in texts.items():
        found = [tuple(hit) for hit in predictions[key]]
        validate(text, found)
        expected = set(gold[key])
        tp += len(expected.intersection(found))
        fp += len(set(found)-expected)
        covered = {i for a,b,_ in found for i in range(a,b)}
        sensitive = {i for a,b,_ in expected for i in range(a,b)}
        excess += len(covered-sensitive)
        for a,b,c in expected:
            gap = set(range(a,b))-covered
            if not gap:
                full += 1
            elif len(gap) == b-a:
                missed += 1
            else:
                partial += 1
                punctuation += all(not text[i].isalnum() for i in gap)
    return dict(tp=tp, fp=fp, full=full, partial=partial, missed=missed,
                nonalphanumeric_gaps=punctuation, excess_chars=excess)

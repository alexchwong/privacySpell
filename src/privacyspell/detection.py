"""Shared candidate collection and overlap resolution."""
from ipaddress import ip_address
import re
import warnings

from .storage import read_json

# The full reserved token shape is protected even inside a wider match.
TOKEN = re.compile(r"\[\[([0-9a-fA-F]{32})_([a-zA-Z][a-zA-Z0-9_]*)_([0-9]+)\]\]")
CATEGORY = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
BUILTINS = {
    "email": re.compile(r"(?<![\w.+%'-])[\w.+%'-]+@[\w.-]+\.[a-zA-Z]{2,}\b"),
    "telephone": re.compile(
        r"(?<!\w)(?:\+\d{1,3}[ .-]?)?(?:\(\d{1,4}\)|\d{2,4})[ .-]?"
        r"\d{2,4}[ .-]?\d{3,4}(?!\w)|(?<!\w)\+\d{8,15}(?!\w)"
    ),
    "payment_card": re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),
    "ip": re.compile(r"(?<![\w:])(?:[0-9a-fA-F]*:){2,7}[0-9a-fA-F]*(?![\w:])|"
                     r"(?<!\w)(?:\d{1,3}\.){3}\d{1,3}(?!\w)"),
}


def _rules(path):
    config = {} if path is None else read_json(path)
    if not isinstance(config, dict) or config.keys() - {"patterns", "include", "exclude"}:
        raise ValueError("Invalid rules")
    for key, values in config.items():
        if not isinstance(values, list):
            raise ValueError("Expected a list")
        if key != "patterns":
            for value in values:
                if not isinstance(value, str) or not value.encode("utf-8"):
                    raise ValueError("Expected nonempty literals")
    include = set(config.get("include", []))
    exclude = set(config.get("exclude", []))
    if include & exclude:
        raise ValueError("Contradictory rules")
    patterns = []
    for item in config.get("patterns", []):
        if set(item) != {"category", "regex"} or not CATEGORY.fullmatch(item["category"]):
            raise ValueError("Invalid pattern")
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            pattern = re.compile(item["regex"])
        if pattern.search(""):
            raise ValueError("Empty match")
        patterns.append((item["category"], pattern))
    return include, exclude, patterns


def _matches(text, patterns, source):
    for category, pattern in patterns:
        for match in pattern.finditer(text):
            if not match[0]:
                raise ValueError("Zero-width rule")
            if source == "rule" and category == "telephone":
                # Unformatted short digit runs frequently represent references.
                if match[0].isdigit() and len(match[0]) < 8:
                    continue
            if source == "rule" and category == "ip":
                try:
                    ip_address(match[0])
                except ValueError:
                    continue
            yield match.start(), match.end(), category, 1.0, source


def _resolve(text, candidates):
    # Prefer explicit and structured labels at equal confidence. Always keep
    # the entire union, even when the highest-scoring span is narrower.
    priority = {"custom": 0, "rule": 1, "literal": 2, "gliner": 3, "placeholder": 4}

    def rank(item):
        start, end, category, score, source = item
        return -score, priority[source], start - end, category, start

    results = []
    group = []
    for item in sorted(candidates):
        start, end = item[:2]
        if group and start >= right:
            results.append(_record(text, left, right, min(group, key=rank)))
            group = []
        if not group:
            left, right = start, end
        group.append(item)
        right = max(right, end)
    if group:
        results.append(_record(text, left, right, min(group, key=rank)))
    return results


def _record(text, start, end, winner):
    category, score, source = winner[2:]
    return dict(start=start, end=end, text=text[start:end], category=category,
                score=score, source=source)


def scan(text, *, rules=None):
    """Return resolved matches in order, with half-open character offsets."""
    text.encode("utf-8")
    try:
        include, exclude, patterns = _rules(rules)
        found = list(_matches(text, patterns, "custom"))
    except Exception:
        raise ValueError("Check the rules file, patterns and exclusions.") from None
    found.extend(_matches(text, BUILTINS.items(), "rule"))
    try:
        from .inference import detect
        found.extend(detect(text))
    except Exception:
        raise RuntimeError("Scan failed. Check local model files and input length.") from None

    candidates = set()
    repeated = {}
    for item in found:
        start, end, category, score, source = item
        if not 0 <= start < end <= len(text):
            raise ValueError("Invalid detection offsets")
        value = text[start:end]
        if value in exclude:
            continue
        candidates.add(item)
        if source in {"gliner", "custom"}:
            key = value, category, source
            repeated[key] = max(repeated.get(key, 0), score)

    for (value, category, source), score in repeated.items():
        for match in re.finditer(r"(?<!\w)" + re.escape(value) + r"(?!\w)", text):
            candidates.add((*match.span(), category, score, source))
    for value in include:
        start = text.find(value)
        while start >= 0:
            candidates.add((start, start + len(value), "literal", 1.0, "literal"))
            start = text.find(value, start + 1)
    for match in TOKEN.finditer(text):
        candidates.add((*match.span(), "placeholder", 1.0, "placeholder"))
    return _resolve(text, candidates)

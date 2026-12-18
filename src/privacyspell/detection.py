"""Shared candidate collection and overlap resolution."""
from dataclasses import dataclass
from ipaddress import ip_address
from itertools import chain
import re
import warnings

from .recognizers import EXTENSION, additional_matches, normalize_separators
from .storage import parse_json, read_json

# The full reserved token shape is protected even inside a wider match.
SHORT_SESSION = r"[A-Z]{6}"
TOKEN = re.compile(rf"\[\[({SHORT_SESSION}|[0-9a-fA-F]{{32}})_([a-zA-Z][a-zA-Z0-9_]*)_([0-9]+)\]\]")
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


BUILTIN_CATEGORIES = ("person", "organization", "location", "address", "date of birth",
                      "email", "telephone", "ip", "payment_card")
SEPARATOR_PATTERNS = [(name, BUILTINS[name]) for name in ("telephone", "payment_card")]


@dataclass
class _Settings:
    include: set
    exclude: set
    patterns: list
    categories: tuple
    person_audit: bool

    def narrowing_warning(self):
        omitted = [name for name in BUILTIN_CATEGORIES if name not in self.categories]
        if omitted:
            return "Disabled detection categories: " + ", ".join(omitted) + ". Sensitive text may remain visible."
        return ""


def _categories(values):
    if (not isinstance(values, list) or not values
            or any(not isinstance(v, str) or v not in BUILTIN_CATEGORIES for v in values)
            or len(set(values)) != len(values)):
        raise ValueError("Expected a nonempty list of distinct built-in categories.")
    return tuple(values)


def _rules(config):
    if not isinstance(config, dict) or config.keys() - {"patterns", "include", "exclude", "categories"}:
        raise ValueError("Invalid rules")
    for key, values in config.items():
        if not isinstance(values, list):
            raise ValueError("Expected a list")
        if key in {"include", "exclude"}:
            for value in values:
                if not isinstance(value, str) or not value.encode("utf-8"):
                    raise ValueError("Expected nonempty literals")
    include = set(config.get("include", []))
    exclude = set(config.get("exclude", []))
    if include & exclude:
        raise ValueError("Contradictory rules")
    patterns = []
    for item in config.get("patterns", []):
        if not isinstance(item, dict) or set(item) != {"category", "regex"} or not CATEGORY.fullmatch(item["category"]):
            raise ValueError("Invalid pattern")
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            pattern = re.compile(item["regex"])
        if pattern.search(""):
            raise ValueError("Empty match")
        patterns.append((item["category"], pattern))
    selected = _categories(config["categories"]) if "categories" in config else BUILTIN_CATEGORIES
    return include, exclude, patterns, selected


def _settings(rules, categories, person_audit, *, rules_text=None):
    try:
        config = parse_json(rules_text) if rules_text is not None else ({} if rules is None else read_json(rules))
        include, exclude, patterns, selected = _rules(config)
    except (OSError, TypeError, ValueError, re.error, Warning):
        raise ValueError("Check the rules file, patterns, exclusions and categories.") from None
    if categories is not None:
        selected = _categories(categories)
    if type(person_audit) is not bool:
        raise ValueError("Person audit must be a boolean.")
    if person_audit and "person" not in selected:
        raise ValueError("Person audit requires the person category.")
    return _Settings(include, exclude, patterns, selected, person_audit)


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


def _builtins(text):
    normalized = normalize_separators(text)
    for hit in chain(_matches(text, BUILTINS.items(), "rule"),
                     _matches(normalized, SEPARATOR_PATTERNS, "rule"),
                     additional_matches(text, normalized)):
        yield hit
        start, end, name, score, source = hit
        if name == "telephone" and (extension := EXTENSION.match(normalized, end)):
            yield (start, extension.end(), name, score, source)


def _whole_word(text, value):
    return re.finditer(r"(?<!\w)" + re.escape(value) + r"(?!\w)", text)


def _detect(text, *, person_only=False):
    try:
        from .inference import detect

        results = detect(text, ("person",)) if person_only else detect(text)
        hits = list(results)
    except Exception:
        raise RuntimeError("Scan failed. Check local model files and input length.") from None
    if any(not 0 <= start < end <= len(text) for start, end, *_ in hits):
        raise ValueError("Invalid detection offsets")
    return hits


def _person_audit(text, hits, exclude):
    def add(start, end, score, source):
        if text[start:end] in exclude or any(h["start"] < end and start < h["end"] for h in hits):
            return False
        hits.append(_record(text, start, end, (start, end, "person", score, source)))
        return True

    seeds = {}
    for start, end, _, score, source in _detect(text, person_only=True):
        if add(start, end, score, source):
            value = text[start:end]
            seeds[value] = max(seeds.get(value, (0, source)), (score, source))
    for value in sorted(seeds, key=lambda value: (-len(value), value)):
        for match in _whole_word(text, value):
            add(*match.span(), *seeds[value])
    hits.sort(key=lambda hit: hit["start"])


def scan(text, *, rules=None, categories=None, person_audit=False):
    """Return resolved matches with half-open offsets into the original text."""
    settings = _settings(rules, categories, person_audit)
    if warning := settings.narrowing_warning():
        warnings.warn(warning, UserWarning, stacklevel=2)
    return _scan(text, settings)


def _scan(text, settings):
    text.encode("utf-8")
    try:
        found = list(_matches(text, settings.patterns, "custom"))
    except ValueError:
        raise ValueError("Check the rules file, patterns and exclusions.") from None
    found.extend(hit for hit in chain(_builtins(text), _detect(text))
                 if hit[2] in settings.categories)

    candidates = set()
    repeated = {}
    for item in found:
        start, end, category, score, source = item
        if not 0 <= start < end <= len(text):
            raise ValueError("Invalid detection offsets")
        value = text[start:end]
        if value in settings.exclude:
            continue
        candidates.add(item)
        if source in {"gliner", "custom"}:
            key = value, category, source
            repeated[key] = max(repeated.get(key, 0), score)

    for (value, category, source), score in repeated.items():
        for match in _whole_word(text, value):
            candidates.add((*match.span(), category, score, source))
    for value in settings.include:
        start = text.find(value)
        while start >= 0:
            candidates.add((start, start + len(value), "literal", 1.0, "literal"))
            start = text.find(value, start + 1)
    for match in TOKEN.finditer(text):
        candidates.add((*match.span(), "placeholder", 1.0, "placeholder"))
    hits = _resolve(text, candidates)
    if settings.person_audit:
        _person_audit(text, hits, settings.exclude)
    return hits

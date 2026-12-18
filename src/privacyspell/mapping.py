"""One private mapping per invocation. Restoration is model-independent."""
from collections import Counter
import json
import re
import secrets
from string import ascii_uppercase
import warnings

from .detection import CATEGORY, SHORT_SESSION, TOKEN, _scan, _settings
from .storage import publish, read_json

SESSION = re.compile(rf"{SHORT_SESSION}|[0-9a-f]{{32}}")


def redact(text, *, map_path, rules=None, categories=None, person_audit=False):
    """Return masked text only after writing a new private map."""
    settings = _settings(rules, categories, person_audit)
    if warning := settings.narrowing_warning():
        warnings.warn(warning, UserWarning, stacklevel=2)
    return _redact(text, map_path, settings)


def _redact(text, map_path, settings):
    masked, mapping = _redact_matches(text, _scan(text, settings))
    publish(map_path, json.dumps(mapping, ensure_ascii=False).encode())
    return masked


def _redact_matches(text, hits):
    """Return redacted text and its map from already resolved scan records."""
    text.encode("utf-8")
    if not isinstance(hits, list):
        raise ValueError("Expected a match table.")
    last_end = 0
    for hit in hits:
        if not isinstance(hit, dict):
            raise ValueError("Invalid match record.")
        start, end, value, category = (hit.get(key) for key in ("start", "end", "text", "category"))
        if (type(start) is not int or type(end) is not int
                or not last_end <= start < end <= len(text) or text[start:end] != value
                or not isinstance(category, str) or not CATEGORY.fullmatch(category.replace(" ", "_"))):
            raise ValueError("Match table does not fit the original text.")
        last_end = end

    while True:
        session = "".join(secrets.choice(ascii_uppercase) for _ in range(6))
        if session not in text:
            break
    counters = Counter()
    tokens = {}
    for hit in hits:
        value = hit["text"]
        if value not in tokens:
            label = hit["category"].upper().replace(" ", "_")
            counters[label] += 1
            tokens[value] = f"[[{session}_{label}_{counters[label]}]]"

    # Walk backwards in the original text so replacement lengths never shift offsets.
    parts = []
    cursor = len(text)
    for hit in reversed(hits):
        parts.extend((text[hit["end"]:cursor], tokens[hit["text"]]))
        cursor = hit["start"]
    parts.append(text[:cursor])
    masked = "".join(reversed(parts))
    mapping = dict(version=1, session=session, entries={k: v for v, k in tokens.items()})
    return masked, mapping


def _entries(data):
    if not isinstance(data, dict) or set(data) != {"version", "session", "entries"}:
        raise ValueError
    session, entries = data["session"], data["entries"]
    if type(data["version"]) is not int or data["version"] != 1:
        raise ValueError
    if not isinstance(session, str) or not SESSION.fullmatch(session):
        raise ValueError
    if not isinstance(entries, dict):
        raise ValueError
    for token, value in entries.items():
        match = TOKEN.fullmatch(token)
        if (not match or match[1] != session or match[2] != match[2].upper()
                or match[3].startswith("0") or not isinstance(value, str)
                or not value.encode("utf-8") or session in value):
            raise ValueError
    if len(set(entries.values())) != len(entries):
        raise ValueError
    return entries


def restore(text, *, map_path):
    """Expand known complete tokens in a single pass, preserving other edits."""
    text.encode("utf-8")
    try:
        data = read_json(map_path)
    except Exception:
        raise ValueError("Cannot read a valid privacySpell map.") from None
    return _restore_mapping(text, data)


def _restore_mapping(text, data):
    """Restore with the same checks as the file-backed operation."""
    text.encode("utf-8")
    try:
        entries = _entries(data)
    except (TypeError, ValueError):
        raise ValueError("Cannot read a valid privacySpell map.") from None
    if any(match[0] not in entries for match in TOKEN.finditer(text)):
        raise ValueError("Unknown placeholder. Check the selected map and text.")
    return TOKEN.sub(lambda match: entries[match[0]], text)

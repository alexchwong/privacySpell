"""Strict JSON and private, exclusive publication on a local filesystem."""
import json
import os
from pathlib import Path
import stat
import tempfile


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return result


def parse_json(text):
    return json.loads(text, object_pairs_hook=_unique)


def read_json(path):
    return parse_json(Path(path).read_bytes().decode("utf-8"))


def _check_directory(parent):
    if os.name != "posix":
        raise OSError("Private files require a supported POSIX host")
    if "microsoft" in os.uname().release.lower():
        # DrvFS can report synthetic unix permissions for Windows files.
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            fields, fs = line.split(" - ", 1)
            mount = Path(fields.split()[4].replace(r"\040", " "))
            if fs.split()[0] in {"9p", "drvfs"} and parent.is_relative_to(mount):
                raise OSError("Choose a Linux filesystem")


def publish(path, data):
    """Publish complete bytes, never replacing an existing destination."""
    target = Path(path)
    parent = target.parent.resolve(strict=True)
    _check_directory(parent)
    fd, name = tempfile.mkstemp(dir=parent)
    try:
        with os.fdopen(fd, "wb") as out:
            mode = os.fstat(out.fileno())
            if mode.st_uid != os.geteuid() or stat.S_IMODE(mode.st_mode) != 0o600:
                raise PermissionError("Cannot ensure owner-only access")
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.link(name, parent / target.name)
    finally:
        os.unlink(name)

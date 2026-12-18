"""Command-line interface to the three Python operations."""
import argparse
import json
from pathlib import Path
import sys

from . import restore
from .detection import _scan, _settings
from .mapping import _redact
from .storage import publish


def main(argv=None):
    cli = argparse.ArgumentParser(prog="privacyspell", description="Local UTF-8 redaction")
    operations = cli.add_subparsers(dest="action", required=True)
    for action in ("scan", "redact", "restore"):
        parser = operations.add_parser(action)
        parser.add_argument("input", nargs="?", type=Path, help="UTF-8 file (default stdin)")
        parser.add_argument("--out", type=Path, help="new output file (default stdout)")
        if action != "restore":
            parser.add_argument("--rules", type=Path, help="trusted JSON rules")
            parser.add_argument("--category", action="append", dest="categories", metavar="LABEL",
                                help="enable a built-in category (repeatable)")
            parser.add_argument("--person-audit", action="store_true", help="run a focused person pass")
            parser.add_argument("--show-settings", action="store_true",
                                help="write effective detection settings to stderr")
        if action == "scan":
            parser.add_argument("--json", action="store_true", help="return match records")
        else:
            parser.add_argument("--map", required=True, type=Path, help="private mapping file")
    args = cli.parse_args(argv)
    try:
        raw = args.input.read_bytes() if args.input else sys.stdin.buffer.read()
        text = raw.decode("utf-8")
        if args.action != "restore":
            settings = _settings(args.rules, args.categories, args.person_audit)
            if warning := settings.narrowing_warning():
                print(f"privacyspell warning: {warning}", file=sys.stderr)
            if args.show_settings:
                effective = dict(categories=settings.categories, person_audit=settings.person_audit)
                print("privacyspell settings: " + json.dumps(effective), file=sys.stderr)
        if args.action == "scan":
            hits = _scan(text, settings)
            if args.json:
                result = json.dumps(hits, ensure_ascii=False)
            else:
                result = "".join(
                    f"{h['start']}:{h['end']}  {h['category']}  {h['score']:.3f}  "
                    f"{h['source']}  {h['text']!r}\n" for h in hits
                ) or "No matches. Review before sharing.\n"
        elif args.action == "redact":
            result = _redact(text, args.map, settings)
        else:
            result = restore(text, map_path=args.map)
        data = result.encode("utf-8")
        if args.out:
            publish(args.out, data)
        else:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        return 0
    except UnicodeError:
        error = "Expected valid UTF-8 input."
    except FileExistsError:
        error = "Destination exists. Choose unused paths for new files."
    except OSError:
        error = "Check the file paths, permissions and available storage."
    except (ValueError, RuntimeError) as exc:
        error = str(exc)
    except Exception:
        error = "Processing failed."
    print(f"privacyspell: {error}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())

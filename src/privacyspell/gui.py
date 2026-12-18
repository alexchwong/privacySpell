"""Launch the private, local browser workflow."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import sys
import webbrowser

from .detection import BUILTIN_CATEGORIES, _scan, _settings
from .mapping import _entries, _redact_matches, _restore_mapping
from .storage import parse_json, publish

EXAMPLE = ("😀 Jane Smith works at Acme Research in Sydney. She lives at 12 King Street. "
           "Her date of birth is 3 February 1980.")
ASSETS = {
    "/": ("index.html", "text/html"),
    "/app.css": ("app.css", "text/css"),
    "/app.js": ("app.js", "text/javascript"),
}
MAX_BODY = 16 * 1024 * 1024
ACTIONS = {"/api/config", "/api/detect", "/api/redact", "/api/restore", "/api/save-map"}


def _string(data, key):
    value = data.get(key)
    if not isinstance(value, str):
        raise ValueError("Expected text for this operation.")
    return value


def _process(action, data):
    if not isinstance(data, dict):
        raise ValueError("Expected an object.")
    if action == "/api/config":
        return dict(example=EXAMPLE, categories=BUILTIN_CATEGORIES)
    if action == "/api/detect":
        text = _string(data, "text")
        rules = data.get("rules")
        if rules is not None and not isinstance(rules, str):
            raise ValueError("Expected a trusted JSON rules file.")
        settings = _settings(None, data.get("categories"), data.get("person_audit"), rules_text=rules)
        return dict(matches=_scan(text, settings), categories=settings.categories,
                    person_audit=settings.person_audit, warning=settings.narrowing_warning())
    if action == "/api/redact":
        text, mapping = _redact_matches(_string(data, "text"), data.get("matches"))
        return dict(text=text, mapping=mapping)
    if action == "/api/restore":
        return dict(text=_restore_mapping(_string(data, "text"), data.get("mapping")))
    mapping = data.get("mapping")
    _entries(mapping)
    path = Path(_string(data, "path")).expanduser()
    if not path.is_absolute():
        raise ValueError("Enter an absolute path or a path starting with ~/.")
    publish(path, json.dumps(mapping, ensure_ascii=False).encode("utf-8"))
    return dict(saved=True)


class _Handler(BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, *_):
        pass  # Do not log requests or user data.

    def _send(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; "
                         "style-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
                         "base-uri 'none'; form-action 'none'")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            pass

    def _json(self, status, data):
        self._send(status, json.dumps(data).encode("ascii"), "application/json")

    def do_GET(self):
        if self.headers.get("Host") != self.server.authority:
            self._json(403, {"error": "This UI only accepts local requests."})
        elif self.path in ASSETS:
            name, content_type = ASSETS[self.path]
            self._send(200, (Path(__file__).with_name("browser") / name).read_bytes(), content_type)
        else:
            self._json(404, {"error": "Not found."})

    def do_POST(self):
        token = self.headers.get("X-PrivacySpell-Session", "")
        if (self.headers.get("Host") != self.server.authority
                or self.headers.get("Origin") != self.server.origin
                or not secrets.compare_digest(token.encode("utf-8"), self.server.token.encode("ascii"))):
            self._json(403, {"error": "Reopen the launch URL printed by privacyspell-gui."})
            return
        if self.path not in ACTIONS:
            self._json(404, {"error": "Not found."})
            return
        length = self.headers.get("Content-Length", "")
        if (self.headers.get_content_type() != "application/json" or not length.isascii()
                or not length.isdecimal() or len(length) > 10):
            self._json(400, {"error": "Expected a JSON request."})
            return
        if int(length) > MAX_BODY:
            self._json(413, {"error": "Request is too large. Try a smaller document."})
            return
        try:
            data = parse_json(self.rfile.read(int(length)).decode("utf-8"))
        except (OSError, ValueError, RecursionError):
            self._json(400, {"error": "Could not read the JSON request."})
            return
        try:
            result = _process(self.path, data)
        except FileExistsError:
            self._json(409, {"error": "Destination exists. Choose an unused path."})
        except OSError:
            self._json(400, {"error": "Could not save privately. Check the path, permissions and filesystem."})
        except UnicodeError:
            self._json(400, {"error": "Expected valid UTF-8 text."})
        except (ValueError, RuntimeError) as exc:
            self._json(400, {"error": str(exc) or "Invalid privacySpell map."})
        except Exception:
            self._json(500, {"error": "Processing failed."})
        else:
            self._json(200, result)


class _LocalServer(ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), _Handler)
        host, port = self.server_address
        self.authority = f"{host}:{port}"
        self.origin = f"http://{self.authority}"
        self.token = secrets.token_urlsafe(32)
        self.launch_url = f"{self.origin}/#{self.token}"


def main():
    with _LocalServer() as server:
        try:
            print(f"Open {server.launch_url}\nPress Ctrl+C to stop privacySpell.", flush=True)
            try:
                opened = webbrowser.open(server.launch_url)
            except (OSError, webbrowser.Error):
                opened = False
            if not opened:
                print("Browser did not open automatically. Open the URL above.", file=sys.stderr)
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
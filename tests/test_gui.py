"""Exercise the installed browser app over loopback without a display."""
from contextlib import redirect_stderr, redirect_stdout
from http.client import HTTPConnection
from io import StringIO
import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch

from privacyspell import restore
from privacyspell import gui


class Browser(unittest.TestCase):
    def setUp(self):
        self.server = gui._LocalServer()
        self.addCleanup(self.server.server_close)
        thread = Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def request(self, path, data=None, headers=None):
        connection = HTTPConnection(*self.server.server_address, timeout=90)
        try:
            if data is None:
                connection.request("GET", path, headers=headers or {})
            else:
                defaults = {"Content-Type": "application/json", "Origin": self.server.origin,
                            "X-PrivacySpell-Session": self.server.token}
                connection.request("POST", path, json.dumps(data), {**defaults, **(headers or {})})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def api(self, action, data, expected=200):
        code, headers, body = self.request(f"/api/{action}", data)
        self.assertEqual(code, expected, body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        return json.loads(body)

    def test_exact_match_round_trip_and_private_save(self):
        # An unmarked substring must not be replaced. The emoji and CRLF
        # ensure the saved table uses offsets into the original Python text.
        text = "\ufeff😀 key ZX9\r\nand ZX9x"
        rules = json.dumps({"patterns": [{"category": "ID", "regex": "(?<=key )ZX9"}],
                            "categories": ["email"]})
        with patch("privacyspell.detection._detect", return_value=[]) as detect:
            result = self.api("detect", {"text": text, "rules": rules, "person_audit": False})
            self.assertEqual(result["categories"], ["email"])
            self.assertIn("Disabled detection categories", result["warning"])
            self.assertEqual([(row["text"], row["start"], row["end"]) for row in result["matches"]],
                             [("ZX9", 7, 10)])
            redacted = self.api("redact", {"text": text, "matches": result["matches"]})
            token, = redacted["mapping"]["entries"]
            self.assertRegex(token, r"^\[\[[A-Z]{6}_ID_1\]\]$")
            self.assertEqual(redacted["text"], f"\ufeff😀 key {token}\r\nand ZX9x")
            self.assertEqual(self.api("restore", redacted)["text"], text)
            edited = dict(redacted, text=f"Changed {token}!")
            self.assertEqual(self.api("restore", edited)["text"], "Changed ZX9!")
            detect.assert_called_once_with(text)

        with TemporaryDirectory() as folder:
            path = Path(folder) / "private.json"
            payload = {"path": str(path), "mapping": redacted["mapping"]}
            self.assertFalse(path.exists())
            self.assertTrue(self.api("save-map", payload)["saved"])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(restore(redacted["text"], map_path=path), text)
            before = path.read_bytes()
            self.assertIn("exists", self.api("save-map", payload, expected=409)["error"])
            self.assertEqual(path.read_bytes(), before)

    def test_empty_matches_and_invalid_handoffs(self):
        no_hits = self.api("redact", {"text": "unchanged", "matches": []})
        self.assertEqual(no_hits["mapping"]["entries"], {})
        self.assertEqual(self.api("restore", no_hits)["text"], "unchanged")
        match = {"start": 0, "end": 1, "text": "a", "category": "person"}
        for records in ([match, match], [dict(match, text="b")], [dict(match, end=2)], None):
            self.assertIn("error", self.api("redact", {"text": "a", "matches": records}, expected=400))
        unknown = "[[0123456789abcdef0123456789abcdef_PERSON_1]]"
        failure = self.api("restore", dict(no_hits, text=unknown), expected=400)
        self.assertIn("Unknown placeholder", failure["error"])
        self.assertIn("requires the person category", self.api("detect", {
            "text": "a", "categories": ["email"], "person_audit": True}, expected=400)["error"])

    def test_assets_and_local_session_checks(self):
        for asset, content_type in (("/", "text/html"), ("/app.css", "text/css"), ("/app.js", "text/javascript")):
            code, headers, body = self.request(asset)
            self.assertEqual(code, 200)
            self.assertIn(content_type, headers["Content-Type"])
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertIn("connect-src 'self'", headers["Content-Security-Policy"])
            self.assertNotIn(self.server.token.encode(), body)
        for headers in ({"Origin": "http://other.invalid"}, {"Host": "other.invalid"},
                        {"X-PrivacySpell-Session": ""}):
            code, _, _ = self.request("/api/config", {}, headers)
            self.assertEqual(code, 403)
        self.assertEqual(self.api("config", {})["example"], gui.EXAMPLE)


class Launch(unittest.TestCase):
    def test_interrupt_while_opening(self):
        with (patch.object(gui.webbrowser, "open", side_effect=KeyboardInterrupt),
              patch.object(gui._LocalServer, "serve_forever") as serve, redirect_stdout(StringIO())):
            gui.main()
        serve.assert_not_called()

    def test_opens_default_browser_and_prints_fallback(self):
        with (patch.object(gui.webbrowser, "open", return_value=False) as browser,
              patch.object(gui._LocalServer, "serve_forever", side_effect=KeyboardInterrupt) as serve,
              redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr):
            gui.main()
        browser.assert_called_once()
        serve.assert_called_once()
        url, = browser.call_args.args
        self.assertRegex(url, r"^http://127\.0\.0\.1:\d+/#[-\w]+$")
        self.assertIn(url, stdout.getvalue())
        self.assertIn("did not open automatically", stderr.getvalue())
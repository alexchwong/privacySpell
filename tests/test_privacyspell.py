import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from privacyspell import inference, redact, restore, scan, storage
from privacyspell.detection import TOKEN
from privacyspell.gui import EXAMPLE
from privacyspell.setup_model import install

OLD = "[[0123456789abcdef0123456789abcdef_PERSON_1]]"
SAMPLE = "\ufeff😀 Zoë Z.\r\nZOË Z.\nZoë  Z. e\u0301 Zoë Z. " + OLD + "  "
RULES = {"include": ["Zoë Z.", "ZOË Z.", "Zoë  Z."]}


def cli(*args, data=b"", ok=True, env=None):
    result = subprocess.run(["privacyspell", *args], capture_output=True, input=data, env=env)
    if ok:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode and not result.stdout and result.stderr
    return result


class Files(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.map = self.root / "private.json"
        self.rules = self.root / "rules.json"
        self.rules.write_text(json.dumps(RULES))


class Inference(Files):
    def test_real_cpu(self):
        for dependency in ("torch", "gliner"):
            self.assertIsNone(importlib.util.find_spec(dependency))
        expected = [
            ("Jane Smith", "person"), ("Acme Research", "organization"),
            ("Sydney", "location"), ("12 King Street", "address"),
            ("3 February 1980", "date of birth"),
        ]
        hits = scan(EXAMPLE)
        self.assertEqual([(h["text"], h["category"]) for h in hits], expected)
        self.assertEqual([EXAMPLE[h["start"]:h["end"]] for h in hits], [x for x, _ in expected])
        self.assertEqual({h["source"] for h in hits}, {"gliner"})

    def test_structured_categories(self):
        text = "Email jane@example.org, call +1 (415) 555-0123. IP 192.0.2.42, card 4111 1111 1111 1111."
        self.assertEqual([(h["category"], h["text"]) for h in scan(text)], [
            ("email", "jane@example.org"), ("telephone", "+1 (415) 555-0123"),
            ("ip", "192.0.2.42"), ("payment_card", "4111 1111 1111 1111"),
        ])

    def test_long(self):
        text = "ordinary " * 255 + "Jane Smith " + "ordinary " * 255
        text += "Jane Smith ends here. Final code end@example.org"
        hits = scan(text)
        self.assertEqual([h["text"] for h in hits], ["Jane Smith", "Jane Smith", "end@example.org"])
        self.assertEqual(hits[-1]["end"], len(text))
        self.assertEqual(hits[0]["start"], text.index("Jane Smith"))
        self.assertEqual(hits[1]["start"], text.rindex("Jane Smith"))

    def test_encoded_budget(self):
        tokenizer, _ = inference._load(inference.model_path().resolve())
        words = list(inference.WORD.finditer("microanatomical " * 300))
        windows = list(inference._windows(words, tokenizer))
        self.assertLess(windows[0][1], inference.MAX_WORDS)
        self.assertTrue(all(len(w.ids) <= inference.MAX_IDS for _, _, w in windows))
        self.assertEqual(windows[-1][1], 300)
        self.assertLess(windows[1][0], windows[0][1])

    def assert_failed(self, text):
        with self.assertRaises(RuntimeError):
            scan(text)
        with self.assertRaises(RuntimeError):
            redact(text, map_path=self.map)
        self.assertFalse(self.map.exists())

    def test_scan_aborts(self):
        with patch.dict(os.environ, PRIVACYSPELL_MODEL=str(self.root / "missing")):
            self.assert_failed(EXAMPLE)
        with patch.object(inference, "MAX_IDS", 5):
            self.assert_failed(EXAMPLE)
        with patch.object(inference, "_windows", return_value=[]):
            self.assert_failed(EXAMPLE)
        with patch.object(inference, "_predict", side_effect=[[], OSError(), [], OSError()]) as calls:
            self.assert_failed("sample " * 350)
            self.assertEqual(calls.call_count, 4)
        with patch.object(inference, "_windows", side_effect=lambda words, t: [
                (0, len(words), t.encode("hello " * 600))]):
            self.assert_failed("hello")
        with patch.object(inference, "detect", return_value=[(0, 500, "person", .8, "gliner")]):
            with self.assertRaises(ValueError):
                redact("hi", map_path=self.map)
        self.assertFalse(self.map.exists())

    def test_setup_rejects_bad_archive(self):
        with self.assertRaises(ValueError):
            install(self.rules)


class Publication(Files):
    def test_private_competing_writers(self):
        with ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(storage.publish, self.map, text) for text in (b"a", b"b")]
        self.assertCountEqual([type(job.exception()) for job in jobs], [type(None), FileExistsError])
        self.assertIn(self.map.read_bytes(), [b"a", b"b"])
        self.assertEqual(stat.S_IMODE(self.map.stat().st_mode), 0o600)
        for name in ("hard", "soft"):
            dest = self.root / name
            if name == "hard":
                os.link(self.map, dest)
            else:
                dest.symlink_to(self.map)
            with self.assertRaises(FileExistsError):
                storage.publish(dest, b"never")

    def test_failures(self):
        with patch.object(inference, "detect", return_value=[]):
            for operation, exception in (("tempfile.mkstemp", PermissionError), ("os.fsync", OSError),
                                         ("os.link", KeyboardInterrupt)):
                with patch("privacyspell.storage." + operation, side_effect=exception):
                    with self.assertRaises(exception):
                        redact("user@example.org", map_path=self.map)
                self.assertEqual(list(self.root.iterdir()), [self.rules])
            masked = redact("user@example.org", map_path=self.map)
            with patch("privacyspell.storage.os.link", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    storage.publish(self.root / "masked", masked.encode())
            self.assertFalse((self.root / "masked").exists())
            self.assertEqual(restore(masked, map_path=self.map), "user@example.org")
            retry = self.root / "retry"
            self.assertEqual(restore(redact("ok", map_path=retry), map_path=retry), "ok")

    def test_no_output_on_collision(self):
        original = self.rules.read_bytes()
        cli("redact", "--map", self.rules, data=b"private", ok=False)
        self.assertEqual(self.rules.read_bytes(), original)
        cli("redact", "--map", self.map, "--out", self.map, data=b"user@example.org", ok=False)
        self.assertEqual(list(json.loads(self.map.read_bytes())["entries"].values()), ["user@example.org"])


class Reversibility(Files):
    def test_unicode(self):
        masked = redact(SAMPLE, map_path=self.map, rules=self.rules)
        self.assertEqual(restore(masked, map_path=self.map), SAMPLE)
        self.assertNotIn(OLD, masked)
        entries = json.loads(self.map.read_bytes())["entries"]
        for literal in RULES["include"]:
            self.assertNotIn(literal, masked)
        self.assertEqual(len(set(entries)), len(set(entries.values())))
        self.assertEqual(stat.S_IMODE(self.map.stat().st_mode), 0o600)

    def test_literal_tokens_and_repeats(self):
        with patch.object(inference, "detect", return_value=[]):
            whole = f"before {OLD} after"
            self.rules.write_text(json.dumps({"include": [whole, *RULES["include"]]}))
            text = SAMPLE + whole
            masked = redact(text, map_path=self.map, rules=self.rules)
            self.assertEqual(restore(masked, map_path=self.map), text)
            entries = json.loads(self.map.read_bytes())["entries"]
            self.assertCountEqual(entries.values(), [OLD, whole, *RULES["include"]])
            tokens = {v: k for k, v in entries.items()}
            self.assertEqual(masked.count(tokens["Zoë Z."]), 2)
            reply = f'{tokens[OLD]} then {tokens[whole]} then {tokens[OLD]}'
            self.assertEqual(restore(reply, map_path=self.map), f"{OLD} then {whole} then {OLD}")

    def test_empty_and_no_hits(self):
        for i, value in enumerate(("", "  \r\n", "hello")):
            path = self.root / str(i)
            self.assertEqual(redact(value, map_path=path), value)
            self.assertEqual(json.loads(path.read_text())["entries"], {})
            self.assertEqual(restore(value, map_path=path), value)

    def test_edits_and_bad_maps(self):
        original = "one@example.org and two@example.org"
        masked = redact(original, map_path=self.map)
        token = TOKEN.search(masked)[0]
        self.assertEqual(restore(f"Changed {token} {token}", map_path=self.map),
                         "Changed one@example.org one@example.org")
        other = self.root / "other"
        redact(original, map_path=other)
        with self.assertRaises(ValueError):
            restore(masked, map_path=other)
        unknown = token[:-3] + "997]]"
        cli("restore", "--map", self.map, data=(masked + unknown).encode(), ok=False)
        data = json.loads(self.map.read_bytes())
        for bad in ("{", '{"version":1,' + json.dumps(data)[1:],
                    json.dumps(dict(data, version=2)), json.dumps(dict(data, version=True)),
                    json.dumps(dict(data, entries={OLD: "bad"})),
                    json.dumps(dict(data, entries={token: ""}))):
            self.map.write_text(bad)
            with self.assertRaises(ValueError):
                restore(masked, map_path=self.map)

    def test_files_and_pipes(self):
        source = self.root / "input.txt"
        source.write_bytes(SAMPLE.encode())
        hits = json.loads(cli("scan", source, "--json", "--rules", self.rules).stdout)
        self.assertTrue(hits)
        env = dict(os.environ, PRIVACYSPELL_MODEL=str(self.root / "missing"))
        for mode in ("file", "pipe"):
            path = self.root / mode
            output = self.root / "masked"
            restored = self.root / "restored"
            args = ["--map", path, "--rules", self.rules]
            if mode == "file":
                cli("redact", source, *args, "--out", output)
                cli("restore", output, "--map", path, "--out", restored, env=env)
                actual = restored.read_bytes()
                self.assertEqual(stat.S_IMODE(restored.stat().st_mode), 0o600)
            else:
                raw = cli("redact", *args, data=source.read_bytes()).stdout
                self.assertNotIn(OLD.encode(), raw)
                actual = cli("restore", "--map", path, data=raw, env=env).stdout
            self.assertEqual(actual, SAMPLE.encode())
        check = "import privacyspell,sys; assert 'onnxruntime' not in sys.modules"
        subprocess.run([sys.executable, "-c", check], check=True)


class Corrections(Files):
    def test_exact_values(self):
        text = "York York york New York KEY-123 Beacon"
        config = {"patterns": [{"category": "ID", "regex": r"KEY-\d+"}],
                  "include": ["New York", "york", "Beacon"], "exclude": ["York"]}
        self.rules.write_text(json.dumps(config))
        with patch.object(inference, "detect", return_value=[
                (i, i + 4, "location", .9, "gliner") for i in (0, 5, 19)]):
            hits = scan(text, rules=self.rules)
            self.assertEqual([h["text"] for h in hits], ["york", "New York", "KEY-123", "Beacon"])
            masked = redact(text, map_path=self.map, rules=self.rules)
            self.assertTrue(masked.startswith("York York [["))
            self.assertEqual(restore(masked, map_path=self.map), text)

    def test_repeated_context_match(self):
        self.rules.write_text(json.dumps({"patterns": [{"category": "ID", "regex": r"(?<=key )ZX9"}]}))
        with patch.object(inference, "detect", return_value=[]):
            hits = scan("key ZX9 and ZX9", rules=self.rules)
            self.assertEqual([h["start"] for h in hits], [4, 12])

    def test_partial_overlap(self):
        with patch.object(inference, "detect", return_value=[(0, 6, "person", .7, "gliner")]):
            self.rules.write_text(json.dumps({"include": ["defgh"]}))
            self.assertEqual(scan("abcdefgh", rules=self.rules)[0]["text"], "abcdefgh")

    def test_invalid(self):
        for config in ({"include": ["X"], "exclude": ["X"]},
                       {"patterns": [{"category": "ID", "regex": "("}]},
                       {"include": [""]}, {"include": "X"}, {"unexpected": []}):
            self.rules.write_text(json.dumps(config))
            with self.assertRaises(ValueError):
                redact("X", map_path=self.map, rules=self.rules)
        for args, data in (([], b"secret\xff"), (["--rules", self.rules], b"secret")):
            failure = cli("redact", "--map", self.map, *args, data=data, ok=False)
            self.assertNotIn(b"secret", failure.stderr)
        self.assertFalse(self.map.exists())

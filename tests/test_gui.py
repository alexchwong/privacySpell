"""Exercise the real desktop and installed subprocesses on a graphical host."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tkinter as tk
import unittest
from unittest.mock import patch

from privacyspell.gui import Demo, EXAMPLE


@unittest.skipUnless(sys.platform == "darwin" or os.environ.get("DISPLAY"), "requires a display")
class Desktop(unittest.TestCase):
    def test_cli_round_trip(self):
        with tempfile.TemporaryDirectory() as folder:
            root = tk.Tk()
            self.addCleanup(root.destroy)
            app = Demo(root)
            directory = Path(folder)
            mapping = str(directory / "private.json")
            saved = directory / "restored.txt"

            def run(action):
                root.update()
                start = time.monotonic()
                with patch("privacyspell.gui.subprocess.run", wraps=subprocess.run) as calls:
                    app.run.invoke()
                    self.assertTrue(app.run.instate(["disabled"]))
                    while app.run.instate(["disabled"]):
                        root.update()
                        time.sleep(.02)
                        self.assertLess(time.monotonic() - start, 90)
                    calls.assert_called_once()
                    invocation = calls.call_args
                    self.assertEqual(invocation.args[0][:4],
                                     [sys.executable, "-m", "privacyspell", action])
                    self.assertFalse(invocation.kwargs.get("shell"))
                    print(f"GUI {action}: {time.monotonic() - start:.2f}s")
                    return invocation

            app.example()
            self.assertEqual(run("scan").kwargs["input"], EXAMPLE.encode())
            self.assertEqual(len(app.hits.get_children()), 5)
            app.mode.set("redact")
            app.change_mode()
            app.map_path.set(mapping)
            run("redact")
            self.assertTrue(Path(mapping).is_file())
            self.assertIn(mapping, app.status.get())
            self.assertIn("_PERSON_", app.result)
            masked = app.result
            app.transfer.invoke()
            self.assertEqual(app.mode.get(), "restore")
            self.assertEqual(app.map_path.get(), mapping)
            app.output.set(str(saved))
            self.assertEqual(run("restore").kwargs["input"], masked.encode())
            self.assertEqual(app.result, EXAMPLE)
            self.assertEqual(saved.read_bytes(), EXAMPLE.encode())
            self.assertEqual(app.preview.get("1.0", "end-1c"), EXAMPLE)
            run("restore")  # Existing destination must fail without stale output.
            self.assertIn("exists", app.status.get())
            self.assertIsNone(app.result)
            self.assertEqual(app.preview.get("1.0", "end-1c"), "")
            self.assertTrue(app.copy.instate(["disabled"]))
            app.mode.set("scan")
            app.change_mode()
            with patch("privacyspell.gui.filedialog.askopenfilename", return_value=str(saved)):
                app.open_file()
            self.assertIn(str(saved), run("scan").args[0])
            self.assertEqual(len(app.hits.get_children()), 5)

            rules = directory / "rules.json"
            rules.write_text(json.dumps({"categories": ["person", "email"]}))
            app.set_input("May signs as May. Reply to may@example.net.")
            app.rules.set(str(rules))
            self.assertFalse(app.person_audit.get())
            self.assertNotIn("--person-audit", run("scan").args[0])
            self.assertIn("Person audit off", app.effective.get())
            self.assertIn("Disabled detection categories", app.effective.get())
            app.audit.invoke()
            self.assertEqual(app.effective.get(), "")
            self.assertIn("--person-audit", run("scan").args[0])
            self.assertIn("Person audit on", app.effective.get())
            baseline = list(app.hits.get_children())
            menu = app.category_menu
            for index in range(2, menu.index("end") + 1):
                if menu.entrycget(index, "label") != "email":
                    menu.invoke(index)
            call = run("scan")
            self.assertEqual(call.args[0][-2:], ["--category", "email"])
            self.assertIn("requires the person category", app.status.get())
            self.assertEqual(app.effective.get(), "")
            app.audit.invoke()
            run("scan")
            self.assertEqual(len(app.hits.get_children()), 1)
            self.assertIn("email · Person audit off", app.effective.get())
            menu.invoke(0)
            app.audit.invoke()
            run("scan")
            self.assertEqual(len(app.hits.get_children()), len(baseline))
            self.assertIn("person, email · Person audit on", app.effective.get())

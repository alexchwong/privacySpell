"""Exercise the real desktop and installed subprocesses on a graphical host."""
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

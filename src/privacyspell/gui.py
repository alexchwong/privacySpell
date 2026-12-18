"""Desktop demonstration. All three operations run through the installed CLI."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tkinter as tk
from tkinter import filedialog, font, ttk
from tkinter.scrolledtext import ScrolledText

from .detection import BUILTIN_CATEGORIES

EXAMPLE = ("😀 Jane Smith works at Acme Research in Sydney. She lives at 12 King Street. "
           "Her date of birth is 3 February 1980.")


def _invoke(args, data, output):
    process = subprocess.run([sys.executable, "-m", "privacyspell", *args],
                             input=data, capture_output=True)
    lines = process.stderr.decode(errors="replace").splitlines()
    if process.returncode:
        for line in lines:
            if line.startswith("privacyspell: "):
                return None, line.removeprefix("privacyspell: "), ""
        return None, "Command failed. Check the installation and selected files.", ""
    details = []
    for line in lines:
        if line.startswith("privacyspell settings: "):
            settings = json.loads(line.removeprefix("privacyspell settings: "))
            audit = "on" if settings["person_audit"] else "off"
            details.append(", ".join(settings["categories"]) + f" · Person audit {audit}")
        elif line.startswith("privacyspell warning: "):
            details.append(line.removeprefix("privacyspell warning: "))
    raw = Path(output).read_bytes() if output else process.stdout
    return raw.decode("utf-8"), "", "\n".join(details)


class Demo:
    def __init__(self, root):
        self.root = root
        root.title("privacySpell")
        root.geometry("1020x650")
        root.minsize(780, 560)
        self.pool = ThreadPoolExecutor(max_workers=1)
        root.bind("<Destroy>", self._shutdown)
        self.mode = tk.StringVar(value="scan")
        self.rules = tk.StringVar()
        self.map_path = tk.StringVar()
        self.output = tk.StringVar()
        self.status = tk.StringVar()
        self.effective = tk.StringVar()
        self.person_audit = tk.BooleanVar(value=False)
        self.category_choices = {name: tk.BooleanVar(value=True) for name in BUILTIN_CATEGORIES}
        self.override_categories = False
        self.file = None
        self.result = None
        self.controls = []

        family = font.nametofont("TkDefaultFont").actual("family")
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(".", background="#f4f6f8", foreground="#192d3d", font=(family, 11))
        style.configure("TButton", padding=(10, 7), background="#e2e9ed", borderwidth=0)
        style.configure("Primary.TButton", background="#07645f", foreground="white")
        style.map("Primary.TButton", background=[("disabled", "#789995"), ("active", "#09534f")])
        style.configure("Treeview", rowheight=30, fieldbackground="white")
        style.map("Treeview", background=[("selected", "#07645f")])
        main = ttk.Frame(root, padding=20)
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=1)
        main.rowconfigure(2, weight=1)

        bar = ttk.Frame(main)
        bar.grid(row=0, column=0, sticky="ew")
        ttk.Label(bar, text="privacySpell", font=(family, 19, "bold")).pack(side="left", padx=(0, 28))
        for mode in ("scan", "redact", "restore"):
            radio = ttk.Radiobutton(bar, text=mode.title(), value=mode, variable=self.mode,
                                    command=self.change_mode)
            radio.pack(side="left", padx=8)
            self.controls.append(radio)
        self._button(bar, "Load example", self.example).pack(side="right")

        self.paths = ttk.Frame(main)
        self.paths.grid(row=1, column=0, sticky="ew", pady=(16, 10))
        self.paths.columnconfigure(1, weight=1)
        self.rows = {}
        for row, (key, variable) in enumerate((("Rules", self.rules), ("Map", self.map_path),
                                               ("Save result to", self.output))):
            label = ttk.Label(self.paths, text=key)
            entry = ttk.Entry(self.paths, textvariable=variable)
            pick = self._button(self.paths, "Browse", lambda k=key, v=variable: self.browse(k, v))
            label.grid(row=row, column=0, sticky="w", padx=(0, 10))
            entry.grid(row=row, column=1, sticky="ew", pady=4, ipady=4)
            pick.grid(row=row, column=2, padx=(8, 0))
            self.controls.append(entry)
            self.rows[key] = (label, entry, pick)
            variable.trace_add("write", self._invalidate)

        panes = ttk.Frame(main)
        panes.grid(row=2, column=0, sticky="nsew")
        panes.columnconfigure(0, weight=2, uniform="panes")
        panes.columnconfigure(1, weight=3, uniform="panes")
        panes.rowconfigure(1, weight=1)
        toolbar = ttk.Frame(panes)
        toolbar.grid(row=0, column=0, sticky="ew", pady=6, padx=(0, 12))
        self.input_title = ttk.Label(toolbar, text="Input", font=(family, 12, "bold"))
        self.input_title.pack(side="left")
        self._button(toolbar, "Clear", lambda: self.set_input("")).pack(side="right")
        self._button(toolbar, "Open", self.open_file).pack(side="right", padx=6)
        self.output_title = ttk.Label(panes, font=(family, 12, "bold"))
        self.output_title.grid(row=0, column=1, sticky="w")
        self.copy = ttk.Button(panes, text="Copy result", command=self.copy_result)
        self.copy.grid(row=0, column=1, sticky="e")

        options = dict(wrap="word", font=(family, 12), width=1, height=4,
                       padx=12, pady=12, relief="flat", background="white", foreground="#182e40")
        self.input = ScrolledText(panes, **options)
        self.input.grid(row=1, column=0, sticky="nsew", padx=(0, 12))
        self.input.bind("<<Modified>>", self._edited)
        self.preview = ScrolledText(panes, state="disabled", **options)
        self.preview.grid(row=1, column=1, sticky="nsew")
        self.table = ttk.Frame(panes)
        self.table.grid(row=1, column=1, sticky="nsew")
        columns = ("Match", "Category", "Score", "Position")
        self.hits = ttk.Treeview(self.table, columns=columns, show="headings", height=4)
        for column, width in zip(columns, (150, 110, 65, 85)):
            self.hits.heading(column, text=column)
            self.hits.column(column, width=width, minwidth=50)
        scroll = ttk.Scrollbar(self.table, command=self.hits.yview)
        self.hits.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.hits.pack(fill="both", expand=True)

        actions = ttk.Frame(main)
        actions.grid(row=3, column=0, sticky="ew", pady=(16, 4))
        self.run = self._button(actions, "Scan", self.start)
        self.run.configure(style="Primary.TButton", width=14)
        self.run.pack(side="left")
        self.transfer = ttk.Button(actions, text="Use as Restore input", command=self.use_result)
        self.audit = ttk.Checkbutton(actions, text="Person audit", variable=self.person_audit)
        self.person_audit.trace_add("write", self._invalidate)
        self.controls.append(self.audit)
        self.categories = ttk.Menubutton(actions, text="Categories (rules/defaults)")
        self.category_menu = tk.Menu(self.categories, tearoff=False)
        self.categories.configure(menu=self.category_menu)
        self.category_menu.add_command(label="Use rules/defaults", command=self.reset_categories)
        self.category_menu.add_separator()
        for name, variable in self.category_choices.items():
            self.category_menu.add_checkbutton(label=name, variable=variable, command=self.choose_categories)
        self.controls.append(self.categories)
        ttk.Label(actions, text="Local CPU  |  Review before sharing").pack(side="right")
        ttk.Label(main, textvariable=self.status, wraplength=725).grid(row=4, column=0, sticky="w", pady=4)
        ttk.Label(main, textvariable=self.effective, wraplength=725).grid(row=5, column=0, sticky="w")
        self.change_mode()

    def _shutdown(self, event):
        if event.widget is self.root:
            self.pool.shutdown(wait=False)

    def _button(self, parent, text, command):
        button = ttk.Button(parent, text=text, command=command)
        self.controls.append(button)
        return button

    def _invalidate(self, *_):
        self.result = None
        self.effective.set("")
        self.copy.state(["disabled"])
        self.transfer.state(["disabled"])
        self.hits.delete(*self.hits.get_children())
        self.preview.configure(state="normal")
        self.preview.delete("1.0", "end")
        self.preview.configure(state="disabled")
        self.status.set("Leave the save path blank for a preview. Use a new file for each save.")

    def _edited(self, event):
        if self.input.edit_modified():
            self.input.edit_modified(False)
            self._invalidate()

    def choose_categories(self):
        self.override_categories = True
        self.categories.configure(text="Categories (override)")
        self._invalidate()

    def reset_categories(self):
        self.override_categories = False
        for variable in self.category_choices.values():
            variable.set(True)
        self.categories.configure(text="Categories (rules/defaults)")
        self._invalidate()

    def change_mode(self):
        action = self.mode.get()
        self.map_path.set("")
        self.output.set("")
        for key, visible in (("Map", action != "scan"), ("Rules", action != "restore")):
            for widget in self.rows[key]:
                widget.grid() if visible else widget.grid_remove()
        self.rows["Map"][0].configure(text="New map" if action == "redact" else "Existing map")
        self.rows["Rules"][0].configure(text="Rules (optional)")
        if action == "restore":
            self.audit.pack_forget()
            self.categories.pack_forget()
        else:
            self.audit.pack(side="left", padx=12)
            self.categories.pack(side="left")
        if action == "redact":
            self.transfer.pack(side="left", padx=12)
        else:
            self.transfer.pack_forget()
        self.run.configure(text=action.title())
        self.output_title.configure(text={"scan": "Matches", "redact": "Redacted text",
                                          "restore": "Restored text"}[action])
        if action == "scan":
            self.table.grid()
            self.preview.grid_remove()
        else:
            self.table.grid_remove()
            self.preview.grid()
        self._invalidate()

    def browse(self, key, variable):
        if key == "Rules" or (key == "Map" and self.mode.get() == "restore"):
            path = filedialog.askopenfilename(title="Choose " + key.lower())
        else:
            path = filedialog.asksaveasfilename(title="Choose a new file",
                                               defaultextension=".json" if key == "Map" else ".txt")
        if path:
            variable.set(path)

    def set_input(self, text, file=None):
        self._invalidate()
        self.file = file
        self.input_title.configure(text="File preview" if file else "Input")
        self.input.configure(state="normal")
        self.input.delete("1.0", "end")
        self.input.insert("1.0", text)
        self.input.edit_modified(False)
        if file:
            self.input.configure(state="disabled")

    def open_file(self):
        path = filedialog.askopenfilename(title="Open UTF-8 text")
        if path:
            try:
                self.set_input(Path(path).read_bytes().decode("utf-8"), path)
            except (OSError, UnicodeError):
                self.set_input("")
                self.status.set("Could not open a UTF-8 text file.")

    def example(self):
        self.mode.set("scan")
        self.change_mode()
        self.rules.set("")
        self.person_audit.set(False)
        self.reset_categories()
        self.set_input(EXAMPLE)

    def copy_result(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.result)

    def use_result(self):
        text, path = self.result, self.map_path.get()
        self.mode.set("restore")
        self.change_mode()
        self.set_input(text)
        self.map_path.set(path)

    def _busy(self, busy):
        for widget in self.controls:
            widget.state(["disabled" if busy else "!disabled"])
        self.input.configure(state="disabled" if busy or self.file else "normal")

    def start(self):
        self._invalidate()
        action = self.mode.get()
        args = [action]
        if self.file:
            args.append(self.file)
        if action == "scan":
            args.append("--json")
        else:
            if not self.map_path.get():
                self.status.set("Select a private map path first.")
                return
            args.extend(["--map", self.map_path.get()])
        if action != "restore":
            args.append("--show-settings")
            if self.rules.get():
                args.extend(["--rules", self.rules.get()])
            if self.person_audit.get():
                args.append("--person-audit")
            if self.override_categories:
                names = [name for name, enabled in self.category_choices.items() if enabled.get()]
                # An empty override must reach CLI validation, or it would use the rules file.
                for name in names or [""]:
                    args.extend(["--category", name])
        if self.output.get():
            args.extend(["--out", self.output.get()])
        data = b"" if self.file else self.input.get("1.0", "end-1c").encode("utf-8")
        self._busy(True)
        self.status.set("Working locally...")
        future = self.pool.submit(_invoke, args, data, self.output.get())
        self.root.after(40, self._finish, future)

    def _finish(self, future):
        if not future.done():
            self.root.after(40, self._finish, future)
            return
        self._busy(False)
        try:
            text, error, effective = future.result()
            if error:
                self.status.set(error)
                return
            if self.mode.get() == "scan":
                records = json.loads(text)
                for hit in records:
                    score = f"{hit['score']:.3f}" + ("" if hit["source"] == "gliner" else "*")
                    self.hits.insert("", "end", values=(hit["text"], hit["category"], score,
                                                       f"{hit['start']}-{hit['end']}"))
                message = f"{len(records)} matches. * Rule scores are heuristic."
            else:
                self.preview.configure(state="normal")
                self.preview.insert("1.0", text)
                self.preview.configure(state="disabled")
                message = "Restored locally."
                if self.mode.get() == "redact":
                    message = "Private map saved at " + self.map_path.get()
                    self.transfer.state(["!disabled"])
            self.result = text
            self.effective.set(effective)
            self.copy.state(["!disabled"])
            self.status.set(message + ("  Result saved." if self.output.get() else ""))
        except (OSError, ValueError, tk.TclError):
            self._invalidate()
            self.status.set("Could not display the result. Check the selected files.")


def main():
    root = tk.Tk()
    Demo(root)
    root.mainloop()


if __name__ == "__main__":
    main()

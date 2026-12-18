# privacySpell

Scan UTF-8 text for personal information, replace matches with reusable placeholders, then restore them with a private JSON file. The Python module, CLI and desktop demo run locally on CPU. After setup they work offline without PyTorch.

**Review before sharing.** A missed name stays in the text. A match may cover extra words. Keep the source, rules, scan results, map and restored files private. Anyone with the map can recover the original values.

## Install

Use Python 3.11+ on Linux, macOS or WSL2 with a Linux filesystem. For the desktop demo use a graphical session with Tk. On Debian/Ubuntu install the matching python3-tk package if needed. On macOS use a Python build with Tcl/Tk. Check with `python3 -m tkinter`.

From the checkout, set up once in a new environment. Allow about 1.5 GB for the compressed and extracted model together.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
curl -fL -o gliner-pii-base-v1.0.zip https://github.com/gregmos/PII-Shield/releases/download/v2.2.0/gliner-pii-base-v1.0.zip
python -m privacyspell.setup_model gliner-pii-base-v1.0.zip
privacyspell-gui
```

Setup verifies the pinned archive checksum and installs the model and tokenizer under `~/.privacyspell`. To choose another location, export `PRIVACYSPELL_MODEL` pointing to an unused directory before setup and use the same setting for later scans. Processing never downloads files.

Select **Load example**, then **Scan**. Switch to **Redact**, choose a new private map path and click **Redact**. Click **Use as Restore input**, then **Restore**. For a saved result choose an unused destination before running. File mode preserves the original bytes through the CLI. Clear the file preview to return to pasted text.

## Command line

Use fresh destinations in a private local folder. The map and outputs require owner-only permissions and hard-link support. Use the WSL2 home directory for private files. Review the JSON scan locally.

```sh
printf 'Jane Smith works at Acme Research in Sydney.' > input.txt
privacyspell scan input.txt --json
privacyspell redact input.txt --map private.json --out masked.txt
privacyspell restore masked.txt --map private.json --out restored.txt
cmp input.txt restored.txt
```

Omit the input path for stdin and `--out` for stdout. Check exit status before using piped results. Use `--out` for private, exclusive writes. Shell redirects and clipboard copies inherit the security of their destination.

## Python

```python
import privacyspell as ps

text = "Jane Smith lives in Sydney."
hits = ps.scan(text)
masked = ps.redact(text, map_path="example-map.json")
assert ps.restore(masked, map_path="example-map.json") == text
```

Scan returns a list of dictionaries containing text, start (inclusive), end (exclusive), category, source and score. Offsets count Python characters. GLiNER predicts person, organization, location, address and date of birth. Structured rules cover common email, telephone, IP and payment card formats. A score of 1 for a rule is a heuristic. For overlapping matches the result covers the full union and reports the winning label and score.

### Detection settings

Scan and redact enable all nine built-in categories by default. To choose a subset, use **Categories** in the desktop demo, repeat `--category` on the CLI, or pass a Python list such as `categories=["email", "person"]`. A rules file can also specify `"categories": ["email", "person"]`. An explicit selection replaces the file selection. **Use rules/defaults** clears the desktop override. A narrower selection warns about omitted categories. It leaves custom patterns, literal includes and placeholder protection active.

Select **Person audit**, pass `--person-audit`, or set `person_audit=True` on scan or redact for a focused second pass. It requires the person category and is off by default. It adds nonoverlapping person matches and case-sensitive whole-word repeats in the same document. An ambiguous word like May can be masked where it has a different meaning. Review the output before sharing. The extra pass increases scan time.

```sh
privacyspell scan input.txt --category person --category email --person-audit --json --show-settings
```

The CLI writes settings and warnings to stderr. Use the same detection settings when scanning and redacting. Restore only needs the text and its private map.

### Local corrections

Save trusted UTF-8 JSON as `rules.json`. Use `--rules rules.json` with scan and redact, or pass `rules="rules.json"` to either Python function.

```json
{
  "patterns": [{"category": "MRN", "regex": "MRN-[0-9]{6}"}],
  "include": ["Project Orchid"],
  "exclude": ["York"]
}
```

Each field is optional. Custom pattern categories start with an ASCII letter and use letters, digits and underscores. Patterns use Python regular expressions. Avoid costly expressions and empty matches. Includes are literal substrings. An exclusion drops **every** matching full candidate, case and spacing included. A wider match such as New York still qualifies. Existing complete placeholder literals stay protected. Review again after changing rules.

### Recovery

Each redaction gets a new session. Identical matched text reuses a token within that run. Restore works without model assets. It rejects unknown complete tokens and identifiable map mismatches. Edits around valid tokens survive. Deleted, corrupted or swapped tokens may be impossible to detect or recover. A map is plaintext and must remain trustworthy.

If writing fails, keep the source and any complete map. An interrupted process may leave a private temporary file. Retry with fresh paths. Delete unwanted maps explicitly only when recovery is no longer needed. Keep a compatible restore installation with retained maps.

See [development and tests](DEVEL.md) and [third-party notice](src/privacyspell/NOTICE.txt).

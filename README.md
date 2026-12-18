# privacySpell

Scan UTF-8 text for personal information, replace matches with reusable placeholders, then restore them with a private map. The Python module, CLI and browser UI run locally on CPU. After setup they work offline without PyTorch.

**Review before sharing.** A missed name stays in the text. A match may cover extra words. Keep the source, rules, scan results, map and restored files private. Anyone with the map can recover the original values.

## Install

Use Python 3.11+ on Linux, macOS or WSL2 with a Linux filesystem. The graphical interface uses your browser; Tk is not required.

From the checkout, set up once in a new environment. Allow about 1.5 GB for the compressed and extracted model together.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
mkdir -p models
export PRIVACYSPELL_MODEL="$PWD/models/gliner-pii-base-v1.0"
curl -fL -o models/gliner-pii-base-v1.0.zip https://github.com/gregmos/PII-Shield/releases/download/v2.2.0/gliner-pii-base-v1.0.zip
python -m privacyspell.setup_model models/gliner-pii-base-v1.0.zip
privacyspell-gui
```

Setup verifies the pinned archive checksum and installs the model and tokenizer in `models/gliner-pii-base-v1.0/`. Git ignores the entire `models/` directory. In new shells, export `PRIVACYSPELL_MODEL` again with the same absolute path before running the CLI, GUI, or Python API. To install elsewhere, set it to an unused directory before setup. When `PRIVACYSPELL_MODEL` is unset, standalone installs default to a checksum-named directory under `~/.privacyspell/`. Processing never downloads files.

## Browser workflow

`privacyspell-gui` starts a server on `127.0.0.1` and opens your default browser. If it doesn't open automatically, use the private launch URL printed in the terminal. Keep that URL private and press **Ctrl+C** in the terminal to stop the server.

1. **Detect:** Paste text, open a UTF-8 file, or select **Load example**. Click **Detect** and review the matches.
2. **Redact:** The original text and match table are already there. Click **Redact** to apply those exact matches without rescanning. Review the result before copying it.
3. **Restore:** The redacted text and its private map are already there. You can edit the redacted text before clicking **Restore**. To keep the map for later use with the CLI, enter an unused path on a private local filesystem and click **Save private map**.

Switching tabs preserves your work, but changing the original text or detection settings clears downstream results. Refreshing or closing the page discards the in-memory session. Save the map first if you need it later; never share it with the redacted text.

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

Scan and redact enable all nine built-in categories by default. To choose a subset, open **Detection settings** and select **Override categories from rules or defaults** in the browser UI, repeat `--category` on the CLI, or pass a Python list such as `categories=["email", "person"]`. A rules file can also specify `"categories": ["email", "person"]`. An explicit selection replaces the file selection. Clearing the browser override returns to the rules or defaults. A narrower selection warns about omitted categories. It leaves custom patterns, literal includes and placeholder protection active.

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

Each redaction gets a random six-letter session ID, as in `[[KMQRWX_PERSON_1]]`. Identical matched text reuses a token within that run. Restore works without model assets and still accepts older maps with 32-character session IDs. Keep each redacted file paired with its map: Restore rejects unknown complete tokens, but two sessions with the same ID and matching placeholders can make a wrong map look valid. Edits around valid tokens survive. Deleted, corrupted or swapped tokens may be impossible to detect or recover. A map is plaintext and must remain trustworthy.

If writing fails, keep the source and any complete map. An interrupted process may leave a private temporary file. Retry with fresh paths. Delete unwanted maps explicitly only when recovery is no longer needed. Keep a compatible restore installation with retained maps.

See [development and tests](DEVEL.md) and [third-party notice](src/privacyspell/NOTICE.txt).

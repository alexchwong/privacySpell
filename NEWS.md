# 0.1.0 (unreleased)

- Scan, redact and restore UTF-8 text locally through Python, the CLI or an auto-opening browser UI.
- Carry the original text and exact matches from Detect to Redact without rescanning, then carry the redacted text and its private map to Restore.
- Add custom identifier patterns and exact-value corrections using a local rules file.
- Improve telephone, card, email, IP and birth date detection.
- Choose detection categories in the browser UI, CLI, Python or rules file.
- Opt into a person audit that detects and masks exact repeated names.
- Store the checkout's GLiNER model and download in a gitignored `models/` directory.

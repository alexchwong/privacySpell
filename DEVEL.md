# Developer quickstart

Follow [the setup guide](README.md#install) from a clean checkout to install GLiNER under the gitignored `models/` directory. For iteration use the activated virtual environment and a local editable install. From the checkout root, set the model path again if you started a new shell.

```sh
export PRIVACYSPELL_MODEL="$PWD/models/gliner-pii-base-v1.0"
python -m pip install -e .
python -m unittest discover -s tests -p test_privacyspell.py -k test_real_cpu
python -m unittest discover -s tests -v
python tests/metrics.py
python -m privacyspell.gui
```

Exercise the example from Detect to Restore in the browser and check that both handoffs happen without re-entering text or choosing a map file. The automated suite exercises the local HTTP endpoints without a display; use a clean environment with the configured CPU model. All fixtures are synthetic. The metrics script compares exact character offsets and categories. A wider span counts as a miss and an extra detection.

For packaging, run `python -m pip wheel --no-deps . -w dist`. Install just the freshly built wheel with pip in a new virtual environment, run `python -m pip check` and repeat the full suite and metrics there with the same `PRIVACYSPELL_MODEL` path. Keep model files under `models/` and out of the wheel. Keep mappings and local data outside the checkout. Verify model distribution terms before any bundling.

## Implementation notes

Work on devel. Test the installed entry points before pushing. Use a single version in pyproject.toml and update NEWS.md for user-visible changes.

The pinned span export consumes six input arrays. Its label prompts and text share a 512 encoded-token budget. Each window uses at most 256 words with up to 32 words of overlap. A single oversized word aborts the scan. The model scores spans up to 12 words wide. Propagated whole-word matches reuse scores, and all overlapping spans merge before substitution. Changes to model assets require rechecking tokenisation, shape, exact offsets, window coverage and fixture results.

Map version 1 has a random 32-character lowercase hex session, a version number and an entries object keyed by full tokens. Treat changes to restoration or file publication as compatibility and privacy changes. The local operator controls the model, directories, maps and trusted rules. Always preserve the original for recovery.

See the [frozen detection benchmark](tests/benchmark/README.md) for scoring, baseline results and optional PII-Shield comparison.

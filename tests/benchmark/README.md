# Detection benchmark v1

Run `python tests/metrics.py` from the project root with the installed package and `PRIVACYSPELL_MODEL` set to the absolute path of `models/gliner-pii-base-v1.0/`, as in the [setup guide](../../README.md#install). The existing CI command now exercises all 48 synthetic documents. No GUI import or Node dependency is needed for privacySpell. The launcher rejects changes to the manifest, inputs, annotations, rules, adapter, splits or scoring code. Keep v1 unchanged. Create a new directory and version for different cases, labels or scoring.

## What to compare

- **Original** reproduces the eight historical cases and 20 labels with strict categories and the original privacySpell rules. PII-Shield receives the same text with its native defaults. The literal, custom ID and placeholder cases and finer labels make this an asymmetric diagnostic.
- **Shared** uses o1–o6, the six original documents unaffected by custom rules. **Extended** uses 40 additional synthetic documents without custom rules. **Combined** is the primary comparison, pooling those 46 documents, 112 labels and seven negative documents. The two original custom cases are excluded. All predictions count, including extra categories.
- Exact hits require the same document, half-open Unicode character offsets and category. Convert JS UTF-16 indices before comparison. For shared, extended and combined, group addresses with locations and birth dates with people on both sides, matching the categories returned by PII-Shield. This cannot measure how well those subtypes are distinguished. Precision divides hits by unique predictions and recall divides hits by labels.
- Full coverage requires every character in the labelled range to fall within predicted spans regardless of label or excess masking. Partial coverage includes punctuation-only gaps. Inspect misses before judging disclosure. No pass threshold or population claim.

## Reproduce the comparison

Use the installed privacySpell environment from the setup guide. For the comparison only, install Node and extract the full GLiNER archive verified during setup to `models/pii-shield/gliner-pii-base-v1.0/`. PII-Shield needs the configuration files as well as the ONNX model and tokenizer, so keep this copy separate from the standard installation. Run from the privacySpell root in Bash. Generated predictions and runtime data go in a temporary directory outside the checkout.

```sh
MODELS="$PWD/models/pii-shield"
python -m zipfile -e models/gliner-pii-base-v1.0.zip "$MODELS/gliner-pii-base-v1.0"
scratch=$(mktemp -d)
git clone https://github.com/gregmos/PII-Shield.git "$scratch/shield"
git -C "$scratch/shield" checkout --detach e2e0fed96c93bcbb87857ee600c379556fb36c27
shield="$scratch/shield/nodejs-v2"
runner="$PWD/tests/benchmark/v1/shield.mjs"
export PII_SHIELD_MODELS_DIR="$MODELS"
export PII_SHIELD_DATA_DIR="$scratch/runtime"
export PRIVACYSPELL_MODEL="$MODELS/gliner-pii-base-v1.0"
(cd "$shield" && npm ci --ignore-scripts --no-audit --no-fund && node --import tsx "$runner" --setup)
# After setup the run can be isolated from the network.
python tests/metrics.py --shield "$shield" --save "$scratch/predictions.json"
```

Only use synthetic data. PII-Shield may write diagnostic logs. The comparison calls privacyspell.scan and PIIEngine.detect with their native defaults. The adapter requires a ready model and an inference call for each document. This compares complete detectors, including prompts, thresholds, tokenization, recognizers and filters. It does not isolate the ONNX model.

## Recorded baseline

[Per-entity coverage](v1/results/coverage.csv) · [Raw predictions](v1/results/predictions.json) · [Scores and errors](v1/results/scores.txt)

Linux CPU, privacySpell 71559f6, Python 3.12.14, NumPy 2.5.5, onnxruntime 1.32.0, tokenizers 0.23.3. PII-Shield 2.2.0 at the revision above, Node 24.22.3, gliner 0.0.19, onnxruntime-node 1.22.0. Native model thresholds were 0.50 and 0.30 respectively. Both runtimes used these SHA-256 identities.

```text
7bfbfbc82dce604d51c540ecb6279a01b9e5abbb5e828374516be5c239349330  gliner-pii-base-v1.0.zip
c6ccec44625d46bfe3191152e41d6564b69bc9d4313b7f3e419e8372679e9fed  model.onnx
ee028763434d18611c1c36356ea1d050e90a9fa94ede57fac48b39f85f818ad1  tokenizer.json
```

| Set | Tool | Precision | Recall | Fully covered | Partial | Untouched |
|---|---|---:|---:|---:|---:|---:|
| Original | privacySpell | 19/22 | 19/20 | 20/20 | 0 | 0 |
| Original | PII-Shield | 8/15 | 8/20 | 11/20 | 1 | 8 |
| Shared | privacySpell | 17/19 | 17/17 | 17/17 | 0 | 0 |
| Shared | PII-Shield | 11/15 | 11/17 | 11/17 | 1 | 5 |
| Extended | privacySpell | 93/98 | 93/95 | 94/95 | 0 | 1 |
| Extended | PII-Shield | 71/78 | 71/95 | 74/95 | 2 | 19 |
| Combined | privacySpell | 110/117 | 110/112 | 111/112 | 0 | 1 |
| Combined | PII-Shield | 82/93 | 82/112 | 85/112 | 3 | 24 |

Two offline runs with IPv4 and IPv6 blocked produced identical prediction files. A separate check confirmed actual redactions matched the offsets on all 46 combined documents for both engines. privacySpell also restored all 46 originals exactly. In x2 privacySpell left Mia Park visible, which PII-Shield caught. In x8 privacySpell masked a birth date as a phone number. PII-Shield left Smith visible in o1 and missed only punctuation in the partial matches in x11 and x17. The 40 additional cases are hand-written English examples targeting the supported categories. They are neither random nor an independent production sample.

## Compare the current detector on v1, v2 and v3

Use the pinned CPU model and an installed package for each run. V3 reports the 45 main documents and nine misleading-context stress documents separately. The v2 standalone focused experiment under `v2/` documents the historical API and runs against its original baseline.

From the repository root, run the frozen marking audits. Use a separate environment with the stock wheel installed for the first run and the candidate wheel for the second. Pass the tested commit or artifact identity as `--revision` and use fresh output paths.

```sh
python tests/benchmark/v2/audit.py
python tests/benchmark/v3/audit.py
python tests/benchmark/compare.py run --stock --revision STOCK_COMMIT report/stock.json
python tests/benchmark/compare.py run --revision CANDIDATE_COMMIT report/candidate.json
python tests/benchmark/compare.py score report/stock.json report/candidate.json
```

The run command verifies the frozen manifests and model hashes. It exports predictions, asset identities, installed versions and three warm timings per configuration. The score command uses standard-library Python and the frozen files. It checks the exact hits, full coverage, false positives and excess masking limits. It also checks sensitive characters per document for any coverage lost since stock. Include the script and frozen corpus files to score the synthetic results on another machine.

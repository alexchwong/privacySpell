# privacySpell challenge benchmark v2

The frozen manifest SHA-256 is `593414d22452ef24710ca851f5bf129a8b6870e6671f26f7082b0307e17b09b3`. Verify this identity before using the benchmark. See [protocol](protocol.md) for the marking rules and [cases](cases.txt) for all annotations.

## Reproduce

From this directory with the installed package and verified local model, use a fresh output directory for each run. The experiment changes label prompts within this standalone process. The pre-run checks use only the standard library.

```sh
sha256sum SHA256SUMS
sha256sum -c SHA256SUMS
python audit.py
bench="$PWD"
out=$(mktemp -d)
cd "$out"
python "$bench/run.py"
python "$bench/report.py"
```

The recorded run used Linux CPU, privacySpell 3c5ef85, Python 3.12.14, NumPy 2.5.5, ONNX Runtime 1.32.0 and tokenizers 0.23.3 with IPv4 and IPv6 blocked. SHA-256 identities follow.

```text
c6ccec44625d46bfe3191152e41d6564b69bc9d4313b7f3e419e8372679e9fed  model.onnx
ee028763434d18611c1c36356ea1d050e90a9fa94ede57fac48b39f85f818ad1  tokenizer.json
```

## Marking audit

Before freezing, audit.py reconstructed every annotation from the parsed offsets, checked every address classified as IP with ipaddress, validated every payment card with Luhn, checked the label balance, and exercised deliberately faulty answers.

| Input | Expected and observed |
|---|---|
| Gold copied exactly | 144 hits |
| No predictions | 144 untouched |
| Every character masked | 0 hits, 45 false positives, 144 fully covered |
| Swap person with DOB and address with location | 80 hits, 64 false positives |
| Omit punctuation or omit an extension | Both partial, only the first has solely nonalphanumeric gaps |
| Span too wide or split into adjacent pieces | Full coverage, zero exact hits |
| Invalid offsets, extra or missing documents, unknown category, duplicate or overlapping spans | Rejected |

The scorer treats each visible occurrence as a target. It counts an incorrect label at the right offsets as a false positive and a miss. A nonalphanumeric gap can still matter, for example in a mailbox. Use the exact text to assess severity. The challenge set contains synthetic international examples and ambiguous negatives. The annotations received one author's review. This sample gives each category equal weight regardless of real-world frequency.

## Reading the results

[Summary](results/summary.csv) gives independent stage medians and cumulative elapsed times in seconds. Incremental counts compare each independent stage with baseline and each cumulative stage with its predecessor. [Category breakdown](results/categories.csv) reports strict hits and full coverage for each category. [Additions](results/additions.csv) shows every new span, affected gold values and added sensitive characters. [Raw output](results/predictions.json) retains the three sets of timings, one copy of identical independent predictions, successive predictions, and average rule timings. report.py independently checks the frozen scorer against a character mask and direct matching before writing tables.

## Findings

The default run found 106 exact hits with 38 unmatched predictions and 113 fully covered values. All nine passes in succession reached 112 hits, 43 unmatched predictions and 121 fully covered. Two card numbers were first labelled as telephone numbers. The later card pass could not replace them. Only one added prediction lay entirely outside gold spans, in the malformed email control.

After examining conflicts, a separate exploratory run used scan() followed by focus() for person, date of birth, credit card number and phone number, in that order. It reached 113 hits, 40 unmatched predictions and 121 fully covered. The card pass claimed a French phone number. See [exploratory timing and scores](results/exploratory.txt). This configuration was selected using the observed results and needs validation on new documents.

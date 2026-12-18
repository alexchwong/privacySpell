"""Scan frozen synthetic corpora, or score a stock/candidate pair without inference."""
import argparse
import hashlib
import json
import platform
from pathlib import Path
import runpy
from statistics import median
from time import perf_counter

ROOT = Path(__file__).resolve().parent
MANIFESTS = {
    "v1": "11e0629083210baa276da10b870971792621000f19b55a4a437bb146b5c00df8",
    "v2": "593414d22452ef24710ca851f5bf129a8b6870e6671f26f7082b0307e17b09b3",
    "v3": "863c0a1d340abf10c56a0ab29c4544f7094c9fecac3e54546d4e6738189c34c3",
}
MODEL = {
    "model.onnx": "c6ccec44625d46bfe3191152e41d6564b69bc9d4313b7f3e419e8372679e9fed",
    "tokenizer.json": "ee028763434d18611c1c36356ea1d050e90a9fa94ede57fac48b39f85f818ad1",
}


def verify(path, digest):
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError(f"Unexpected checksum for {path.name}")


def datasets():
    for version, digest in MANIFESTS.items():
        folder = ROOT / version
        manifest = folder / "SHA256SUMS"
        verify(manifest, digest)
        for line in manifest.read_text().splitlines():
            digest, name = line.split()
            verify(folder / name, digest)
    v1 = runpy.run_path(str(ROOT / "v1/score.py"))
    original = v1["read"]("original")
    extended = v1["read"]("extended")
    data = {"v1": ({d["id"]: d["text"] for d in original + extended},
                   {d["id"]: d["gold"] for d in original + extended})}
    scorers = {}
    for version in ("v2", "v3"):
        module = runpy.run_path(str(ROOT / version / "marking.py"))
        data[version] = module["load"]()
        scorers[version] = module["score"]
    return data, v1, original, extended, scorers


def scan_sets(data, stock, revision):
    from importlib.metadata import version
    from privacyspell import scan
    from privacyspell.setup_model import model_path

    for filename, digest in MODEL.items():
        verify(model_path() / filename, digest)
    env = {p: version(p) for p in ("privacyspell", "onnxruntime", "tokenizers", "numpy")}
    env.update(python=platform.python_version(), host=platform.platform(), revision=revision)
    output = {"environment": env, "manifests": MANIFESTS, "model": MODEL, "modes": {}}
    scan("Contact Jane Smith in Sydney.")
    for mode in ("stock",) if stock else ("default", "audit"):
        results = {}
        for name, (texts, _) in data.items():
            timings = []
            prior = None
            for _ in range(3):
                begin = perf_counter()
                records = {
                    key: scan(text, rules=ROOT / "v1/rules.txt"
                              if name == "v1" and key.startswith("o") else None,
                              **({"person_audit": True} if mode == "audit" else {}))
                    for key, text in texts.items()
                }
                timings.append(perf_counter() - begin)
                predictions = {}
                for key, hits in records.items():
                    previous = 0
                    predictions[key] = []
                    for hit in hits:
                        a, b = hit["start"], hit["end"]
                        if (not previous <= a < b <= len(texts[key])
                                or hit["text"] != texts[key][a:b]):
                            raise ValueError(f"Invalid match in {name} {key}")
                        predictions[key].append([a, b, hit["category"]])
                        previous = b
                if prior is not None and prior != predictions:
                    raise ValueError(f"Unstable predictions for {name} {mode}")
                prior = predictions
            results[name] = {"predictions": prior, "seconds": timings}
            print(mode, name, f"{median(timings):.3f}s median", flush=True)
        output["modes"][mode] = results
    return output


def masks(spans):
    return {i for start, end, _ in spans for i in range(start, end)}


def check(data, v1, original, extended, scorers, stock, candidate):
    expected = {
        "v1 combined": ((110, 7, 111, 79), (111, 7, 112, 79)),
        "v2": ((129, 22, 135, 178), (132, 22, 138, 178)),
        "v3 main": ((101, 20, 104, 189), (103, 21, 106, 194)),
        "v3 stress": ((7, 2, 9, 0), (7, 2, 9, 0)),
    }
    required_names = {"v1": {"x2": ["Mia Park"]}, "v2": {"01": ["Mia Park"], "04": ["May", "May"]},
                      "v3": {"10": ["周敏"], "12": ["Jean d’Avignon"]}}
    for version, (texts, gold) in data.items():
        modes = {"stock": stock["modes"]["stock"][version],
                 **{k: candidate["modes"][k][version] for k in ("default", "audit")}}
        previous = None
        for mode, result in modes.items():
            predictions = result["predictions"]
            if predictions.keys() != texts.keys():
                raise ValueError(f"Incomplete corpus {mode} {version}")
            for key, text in texts.items():
                end = 0
                for a, b, _ in predictions[key]:
                    if not (type(a) is int and type(b) is int and end <= a < b <= len(text)):
                        raise ValueError(f"Invalid prediction in {mode} {version} {key}")
                    end = b
                if previous is not None and (masks(gold[key]) & masks(previous[key])) - masks(predictions[key]):
                    raise ValueError(f"Lost sensitive coverage in {version} {key} {mode}")
            previous = predictions
            if mode == "audit":
                for key, names in required_names[version].items():
                    for name in set(names):
                        if sum(texts[key][a:b] == name and c == "person"
                               for a, b, c in predictions[key]) < names.count(name):
                            raise ValueError(f"Missing audit recovery in {version} {key}")
            if version == "v1":
                splits = {"v1 original": list(texts)[:8],
                          "v1 combined": [d["id"] for d in original[:6] + extended]}
            elif version == "v3":
                splits = {"v3 main": list(texts)[:45], "v3 stress": list(texts)[45:]}
            else:
                splits = {"v2": list(texts)}
            for split, keys in splits.items():
                sub = lambda source: {key: source[key] for key in keys}
                if version == "v1":
                    docs = [d for d in original + extended if d["id"] in keys]
                    common = split == "v1 combined"
                    truth = v1["spans"](docs, common=common)
                    found = v1["spans"](docs, predictions, common=common)
                    counts = dict(tp=len(truth & found), fp=len(found - truth),
                                  excess_chars=sum(len(masks(predictions[k]) - masks(gold[k])) for k in keys))
                    all_masks = {k: masks(predictions[k]) for k in keys}
                    sizes = [sum(i in all_masks[k] for i in range(a, b)) for k, a, b, _ in truth]
                    full = sum(size == b - a for size, (_, a, b, _) in zip(sizes, truth))
                    counts.update(full=full, partial=sum(bool(size) for size in sizes)-full,
                                  missed=sizes.count(0))
                else:
                    counts = scorers[version](sub(texts), sub(gold), sub(predictions))
                tp, fp, full, extra = (counts[k] for k in ("tp", "fp", "full", "excess_chars"))
                n = sum(len(gold[k]) for k in keys)
                print(f"{split:11} {mode:7} {tp:3}/{n:<3} hits {fp:2} FP "
                      f"{full:3} full {counts['partial']:2} partial {counts['missed']:2} untouched "
                      f"{extra:3} extra  P={tp/(tp+fp):.2%} R={tp/n:.2%}")
                if split in expected and mode != "stock":
                    min_tp, max_fp, min_full, max_extra = expected[split][mode == "audit"]
                    if tp < min_tp or fp > max_fp or full < min_full or extra > max_extra:
                        raise ValueError(f"Regression limit missed for {split} {mode}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run")
    run.add_argument("--stock", action="store_true")
    run.add_argument("--revision", required=True)
    run.add_argument("output", type=Path)
    score = commands.add_parser("score")
    score.add_argument("stock", type=Path)
    score.add_argument("candidate", type=Path)
    args = parser.parse_args()
    data, *scoring = datasets()
    if args.command == "run":
        output = scan_sets(data, args.stock, args.revision)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x") as stream:
            json.dump(output, stream, indent=2)
    else:
        inputs = [json.loads(file.read_bytes()) for file in (args.stock, args.candidate)]
        if any(r["model"] != MODEL or r["manifests"] != MANIFESTS for r in inputs):
            raise ValueError("Benchmark or model identity mismatch")
        check(data, *scoring, *inputs)


if __name__ == "__main__":
    main()

"""Run the frozen regression benchmark, optionally including PII-Shield."""
import argparse
import json
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parent


def measure():
    parser = argparse.ArgumentParser()
    parser.add_argument('--shield', type=Path, help='PII-Shield nodejs-v2 checkout')
    parser.add_argument('--save', type=Path, help='new file for raw synthetic predictions')
    args = parser.parse_args()
    bench = runpy.run_path(str(ROOT/'score.py'))
    original = bench['read']('original')
    extra = bench['read']('extended')
    outputs = {}
    for tool, path in [('privacySpell', None), ('PII-Shield', args.shield)]:
        if tool == 'PII-Shield' and path is None:
            continue
        results = outputs[tool] = bench['run'](original+extra, path)
        for title, cases, common in [('original',original,False), ('shared',original[:6],True),
                                     ('extended',extra,True), ('combined',original[:6]+extra,True)]:
            print(tool, title, flush=True)
            bench['report'](cases, results, common, detail=title in ('original','combined'))
    if args.save:
        with args.save.open('x') as f:
            json.dump(outputs,f,indent=2)


if __name__ == '__main__':
    measure()

"""Standalone, single-process experiment. Run in a fresh interpreter."""
import json
from time import perf_counter
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parent
for line in (ROOT/'SHA256SUMS').read_text().splitlines():
    digest, name = line.split()
    if sha256((ROOT/name).read_bytes()).hexdigest() != digest:
        raise ValueError(f'Changed benchmark file {name}')

import privacyspell as ps
import privacyspell.inference as model
from privacyspell.detection import BUILTINS, _matches
from marking import load, score

texts, gold = load()
labels = model.LABELS
extra = {'email':'email','phone number':'telephone','IP address':'ip','credit card number':'payment_card'}
categories = list(labels) + list(extra)
assert labels == ('person','organization','location','address','date of birth')


def configure(names):
    model.LABELS = names
    model.PROMPT = [item for name in names for item in ('<<ENT>>', name)] + ['<<SEP>>']


def add(old, candidates):
    kept = list(old)
    for a,b,c in candidates:
        if not any(i<b and a<j for i,j,_ in kept):
            kept.append((a,b,c))
    return sorted(kept)


def scan():
    configure(labels)
    return {k:[(h['start'],h['end'],h['category']) for h in ps.scan(t)] for k,t in texts.items()}


def focus(old, name):
    configure((name,))
    return {k:add(old[k], ((a,b,extra.get(c,c)) for a,b,c,_,_ in model.detect(t)))
            for k,t in texts.items()}


def experiment():
    ps.scan(texts['01'])
    results = {}
    for trial in range(4):
        successive = trial == 3
        started = perf_counter()
        base = scan()
        times = {'baseline':perf_counter()-started}
        stages = {'baseline':base}
        current = base
        for label in categories:
            start = perf_counter()
            current = focus(current if successive else base, label)
            times[label] = perf_counter() - (started if successive else start)
            stages[label] = current
        name = 'successive' if successive else f'independent-{trial+1}'
        if trial in (0,3):
            results[name] = stages
        elif stages != results['independent-1']:
            raise ValueError('Predictions differed across repeats')
        results.setdefault('seconds',{})[name] = times
        for label, predictions in stages.items():
            print(name,label,round(times[label],3),score(texts,gold,predictions),flush=True)
    for category, pattern in BUILTINS.items():
        start = perf_counter()
        for _ in range(100):
            for k,t in texts.items():
                repeated = _matches(t,[(category,pattern)],'rule')
                if add(base[k],(v[:3] for v in repeated)) != base[k]:
                    raise ValueError('Unexpected rule addition')
        results.setdefault('rule_seconds',{})[category]=(perf_counter()-start)/100
    return results


if __name__ == '__main__':
    try:
        print(json.dumps(experiment()),file=open('predictions.json','x'))
    finally:
        configure(labels)

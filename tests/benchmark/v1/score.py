"""Frozen v1. All offsets count Unicode code points, end exclusive."""
from pathlib import Path
import json
import os
import subprocess

ROOT = Path(__file__).resolve().parent
SHIELD = {'PERSON':'person', 'ORGANIZATION':'organization', 'LOCATION':'location',
          'EMAIL_ADDRESS':'email', 'PHONE_NUMBER':'telephone', 'IP_ADDRESS':'ip',
          'CREDIT_CARD':'payment_card'}
COMMON = {'address':'location', 'date of birth':'person'}


def read(name):
    return [json.loads(line) for line in (ROOT / (name+'.jsonl')).read_text('utf8').splitlines()]


def run(cases, shield=None):
    if shield:
        env = {k:v for k,v in os.environ.items() if not k.startswith('PII_') or
               k in ('PII_SHIELD_MODELS_DIR', 'PII_SHIELD_DATA_DIR')}
        env['PII_AUDIT_STDERR'] = 'false'
        data = [{'id':d['id'], 'text':d['text']} for d in cases]
        raw = subprocess.check_output(['node','--import','tsx',ROOT/'shield.mjs'],
                                      cwd=shield, input=json.dumps(data).encode(), env=env)
        return json.loads(raw)
    from privacyspell import scan
    return {d['id']:[[h['start'],h['end'],h['category']] for h in
                     scan(d['text'], rules=ROOT/'rules.txt' if d['id'].startswith('o') else None)]
            for d in cases}


def spans(cases, results=None, common=False):
    out = set()
    for d in cases:
        key = d['id']
        for a,b,c in d['gold'] if results is None else results[key]:
            if not 0 <= a < b <= len(d['text']):
                raise ValueError(key)
            if results is not None:
                c = SHIELD.get(c,c)
            out.add((key,a,b,COMMON.get(c,c) if common else c))
    return out


def report(cases, results, common=False, detail=False):
    gold, found = spans(cases, common=common), spans(cases, results, common)
    hits = gold & found
    masked = {(k,i) for k,a,b,_ in found for i in range(a,b)}
    partial, missed = [], []
    for item in sorted(gold):
        k,a,b,_ = item
        n = sum((k,i) in masked for i in range(a,b))
        if n < b-a:
            (partial if n else missed).append(item)
    print(f'{len(cases)} docs, P {len(hits)}/{len(found)}, R {len(hits)}/{len(gold)}, '
          f'covered {len(gold)-len(partial)-len(missed)}/{len(gold)}, '
          f'partial {len(partial)}, uncovered {len(missed)}')
    if detail:
        print('category labelled hits misses extras precision recall')
        for label in sorted({x[3] for x in gold | found}):
            n,m,h = (sum(x[3]==label for x in pool) for pool in (gold,found,hits))
            print(label,n,h,n-h,m-h,f'{h}/{m}' if m else 'n/a',f'{h}/{n}' if n else 'n/a')
        print('Missed',sorted(gold-found))
        print('Extra',sorted(found-gold))
        print('Partial',partial,'Uncovered',missed)

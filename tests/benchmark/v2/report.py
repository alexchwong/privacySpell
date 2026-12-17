"""Recompute the tables and independently cross-check the frozen metrics."""
import csv
import json
from statistics import median
from pathlib import Path
from marking import load, score, CATEGORIES

texts, gold = load()
data = json.loads(Path('predictions.json').read_text())
seconds = data['seconds']
rows, changes, detail = [], [], []


def verify(pred):
    tp = fp = full = missing = partial = excess = symbols = 0
    coverage = {}
    for k,t in texts.items():
        mask = [False]*len(t)
        for a,b,c in pred[k]:
            mask[a:b] = [True]*(b-a)
            if (a,b,c) in gold[k]:
                tp += 1
            else:
                fp += 1
        excess += sum(mask)
        for a,b,c in gold[k]:
            n = sum(mask[a:b])
            excess -= n
            coverage[k,a,b,c] = n
            if n == b-a:
                full += 1
            elif n == 0:
                missing += 1
            else:
                partial += 1
                symbols += not any(t[i].isalnum() and not mask[i] for i in range(a,b))
    stats = score(texts,gold,pred)
    assert list(stats.values()) == [tp,fp,full,partial,missing,symbols,excess]
    return stats,coverage


for mode in ['independent-1','successive']:
    stages = data[mode]
    assert stages['baseline'] == data['independent-1']['baseline']
    for label,pred in stages.items():
        if mode == 'independent-1' or label == 'baseline':
            previous = stages['baseline']
        old, before = verify(previous)
        stats, after = verify(pred)
        dt = (seconds[mode][label] if mode == 'successive' else
              median(seconds[f'independent-{r}'][label] for r in (1,2,3)))
        row = dict(mode=mode,stage=label,seconds=round(dt,4),**stats,
                   recall_pct=round(100*stats['tp']/144,3),
                   precision_pct=round(100*stats['tp']/(stats['tp']+stats['fp']),3),
                   added_hits=stats['tp']-old['tp'],added_fp=stats['fp']-old['fp'],
                   added_full=stats['full']-old['full'])
        rows.append(row)
        for c in CATEGORIES.values():
            targets = [key for key in after if key[-1]==c]
            hits = sum([a,b,c] in pred[k] for k,a,b,_ in targets)
            count = sum(v[2]==c for spans in pred.values() for v in spans)
            detail.append(dict(mode=mode,stage=label,category=c,gold=len(targets),hits=hits,
                               fp=count-hits,full=sum(after[x]==x[2]-x[1] for x in targets)))
        for k,spans in pred.items():
            assert all(hit in spans for hit in previous[k])
            for hit in spans:
                if hit in previous[k]:
                    continue
                a,b,c = hit
                targets = [x for x in after if x[0]==k and x[1]<b and x[2]>a]
                changes.append(dict(mode=mode,stage=label,case_id='case-'+k,start=a,end=b,
                                    value=texts[k][a:b],category=c,exact=tuple(hit) in gold[k],
                                    affected_gold=str([(texts[k][i:j],g) for _,i,j,g in targets]),
                                    added_sensitive_chars=sum(after[x]-before[x] for x in targets)))
        previous = pred
for name,records in [('summary',rows),('additions',changes),('categories',detail)]:
    with open(name+'.csv','w',newline='',encoding='utf8') as f:
        writer = csv.DictWriter(f,fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)

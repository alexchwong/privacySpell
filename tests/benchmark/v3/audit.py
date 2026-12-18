"""Independent parser and scoring checks. Use Python with assertions enabled."""
import ipaddress
import re
from collections import Counter
from marking import load,score,ROOT
assert __debug__
order='person|organization|location|address|date of birth|email|telephone|ip|payment_card'.split('|')
texts,gold=load()
assert list(texts)==[f'{i:02}' for i in range(1,55)]
assert len(set(texts.values()))==54
for row in (ROOT/'cases.txt').read_text().splitlines():
    k,body=row.split('|',1)
    body=body.replace(r'\r','\r').replace(r'\n','\n')
    spans=[]; plain=''
    while '|' in body:
        head,body=body.split('|',1)
        if len(head)<2 or head[-2]!='[':
            plain+=head+'|'
            continue
        plain+=head[:-2]
        value,body=body.split(']',1)
        category=order['poladetic'.index(head[-1])]
        spans.append((len(plain),len(plain)+len(value),category))
        plain+=value
        assert value==value.strip()
        if category=='ip':
            ipaddress.ip_address(value)
        if category=='payment_card':
            digits=[int(d) for d in value if d.isdigit()]
            assert 13<=len(digits)<=19
            check=sum(n if (len(digits)-i)%2 else sum(map(int,str(n*2))) for i,n in enumerate(digits))
            assert (check%10==0)==(k not in ('51','54'))
        if category=='email':
            assert value.count('@')==1 and '.' in value.split('@')[1]
    assert (plain+body,spans)==(texts[k],gold[k])
    assert len(spans)==(3 if int(k)<=36 else 0 if int(k)<=45 else 1)
for lo,hi,counts in [(1,45,[12]*9),(46,54,[0,0,0,0,3,0,3,0,3])]:
    hits=Counter(c for k in gold if lo<=int(k)<=hi for a,b,c in gold[k])
    assert [hits[c] for c in order]==counts
prior=(ROOT.parent/'v1'/'original.jsonl').read_text()+(ROOT.parent/'v1'/'extended.jsonl').read_text()
import json
assert set(texts.values()).isdisjoint(json.loads(r)['text'] for r in prior.splitlines())
assert score(texts,gold,gold)['tp']==117
assert score(texts,gold,{k:[] for k in texts})['missed']==117
mask=score(texts,gold,{k:[(0,len(t),'person')] for k,t in texts.items()})
assert (mask['tp'],mask['fp'],mask['full'])==(0,54,117)
cycle=dict(zip(order,order[1:]+order[:1]))
wrong=score(texts,gold,{k:[(a,b,cycle[c]) for a,b,c in v] for k,v in gold.items()})
assert (wrong['tp'],wrong['fp'],wrong['full'])==(0,117,117)
s={'d':'😀 (123) x4!'}
g={'d':[(2,10,'telephone')]}
for pred, expected in [
    ([(3,10,'telephone')], (0,1,0,1,1,0)),
    ([(2,7,'telephone')], (0,1,0,1,0,0)),
    ([(1,11,'telephone')], (0,1,1,0,0,2)),
    ([(2,7,'telephone'),(7,10,'telephone')], (0,2,1,0,0,0))]:
    r=score(s,g,{'d':pred})
    assert tuple(r[x] for x in ('tp','fp','full','partial','nonalphanumeric_gaps','excess_chars'))==expected
for invalid in [{},{**g,'other':[]},{'d':g['d']*2},{'d':[(1,6,'ip'),(5,7,'ip')]},
                {'d':[(0,12,'person')]},{'d':[(True,3,'ip')]},{'d':[(0,1,'bogus')]}]:
    try:
        score(s,g,invalid)
    except ValueError:
        continue
    raise AssertionError(invalid)
print('Audit passed')
prior2={re.sub(r'\[[a-z]\|([^\[\]]+)\]',r'\1',s.split('|',1)[1]).replace(r'\n','\n').replace(r'\r','\r') for s in (ROOT.parent/'v2/cases.txt').read_text().splitlines()}
assert len(prior2)==45 and set(texts.values()).isdisjoint(prior2)
print('No duplicate v1 or v2 documents')

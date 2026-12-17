"""Run before freezing. Execute with assertions enabled."""
import ipaddress
import re
from collections import Counter
from marking import load, score, ROOT, CATEGORIES

assert __debug__
texts, gold = load()
assert list(texts) == [f"{i:02}" for i in range(1,46)]
assert Counter(c for spans in gold.values() for a,b,c in spans)==Counter(dict.fromkeys(CATEGORIES.values(),16))
for key, text in texts.items():
    assert len(gold[key]) == (4 if int(key)<=36 else 0)
    marked = text
    for a,b,c in reversed(gold[key]):
        value = text[a:b]
        assert value == value.strip()
        code = next(code for code,name in CATEGORIES.items() if name==c)
        marked = marked[:a]+f"[{code}|{value}]"+marked[b:]
        if c == "ip":
            ipaddress.ip_address(value)
        if c == "payment_card":
            digits = [int(x) for x in value[::-1] if x.isdigit()]
            assert 13 <= len(digits) <= 19
            assert sum(x if i%2==0 else 2*x-(9 if x>4 else 0) for i,x in enumerate(digits))%10==0
    assert key+"|"+marked.replace("\r",r"\r").replace("\n",r"\n")== (ROOT/"cases.txt").read_text("utf8").splitlines()[int(key)-1]
assert score(texts,gold,gold)['tp']==144
empty = {k:[] for k in texts}
assert score(texts,gold,empty)['missed']==144
blanket={k:[(0,len(t),'person')] for k,t in texts.items()}
r=score(texts,gold,blanket)
assert (r['tp'],r['fp'],r['full'])==(0,45,144) and r['excess_chars']>0
swap={'person':'date of birth','date of birth':'person','location':'address','address':'location'}
wrong={k:[(a,b,swap.get(c,c)) for a,b,c in v] for k,v in gold.items()}
r=score(texts,gold,wrong)
assert (r['tp'],r['fp'],r['full'])==(80,64,144)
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

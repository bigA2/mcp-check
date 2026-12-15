"""Full-text check of every live remote server's tool list (tool poisoning, hidden characters, sketchy links): the
catalog only kept 300 characters per description, hidden instructions often sit after that.
  python toolscan.py <i> <n>   -> out/res_<i>.json {name: {state, ntools, flags, notes}}"""
import concurrent.futures as cf, json, os, sys
import check
from deepcheck import scan_text
L = json.load(open('toolscan_list.json'))
if os.environ.get('LIMIT'): L = L[:int(os.environ['LIMIT'])]
os.makedirs('out', exist_ok=True)
check.tools_of = lambda tl: list((tl.get('result') or {}).get('tools', []))           # keep everything, untruncated
_judge = check.judge
def judge(init, tl):
    x = _judge(init, tl)
    if x.get('state') == 'open': x['instructions'] = ((init.get('result') or {}).get('instructions') or '')
    return x
check.judge = judge

def scan(row):
    x = check.probe_remote(row)
    if x.get('state') != 'open': return {'state': x.get('state')}
    flags, notes = {}, {}
    texts = [('instructions', x.get('instructions') or ''), ('server', json.dumps(x.get('server') or {}, ensure_ascii=False))]
    for t in x.get('tools') or []:
        texts.append(('tool:%s' % str(t.get('name'))[:60], json.dumps(t, ensure_ascii=False)))
        if len(t.get('description') or '') > 8000: notes.setdefault('long_desc', []).append(str(t.get('name'))[:60])
    for path, text in texts:
        for f, ev in scan_text(text, path, code=False, tool_text=True).items(): flags.setdefault(f, []).extend(ev[:3])
    return {'state': 'open', 'ntools': len(x.get('tools') or []), 'flags': flags, 'notes': notes}

if __name__ == '__main__':
    k, n = int(sys.argv[1]), int(sys.argv[2]); part = L[k::n]; res = {}
    def safe(r):
        try: return scan(r)
        except Exception as e: return {'state': 'error', 'why': type(e).__name__}
    with cf.ThreadPoolExecutor(48) as ex:
        for i, (r, x) in enumerate(zip(part, ex.map(safe, part))):
            res[r['name']] = x
            if i % 500 == 0: print(i, '/', len(part), flush=True)
    json.dump(res, open('out/res_%d.json' % k, 'w'))
    from collections import Counter
    print('done', len(res), Counter(v.get('state') for v in res.values()), Counter(f for v in res.values() for f in v.get('flags') or {}).most_common(12), flush=True)

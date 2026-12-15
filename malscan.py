"""Static malware scan for FansaChat's catalog packages. Nothing is installed or executed: GuardDog downloads the
published archive and reads it with Semgrep/YARA + metadata rules; OSV says if the exact version is a known
malicious package (MAL- advisories from OpenSSF). Results are encrypted by the workflow (public key only).
  python malscan.py osv              -> out/osv.json  {name: [advisory ids]}
  python malscan.py scan <i> <n>     -> out/res_<i>.json {name: {rules:{rule:count}, ev:[...], err}}"""
import json, os, subprocess, sys, urllib.request
from concurrent.futures import ThreadPoolExecutor
L = json.load(open('malscan_list.json'))
if os.environ.get('LIMIT'): L = L[:int(os.environ['LIMIT'])]
os.makedirs('out', exist_ok=True)
ECO = {'npm': 'npm', 'pypi': 'PyPI'}

def osv():
    out = {}
    for i in range(0, len(L), 500):
        part = L[i:i + 500]
        q = {'queries': [{'package': {'ecosystem': ECO[r['eco']], 'name': r['pkg']}, 'version': r['ver']} for r in part]}
        for t in range(3):
            try:
                req = urllib.request.Request('https://api.osv.dev/v1/querybatch', json.dumps(q).encode(), {'content-type': 'application/json'})
                res = json.load(urllib.request.urlopen(req, timeout=120))['results']; break
            except Exception as e: res = None; err = str(e)
        if res is None: print('osv batch failed', i, err); continue
        for r, x in zip(part, res):
            ids = [v['id'] for v in (x.get('vulns') or [])]
            if ids: out[r['name']] = ids
    json.dump(out, open('out/osv.json', 'w')); print('osv flagged', len(out), 'malicious', sum(any(i.startswith('MAL-') for i in v) for v in out.values()))

def one(r):
    cmd = ['guarddog', r['eco'], 'scan', r['pkg'], '--version', r['ver'], '--output-format', 'json']
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=240, env={**os.environ, 'SEMGREP_SEND_METRICS': 'off'})
        j = json.loads(p.stdout[p.stdout.find('{'):]) if '{' in p.stdout else None
        if j is None: return r['name'], {'err': (p.stderr or 'no output')[-300:]}
        rules, ev = {}, []
        for rule, f in (j.get('results') or {}).items():
            if not f: continue
            n = len(f) if isinstance(f, list) else 1; rules[rule] = n
            if not rule.startswith('threat-'): continue          # capability-* = what it can do, kept as counts only
            if isinstance(f, list):
                for x in f[:3]: ev.append({'rule': rule, 'loc': str(x.get('location', ''))[-120:], 'code': str(x.get('code', ''))[:300]})
            else: ev.append({'rule': rule, 'msg': str(f)[:300]})
        return r['name'], {'rules': rules, 'ev': ev[:15], 'err': str(j.get('errors') or '')[:300] or None}
    except subprocess.TimeoutExpired: return r['name'], {'err': 'timeout'}
    except Exception as e: return r['name'], {'err': str(e)[:300]}

def scan(i, n):
    part = L[i::n]; res = {}
    with ThreadPoolExecutor(4) as ex:
        for k, (name, v) in enumerate(ex.map(one, part)):
            res[name] = v
            if k % 100 == 0: print(k, '/', len(part), flush=True); json.dump(res, open('out/res_%d.json' % i, 'w'))
    json.dump(res, open('out/res_%d.json' % i, 'w'))
    print('done', len(res), 'with findings', sum(bool(v.get('rules')) for v in res.values()), 'errors', sum(bool(v.get('err')) and not v.get('rules') for v in res.values()))

if __name__ == '__main__':
    osv() if sys.argv[1] == 'osv' else scan(int(sys.argv[2]), int(sys.argv[3]))

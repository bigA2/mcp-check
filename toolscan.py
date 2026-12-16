"""Full-text check of every live remote server (pass 3, 15 Dec 2026). Per server:
  1. full, untruncated tool list + server instructions through deepcheck.py (hidden characters, tool poisoning, links)
  2. Cisco AI Defense mcp-scanner YARA rules on the same tools (offline, no API key) as an independent second opinion
  3. host checks: https only, no bare IPs, no tunnels / dynamic DNS, not on URLhaus or OpenPhish
  python toolscan.py <i> <n>   -> out/res_<i>.json {name: {state, ntools, flags, notes}}"""
import concurrent.futures as cf, json, os, re, subprocess, sys, tempfile, urllib.parse, urllib.request
import check
from deepcheck import scan_text
L = json.load(open(os.environ.get('LIST', 'toolscan_list.json')))
if os.environ.get('LIMIT'): L = L[:int(os.environ['LIMIT'])]
os.makedirs('out', exist_ok=True)
check.tools_of = lambda tl: list((tl.get('result') or {}).get('tools', []))           # keep everything, untruncated
_judge = check.judge
def judge(init, tl):
    x = _judge(init, tl)
    if x.get('state') == 'open': x['instructions'] = ((init.get('result') or {}).get('instructions') or '')
    return x
check.judge = judge
TUNNEL = re.compile(r'(?:^|\.)(?:ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|loca\.lt|localtunnel\.me|serveo\.net|pinggy\.(?:io|link)|duckdns\.org|ddns\.net|no-ip\.(?:org|com|biz)|hopto\.org|zapto\.org|sytes\.net|ngrok\.app|tunnelmole\.net|localhost\.run|lhr\.life|bore\.pub|playit\.gg)$', re.I)

def feeds():
    bad = set()
    for u in ('https://urlhaus.abuse.ch/downloads/text_online/', 'https://urlhaus.abuse.ch/downloads/text/', 'https://openphish.com/feed.txt',
              'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt'):
        try:
            for line in urllib.request.urlopen(urllib.request.Request(u, headers={'user-agent': 'catalog-safety-scan/1'}), timeout=60).read().decode('utf8', 'ignore').splitlines():
                line = line.strip()
                if not line or line.startswith('#'): continue
                h = urllib.parse.urlparse(line).hostname if '://' in line else line.split()[-1]
                if h: bad.add(h.lower())
            print('feed', u, 'total hosts so far', len(bad))
        except Exception as e: print('feed failed', u, e)
    print('threat-feed hosts', len(bad)); return bad
BAD = feeds()

def host_flags(url):
    f = {}
    p = urllib.parse.urlparse(url or ''); h = (p.hostname or '').lower()
    if p.scheme != 'https': f['no_tls'] = [url]
    if re.fullmatch(r'[\d.]+|\[?[0-9a-f:]+\]?', h): f['bare_ip_host'] = [h]
    if TUNNEL.search(h): f['tunnel_or_dyndns_host'] = [h]
    parts = h.split('.')
    if any('.'.join(parts[i:]) in BAD for i in range(len(parts) - 1)): f['threat_feed_host'] = [h]
    return f

def scan(row):
    x = check.probe_remote(row)
    if x.get('state') != 'open': return {'state': x.get('state')}, []
    flags, notes = host_flags(x.get('via')), {}
    texts = [('instructions', x.get('instructions') or ''), ('server', json.dumps(x.get('server') or {}, ensure_ascii=False))]
    for t in x.get('tools') or []:
        texts.append(('tool:%s' % str(t.get('name'))[:60], json.dumps(t, ensure_ascii=False)))
        if len(t.get('description') or '') > 8000: notes.setdefault('long_desc', []).append(str(t.get('name'))[:60])
    for path, text in texts:
        for f, ev in scan_text(text, path, code=False, tool_text=True).items(): flags.setdefault(f, []).extend(ev[:3])
    out = {'state': 'open', 'ntools': len(x.get('tools') or []), 'flags': flags, 'notes': notes}
    if os.environ.get('KEEP_TOOLS'):   # new servers (not in catalog.json yet): keep what the catalog needs
        out['instructions'] = (x.get('instructions') or '')[:2000]; out['server'] = x.get('server') or {}
        out['tools'] = [{'name': str(t.get('name'))[:120], 'description': (t.get('description') or '')[:1000],
                         'params': sorted(((t.get('inputSchema') or {}).get('properties') or {}).keys())[:40]} for t in x.get('tools') or []]
    return out, x.get('tools') or []

def cisco(batch, res):
    """batch: [(server, tools)] -> adds flags['cisco_yara'] to res[server]. Tool names are prefixed with the batch index."""
    tools = []
    for i, (name, tl) in enumerate(batch):
        for t in tl: tools.append({'name': '%d__%s' % (i, t.get('name')), 'description': t.get('description') or '', 'inputSchema': t.get('inputSchema') or {}})
    if not tools: return
    with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False, encoding='utf8') as fh: json.dump({'tools': tools}, fh)
    p = subprocess.run(['mcp-scanner', '--log-level', 'error', '--analyzers', 'yara', '--format', 'raw', 'static', '--tools', fh.name],
                       capture_output=True, text=True, timeout=900)
    os.unlink(fh.name)
    out = p.stdout
    try: data = json.loads(out[min([i for i in (out.find('['), out.find('{')) if i >= 0] or [0]):])
    except Exception:
        for name, _ in batch: res[name].setdefault('flags', {})['cisco_scan_failed'] = [(p.stderr or out)[-160:]]
        return
    items = data if isinstance(data, list) else (data.get('results') or data.get('scan_results') or data.get('tools') or [])
    for it in items:
        if not isinstance(it, dict): continue
        tn = str(it.get('tool_name') or it.get('name') or '')
        safe = it.get('is_safe', it.get('safe', True))
        if '__' not in tn or safe is not False: continue
        i = int(tn.split('__', 1)[0]); name = batch[i][0]
        fnd = it.get('findings') or it.get('analyzer_results') or []
        res[name].setdefault('flags', {}).setdefault('cisco_yara', []).append('%s: %s' % (tn.split('__', 1)[1][:60], json.dumps(fnd, ensure_ascii=False)[:200]))

if __name__ == '__main__':
    k, n = int(sys.argv[1]), int(sys.argv[2]); part = L[k::n]; res = {}; kept = []
    def safe(r):
        try: return scan(r)
        except Exception as e: return {'state': 'error', 'why': type(e).__name__}, []
    with cf.ThreadPoolExecutor(48) as ex:
        for i, (r, (x, tl)) in enumerate(zip(part, ex.map(safe, part))):
            res[r['name']] = x
            if tl: kept.append((r['name'], tl))
            if i % 500 == 0: print(i, '/', len(part), flush=True)
    for i in range(0, len(kept), 150):
        try: cisco(kept[i:i + 150], res)
        except Exception as e:
            for name, _ in kept[i:i + 150]: res[name].setdefault('flags', {})['cisco_scan_failed'] = [type(e).__name__]
    json.dump(res, open('out/res_%d.json' % k, 'w'))
    from collections import Counter
    print('done', len(res), Counter(v.get('state') for v in res.values()), Counter(f for v in res.values() for f in v.get('flags') or {}).most_common(14), flush=True)

"""Wave 2 (17 Dec 2026): the key header each registry server declares (remotes[].headers), from the official registry.
  python keyheaders.py -> out/res_0.json {server name: [{name, secret, required, hint, format}]}"""
import json, os, time, urllib.request, urllib.parse
REG = 'https://registry.modelcontextprotocol.io/v0/servers'
UA = {'user-agent': 'mcp-catalog-headers/1.0 (public research)'}
def get(url):
    for a in range(4):
        try: return json.loads(urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30).read())
        except Exception: time.sleep(2 + a * 3)
    raise RuntimeError('fetch failed')
out, cur, pages = {}, None, 0
while True:
    d = get(REG + '?limit=100' + ('&cursor=' + urllib.parse.quote(cur) if cur else '')); pages += 1
    for it in d.get('servers', []):
        s = it.get('server', it); hs = []
        for r in s.get('remotes') or []:
            for h in r.get('headers') or []:
                if isinstance(h, dict) and h.get('name'):
                    hs.append({'name': h['name'], 'secret': bool(h.get('isSecret')), 'required': bool(h.get('isRequired')),
                               'hint': str(h.get('description') or '')[:160], 'format': str(h.get('value') or '')[:80]})
        if hs: out[s['name']] = hs
    cur = d.get('metadata', {}).get('nextCursor')
    if pages % 50 == 0: print('pages', pages, 'with headers', len(out), flush=True)
    if not cur: break
os.makedirs('out', exist_ok=True); json.dump(out, open('out/res_0.json', 'w')); print('DONE', len(out))

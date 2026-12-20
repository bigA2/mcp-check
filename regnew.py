"""Full pull of the official MCP registry (20 Dec 2026): every server with an online endpoint (public data, no key).
  python regnew.py -> out/registry_remotes.json [{name, title, desc, site, remotes, headers, updated}]"""
import json, os, time, urllib.parse, urllib.request
REG = 'https://registry.modelcontextprotocol.io/v0/servers'
UA = {'user-agent': 'mcp-catalog-census/1.0 (public research)'}
def get(url):
    for a in range(5):
        try: return json.loads(urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30).read())
        except Exception: time.sleep(2 + a * 3)
    raise RuntimeError('fetch failed ' + url)
out, cur, pages = {}, None, 0
while True:
    d = get(REG + '?limit=100' + ('&cursor=' + urllib.parse.quote(cur) if cur else '')); pages += 1
    for it in d.get('servers', []):
        s = it.get('server', it); meta = (it.get('_meta') or {}).get('io.modelcontextprotocol.registry/official') or {}
        if not s.get('remotes'): continue
        out[s['name']] = {'name': s['name'], 'title': s.get('title'), 'desc': (s.get('description') or '')[:400],
                          'site': s.get('websiteUrl'), 'remotes': [{'type': r.get('type'), 'url': r.get('url'),
                          'headers': [h.get('name') for h in r.get('headers') or []]} for r in s['remotes']],
                          'updated': meta.get('updatedAt') or meta.get('publishedAt'), 'status': meta.get('status')}
    cur = (d.get('metadata') or {}).get('nextCursor') or (d.get('metadata') or {}).get('next_cursor')
    if not cur: break
os.makedirs('out', exist_ok=True); json.dump(list(out.values()), open('out/registry_remotes.json', 'w'))
print('pages', pages, 'servers with remotes', len(out))

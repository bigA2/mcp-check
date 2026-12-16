"""Delta discovery (16 Dec 2026): free, no-login MCP servers that makers publish OUTSIDE the official registry.
Key-free public sources only (no secrets on GitHub): HN Algolia (Show HN / stories about MCP), awesome-list READMEs,
GitHub repo search by topic (homepage + README), Glama and PulseMCP public APIs (skipped quietly if they need a key).
Collect only: it does NOT judge safety. Every candidate later goes through toolscan.py (same strict pass-3 checks).
  python discover.py  -> out/res_0.json {"rows": [{url, src, ctx}], "stats": {...}}"""
import json, os, re, time, urllib.parse, urllib.request
UA = {'user-agent': 'mcp-catalog-discovery/1.0 (public research; contact via github.com/bigA2/mcp-check)'}
URL = re.compile(r'https?://[^\s<>()\[\]"\'`|,;]+')
GENERIC = ('github.com', 'githubusercontent.com', 'github.io', 'smithery.ai', 'glama.ai', 'pulsemcp.com', 'mcp.so', 'npmjs.com',
           'pypi.org', 'localhost', '127.0.0.1', '0.0.0.0', 'example.com', 'example.org', 'your-', 'youtube.com', 'x.com',
           'twitter.com', 'linkedin.com', 'medium.com', 'reddit.com', 'news.ycombinator.com', 'producthunt.com', 'discord',
           'modelcontextprotocol.io', 'anthropic.com', 'claude.ai', 'openai.com', 'docs.', 'shields.io', 'gitlab.com')
stats, cand = {}, {}

def get(url, t=30, js=True):
    for a in range(3):
        try:
            b = urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=t).read()
            return json.loads(b) if js else b.decode('utf8', 'ignore')
        except urllib.error.HTTPError as e:
            if e.code in (401, 403, 404): return None
            time.sleep(3 + a * 5)
        except Exception: time.sleep(3 + a * 5)
    return None

def clean(u):
    u = u.rstrip('.)]>*_`\'"').split('#')[0]
    p = urllib.parse.urlparse(u); h = (p.hostname or '').lower()
    if p.scheme != 'https' or not h or '.' not in h or '{' in u or '<' in u or any(g in h for g in GENERIC): return None
    return 'https://' + h + (p.path.rstrip('/') or '')

def endpointish(u):
    p = urllib.parse.urlparse(u)
    return bool(re.search(r'/(mcp|sse)(/|$)|/mcp[-_]', p.path)) or p.hostname.startswith('mcp.')

def add(u, src, ctx, guess=False):
    u = clean(u)
    if not u: return
    if endpointish(u): key = u
    elif guess: key = 'home:https://' + urllib.parse.urlparse(u).hostname   # homepage of an MCP post/repo: try /mcp later
    else: return
    if key not in cand: cand[key] = {'url': key, 'src': src, 'ctx': (ctx or '')[:160]}; stats[src] = stats.get(src, 0) + 1

def hn():
    for q in ('mcp', 'mcp server', 'model context protocol', 'remote mcp'):
        before = int(time.time())
        for page in range(40):
            d = get('https://hn.algolia.com/api/v1/search_by_date?query=%s&tags=story&hitsPerPage=1000&numericFilters=created_at_i<%d,created_at_i>1730000000'
                    % (urllib.parse.quote(q), before))
            hits = (d or {}).get('hits') or []
            if not hits: break
            for h in hits:
                title = h.get('title') or ''
                if not re.search(r'\bmcp\b|model context protocol', title + ' ' + (h.get('story_text') or ''), re.I): continue
                if h.get('url'): add(h['url'], 'hn', title, guess=True)
                for u in URL.findall(h.get('story_text') or ''): add(u, 'hn', title, guess=True)
            before = min(h['created_at_i'] for h in hits); time.sleep(1)
        print('hn', q, len(cand), flush=True)

def readme(repo):
    for br in ('main', 'master'):
        t = get('https://raw.githubusercontent.com/%s/%s/README.md' % (repo, br), js=False)
        if t: return t
    return ''

def awesome():
    for repo in ('punkpeye/awesome-mcp-servers', 'jaw9c/awesome-remote-mcp-servers', 'appcypher/awesome-mcp-servers',
                 'wong2/awesome-mcp-servers', 'TensorBlock/awesome-mcp-servers', 'MobinX/awesome-mcp-list',
                 'pipedreamhq/awesome-mcp-servers', 'sitbon/awesome-remote-mcp-servers', 'yzfly/Awesome-MCP-ZH'):
        t = readme(repo)
        for line in t.splitlines():
            for u in URL.findall(line): add(u, 'awesome', repo + ': ' + line.strip()[:120])
        print('awesome', repo, len(t), len(cand), flush=True)

def github_topics():
    tok = os.environ.get('GH_TOKEN'); H = dict(UA, **({'authorization': 'Bearer ' + tok} if tok else {}))
    for topic in ('remote-mcp', 'remote-mcp-server', 'mcp-remote', 'streamable-http', 'mcp-server-remote', 'hosted-mcp'):
        for page in range(1, 11):
            try:
                d = json.loads(urllib.request.urlopen(urllib.request.Request(
                    'https://api.github.com/search/repositories?q=topic:%s&per_page=100&page=%d' % (topic, page), headers=H), timeout=30).read())
            except Exception as e: print('gh search stop', topic, e); break
            items = d.get('items') or []
            for it in items:
                ctx = it['full_name'] + ': ' + (it.get('description') or '')
                if it.get('homepage'): add(it['homepage'], 'github', ctx, guess=True)
                for u in URL.findall(readme(it['full_name'])): add(u, 'github', ctx)
            if len(items) < 100: break
            time.sleep(7)
        print('github', topic, len(cand), flush=True)

def glama():
    after, n = None, 0
    for _ in range(200):
        d = get('https://glama.ai/api/mcp/v1/servers?first=100' + ('&after=' + urllib.parse.quote(after) if after else ''))
        if not d: break
        for s in d.get('servers') or []:
            n += 1
            for u in URL.findall(json.dumps(s)): add(u, 'glama', s.get('name') or '')
        pi = d.get('pageInfo') or {}
        if not pi.get('hasNextPage'): break
        after = pi.get('endCursor'); time.sleep(1)
    print('glama servers', n, len(cand), flush=True)

def pulse():
    off, n = 0, 0
    while True:
        d = get('https://api.pulsemcp.com/v0beta/servers?count_per_page=5000&offset=%d' % off)
        ss = (d or {}).get('servers') or []
        if not ss: break
        for s in ss:
            n += 1
            for u in URL.findall(json.dumps(s)): add(u, 'pulsemcp', s.get('name') or '')
            if s.get('external_url'): add(s['external_url'], 'pulsemcp', s.get('name') or '', guess=bool(s.get('remotes')))
        off += len(ss)
        if not d.get('next'): break
        time.sleep(2)
    print('pulsemcp servers', n, len(cand), flush=True)

if __name__ == '__main__':
    os.makedirs('out', exist_ok=True)
    for f in (awesome, pulse, glama, github_topics, hn):
        try: f()
        except Exception as e: print('source failed', f.__name__, e, flush=True)
    json.dump({'rows': list(cand.values()), 'stats': stats}, open('out/res_0.json', 'w'))
    print('DONE', len(cand), stats)

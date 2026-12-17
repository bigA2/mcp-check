"""Live site audit (17 Dec 2026): every sitemap URL + every /catalog page + every internal link found. No AI, public pages only."""
import concurrent.futures as cf, re, urllib.request, urllib.error, collections, json
UA = {'user-agent': 'fansachat-site-audit/1'}; S = 'https://fansachat.com'
def get(u):
    try:
        r = urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=30); return r.status, r.read().decode('utf8', 'ignore'), r.url
    except urllib.error.HTTPError as e: return e.code, '', u
    except Exception as e: return 0, str(e)[:80], u
sm = re.findall(r'<loc>([^<]+)</loc>', get(S + '/sitemap.xml')[1]); smset = set(sm)
hub = get(S + '/catalog')[1]
cat = {S + p for p in re.findall(r'href="(/catalog/[a-z0-9-]+)"', hub)}
urls = sorted(smset | cat | {S + '/', S + '/pricing', S + '/product', S + '/about', S + '/waitlist', S + '/terms', S + '/privacy', S + '/refund'})
issues, links, stats = collections.defaultdict(list), set(), collections.Counter()
def check(u):
    st, h, final = get(u); out = []
    if st != 200: return u, ['status %s' % st], set(), False
    title = re.search(r'<title>([^<]*)', h); desc = re.search(r'<meta name="description" content="([^"]*)"', h)
    canon = re.search(r'<link rel="canonical" href="([^"]+)"', h); noidx = 'noindex' in (re.search(r'<meta name="robots" content="([^"]*)"', h) or [None, ''])[1]
    if not title or not title.group(1).strip(): out.append('no title')
    elif len(title.group(1)) > 70: out.append('title %d chars' % len(title.group(1)))
    if not desc: out.append('no description')
    if not canon: out.append('no canonical')
    elif canon.group(1).rstrip('/') != u.rstrip('/'): out.append('canonical -> ' + canon.group(1))
    if len(re.findall(r'<h1[\s>]', h)) != 1 and not u.endswith(('/', '/pricing', '/product', '/about', '/waitlist')): out.append('h1 count %d' % len(re.findall(r'<h1[\s>]', h)))
    if re.search(r'(src|href)="http://', h): out.append('http (insecure) asset')
    if noidx and u in smset: out.append('noindex but in sitemap')
    if not noidx and u not in smset and '/catalog/' in u: out.append('indexable catalog page not in sitemap')
    ls = {S + x.split('#')[0].split('?')[0] for x in re.findall(r'href="(/[^"#?]*)', h) if not x.startswith(('/api', '/assets', '/fonts', '/app-logos', '/favicon'))}
    return u, out, ls, noidx
with cf.ThreadPoolExecutor(12) as ex:
    for u, out, ls, noidx in ex.map(check, urls):
        stats['pages'] += 1; stats['noindex' if noidx else 'indexable'] += 1; links |= ls
        for o in out: issues[o.split(' ->')[0].split(' %')[0]].append(u)
extra = sorted(links - set(urls))
with cf.ThreadPoolExecutor(12) as ex:
    for u, (st, _, _) in zip(extra, ex.map(get, extra)):
        stats['extra links'] += 1
        if st not in (200, 301, 302, 308): issues['broken internal link (status %s)' % st].append(u)
print('STATS', dict(stats))
for k, v in sorted(issues.items(), key=lambda x: -len(x[1])): print('ISSUE', k, len(v), v[:6])
print('DONE')

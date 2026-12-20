"""How does a user connect to each sign-in MCP server? (20 Dec 2026). No sign-in, no keys: only the public answers every
MCP client gets before login (MCP auth spec: 401 + WWW-Authenticate, RFC 9728 protected-resource metadata, RFC 8414 /
OpenID authorization-server metadata).
  how = open_now        answers without any sign-in now
        oauth_auto      OAuth with dynamic client registration or client-id metadata documents: the user clicks Connect
                        and signs in to their OWN account, no developer app needed
        oauth_own_app   OAuth without self-registration: needs our/their registered developer app (BYO app)
        api_key         asks for a bearer token / key but publishes no OAuth: the user pastes their own key
        dead / unknown
  block = host flags (no https, bare IP, tunnel / dynamic DNS, threat feed) on the server OR its sign-in pages -> never offered.
  python authprobe.py <i> <n>   -> out/res_<i>.json {name: {...}}"""
import concurrent.futures as cf, json, os, re, sys, urllib.error, urllib.parse, urllib.request
from toolscan import host_flags

L = json.load(open(os.environ.get('LIST', 'authprobe_list.json')))
if os.environ.get('LIMIT'): L = L[:int(os.environ['LIMIT'])]
os.makedirs('out', exist_ok=True)
UA = {'user-agent': 'catalog-connect-check/1', 'accept': 'application/json, text/event-stream'}
INIT = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
    'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'catalog-connect-check', 'version': '1'}}}).encode()

def req(url, data=None):
    r = urllib.request.Request(url, data=data, headers=dict(UA, **({'content-type': 'application/json'} if data else {})))
    try:
        with urllib.request.urlopen(r, timeout=15) as x: return x.status, dict(x.headers), x.read(200000)
    except urllib.error.HTTPError as e: return e.code, dict(e.headers or {}), (e.read(20000) if e.fp else b'')
    except Exception as e: return type(e).__name__, {}, b''

def jget(url):
    if not url or not url.startswith('https://'): return None
    s, _, b = req(url)
    if s != 200: return None
    try:
        j = json.loads(b); return j if isinstance(j, dict) else None
    except Exception: return None

def wk(base, name):
    """RFC 8414 / 9728 well-known URLs: path-inserted first, then root."""
    p = urllib.parse.urlparse(base); o = '%s://%s' % (p.scheme, p.netloc); path = p.path.rstrip('/')
    return ([o + '/.well-known/' + name + path] if path else []) + [o + '/.well-known/' + name]

def as_meta(issuer):
    for u in wk(issuer, 'oauth-authorization-server') + wk(issuer, 'openid-configuration') + [issuer.rstrip('/') + '/.well-known/openid-configuration']:
        j = jget(u)
        if j and (j.get('authorization_endpoint') or j.get('token_endpoint')): return j
    return None

def probe(row):
    url = row['url']; s, h, b = req(url, INIT)
    hl = {k.lower(): v for k, v in h.items()}
    out = {'code': s}
    if s == 200 and (b'"result"' in b or b'event:' in b): out['how'] = 'open_now'; return out
    www = hl.get('www-authenticate', '')
    prm = None
    m = re.search(r'resource_metadata="?([^",\s]+)', www)
    for u in ([m.group(1)] if m else []) + wk(url, 'oauth-protected-resource'):
        prm = jget(u)
        if prm and prm.get('authorization_servers'): break
        prm = None
    meta = None
    if prm: meta = as_meta(prm['authorization_servers'][0])
    else:   # 2025-03-26 spec: the server's own origin is the authorization server
        p = urllib.parse.urlparse(url); meta = as_meta('%s://%s' % (p.scheme, p.netloc))
    if meta:
        auto = bool(meta.get('registration_endpoint')) or bool(meta.get('client_id_metadata_document_supported'))
        out.update(how='oauth_auto' if auto else 'oauth_own_app',
                   auth=meta.get('authorization_endpoint'), token=meta.get('token_endpoint'),
                   reg=bool(meta.get('registration_endpoint')), cimd=bool(meta.get('client_id_metadata_document_supported')),
                   pkce='S256' in (meta.get('code_challenge_methods_supported') or []),
                   scopes=(prm or {}).get('scopes_supported') or meta.get('scopes_supported') or [])
        out['scopes'] = [str(x)[:80] for x in out['scopes']][:30]
    elif s in (401, 403) or 'bearer' in www.lower(): out['how'] = 'api_key'
    elif isinstance(s, int) and s < 500 and s not in (404, 410): out['how'] = 'unknown'
    else: out['how'] = 'dead'
    flags = host_flags(url)
    for k in ('auth', 'token'):
        if out.get(k):
            for f, v in host_flags(out[k]).items(): flags.setdefault(f, []).extend(v)
    if flags: out['flags'] = flags
    return out

def safe(row):
    try: return probe(row)
    except Exception as e: return {'how': 'unknown', 'err': type(e).__name__}

if __name__ == '__main__':
    k, n = int(sys.argv[1]), int(sys.argv[2]); part = L[k::n]; res = {}
    with cf.ThreadPoolExecutor(24) as ex:
        for row, r in zip(part, ex.map(safe, part)):
            res[row['name']] = r
    json.dump(res, open('out/res_%d.json' % k, 'w'))
    from collections import Counter
    print('shard', k, len(res), Counter(v.get('how') for v in res.values()), 'flagged', sum(1 for v in res.values() if v.get('flags')))

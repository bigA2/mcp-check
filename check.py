"""MCP check (runs on GitHub Actions, public repo; results are encrypted before upload).
  python check.py list            -> out/list.json: every active server in the official MCP registry that needs NO sign-in
                                     (remote with no required/secret header, or a package with no required/secret env var),
                                     with its full connection details.
  python check.py probe K N       -> out/res_K.json: live check of shard K of N. Remote: MCP handshake (initialize +
                                     tools/list), 3 tries. Local package: start it in this throwaway runner (npx / uvx /
                                     docker), same handshake over stdin/stdout, 2 tries. Records the real tool list.
No credentials are ever sent; nothing runs on the requester's own computer."""
import json, os, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request, concurrent.futures as cf
REG = 'https://registry.modelcontextprotocol.io/v0/servers'
UA = {'user-agent': 'mcp-check/1.0 (public research; no credentials)'}
INIT = {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'mcp-check', 'version': '1.0'}}}
NOTE = {'jsonrpc': '2.0', 'method': 'notifications/initialized'}
LIST = {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'}

def get(url, t=30):
    for a in range(5):
        try: return json.loads(urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=t).read())
        except Exception: time.sleep(2 + a * 3)
    raise RuntimeError('fetch failed ' + url)

def secret(xs): return any(x.get('isRequired') or x.get('isSecret') for x in xs or [])

def npm_rows(known):
    """npm packages that call themselves MCP servers but are not in the official registry. Each one is then started
    and must answer the MCP handshake WITHOUT any key to count."""
    seen = {}
    for q in ('keywords:mcp-server', 'keywords:mcp', 'keywords:modelcontextprotocol', 'keywords:model-context-protocol', 'mcp-server', 'mcp server'):
        for frm in range(0, 20000, 250):
            try: d = get('https://registry.npmjs.org/-/v1/search?text=%s&size=250&from=%d' % (urllib.parse.quote(q), frm), 30)
            except Exception: break
            objs = d.get('objects') or []
            for o in objs:
                p = o.get('package') or {}; n = p.get('name')
                if n and n not in known and n not in seen: seen[n] = p
            if len(objs) < 250: break
            time.sleep(0.5)
    rows = []
    for n, p in seen.items():
        rows.append({'name': 'npm:' + n, 'title': n, 'desc': (p.get('description') or '')[:300], 'version': p.get('version'),
                     'site': (p.get('links') or {}).get('homepage') or (p.get('links') or {}).get('repository'), 'kind': 'local', 'source': 'npm',
                     'packages': [{'registryType': 'npm', 'identifier': n, 'version': p.get('version'), 'transport': {'type': 'stdio'}}]})
    return rows

def cmd_list():
    if os.environ.get('SOURCE') == 'health':   # phase 2 canary: re-check the servers already in our catalog (health_list.json)
        os.makedirs('out', exist_ok=True); rows = json.load(open('health_list.json'))
        json.dump(rows, open('out/list.json', 'w')); print('health rows', len(rows), flush=True); return
    out, cur = {}, None
    while True:
        d = get(REG + '?limit=100' + ('&cursor=' + urllib.parse.quote(cur) if cur else ''))
        for it in d.get('servers', []):
            s = it.get('server', it); meta = it.get('_meta', {}).get('io.modelcontextprotocol.registry/official', {})
            if meta.get('status', 'active') != 'active': continue
            prev = out.get(s['name'])
            if not prev or meta.get('isLatest') or meta.get('updatedAt', '') > prev.get('_u', ''):
                s['_u'] = meta.get('updatedAt', ''); out[s['name']] = s
        cur = d.get('metadata', {}).get('nextCursor')
        if not cur: break
    rows = []
    for s in out.values():
        base = {'name': s['name'], 'title': s.get('title'), 'desc': (s.get('description') or '')[:300], 'version': s.get('version'),
                'site': s.get('websiteUrl') or (s.get('repository') or {}).get('url')}
        rem = [r for r in s.get('remotes') or [] if r.get('type') in ('streamable-http', 'sse') and str(r.get('url', '')).startswith('http')
               and '{' not in r['url'] and not secret(r.get('headers'))]
        if rem:
            rows.append(dict(base, kind='remote', remotes=[{'type': r['type'], 'url': r['url']} for r in rem])); continue
        pk = [p for p in s.get('packages') or [] if not secret(p.get('environmentVariables'))
              and (p.get('transport') or {}).get('type', 'stdio') == 'stdio']
        if pk: rows.append(dict(base, kind='local', packages=pk)); continue
        # needs a sign-in (required/secret header or env var): kept aside with full details, not probed
        sr = [{'type': r.get('type'), 'url': r.get('url'), 'headers': [h.get('name') for h in r.get('headers') or []]} for r in s.get('remotes') or [] if r.get('url')]
        sp = [{'registryType': p.get('registryType'), 'identifier': p.get('identifier'), 'version': p.get('version'),
               'env': [e.get('name') for e in p.get('environmentVariables') or []]} for p in s.get('packages') or []]
        if sr or sp: rows.append(dict(base, kind='signin', remotes=sr, packages=sp))
    if os.environ.get('SOURCE') == 'npm':   # second source: only npm packages the registry does not already list
        known = {p.get('identifier') for s2 in out.values() for p in s2.get('packages') or [] if p.get('registryType') == 'npm'}
        rows = npm_rows(known)
    os.makedirs('out', exist_ok=True)
    json.dump(rows, open('out/list.json', 'w'))
    print('registry', len(out), 'rows', len(rows), 'remote', sum(r['kind'] == 'remote' for r in rows), 'local', sum(r['kind'] == 'local' for r in rows), 'signin', sum(r['kind'] == 'signin' for r in rows), flush=True)

# ---------- remote ----------
def rpc(url, body, sid=None, t=15):
    h = dict(UA, **{'content-type': 'application/json', 'accept': 'application/json, text/event-stream'})
    if sid: h['mcp-session-id'] = sid
    r = urllib.request.urlopen(urllib.request.Request(url, data=json.dumps(body).encode(), headers=h), timeout=t)
    raw = r.read(4_000_000).decode('utf8', 'replace'); sid = r.headers.get('mcp-session-id') or sid
    if raw.lstrip().startswith('{'): return json.loads(raw), sid
    for line in raw.splitlines():
        if line.startswith('data:') and '"jsonrpc"' in line: return json.loads(line[5:]), sid
    return {}, sid

def sse_probe(url, t=20):
    """Old SSE transport: GET the stream, read the 'endpoint' event, POST to it, read answers from the stream."""
    from urllib.parse import urljoin
    resp = urllib.request.urlopen(urllib.request.Request(url, headers=dict(UA, accept='text/event-stream')), timeout=t)
    got, ev, post = {}, None, None
    def reader():
        nonlocal ev, post
        for raw in resp:
            line = raw.decode('utf8', 'replace').strip()
            if line.startswith('event:'): ev = line[6:].strip()
            elif line.startswith('data:'):
                d = line[5:].strip()
                if ev == 'endpoint' and not post: post = urljoin(url, d)
                elif '"jsonrpc"' in d:
                    try: m = json.loads(d); got[m.get('id')] = m
                    except Exception: pass
    threading.Thread(target=reader, daemon=True).start()
    end = time.time() + t
    while not post and time.time() < end: time.sleep(0.2)
    if not post: raise TimeoutError('no endpoint event')
    def send(b): urllib.request.urlopen(urllib.request.Request(post, data=json.dumps(b).encode(), headers=dict(UA, **{'content-type': 'application/json'})), timeout=t).read()
    send(INIT)
    while 1 not in got and time.time() < end: time.sleep(0.2)
    send(NOTE); send(LIST)
    while 2 not in got and time.time() < end: time.sleep(0.2)
    return got.get(1, {}), got.get(2, {})

def tools_of(tl):
    out = []
    for x in (tl.get('result') or {}).get('tools', [])[:120]:
        sch = json.dumps(x.get('inputSchema') or {})
        out.append({'name': x.get('name'), 'desc': (x.get('description') or '')[:300], 'schema': json.loads(sch) if len(sch) <= 4000 else {'_truncated': True}})
    return out

def judge(init, tl):
    if 'error' in init and not init.get('result'): return {'state': 'auth', 'why': str(init['error'])[:120]}
    tools = tools_of(tl)
    if 'error' in tl and not tools: return {'state': 'auth', 'why': str(tl['error'])[:120]}
    if not init.get('result'): return {'state': 'dead', 'why': 'no initialize result'}
    return {'state': 'open', 'server': (init['result'].get('serverInfo') or {}), 'tools': tools}

def probe_remote(row):
    last = {'state': 'dead'}
    for a in range(3):
        for r in row['remotes']:
            try:
                if r['type'] == 'sse': init, tl = sse_probe(r['url'])
                else:
                    init, sid = rpc(r['url'], INIT)
                    try: rpc(r['url'], NOTE, sid, 8)
                    except Exception: pass
                    tl, _ = rpc(r['url'], LIST, sid) if init.get('result') else ({}, sid)
                res = dict(judge(init, tl), via=r['url'])
                if res['state'] == 'open': return res
                last = res
            except urllib.error.HTTPError as e:
                last = {'state': 'auth' if e.code in (401, 402, 403, 407) else 'dead', 'code': e.code, 'via': r['url']}
                if last['state'] == 'auth': return last
            except Exception as e:
                last = {'state': 'dead', 'why': type(e).__name__, 'via': r['url']}
        time.sleep(4 + a * 6)
    return last

# ---------- local (runs the package in this disposable runner) ----------
BOX_DIR = tempfile.mkdtemp(prefix='arg_')
def argv(p):
    a = []
    for x in (p.get('runtimeArguments') or []) + (p.get('packageArguments') or []):
        v = x.get('value') or x.get('default')
        if v is None:
            if not x.get('isRequired'): continue
            v = BOX_DIR   # 14 Dec: required argument with no default -> an empty throwaway folder (most ask for a directory)
        a += [x['name'], str(v)] if x.get('type') == 'named' and x.get('name') else [str(v)]
    return a

def mcpb_cmd(url):
    """MCP bundle: a zip with manifest.json; its server.mcp_config says how to start it (${__dirname} = unpack folder)."""
    import zipfile, io
    d = tempfile.mkdtemp(prefix='mcpb_')
    zipfile.ZipFile(io.BytesIO(urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60).read(50_000_000))).extractall(d)
    m = json.load(open(os.path.join(d, 'manifest.json'), encoding='utf8'))
    cfg = (m.get('server') or {}).get('mcp_config') or {}
    sub = lambda x: str(x).replace('${__dirname}', d)
    cmd = [sub(cfg['command'])] + [sub(x) for x in cfg.get('args') or []]
    if (m.get('server') or {}).get('type') == 'python' and os.path.exists(os.path.join(d, 'pyproject.toml')):
        cmd = ['uv', 'run', '--directory', d] + cmd
    return cmd

def command(p):
    t, i, v = p.get('registryType'), p.get('identifier'), p.get('version')
    extra = argv(p)
    if extra is None: return None, 'needs-arg'
    if t == 'npm': return ['npx', '-y', i + ('@' + v if v and v != 'latest' else '')] + extra, None
    if t == 'pypi': return ['uvx', i + ('==' + v if v and v != 'latest' else '')] + extra, None
    if t == 'oci': return ['docker', 'run', '-i', '--rm', '--network', 'bridge', i] + extra, None
    if t == 'nuget': return ['dnx', i + ('@' + v if v and v != 'latest' else ''), '--yes'] + extra, None
    if t == 'mcpb': return mcpb_cmd(i), None
    return None, 'unsupported:' + str(t)

def stdio_probe(cmd, t):
    box = tempfile.mkdtemp(prefix='box_')   # each package starts in its own empty folder, away from our files
    iso = ISOLATE and cmd[0] != 'docker'   # retry runs: the package runs as user 'nobody', so a package that kills every process can only kill its own
    if iso:
        os.chmod(box, 0o777)
        cmd = ['sudo', '-n', '-u', 'nobody', 'env', 'HOME=' + box, 'PATH=' + os.environ.get('PATH', ''), 'npm_config_cache=' + box + '/.npm',
               'UV_CACHE_DIR=' + box + '/.uv', 'DOTNET_CLI_HOME=' + box, 'npm_config_yes=true', 'CI=1'] + cmd
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True, cwd=box,
                         env=dict(os.environ, npm_config_yes='true', CI='1'))
    got = {}
    def reader():
        for line in p.stdout:
            try: m = json.loads(line); got[m.get('id')] = m
            except Exception: pass
    threading.Thread(target=reader, daemon=True).start()
    try:
        p.stdin.write((json.dumps(INIT) + '\n').encode()); p.stdin.flush()
        end = time.time() + t
        while 1 not in got and time.time() < end and p.poll() is None: time.sleep(0.3)
        if 1 in got:
            p.stdin.write((json.dumps(NOTE) + '\n' + json.dumps(LIST) + '\n').encode()); p.stdin.flush()
            end2 = time.time() + 30
            while 2 not in got and time.time() < end2 and p.poll() is None: time.sleep(0.3)
    except Exception: pass
    finally:
        try: os.killpg(p.pid, 9)
        except Exception: pass
        if iso: subprocess.run(['sudo', '-n', 'kill', '-9', '--', '-%d' % p.pid], capture_output=True)
    if 1 not in got: return {'state': 'dead', 'why': 'no answer' if p.poll() is None else 'exited %s' % p.returncode}
    return judge(got[1], got.get(2, {}))

LOCAL_T = (180,)
ISOLATE = False
def probe_local(row):
    last = {'state': 'dead'}
    for p in row['packages']:
        try: cmd, why = command(p)
        except Exception as e: last = {'state': 'dead', 'why': 'bundle: ' + type(e).__name__}; continue
        if not cmd: last = {'state': why}; continue
        for t in LOCAL_T:
            try: res = dict(stdio_probe(cmd, t), cmd=cmd)
            except Exception as e: res = {'state': 'dead', 'why': 'cannot start: ' + type(e).__name__, 'cmd': cmd}   # e.g. a Windows-only .exe
            if res['state'] in ('open', 'auth'): return res
            last = res
    return last

def health_of(row, x):
    """Canary verdict vs the catalog copy: up | tools_changed | auth | down. Tools are kept only when they changed."""
    import hashlib
    st = x.get('state')
    if st == 'open':
        sig = hashlib.sha1('|'.join(sorted(t.get('name') or '' for t in x.get('tools') or [])).encode()).hexdigest()[:12]
        if sig == row['sig']: return {'health': 'up'}
        return {'health': 'tools_changed', 'sig': sig, 'tools': x.get('tools')}
    return {'health': 'auth' if st == 'auth' else 'down', 'why': x.get('why') or x.get('code')}

def cmd_probe(k, n):
    allrows = json.load(open('out/list.json'))
    if os.path.exists('retry.json') and not (allrows and 'sig' in allrows[0]):   # retry run: only the servers that did not answer last time, with more time each
        want = set(json.load(open('retry.json'))); allrows = [r for r in allrows if r['name'] in want]; global LOCAL_T, ISOLATE; LOCAL_T = (300,); ISOLATE = True
    health = bool(allrows) and 'sig' in allrows[0]
    rows = [r for i, r in enumerate(allrows) if i % n == k]
    rem = [r for r in rows if r['kind'] == 'remote']; loc = [r for r in rows if r['kind'] == 'local']
    res = {}
    save = lambda: json.dump(res, open('out/res_%d.json' % k, 'w'))
    with cf.ThreadPoolExecutor(64) as ex:
        for i, (r, x) in enumerate(zip(rem, ex.map(probe_remote, rem))):
            if health: x = health_of(r, x)
            res[r['name']] = x
            if i % 200 == 0: save()
    save()
    print('shard', k, 'remote', len(rem), 'open', sum(v.get('state', v.get('health')) in ('open', 'up') for v in res.values()), flush=True)
    def safe_local(r):
        try: return probe_local(r)
        except Exception as e: return {'state': 'dead', 'why': 'checker error: ' + type(e).__name__}
    with cf.ThreadPoolExecutor(8) as ex:
        for i, (r, x) in enumerate(zip(loc, ex.map(safe_local, loc))):
            res[r['name']] = x
            if i % 25 == 0: print('local', i, '/', len(loc), flush=True); save()
    json.dump(res, open('out/res_%d.json' % k, 'w'))
    from collections import Counter
    print('shard', k, dict(Counter(v.get('state', v.get('health')) for v in res.values())), flush=True)

if __name__ == '__main__':
    import urllib.parse
    if sys.argv[1] == 'list': cmd_list()
    else: cmd_probe(int(sys.argv[2]), int(sys.argv[3]))

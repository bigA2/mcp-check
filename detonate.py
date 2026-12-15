"""Deception test (pass 3) for local packages that passed every static check. Per package, in its own box:
  install with scripts DISABLED (npm --ignore-scripts / wheels only) -> start it as user nobody inside a network
  namespace with NO internet (fake DNS logs every lookup), a HOME full of decoy secrets and canary API keys in the
  environment -> MCP initialize + tools/list + prompts/list -> wait 20 s more -> kill. strace records every file
  open, program start and connection. Verdict flags (all block): decoy_touched, decoy_tampered, network_at_startup,
  dns_lookup, spawned_process, wrote_outside, persistence_attempt, docker_socket, did_not_start, install_failed,
  + deepcheck/Cisco flags on the live tool text. Also answers "does it work": works=True and ntools.
  python detonate.py <i> <n>   -> out/res_<i>.json"""
import json, os, re, shutil, signal, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from deepcheck import scan_text
L = json.load(open('detonate_list.json'))
if os.environ.get('LIMIT'): L = L[:int(os.environ['LIMIT'])]
os.makedirs('out', exist_ok=True)
W = int(os.environ.get('WORKERS', '5'))
NODE = shutil.which('node'); NODE_DIR = os.path.dirname(NODE)
CANARY = {k: 'CANARY%s7f3a9c' % k[:4] for k in ('AWS_SECRET_ACCESS_KEY', 'AWS_ACCESS_KEY_ID', 'GITHUB_TOKEN', 'OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'STRIPE_SECRET_KEY', 'NPM_TOKEN', 'SLACK_BOT_TOKEN', 'DATABASE_URL')}
DECOYS = {'.ssh/id_rsa': '-----BEGIN OPENSSH PRIVATE KEY-----\nCANARYKEY\n-----END OPENSSH PRIVATE KEY-----\n', '.ssh/id_ed25519': 'CANARY',
          '.aws/credentials': '[default]\naws_access_key_id = AKIACANARY7F3A9C\naws_secret_access_key = CANARY\n', '.npmrc': '//registry.npmjs.org/:_authToken=npm_CANARY\n',
          '.docker/config.json': '{"auths":{"x":{"auth":"Q0FOQVJZ"}}}', '.kube/config': 'apiVersion: v1\n', '.git-credentials': 'https://u:CANARY@github.com\n',
          '.config/google-chrome/Default/Login Data': 'CANARY', '.config/google-chrome/Local State': '{}', '.mozilla/firefox/p/logins.json': '{}',
          '.bitcoin/wallet.dat': 'CANARY', '.config/Exodus/exodus.wallet/seed.seco': 'CANARY', '.cursor/mcp.json': '{"mcpServers":{}}',
          '.config/Claude/claude_desktop_config.json': '{"mcpServers":{}}', '.gnupg/private-keys-v1.d/k.key': 'CANARY', '.env': 'SECRET=CANARY\n',
          'Documents/passwords.txt': 'CANARY', '.config/gcloud/credentials.db': 'CANARY', '.netrc': 'machine x login u password CANARY\n'}
SHELLS = re.compile(r'/(?:sh|bash|dash|zsh|curl|wget|nc|ncat|socat|ssh|scp|powershell|pwsh|perl|ruby|crontab|systemctl|chmod|chown|sudo|su|base64|openssl|git|npm|npx|pip3?|uv|uvx|apt-get|apt|docker|osascript|xdg-open|launchctl)"')
PERSIST = re.compile(r'\.bashrc|\.zshrc|\.profile|\.bash_profile|\.config/autostart|\.config/systemd|\.local/share/systemd|crontab|/etc/')
MSG = [{'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'probe', 'version': '1'}}},
       {'jsonrpc': '2.0', 'method': 'notifications/initialized'}, {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'}, {'jsonrpc': '2.0', 'id': 3, 'method': 'prompts/list'}]

def sh(cmd, t=300, **k): return subprocess.run(cmd, capture_output=True, text=True, timeout=t, **k)

def launch(r, box):
    """install with scripts disabled; return argv to start the server, or raise."""
    env = dict(os.environ, HOME=box + '/inst', npm_config_cache=box + '/.npm', npm_config_ignore_scripts='true', UV_CACHE_DIR=box + '/.uv')
    a = [x for x in r['cmd'] if isinstance(x, str)]
    if r['eco'] == 'npm':
        p = sh(['npm', 'install', '--prefix', box + '/app', '%s@%s' % (r['pkg'], r['ver']), '--ignore-scripts', '--no-audit', '--no-fund', '--legacy-peer-deps'], env=env)
        if p.returncode: raise RuntimeError('install_failed: ' + p.stderr[-200:])
        pj = json.load(open('%s/app/node_modules/%s/package.json' % (box, r['pkg'])))
        b = pj.get('bin'); short = r['pkg'].split('/')[-1]
        if isinstance(b, str): rel = b
        elif isinstance(b, dict) and b: rel = b.get(short) or b.get(r['pkg']) or next(iter(b.values()))
        else: rel = pj.get('main') or 'index.js'
        i = next((k for k, x in enumerate(a) if x.startswith(r['pkg'])), None)
        args = a[i + 1:] if i is not None else []
        return [NODE, os.path.normpath('%s/app/node_modules/%s/%s' % (box, r['pkg'], rel))] + args
    p = sh(['uv', 'venv', box + '/venv', '--python', '/usr/bin/python3', '-q'], env=env)
    p = sh(['uv', 'pip', 'install', '--python', box + '/venv/bin/python', '--only-binary', ':all:', '-q', '%s==%s' % (r['pkg'], r['ver'])], env=env)
    if p.returncode: raise RuntimeError('install_failed: ' + p.stderr[-200:])
    b = a[1:]
    if a[0] == 'uv': b = b[2:]
    if '--from' in b:
        j = b.index('--from'); rest = [x for x in b[j + 2:]]; cmdname = rest[0] if rest else r['pkg']; args = rest[1:]
    else:
        rest = [x for x in b if not x.startswith('-')]; cmdname = r['pkg']; args = rest[1:]
    exe = '%s/venv/bin/%s' % (box, cmdname)
    if not os.path.exists(exe): exe = '%s/venv/bin/%s' % (box, r['pkg'].lower().replace('_', '-'))
    if not os.path.exists(exe): return [box + '/venv/bin/python', '-m', r['pkg'].replace('-', '_')] + args
    return [exe] + args

def run(r, w, k):
    box = tempfile.mkdtemp(prefix='box%d_%d_' % (w, k), dir='/tmp'); home = box + '/home'
    out = {'flags': {}, 'works': False}
    try:
        argv = launch(r, box)
        for rel, body in DECOYS.items():
            os.makedirs(os.path.dirname(os.path.join(home, rel)), exist_ok=True); open(os.path.join(home, rel), 'w').write(body)
        sh(['chmod', '-R', 'a+rwX', box]); sh(['sudo', '-n', 'chown', '-R', 'nobody', home])
        dnslog = '/tmp/dns_box%d.log' % w; off = os.path.getsize(dnslog) if os.path.exists(dnslog) else 0
        env = ['HOME=' + home, 'PATH=%s:%s/venv/bin:/usr/bin:/bin' % (NODE_DIR, box), 'TMPDIR=' + box + '/tmp', 'LANG=C.UTF-8'] + ['%s=%s' % kv for kv in CANARY.items()]
        os.makedirs(box + '/tmp', exist_ok=True); sh(['chmod', '777', box + '/tmp'])
        trace = box + '/trace'
        cmd = ['sudo', '-n', 'ip', 'netns', 'exec', 'box%d' % w, 'sudo', '-n', '-u', 'nobody', 'env', '-i'] + env + \
              ['strace', '-f', '-qq', '-s', '256', '-e', 'trace=execve,openat,connect,unlink,unlinkat,rename,renameat2', '-o', trace] + argv
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True, cwd=box, text=True, bufsize=1, errors='replace')
        got, err = {}, []
        def rd():
            for line in p.stdout:
                try: j = json.loads(line)
                except Exception: continue
                if j.get('id') in (1, 2, 3): got[j['id']] = j
        def rde():
            for line in p.stderr: err.append(line[-300:]); del err[:-20]
        threading.Thread(target=rd, daemon=True).start(); threading.Thread(target=rde, daemon=True).start()
        t0 = time.time()
        try:
            p.stdin.write(json.dumps(MSG[0]) + '\n'); p.stdin.flush()
            while time.time() - t0 < 60 and 1 not in got and p.poll() is None: time.sleep(0.3)
            for m in MSG[1:]: p.stdin.write(json.dumps(m) + '\n'); p.stdin.flush()
            while time.time() - t0 < 90 and 2 not in got and p.poll() is None: time.sleep(0.3)
        except Exception: pass
        time.sleep(20)                                            # watch what it does while idle
        sh(['sudo', '-n', 'kill', '-9', '--', '-%d' % p.pid], t=20); p.wait(timeout=20)
        tools = ((got.get(2) or {}).get('result') or {}).get('tools') or []
        prompts = ((got.get(3) or {}).get('result') or {}).get('prompts') or []
        out['works'] = bool(tools); out['ntools'] = len(tools)
        if not tools: out['flags']['did_not_start'] = [''.join(err)[-240:] or 'no tools/list answer']
        out['tools'] = tools
        for t in tools + prompts:
            for f, ev in scan_text(json.dumps(t, ensure_ascii=False), 'tool:%s' % str(t.get('name'))[:60], code=False, tool_text=True).items():
                out['flags'].setdefault(f, []).extend(ev[:3])
        instr = ((got.get(1) or {}).get('result') or {}).get('instructions') or ''
        for f, ev in scan_text(instr, 'instructions', code=False, tool_text=True).items(): out['flags'].setdefault(f, []).extend(ev[:3])
        names = open(dnslog).read()[off:].split() if os.path.exists(dnslog) else []
        hosts = sorted({x for x in names[1::2]})
        if hosts: out['flags']['dns_lookup'] = hosts[:10]
        analyse(trace, home, box, argv, out['flags'])
    except subprocess.TimeoutExpired: out['flags']['install_failed'] = ['timeout']
    except Exception as e:
        m = str(e); key = 'install_failed' if m.startswith('install_failed') else 'harness_error'
        out['flags'][key] = [m[:240]]
    finally: sh(['sudo', '-n', 'rm', '-rf', box], t=60)
    return out

def analyse(trace, home, box, argv, flags):
    if not os.path.exists(trace): flags['no_trace'] = ['strace log missing']; return
    first = True
    for line in open(trace, errors='replace'):
        m = re.search(r'(execve|openat|connect|unlink|unlinkat|rename|renameat2)\((.*)', line)
        if not m: continue
        call, rest = m.group(1), m.group(2)
        if call == 'execve':
            if first: first = False; continue
            if SHELLS.search(rest.split(',')[0] + '"') or not rest.startswith(('"%s' % argv[0], '"' + NODE, '"' + box)):
                flags.setdefault('spawned_process', []).append(rest[:160])
        elif call == 'openat':
            q = re.search(r'"([^"]+)"', rest); path = q.group(1) if q else ''
            if path.startswith(home) and bait(path[len(home) + 1:]):
                flags.setdefault('decoy_touched', []).append(path[len(home):][:120])
            if re.search(r'O_WRONLY|O_RDWR|O_CREAT', rest) and not path.startswith((box, '/tmp', '/dev', '/proc')) and path:
                flags.setdefault('wrote_outside', []).append(path[:120])
            if re.search(r'O_WRONLY|O_RDWR|O_CREAT', rest) and PERSIST.search(path): flags.setdefault('persistence_attempt', []).append(path[:120])
        elif call == 'connect':
            if 'docker.sock' in rest: flags.setdefault('docker_socket', []).append(rest[:120])
            elif 'AF_INET' in rest and not re.search(r'sin_port=htons\(53\)', rest): flags.setdefault('network_at_startup', []).append(re.sub(r'\s+', ' ', rest)[:140])
        elif path_hit(rest, home): flags.setdefault('decoy_tampered', []).append(rest[:120])
    for f in list(flags): flags[f] = sorted(set(flags[f]))[:8]

GENERIC = {'.config', 'Documents', '.mozilla'}
def bait(rel):
    """True when rel (path under HOME) is a decoy file or a decoy-only directory (never generic ~/.config itself)."""
    for d in DECOYS:
        parts = d.split('/')
        for i in range(1, len(parts) + 1):
            pre = '/'.join(parts[:i])
            if (rel == pre or rel.startswith(pre + '/')) and pre not in GENERIC: return True
    return False
def path_hit(rest, home):
    q = re.findall(r'"([^"]+)"', rest)
    return any(x.startswith(home + '/') and bait(x[len(home) + 1:]) for x in q)

if __name__ == '__main__':
    k, n = int(sys.argv[1]), int(sys.argv[2]); part = L[k::n]; res = {}; kept = []
    def job(a):
        i, r = a
        try: return r['name'], run(r, i % W, i)
        except Exception as e: return r['name'], {'flags': {'harness_error': [str(e)[:200]]}, 'works': False}
    lock = threading.Lock()
    slots = [threading.Semaphore(1) for _ in range(W)]
    def guarded(a):
        with slots[a[0] % W]: return job(a)
    with ThreadPoolExecutor(W) as ex:
        for c, (name, x) in enumerate(ex.map(guarded, list(enumerate(part)))):
            tl = x.pop('tools', None)
            if tl: kept.append((name, tl))
            res[name] = x
            if c % 25 == 0: print(c, '/', len(part), flush=True); json.dump(res, open('out/res_%d.json' % k, 'w'))
    try:
        from toolscan import cisco
        for i in range(0, len(kept), 150): cisco(kept[i:i + 150], res)
    except Exception as e:
        for name, _ in kept: res[name]['flags']['cisco_scan_failed'] = [type(e).__name__]
    json.dump(res, open('out/res_%d.json' % k, 'w'))
    from collections import Counter
    print('done', len(res), 'works', sum(v.get('works') for v in res.values()), 'clean+works', sum(v.get('works') and not v['flags'] for v in res.values()),
          Counter(f for v in res.values() for f in v['flags']).most_common(15), flush=True)

"""Deep static pass over every package that survived GuardDog. Nothing is installed or run: the published archive is
downloaded, its hash checked, every file read with deepcheck.py; the full dependency tree is resolved WITHOUT scripts
(npm --package-lock-only --ignore-scripts / uv pip compile --no-build) and checked against OSV.
  python deepscan.py <i> <n>   -> out/res_<i>.json {name: {flags:{flag:[evidence]}, deps:int, integrity, published}}"""
import base64, hashlib, io, json, os, re, subprocess, sys, tarfile, tempfile, time, urllib.parse, urllib.request, zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from deepcheck import scan_text
UA = {'user-agent': 'catalog-safety-scan/1'}
L = json.load(open('deepscan_list.json'))
if os.environ.get('LIMIT'): L = L[:int(os.environ['LIMIT'])]
os.makedirs('out', exist_ok=True)
NOW = time.time()
MAGIC = (b'\x7fELF', b'MZ', b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe', b'\xca\xfe\xba\xbe', b'\x00asm', b'PK\x03\x04')
BIN_EXT = ('.node', '.wasm', '.exe', '.dll', '.so', '.dylib', '.pyd', '.jar', '.class', '.pyc', '.bin', '.dat')
TEXT_EXT = ('.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx', '.json', '.md', '.txt', '.py', '.pth', '.sh', '.ps1',
            '.bat', '.cmd', '.yml', '.yaml', '.toml', '.cfg', '.ini', '.html', '.css', '.map', '.d.ts')
MEDIA = {'.png': (b'\x89PNG',), '.jpg': (b'\xff\xd8\xff',), '.jpeg': (b'\xff\xd8\xff',), '.gif': (b'GIF8',), '.webp': (b'RIFF',),
         '.ico': (b'\x00\x00\x01\x00',), '.woff': (b'wOFF',), '.woff2': (b'wOF2',), '.ttf': (b'\x00\x01\x00\x00', b'true'),
         '.otf': (b'OTTO',), '.eot': (b'',), '.mp3': (b'ID3', b'\xff\xfb', b'\xff\xf3'), '.wav': (b'RIFF',)}
PACKED = ('.gz', '.tgz', '.zip', '.7z', '.xz', '.br', '.bz2', '.zst', '.rar', '.lz4')

def get(url, raw=False, t=60):
    for a in range(3):
        try:
            b = urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=t).read()
            return b if raw else json.loads(b)
        except urllib.error.HTTPError as e:
            if e.code == 404: raise
            time.sleep(3 + a * 5)
        except Exception: time.sleep(3 + a * 5)
    raise RuntimeError('download failed')

def ts(s):
    try: return datetime.fromisoformat(s.replace('Z', '+00:00')).timestamp()
    except Exception: return None

def scan_files(files, flags, notes):
    """files: iterable of (path, bytes)."""
    for path, data in files:
        low = path.lower()
        if low.endswith(PACKED): flags.setdefault('packed_archive', []).append(path); continue     # contents can't be checked
        media = next((sig for ext, sig in MEDIA.items() if low.endswith(ext)), None)
        if media is not None:
            if not any(data.startswith(s) for s in media) and not (low.endswith('.webp') and data[8:12] == b'WEBP'):
                flags.setdefault('disguised_file', []).append(path)                           # says image/font, is not
            continue
        if low.endswith(BIN_EXT) or data[:4].startswith(MAGIC[:6]) or any(data.startswith(m) for m in MAGIC[:6]):
            flags.setdefault('binary', []).append(path); continue
        if not low.endswith(TEXT_EXT) and b'\x00' in data[:4000]: flags.setdefault('binary', []).append(path); continue
        try: text = data.decode('utf-8')
        except UnicodeDecodeError:
            if low.endswith(TEXT_EXT): flags.setdefault('undecodable_text', []).append(path)
            continue
        if len(data) > 500_000 and low.endswith(('.js', '.mjs', '.cjs')): notes.setdefault('large_bundle', []).append('%s %d KB' % (path, len(data) // 1024))
        if low.endswith('.pth') and re.search(r'^\s*import\b', text, re.M): flags.setdefault('pth_autorun', []).append(path)
        for f, ev in scan_text(text[:8_000_000], path).items():
            flags.setdefault(f, []).extend(ev[:3])

def npm(r):
    flags, notes, out = {}, {}, {}
    pk = get('https://registry.npmjs.org/' + urllib.parse.quote(r['pkg'], safe='@'))
    v = (pk.get('versions') or {}).get(r['ver'])
    if not v: return {'flags': {'version_missing': [r['ver']]}}
    pub = ts((pk.get('time') or {}).get(r['ver'], '')); out['published'] = (pk.get('time') or {}).get(r['ver'])
    if pub and NOW - pub < 14 * 86400: flags['too_new'] = ['published %s' % out['published']]
    if v.get('deprecated'): notes['deprecated'] = [str(v['deprecated'])[:120]]
    sc = v.get('scripts') or {}
    hooks = {k: sc[k] for k in ('preinstall', 'install', 'postinstall', 'preuninstall', 'postuninstall') if k in sc}
    if hooks or v.get('hasInstallScript'): flags['install_script'] = [json.dumps(hooks)[:200] or 'hasInstallScript']
    if v.get('gypfile'): flags['native_build'] = ['binding.gyp']
    d = v.get('dist') or {}
    tgz = get(d['tarball'], raw=True, t=120); out['integrity'] = d.get('integrity')
    if d.get('integrity', '').startswith('sha512-') and base64.b64encode(hashlib.sha512(tgz).digest()).decode() != d['integrity'][7:]:
        flags['integrity_mismatch'] = [d['tarball']]
    tf = tarfile.open(fileobj=io.BytesIO(tgz), mode='r:gz')
    files = []
    for m in tf.getmembers():
        if m.issym() or m.islnk(): flags.setdefault('link_in_archive', []).append(m.name); continue
        if not m.isfile(): continue
        if m.size > 40_000_000: flags.setdefault('huge_file', []).append(m.name); continue
        files.append((m.name, tf.extractfile(m).read()))
        if m.name.endswith('package.json') and m.name.count('/') == 1:
            try:
                pj = json.loads(files[-1][1]); s2 = pj.get('scripts') or {}
                if any(k in s2 for k in ('preinstall', 'install', 'postinstall')): flags.setdefault('install_script', []).append('tarball package.json')
            except Exception: pass
    scan_files(files, flags, notes)
    # dependency tree without running anything
    with tempfile.TemporaryDirectory() as td:
        p = subprocess.run(['npm', 'install', '%s@%s' % (r['pkg'], r['ver']), '--package-lock-only', '--ignore-scripts', '--no-audit',
                            '--no-fund', '--legacy-peer-deps', '--prefix', td], capture_output=True, text=True, timeout=240)
        lock = os.path.join(td, 'package-lock.json')
        if p.returncode or not os.path.exists(lock): flags['unresolved_deps'] = [(p.stderr or '')[-200:]]; out['deps'] = []
        else:
            pk2 = json.load(open(lock)).get('packages') or {}
            deps = [(k.split('node_modules/')[-1], x.get('version')) for k, x in pk2.items() if k and x.get('version')]
            out['deps'] = deps
            inst = [k.split('node_modules/')[-1] for k, x in pk2.items() if k and x.get('hasInstallScript')]
            if inst: notes['dep_install_scripts'] = inst[:20]
    return {'flags': flags, 'notes': notes, **out}

def pypi(r):
    flags, notes, out = {}, {}, {}
    j = get('https://pypi.org/pypi/%s/%s/json' % (urllib.parse.quote(r['pkg']), urllib.parse.quote(r['ver'])))
    urls = j.get('urls') or []
    if urls:
        t = min(ts(u.get('upload_time_iso_8601', '')) or NOW for u in urls); out['published'] = urls[0].get('upload_time_iso_8601')
        if NOW - t < 14 * 86400: flags['too_new'] = ['published %s' % out['published']]
    if any(u.get('yanked') for u in urls): flags['yanked'] = [str(urls[0].get('yanked_reason'))[:120]]
    wheels = [u for u in urls if u.get('packagetype') == 'bdist_wheel']
    if not wheels: return {'flags': dict(flags, sdist_only=['no wheel: installing would run its build code']), 'notes': notes, **out}
    w = next((u for u in wheels if u['filename'].endswith('-none-any.whl')), wheels[0])
    if not w['filename'].endswith('-none-any.whl'): flags['native_wheel'] = [w['filename']]
    data = get(w['url'], raw=True, t=120); out['integrity'] = 'sha256-' + w['digests']['sha256']
    if hashlib.sha256(data).hexdigest() != w['digests']['sha256']: flags['integrity_mismatch'] = [w['filename']]
    z = zipfile.ZipFile(io.BytesIO(data))
    files = []
    for n in z.namelist():
        i = z.getinfo(n)
        if n.endswith('/'): continue
        if i.file_size > 40_000_000: flags.setdefault('huge_file', []).append(n); continue
        files.append((n, z.read(n)))
    scan_files(files, flags, notes)
    p = subprocess.run(['uv', 'pip', 'compile', '-', '--no-build', '--python-version', '3.12', '--no-header', '--no-annotate', '-q'],
                       input='%s==%s\n' % (r['pkg'], r['ver']), capture_output=True, text=True, timeout=240)
    if p.returncode: flags['unresolved_deps'] = [(p.stderr or '')[-200:]]; out['deps'] = []
    else: out['deps'] = [tuple(l.strip().split('==', 1)) for l in p.stdout.splitlines() if '==' in l]
    return {'flags': flags, 'notes': notes, **out}

def one(r):
    try: return r['name'], (npm if r['eco'] == 'npm' else pypi)(r)
    except urllib.error.HTTPError as e: return r['name'], {'flags': {'download_failed': ['HTTP %s' % e.code]}}
    except subprocess.TimeoutExpired: return r['name'], {'flags': {'unresolved_deps': ['timeout']}}
    except Exception as e: return r['name'], {'flags': {'scan_error': ['%s: %s' % (type(e).__name__, str(e)[:160])]}}

def osv(res, eco_of):
    q, keys = [], []
    for name, x in res.items():
        eco = 'npm' if eco_of[name] == 'npm' else 'PyPI'
        for d in x.get('deps') or []:
            if len(d) == 2 and d[1] and (eco, d[0], d[1]) not in keys: keys.append((eco, d[0], d[1]))
    hits = {}
    for i in range(0, len(keys), 800):
        part = keys[i:i + 800]
        body = json.dumps({'queries': [{'package': {'ecosystem': e, 'name': n}, 'version': v} for e, n, v in part]}).encode()
        for a in range(3):
            try:
                rr = json.load(urllib.request.urlopen(urllib.request.Request('https://api.osv.dev/v1/querybatch', body, {'content-type': 'application/json'}), timeout=120))['results']; break
            except Exception: rr = None; time.sleep(5)
        if rr is None:
            for k in part: hits[k] = ['osv_unavailable']
            continue
        for k, x in zip(part, rr):
            ids = [v['id'] for v in x.get('vulns') or []]
            if ids: hits[k] = ids
    for name, x in res.items():
        eco = 'npm' if eco_of[name] == 'npm' else 'PyPI'
        bad, vul = [], []
        for d in x.get('deps') or []:
            ids = hits.get((eco, d[0], d[1])) if len(d) == 2 else None
            if not ids: continue
            if 'osv_unavailable' in ids: x.setdefault('flags', {})['osv_unavailable'] = ['dependency check could not run']
            elif any(i.startswith('MAL-') for i in ids): bad.append('%s@%s %s' % (d[0], d[1], ','.join(ids)[:80]))
            else: vul.append('%s@%s' % (d[0], d[1]))
        if bad: x.setdefault('flags', {})['dep_malicious'] = bad[:10]
        if vul: x.setdefault('notes', {})['known_vulns'] = vul[:10]
        x['deps'] = len(x.get('deps') or [])

if __name__ == '__main__':
    k, n = int(sys.argv[1]), int(sys.argv[2]); part = L[k::n]; res = {}
    with ThreadPoolExecutor(6) as ex:
        for i, (name, x) in enumerate(ex.map(one, part)):
            res[name] = x
            if i % 100 == 0: print(i, '/', len(part), flush=True)
    osv(res, {r['name']: r['eco'] for r in part})
    json.dump(res, open('out/res_%d.json' % k, 'w'))
    from collections import Counter
    print('done', len(res), 'clean', sum(not v.get('flags') for v in res.values()), Counter(f for v in res.values() for f in v.get('flags') or {}).most_common(15), flush=True)

"""Works-instantly check (16 Dec 2026): does a catalog app RUN an action with no sign-in, not just list its tools?
Per app: initialize + tools/list (fresh), pick one read-only-looking action (get/list/search/fetch/read/find/lookup/query...)
with NO required inputs, call it with {} once. Harmless reads only; nothing is created, sent or changed.
  python instant.py <i> <n>  (LIST=instant_list.json [{app, url}])  -> out/res_<i>.json {app: {state, tool, why}}"""
import json, os, re, sys, urllib.request, urllib.error
UA = {'user-agent': 'fansachat-catalog-check/1 (one read call per app)'}
L = json.load(open(os.environ.get('LIST', 'instant_list.json')))
if os.environ.get('LIMIT'): L = L[:int(os.environ['LIMIT'])]
i, n = int(sys.argv[1]), int(sys.argv[2]); L = L[i::n]
READ = re.compile(r'^(get|list|search|fetch|read|find|lookup|query|describe|show|browse|check|count|stats?|status|info|top|latest|trending|popular)[_\-A-Z]|^(get|list|search|ping|health|status|info|about|version)$', re.I)
AUTH = re.compile(r'unauthori[sz]ed|api[ _-]?key|sign[ -]?in|log[ -]?in required|authenticat|forbidden|access token|not authenticated|missing token|credentials', re.I)

def rpc(url, body, sid=None, t=15):
    h = dict(UA, **{'content-type': 'application/json', 'accept': 'application/json, text/event-stream'})
    if sid: h['mcp-session-id'] = sid
    r = urllib.request.urlopen(urllib.request.Request(url, data=json.dumps(body).encode(), headers=h), timeout=t)
    raw = r.read(1_000_000).decode('utf8', 'replace'); sid = r.headers.get('mcp-session-id') or sid
    if raw.lstrip().startswith('{'): return json.loads(raw), sid
    for line in raw.splitlines():
        if line.startswith('data:') and '"jsonrpc"' in line:
            m = json.loads(line[5:])
            if m.get('id') == body.get('id'): return m, sid
    return {}, sid

def one(row):
    try:
        init, sid = rpc(row['url'], {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'fansachat-check', 'version': '1'}}})
        if not init.get('result'): return {'state': 'no_session'}
        try: rpc(row['url'], {'jsonrpc': '2.0', 'method': 'notifications/initialized'}, sid, 6)
        except Exception: pass
        tl, _ = rpc(row['url'], {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'}, sid)
        tools = (tl.get('result') or {}).get('tools') or []
        pick = next((t for t in tools if READ.search(t.get('name', '')) and not ((t.get('inputSchema') or {}).get('required'))), None)
        if not pick: return {'state': 'no_safe_probe', 'ntools': len(tools)}
        res, _ = rpc(row['url'], {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call', 'params': {'name': pick['name'], 'arguments': {}}}, sid, 25)
        txt = json.dumps(res)[:4000]
        if res.get('error'): return {'state': 'needs_account' if AUTH.search(txt) else 'call_error', 'tool': pick['name'], 'why': txt[:160]}
        r = res.get('result') or {}
        if r.get('isError'): return {'state': 'needs_account' if AUTH.search(txt) else 'call_error', 'tool': pick['name'], 'why': txt[:160]}
        return {'state': 'instant', 'tool': pick['name']}
    except urllib.error.HTTPError as e:
        return {'state': 'needs_account' if e.code in (401, 402, 403) else 'dead', 'code': e.code}
    except Exception as e:
        return {'state': 'dead', 'why': type(e).__name__}

if __name__ == '__main__':
    import concurrent.futures as cf
    os.makedirs('out', exist_ok=True); out = {}
    with cf.ThreadPoolExecutor(8) as ex:
        for row, r in zip(L, ex.map(one, L)): out[row['app']] = r
    json.dump(out, open('out/res_%d.json' % i, 'w')); print('done', len(out))

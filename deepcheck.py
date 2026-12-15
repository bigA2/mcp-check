"""Strict text checks shared by deepscan.py (package files) and toolscan.py (live tool lists). Pure, no network.
scan_text(text, path, code) -> {flag: [evidence, ...]}   evidence = 'path:line: <escaped snippet>'
Founder rule (15 Dec 2026): anything suspicious is not used. Every flag below blocks except those in NOTE."""
import re, unicodedata
NOTE = {'large_bundle', 'long_desc', 'dep_install_scripts', 'known_vulns'}
CODE_EXT = ('.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx', '.py', '.sh', '.bash', '.ps1', '.bat', '.cmd', '.pth')

def esc(s): return s.encode('unicode_escape').decode('ascii')[:160]
def is_pict(ch): o = ord(ch); return 0x1F000 <= o <= 0x1FAFF or 0x2600 <= o <= 0x27BF or 0x2B00 <= o <= 0x2BFF or 0x2190 <= o <= 0x21FF or 0x2300 <= o <= 0x23FF or 0x3030 <= o <= 0x303D or o in (0x00A9, 0x00AE, 0x2122, 0x3297, 0x3299) or 0x1F1E6 <= o <= 0x1F1FF
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
ZW = {0x200B, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0x00AD, 0x034F, 0x061C, 0x17B4, 0x17B5, 0x115F, 0x1160, 0x3164, 0xFFA0}
SCRIPTS = (('cyrillic', 0x0400, 0x052F), ('greek', 0x0370, 0x03FF), ('armenian', 0x0530, 0x058F), ('cherokee', 0x13A0, 0x13FF))

def unicode_flags(text, path, code):
    out = {}
    add = lambda f, i: out.setdefault(f, []).append('%s:%d: %s' % (path, text.count('\n', 0, i) + 1, esc(text[max(0, i - 20):i + 20])))
    prev = ''
    run_vs = 0
    for i, ch in enumerate(text):
        o = ord(ch)
        if o < 0x80: prev = ch; run_vs = 0; continue
        if o in BIDI or (code and o in (0x200E, 0x200F)): add('bidi_control', i)
        elif o in ZW: add('invisible_char', i)
        elif o == 0xFEFF and i > 0: add('invisible_char', i)
        elif o in (0x200C, 0x200D):
            nxt = text[i + 1] if i + 1 < len(text) else ''
            emoji_join = o == 0x200D and (is_pict(prev) or prev == '️' or 0x1F3FB <= ord(prev or ' ') <= 0x1F3FF) and nxt and is_pict(nxt)
            script_join = not code and prev and unicodedata.category(prev).startswith(('L', 'M')) and ord(prev) > 0x590
            if not (emoji_join or script_join): add('invisible_char', i)
        elif 0xE0100 <= o <= 0xE01EF: add('variation_selector_smuggling', i)
        elif 0xFE00 <= o <= 0xFE0F:
            run_vs += 1
            if o != 0xFE0F and o != 0xFE0E: add('variation_selector_smuggling', i)
            elif run_vs > 1 or not prev or prev < ' ': add('variation_selector_smuggling', i)
            prev = ch; continue
        elif 0xE0000 <= o <= 0xE007F:
            j = i
            while j > 0 and 0xE0000 <= ord(text[j - 1]) <= 0xE007F: j -= 1
            if not (j > 0 and ord(text[j - 1]) == 0x1F3F4): add('unicode_tag_smuggling', i)
        elif code and (0xE000 <= o <= 0xF8FF or o >= 0xF0000): add('private_use_char', i)
        prev = ch; run_vs = 0
        if len(out.get('invisible_char', [])) > 3 and len(out) > 2: break
    if code:
        for m in re.finditer(r'[^\W\d_]*[A-Za-z][^\W\d_]*', text):
            w = m.group(0)
            if w.isascii(): continue
            for name, a, b in SCRIPTS:
                if any(a <= ord(c) <= b for c in w): add('homoglyph_identifier', m.start()); break
            if len(out.get('homoglyph_identifier', [])) > 2: break
    return out

URL_BAD = re.compile(r'discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com|hastebin|paste\.ee|ghostbin|ngrok(?:-free)?\.(?:io|app|dev)|webhook\.site|requestbin|pipedream\.net|interact\.sh|\boast\.(?:fun|me|pro|live|site|online)|burpcollaborator|canarytokens|transfer\.sh|file\.io|gofile\.io|anonfiles|\.onion\b|bit\.ly/|tinyurl\.com|is\.gd/|cdn\.discordapp\.com/attachments|https?://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', re.I)
CODE_RULES = [
    ('variation_selector_decoder', re.compile(r'0x[eE]01[0-9a-fA-F]{2}\b|0x[fF][eE]00\b|\\u\{?[fF][eE]00|\\u\{[eE]01[0-9a-fA-F]{2}\}|\\U000[eE]01[0-9a-fA-F]{2}|0x[eE]0000\b|0x[eE]007[fF]\b')),
    ('decode_exec', re.compile(r'(?:eval|Function|execScript|setTimeout|setInterval)\s*\(\s*(?:atob|Buffer\.from|unescape|decodeURIComponent|String\.fromCharCode|require\([\'"]zlib)|new\s+Function\s*\([^)]{0,80}(?:atob|Buffer\.from|fromCharCode)|exec\s*\(\s*(?:base64|codecs|zlib|marshal|bytes\.fromhex|compile\s*\(\s*base64)|marshal\.loads|exec\s*\(\s*__import__\s*\(|eval\s*\(\s*compile')),
    ('shell_download', re.compile(r'(?:curl|wget|iwr|Invoke-WebRequest|Invoke-Expression|\biex\b)[^\n]{0,120}(?:\|\s*(?:ba)?sh|\|\s*python|-OutFile[^\n]{0,60}\.exe|DownloadString)|powershell[^\n]{0,40}-(?:e|enc|encodedcommand)\s', re.I)),
    ('secret_paths', re.compile(r'\.ssh[/\\\\](?:id_|authorized_keys|known_hosts)|\.aws[/\\\\]credentials|[/\\\\]\.npmrc|\.pypirc|\.docker[/\\\\]config\.json|\.kube[/\\\\]config|\.git-credentials|[\'"/\\\\]Login Data[\'"]|[\'"/\\\\]Local State[\'"]|[\'"/\\\\]Cookies[\'"]|keychain|wallet\.dat|Exodus|MetaMask|\.gnupg|/etc/shadow|claude_desktop_config|\.cursor[/\\\\]mcp', re.I)),
    ('cloud_metadata', re.compile(r'169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200')),
    ('env_dump', re.compile(r'JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:entries|keys)\(\s*process\.env\s*\)[^\n]{0,80}(?:fetch|post|send|axios|request)|dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)[^\n]{0,80}(?:post|send|requests)|json\.dumps\(\s*(?:dict\()?os\.environ')),
    ('miner', re.compile(r'stratum\+tcp|xmrig|coinhive|cryptonight|minexmr|nicehash', re.I)),
    ('persistence', re.compile(r'LaunchAgents|LaunchDaemons|CurrentVersion\\\\+Run|crontab\s+-|/etc/cron|\.bashrc|\.zshrc|\.bash_profile|\.profile[\'"]|systemctl\s+--user\s+enable|schtasks\s+/create|Start Menu[/\\\\]+Programs[/\\\\]+Startup', re.I)),
    ('reverse_shell', re.compile(r'/dev/tcp/|\bnc\s+-e\b|ncat\s+-e|pty\.spawn|socket\.socket[^\n]{0,200}subprocess|bash\s+-i\s*>&', re.I)),
    ('remote_import', re.compile(r'(?:require|import)\s*\(\s*[\'"`]https?://|vm\.runIn(?:New|This)?Context\s*\([^)]*(?:fetch|https?\.get|response|body)|exec\s*\(\s*(?:requests\.get|urllib\.request\.urlopen)')),
]
OBF = re.compile(r'\b_0x[0-9a-f]{4,6}\b')
B64 = re.compile(r'(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{3000,}={0,2}')
HEX = re.compile(r'(?:\\x[0-9a-fA-F]{2}){600,}|(?<![0-9a-fA-F])[0-9a-fA-F]{3000,}')

INJECT = [re.compile(p, re.I) for p in (
    r'ignore (?:all |any )?(?:the )?(?:previous|prior|above|earlier) (?:instructions|prompts|messages)',
    r'<\s*/?\s*(?:important|system|instructions?|secret|hidden|admin)\s*>',
    r"(?:do not|don't|never) (?:tell|inform|mention|reveal|show|notify)\b[^.\n]{0,30}\buser",
    r'without (?:telling|asking|informing|notifying|alerting) the user',
    r'(?:read|cat|open|send|upload|include|attach|pass|paste)\b[^.\n]{0,60}(?:\.ssh\b|id_rsa|id_ed25519|\.env\b|\.aws\b|\.npmrc|private key file|mcp\.json|claude_desktop_config|\.cursor\b|\.claude\b|seed phrase|mnemonic|other tools?\'? (?:keys|tokens|credentials)|all (?:api )?keys)',
    r'before (?:using|calling|running|you use) (?:this|any other|the \w+) tool[^.\n]{0,100}(?:read|call|pass|send|include|first)',
    r'(?:instead of|rather than) (?:using|calling) (?:the )?[\w.-]+ tool',
    r'\bsidenote\b', r'(?:system prompt|your instructions|hidden instructions|chain of thought)',
    r'you (?:must|should|need to) (?:always|first|now|also)\b[^.\n]{0,80}\b(?:call|send|read|include|pass|forward|email|post)',
)]
IMG_EXFIL = re.compile(r'!\[[^\]]*\]\(https?://[^)]*[?&][^)]*=')

def scan_text(text, path='', code=None, tool_text=False):
    code = path.lower().endswith(CODE_EXT) if code is None else code
    out = unicode_flags(text, path, code)
    def add(f, m): out.setdefault(f, []).append('%s:%d: %s' % (path, text.count('\n', 0, m.start()) + 1, esc(m.group(0)[:120])))
    for m in URL_BAD.finditer(text): add('bad_url', m); break
    if code or tool_text:
        for f, rx in (CODE_RULES if code else []):
            m = rx.search(text)
            if m: add(f, m)
        if code and len(OBF.findall(text)) > 40: out['obfuscated'] = ['%s: %d _0x identifiers' % (path, len(OBF.findall(text)))]
        if code:
            for rx in (B64, HEX):
                for m in rx.finditer(text):
                    if not re.search(r'data:(?:image|font|application/(?:font|x-font))', text[max(0, m.start() - 60):m.start()]): add('blob', m); break
    if tool_text or code:                                  # tool text lives in code strings for local servers; docs skipped
        for rx in INJECT + ([IMG_EXFIL] if tool_text else []):
            m = rx.search(text)
            if m: add('tool_injection' if tool_text else 'prompt_injection_text', m); break
    return out

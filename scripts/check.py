"""Integration checks for SentinelX: ids, sinks, inline styles, banned words, script tags, syntax,
self-checks, RDAP allowlist vs CSP. Run from the repo root: python3 scripts/check.py"""
import glob, os, re, shutil, subprocess, sys, tempfile

ROOT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
os.chdir(ROOT)
SCRATCH = tempfile.mkdtemp(prefix='sentinelx-check-')
fail = 0
def bad(msg):
    global fail
    fail += 1
    print('FAIL', msg)

html = open('app.html', encoding='utf-8').read()
js = {f: open(f, encoding='utf-8').read() for f in sorted(glob.glob('js/*.js'))}
alljs = '\n'.join(js.values())

# 1. ids referenced from JS must exist in app.html or be created by JS templates.
have = set(re.findall(r'\bid="([^"$]+)"', html)) | set(re.findall(r'\bid="([^"$]+)"', alljs)) | set(re.findall(r"\.id\s*=\s*'([^']+)'", alljs))
refs = {}
for f, src in js.items():
    if f.endswith(('landing.js',)):
        continue
    pats = [r"getElementById\(\s*'([^']+)'\s*\)", r'getElementById\(\s*"([^"]+)"\s*\)', r"querySelector(?:All)?\(\s*'#([A-Za-z][\w-]*)",
            r"\$\(\s*'([A-Za-z][\w-]*)'\s*\)", r"data-pivot-(?:input|btn)=\"([A-Za-z][\w-]*)\""]
    for p in pats:
        for m in re.finditer(p, src):
            refs.setdefault(m.group(1), set()).add(f)
for i, fs in sorted(refs.items()):
    if i not in have:
        bad(f'id #{i} referenced by {sorted(fs)} is missing from app.html')

# 2. HTML sinks outside util.js.
SINK = re.compile(r'\.innerHTML\s*\+?=|\.outerHTML\s*=|insertAdjacentHTML|document\.write|createContextualFragment|\bsrcdoc\b')
for f, src in js.items():
    if f == 'js/util.js':
        continue
    for n, line in enumerate(src.splitlines(), 1):
        if SINK.search(line) and not line.strip().startswith('//'):
            bad(f'sink {f}:{n}: {line.strip()[:100]}')

# 3. Inline styles, and inline handlers in HTML and in JS templates (CSP forbids them).
for f in ['app.html', 'index.html'] + list(js):
    src = open(f, encoding='utf-8').read()
    # JS self-check blocks (after "require.main === module") hold hostile fixtures on purpose.
    selfcheck_at = next((n for n, l in enumerate(src.splitlines(), 1) if 'require.main === module' in l), 10**9)
    for n, line in enumerate(src.splitlines(), 1):
        if re.search(r'\sstyle="|setAttribute\(\s*[\'"]style|createElement\(\s*[\'"]style', line) and not line.strip().startswith(('//', '*')):
            bad(f'inline style {f}:{n}: {line.strip()[:100]}')
        if re.search(r'\son[a-z]+="', line) and (f.endswith('.html') or n < selfcheck_at):
            bad(f'inline handler {f}:{n}: {line.strip()[:100]}')

# 4. Words that must be gone.
for f in ['app.html', 'index.html', 'manifest.json'] + list(js) + glob.glob('css/*.css'):
    low = open(f, encoding='utf-8').read().lower()
    for w in ('kali', 'sentinelapi', 'localhost:8000', 'rdap.org/'):
        if w in low:
            bad(f'"{w}" still in {f}')
    if 'fonts.googleapis' in low or 'fonts.gstatic' in low:
        bad(f'Google Fonts still referenced in {f}')
    if 'abuseipdb' in low.replace('sentinelx_abuseipdb_key', '') and f not in ('js/intel.js', 'js/main.js'):
        bad(f'"abuseipdb" still in {f}')

# 5. Script tags point at existing files, each JS file loaded once.
tags = re.findall(r'<script[^>]*src="([^"?]+)', html)
for t in tags:
    if not os.path.exists(t):
        bad(f'script tag for missing {t}')
for f in js:
    n = tags.count(f)
    if f not in ('js/landing.js', 'js/firebase-config.js', 'js/tlds.js') and n != 1:
        bad(f'{f} loaded {n} times by app.html')
order = {t: i for i, t in enumerate(tags)}
for a, b in [('js/util.js', 'js/toast.js'), ('js/tlds.js', 'js/ioc_extractor.js'), ('js/cases.js', 'js/backup.js')]:
    if a in order and b in order and order[a] > order[b]:
        bad(f'{a} must load before {b}')

# 6. RDAP allowlist in js/util.js must match the RDAP hosts in app.html's connect-src.
m = re.search(r'RDAP_HOSTS\s*=\s*\[(.*?)\]', js.get('js/util.js', ''), re.S)
csp = re.search(r'connect-src ([^;"]+)', html)
if not m or not csp:
    bad('could not find RDAP_HOSTS in js/util.js or connect-src in app.html')
else:
    util_hosts = set(re.findall(r"'([^']+)'", m.group(1)))
    csp_all = {h.removeprefix('https://') for h in csp.group(1).split()}
    # An RDAP host in the CSP is anything with "rdap" or "registry" in its name (pubapi.registry.google has neither "rdap").
    csp_rdap = {h for h in csp_all if 'rdap' in h or 'registry' in h}
    if util_hosts - csp_all or csp_rdap - util_hosts:
        bad(f'RDAP hosts differ: only in util.js {sorted(util_hosts - csp_all)}, only in CSP {sorted(csp_rdap - util_hosts)}')

# 7. Syntax + self-checks.
for f, src in js.items():
    target = f
    if re.search(r'^\s*(import|export)\s', src, re.M):
        target = os.path.join(SCRATCH, os.path.basename(f)[:-3] + '.mjs')
        shutil.copy(f, target)
    r = subprocess.run(['node', '--check', target], capture_output=True, text=True)
    if r.returncode:
        bad(f'node --check {f}: {r.stderr.strip()[:300]}')
for f, src in js.items():
    if 'require.main === module' in src:
        r = subprocess.run(['node', f], capture_output=True, text=True, timeout=60)
        out = (r.stdout + r.stderr).strip().splitlines()
        if r.returncode:
            bad(f'self-check {f}: {" | ".join(out[-3:])[:300]}')
        else:
            print('ok  ', f, '->', (out[-1] if out else '')[:80])

shutil.rmtree(SCRATCH, ignore_errors=True)
print(f'\n{fail} failure(s)')
sys.exit(1 if fail else 0)

#!/usr/bin/env bash
# demo.sh: A6 demo for CVE-2015-1792 (do_free_upto), cached results only (tag kw27_o2; matrix JSON and WFG files from team/demo_data/).
# Reads every number from files; writes no file in the repo; does not call run_vd.py.
# Usage: demo.sh [--no-pause] [--brief]   (works from any directory; --brief = <= ~30 lines/screen, <= 110 columns)
# Env overrides (for tests): DEMO_CVE, DEMO_TAG, DEMO_VERSIONS (comma list: vulnerable one first, patched one second)
set -u

usage() { sed -n '2,5p' "${BASH_SOURCE[0]}"; }
PAUSE=1
BRIEF=0
for a in "$@"; do
  case "$a" in
    --no-pause) PAUSE=0 ;;
    --brief) BRIEF=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $a" >&2; usage >&2; exit 2 ;;
  esac
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEAM="$(dirname "$HERE")"
REPO="$(dirname "$TEAM")"
CVE="${DEMO_CVE:-CVE-2015-1792}"
TAG="${DEMO_TAG:-kw27_o2}"
VERSIONS="${DEMO_VERSIONS:-1.0.1i,1.0.1s}"

# ---------------------------------------------------------------- static file check (exit 1 with the file name)
missing=0
need() { if [ ! -e "$1" ]; then echo "MISSING: $1" >&2; missing=1; fi; }
for cmd in python3 python2.7; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "MISSING command: $cmd" >&2; missing=1; }
done
for f in V.c P.c meta.txt; do need "$TEAM/data/vuln/$CVE/$f"; done
need "$TEAM/data/keywords.txt"
need "$TEAM/data/labels.csv"
need "$TEAM/results/scores.csv"
need "$TEAM/results/person_c/scores.csv"
need "$TEAM/results/person_c/metrics.csv"
need "$REPO/SimCompare/cfgcmp.py"
need "$REPO/WFGParse/ast_feature.py"
IFS=',' read -r -a VER_ARR <<< "$VERSIONS"
for c in ASW_orig ASW_fix ASW_fix_diff; do
  for v in "${VER_ARR[@]}"; do need "$TEAM/demo_data/matrix/$TAG/$c/${CVE}__${v}.json"; done
done
if [ ! -d "$TEAM/results/person_c/figs" ] || [ -z "$(ls -A "$TEAM/results/person_c/figs" 2>/dev/null)" ]; then
  echo "MISSING: $TEAM/results/person_c/figs/* (figures)" >&2; missing=1
fi
[ "$missing" -eq 0 ] || exit 1

read -r -d '' PYCODE <<'PYEOF'
import sys, os, csv, json, ast, re, subprocess, difflib, glob, hashlib

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
TEAM, SCREEN, CVE, TAG, VERS = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5].split(',')
BRIEF = sys.argv[6] == '1'
REPO = os.path.dirname(TEAM)
DATA, RES = TEAM + '/data', TEAM + '/results'
DEMO = TEAM + '/demo_data'   # verbatim copy of the matrix JSON and the WFG/source files they name (make_demo_data.py)
MATRIX = '%s/matrix/%s' % (DEMO, TAG)
CONFIGS = ['ASW_orig', 'ASW_fix', 'ASW_fix_diff']
TTY = sys.stdout.isatty()
WIDTH, MAXLINES = 110, 36
OUT = []


def pr(s=''):
    OUT.extend(str(s).split('\n'))


def flush():
    n = len(OUT)
    for l in OUT:
        if BRIEF and len(l) > WIDTH and '\033' not in l:
            l = l[:WIDTH - 3] + '...'
        print(l)
    del OUT[:]
    sys.stdout.flush()
    return n


def paint(code, s):
    return '\033[%sm%s\033[0m' % (code, s) if TTY else s


def die(msg):
    flush()
    print('FAIL: ' + msg, file=sys.stderr)
    sys.exit(1)


def need(p):
    if not os.path.exists(p):
        die('missing file: ' + p)
    return p


def rd(p):
    with open(need(p), errors='replace') as f:
        return f.read()


def rel(p):
    return os.path.relpath(p, TEAM)


def csv_rows(p):
    with open(need(p), newline='') as f:
        return list(csv.DictReader(f))


_rec = {}


def reroot(p):
    """The JSON holds absolute paths of the machine that ran run_vd.py (<root>/team/...). Re-prefix them at read time
    (the JSON file is not modified): wfg_cache and matrix -> team/demo_data, anything else under team/ -> this team/."""
    m = re.match(r'^(/.*?)/team/(.*)$', p)
    if not m:
        return p
    r = m.group(2)
    for d in ('wfg_cache/', 'matrix/'):
        if r.startswith('results/' + d):
            return '%s/%s%s' % (DEMO, d, r[len('results/' + d):])
    return TEAM + '/' + r


def rec(config, ver):
    k = (config, ver)
    if k not in _rec:
        r = json.loads(rd('%s/%s/%s__%s.json' % (MATRIX, config, CVE, ver)))
        for key in ('T_wfg', 'V_wfg', 'P_wfg', 'V_wfg_all', 'P_wfg_all'):
            if key in r:
                r[key] = [reroot(x) for x in r[key]]
        r['env'] = {a: (reroot(b) if isinstance(b, str) else b) for a, b in r['env'].items()}
        _rec[k] = r
    return _rec[k]


def meta():
    m = {}
    for l in rd('%s/vuln/%s/meta.txt' % (DATA, CVE)).split('\n'):
        if '=' in l:
            k, v = l.split('=', 1)
            m[k] = v
    return m


def start_line(name):
    return int(name[:-2].split('#')[-1])


def root_of(p):
    return int(os.path.basename(p).rsplit('_', 1)[-1])


def src_of(wfg):
    """Staged function file (name carries the start line) that produced this WFG file."""
    d = os.path.dirname(wfg)
    base = os.path.dirname(os.path.dirname(d))
    srcd = os.path.join(base, 'src', os.path.relpath(d, base))
    b = os.path.basename(wfg).rsplit('_', 1)[0]
    if b in ('V.cfg', 'P.cfg'):
        c = glob.glob(os.path.join(glob.escape(srcd), '*.c'))
    else:
        fp, fn = b.split('#', 1)
        c = glob.glob(os.path.join(glob.escape(srcd), glob.escape(fp) + '#small#' + glob.escape(fn) + '#*.c'))
    if len(c) != 1:
        die('staged source of %s not found in %s: %r' % (wfg, srcd, c))
    return c[0]


_src = {}


def src_lines(path):
    if path not in _src:
        _src[path] = rd(path).split('\n')
    return _src[path]


def code_at(srcpath, absline):
    L = src_lines(srcpath)
    i = absline - start_line(os.path.basename(srcpath))
    return L[i].strip() if 0 <= i < len(L) else '?'


def line_text(wfg):
    return code_at(src_of(wfg), root_of(wfg))


KEYWORDS = [l.strip() for l in rd(DATA + '/keywords.txt').split('\n') if l.strip()]


def kws(text):
    return [k for k in KEYWORDS if text.find(k) >= 0]


def load_wfg(p):
    with open(need(p)) as f:
        d = ast.literal_eval(f.readline())
    for n, nd in d['node_dicts'].items():
        if isinstance(nd['blines'], str):
            nd['blines'] = ast.literal_eval(nd['blines'])
        if isinstance(nd['blk_vector'], str):
            nd['blk_vector'] = ast.literal_eval(nd['blk_vector'])
    return d


# ---- tables
LABELS = {(r['cve'], r['version']): r for r in csv_rows(DATA + '/labels.csv')}
SC_VD = csv_rows(RES + '/scores.csv')
SC_C = csv_rows(RES + '/person_c/scores.csv')
METRICS = csv_rows(RES + '/person_c/metrics.csv')


def label_of(ver):
    r = LABELS.get((CVE, ver))
    if r is None or r['label'] not in ('0', '1'):
        die('no 0/1 label for %s %s' % (CVE, ver))
    return int(r['label'])


def score(method, config, ver):
    src = SC_VD if method == 'vd' else SC_C
    r = [x for x in src if x['method'] == method and x['config'] == config and x['cve'] == CVE and x['version'] == ver]
    if len(r) != 1:
        die('%d rows for %s/%s %s %s in scores.csv' % (len(r), method, config, CVE, ver))
    return float(r[0]['sim_v']), float(r[0]['sim_p']), r[0].get('blind', '')


def metrics_row(method, config, rule, split='all'):
    r = [x for x in METRICS if x['method'] == method and x['config'] == config and x['rule'] == rule and x['split'] == split]
    if len(r) != 1:
        die('%d rows for %s/%s %s %s in metrics.csv' % (len(r), method, config, rule, split))
    return r[0]


def theta(method, config):
    return float(metrics_row(method, config, 'withP')['threshold'])


THETA_NOTE_FULL = ('  NOTE theta: metrics.csv split=all gives, per method/config/rule, the F1-best threshold that eval.py best_threshold() picks on grid 0.50..0.99\n'
                   '        over the SAME 139 pairs it is scored on (in-sample, optimistic). Folds / bootstrap: results/person_c/b2_summary.csv, b1_bootstrap.csv.')
THETA_NOTE_BRIEF = 'theta: F1-best per config, chosen in-sample on the same 139 pairs (eval.py best_threshold; b1/b2 csv)'


def theta_note():
    pr(THETA_NOTE_BRIEF if BRIEF else THETA_NOTE_FULL)


def fmt(x):
    return '%.3f' % x if round(x, 3) == x else '%.4f' % x


def conds(sv, sp, th):
    c1, c2 = sv >= th, sv > sp
    s1 = 'sim_v >= theta: %s (%s >= %s)' % ('yes' if c1 else 'no', fmt(sv), th)
    s2 = 'sim_v > sim_p: %s (%s > %s)' % ('yes' if c2 else 'no', fmt(sv), fmt(sp))
    return (1 if (c1 and c2) else 0), s1, s2


def conditions(sv, sp, th, indent='     '):
    """Print the two withP conditions (eval.py: predicted = sim_v >= theta and sim_v > sim_p). Returns predicted 0/1."""
    pred, s1, s2 = conds(sv, sp, th)
    if BRIEF:
        pr(indent + s1 + ' | ' + s2)
    else:
        c1, c2 = sv >= th, sv > sp
        pr('%ssim_v >= theta : %.4f >= %s  -> %s' % (indent, sv, th, 'yes' if c1 else 'no'))
        pr('%ssim_v >  sim_p : %.4f >  %.4f  -> %s' % (indent, sv, sp, 'yes' if c2 else 'no'))
    return pred


def verdict(pred, label, tie=False):
    ok = (pred == label)
    if tie:
        t = 'TIE: cannot distinguish' + (' (withP gives 0)' if BRIEF else '   (rule withP outputs 0 on a tie, by convention)')
        tail = ('counted CORRECT by convention, not evidence' if BRIEF else 'counted CORRECT by the convention, not by evidence') if ok else 'counted WRONG'
        return '%s | %s %d | %s' % (t, 'label' if BRIEF else 'true label', label, paint('32' if ok else '31', tail))
    t = 'predicted vulnerable (1)' if pred else 'predicted NOT vulnerable (0)'
    return '%s | true label %d | %s' % (t, label, paint('32' if ok else '31', 'CORRECT' if ok else 'WRONG'))


def ast_names():
    txt = rd(REPO + '/WFGParse/ast_feature.py')
    blocks = re.findall(r'selected_kinds\s*=\s*\[(.*?)\]', txt, flags=re.S)
    return re.findall(r'"([^"]+)"', blocks[-1]) if blocks else []


def vec_str(vec, names):
    out = []
    for i, x in enumerate(vec):
        if x:
            out.append('%s x%d' % (names[i] if len(names) == len(vec) else '#%d' % i, x))
    return ', '.join(out) if out else '(empty)'


def vd_env(config):
    env = {k: v for k, v in os.environ.items() if not k.startswith('VD_')}
    e0 = rec(config, VERS[0])['env']
    for v in VERS[1:]:
        if rec(config, v)['env'] != e0:
            die('env differs between versions in the matrix JSON of ' + config)
    env.update(e0)
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    return env, e0


def run_cfgcmp(config, a, b, show=True):
    env, e0 = vd_env(config)
    cmd = ['python2.7', 'cfgcmp.py', a, b]
    if show and not BRIEF:
        pr('     $ cd %s && env PYTHONDONTWRITEBYTECODE=1 %s \\' % (REPO + '/SimCompare', ' '.join('%s=%s' % kv for kv in sorted(e0.items()))))
        pr('         python2.7 cfgcmp.py %s \\\n           %s' % (a, b))
    p = subprocess.run(cmd, cwd=REPO + '/SimCompare', env=env, capture_output=True, text=True)
    m = re.search(r'Similarity of two WFGs:\s+([0-9.eE+-]+)', p.stdout)
    if p.returncode != 0 or not m:
        die('cfgcmp.py failed (rc=%d): %s %s' % (p.returncode, p.stdout.strip(), p.stderr.strip()[-300:]))
    return float(m.group(1))


def all_paths(r):
    ps = list(r['T_wfg'])
    for k in ('V_wfg', 'P_wfg', 'V_wfg_all', 'P_wfg_all'):
        ps += r.get(k, [])
    return ps


def fingerprint(g, srcpath):
    """Per node: (AST vector, weight, code text of its lines), sorted. Absolute line numbers are NOT used (they differ between V and P)."""
    return sorted((tuple(d['blk_vector']), round(float(d['weight']), 9), ' ; '.join(code_at(srcpath, x) for x in d['blines'])) for d in g['node_dicts'].values())


def structure(g):
    """What decides node/edge distance, size_dis and zero_dis in cfgcmp.py: node count, empty-node count,
    multiset of node vectors, multiset of (src vector, dst vector) over edges. Weights are NOT part of it."""
    nd = g['node_dicts']
    return (len(g['nodes']), sum(1 for d in nd.values() if not d['blines']),
            sorted(tuple(d['blk_vector']) for d in nd.values()),
            sorted((tuple(nd[a]['blk_vector']), tuple(nd[b]['blk_vector'])) for a, b in g['edges']))


def matrix_lines(title, M, rows_, cols_, px, tie_cells, lw=26, cw=12):
    mx = max(max(r) for r in M)
    L = [title.ljust(lw) + ''.join(('%s%d' % (px, root_of(c))).ljust(cw) for c in cols_)]
    for i, row in enumerate(M):
        cells = ''
        for j, x in enumerate(row):
            s = '%.3f' % x
            if (i, j) in tie_cells:
                s = '[' + s + ']'
            elif x == mx:
                s = s + '*'
            cells += s.ljust(cw)
        L.append(('T%d' % root_of(rows_[i])).ljust(lw) + cells)
    return L


def hjoin(blocks, sep='    '):
    h = max(len(b) for b in blocks)
    w = [max(len(l) for l in b) for b in blocks]
    return [sep.join((b[i] if i < len(b) else '').ljust(wi) for b, wi in zip(blocks, w)).rstrip() for i in range(h)]


def show_matrices(blocks, indent='     '):
    if BRIEF:
        for l in hjoin(blocks):
            pr(indent + l)
    else:
        for b in blocks:
            for l in b:
                pr(indent + l)


def legend(files_by_tag):
    g = {}
    for tag, files in files_by_tag:
        for f in files:
            g.setdefault(line_text(f), []).append('%s%d' % (tag, root_of(f)))
    return ' ; '.join('%s = %s' % (t, ' '.join(v)) for t, v in g.items())


# =========================================================================== screens
def preflight():
    n = 0
    for c in CONFIGS:
        for v in VERS:
            r = rec(c, v)
            for p in all_paths(r):
                need(p)
                need(src_of(p))
                n += 1
    for v in VERS:
        for c in CONFIGS:
            sv, sp, bl = score('vd', c, v)
            r = rec(c, v)
            if abs(sv - r['sim_v']) > 1e-9 or abs(sp - r['sim_p']) > 1e-9:
                die('scores.csv vs matrix JSON differ: %s %s (%s,%s) vs (%s,%s)' % (c, v, sv, sp, r['sim_v'], r['sim_p']))
            if c == 'ASW_fix_diff' and str(r['blind']) != bl:
                die('blind differs between scores.csv and matrix JSON for %s' % v)
            theta('vd', c)
            c_row = [x for x in SC_C if x['method'] == 'vd' and x['config'] == c and x['cve'] == CVE and x['version'] == v]
            if len(c_row) != 1 or float(c_row[0]['sim_v']) != sv or float(c_row[0]['sim_p']) != sp:
                die('results/scores.csv and results/person_c/scores.csv disagree for %s %s' % (c, v))
        score('token', 'default', v)
        score('vuddy', 'default', v)
        label_of(v)
    theta('token', 'default')
    theta('vuddy', 'default')
    for f in ('V.c', 'P.c'):
        need('%s/vuln/%s/%s' % (DATA, CVE, f))
    sha = lambda f: hashlib.sha1(open(TEAM + '/' + f, 'rb').read()).hexdigest()[:8]
    if BRIEF:
        pr('preflight OK: %d files; scores.csv == matrix JSON == person_c/scores.csv (vd rows, 3 configs, %d versions)' % (n, len(VERS)))
        pr('sha1 keywords %s | labels %s | scores %s | metrics %s' % (sha('data/keywords.txt'), sha('data/labels.csv'), sha('results/scores.csv'), sha('results/person_c/metrics.csv')))
        pr('%d keywords | %s | T %s | tag %s' % (len(KEYWORDS), CVE, ', '.join(VERS), TAG))
        return
    pr('preflight OK: %d WFG/source files referenced by %d matrix JSON exist; scores.csv == matrix JSON == person_c/scores.csv for vd rows' % (n, len(CONFIGS) * len(VERS)))
    for f in ('data/keywords.txt', 'data/labels.csv', 'results/scores.csv', 'results/person_c/metrics.csv'):
        pr('   sha1 %s  %s' % (sha(f), f))
    pr('   %d keywords; CVE %s; T versions %s; tag %s' % (len(KEYWORDS), CVE, ', '.join(VERS), TAG))


def norm(t):
    t = re.sub(r'/\*.*?\*/', '', t, flags=re.S)
    t = re.sub(r'//[^\n]*', '', t)
    return re.sub(r'\s+', '', t)


def while_spans(n):
    """Spans (start, end) of every `while(...)` with balanced parentheses in a normalised string."""
    spans = []
    for m in re.finditer(r'while\(', n):
        depth = 0
        for k in range(m.end() - 1, len(n)):
            if n[k] == '(':
                depth += 1
            elif n[k] == ')':
                depth -= 1
                if depth == 0:
                    spans.append((m.start(), k + 1))
                    break
    return spans


def screen1():
    m = meta()
    vs, ps = start_line(m['v_func_file']), start_line(m['p_func_file'])
    V = rd('%s/vuln/%s/V.c' % (DATA, CVE)).split('\n')
    P = rd('%s/vuln/%s/P.c' % (DATA, CVE)).split('\n')
    pr('  %s  function %s in %s' % (CVE, m['function'], m['src_file']) + ('; V = 1.0.1a, P = fix commit %s' % m['fix_commit'][:10] if BRIEF else ''))
    if not BRIEF:
        pr('  V = 1.0.1a (start line %d)   P = fix commit %s (start line %d)' % (vs, m['fix_commit'][:10], ps))
        pr()
    diff = list(difflib.unified_diff(V, P, 'V.c', 'P.c', lineterm='', n=0 if BRIEF else 3))
    body = [l for l in diff if l[:1] in '+-' and not l.startswith(('---', '+++'))]
    wl = [l for l in body if 'while' in l]
    if BRIEF:
        for l in wl:
            pr('  >> ' + paint('1;31' if l[0] == '-' else '1;32', l.replace('\t', ' ').rstrip()))
        pr('  (V line %s, P line %s); the other %d changed diff lines should be layout only (checked below)' % (
            [vs + i for i, l in enumerate(V) if 'while' in l], [ps + i for i, l in enumerate(P) if 'while' in l], len(body) - len(wl)))
    else:
        for l in diff:
            is_w = 'while' in l and l[:1] in '+-' and not l.startswith(('---', '+++'))
            pr(('  >> ' + paint('1;31' if l[0] == '-' else '1;32', l)) if is_w else '     ' + l)
        pr()
        pr('  (>> marks the while line: V line %s, P line %s)' % ([vs + i for i, l in enumerate(V) if 'while' in l], [ps + i for i, l in enumerate(P) if 'while' in l]))
    nv, np_ = norm('\n'.join(V)), norm('\n'.join(P))
    ops = [o for o in difflib.SequenceMatcher(None, nv, np_, autojunk=False).get_opcodes() if o[0] != 'equal']
    sv_, sp_ = while_spans(nv), while_spans(np_)
    pr('  Check, comments and ALL whitespace removed, bodies compared as one string: V %d, P %d chars, %d differing place(s)' % (len(nv), len(np_), len(ops)) if not BRIEF else
       '  Check (comments + whitespace removed, one string): V %d chars, P %d chars, %d differing place(s)' % (len(nv), len(np_), len(ops)))
    if not ops:
        die('V and P identical after normalisation (unexpected for a patch)')
    for tag, i1, i2, j1, j2 in ops:
        inside = any(a <= i1 and i2 <= b for a, b in sv_) and any(a <= j1 and j2 <= b for a, b in sp_)
        c = 8 if BRIEF else 12
        pr(('     %s: V %r -> P %r, inside a while(...) condition: %s   [V ..%s..  P ..%s..]' if not BRIEF else
            '     %s %r -> %r inside while(...): %s  [V ..%s..  P ..%s..]') % (
            tag, nv[i1:i2], np_[j1:j2], 'yes' if inside else 'NO', nv[max(0, i1 - c):i2 + c], np_[max(0, j1 - c):j2 + c]))
        if not inside:
            die('layout-only claim FAILED: V.c and P.c differ outside the while(...) condition: %s' % ((tag, nv[i1:i2], np_[j1:j2]),))
    pr('     => real change: f != upto -> f && f != upto; all other diff lines are layout only (verified, not assumed)')
    if not BRIEF:
        pr('        (a character diff can align the insertion several ways, so it may print &&f instead of f&&)')
        pr()
    for v in VERS:
        tt = rd(src_of(rec('ASW_fix', v)['T_wfg'][0]))
        pr('  T(%s) function text == V.c: %-3s | == P.c: %-3s | true label %d' % (
            v, 'yes' if tt == '\n'.join(V) else 'no', 'yes' if tt == '\n'.join(P) else 'no', label_of(v)))


def max_cells(M, mx):
    return [(i, j) for i, row in enumerate(M) for j, x in enumerate(row) if x == mx]


def screen2():
    v = VERS[0]
    ro, rf = rec('ASW_orig', v), rec('ASW_fix', v)
    tw_f = rf['T_wfg'][0]
    root = root_of(tw_f)
    tw_o = [p for p in ro['T_wfg'] if root_of(p) == root]
    if len(tw_o) != 1:
        die('root %d not in ASW_orig T_wfg of %s' % (root, v))
    tw_o = tw_o[0]
    txt = line_text(tw_f)
    pr('  T = %s (label %d), root line %d (first T WFG of the ASW_fix matrix JSON): %s   kw %s' % (v, label_of(v), root, txt, kws(txt)))
    pr('  WFG: %s' % rel(tw_o))
    pr('       %s' % rel(tw_f))
    go, gf = load_wfg(tw_o), load_wfg(tw_f)
    same = (sorted(go['nodes']) == sorted(gf['nodes']) and sorted(map(tuple, go['edges'])) == sorted(map(tuple, gf['edges']))
            and all(go['node_dicts'][n]['blk_vector'] == gf['node_dicts'][n]['blk_vector'] and go['node_dicts'][n]['blines'] == gf['node_dicts'][n]['blines'] for n in go['nodes']))
    if not same:
        die('structure differs between ASW_orig and ASW_fix for the same root')
    names = ast_names()
    sp = src_of(tw_f)
    n_vec = len(next(iter(gf['node_dicts'].values()))['blk_vector'])
    pr('  subgraph after slicing: %d nodes, %d edges; same nodes, edges, lines, AST vectors in both configs: yes' % (len(gf['nodes']), len(gf['edges'])))
    pr('  edges: ' + ', '.join('%d->%d' % tuple(e) for e in sorted(map(tuple, gf['edges']))))
    if not BRIEF:
        pr('  AST vector = counts of AST node types (names from WFGParse/ast_feature.py: %d names for %d entries%s)' % (
            len(names), n_vec, '' if len(names) == n_vec else '; lengths differ, so indices are shown'))
        pr()
    cw, vw = (28, 44) if BRIEF else (52, 70)
    pr('  %-4s | %-*s | %-*s | %-10s | %-10s' % ('node', cw, 'code line(s)', vw, 'AST vector', 'w ASW_orig', 'w ASW_fix'))
    zo = zf = ncode = 0
    for n in sorted(gf['nodes']):
        a, b = go['node_dicts'][n], gf['node_dicts'][n]
        code = ' ; '.join('%d: %s' % (x, code_at(sp, x)) for x in b['blines']) or '(no code: ENTRY/EXIT/empty)'
        vec = vec_str(b['blk_vector'], names)
        if len(code) > cw:
            code = code[:cw - 3] + '...'
        if len(vec) > vw:
            vec = vec[:vw - 3] + '...'
        wo, wf = float(a['weight']), float(b['weight'])
        if b['blines']:
            ncode += 1
            zo += (wo == 0)
            zf += (wf == 0)
        pr('  %-4d | %-*s | %-*s | %-10.4f | %-10.4f' % (n, cw, code, vw, vec, wo, wf))
    pr('  nodes with code and weight 0: ASW_orig %d of %d, ASW_fix %d of %d  (trap 11, fixed by VD_FIX_SLICING=1)' % (zo, ncode, zf, ncode))
    pr()
    # ---- why: the four scores
    pr('  Scores (results/scores.csv, sim_v / sim_p): do they change when the weights change?')
    all_same = True
    for ver in VERS:
        so, sf = score('vd', 'ASW_orig', ver), score('vd', 'ASW_fix', ver)
        all_same &= (so == sf)
        pr('     T=%s  ASW_orig %.3f / %.3f   ASW_fix %.3f / %.3f   blind %s/%s' % (ver, so[0], so[1], sf[0], sf[1], so[2], sf[2]))
    pr('  => same four scores in both configs: %s. WFG pair(s) behind each 1.000 (same cells in both):' % ('yes' if all_same else 'NO'))
    nchg = ntot = 0
    for ver in VERS:
        for key, M_key, X_key, name in (('sim_v', 'M_V', 'V_wfg', 'V'), ('sim_p', 'M_P', 'P_wfg', 'P')):
            parts = []
            for cfg in ('ASW_fix', 'ASW_orig'):
                r = rec(cfg, ver)
                mx = r[key]
                cells = max_cells(r[M_key], mx)
                if not cells:
                    die('no cell equals %s in %s %s' % (key, cfg, ver))
                for (i, j) in cells:
                    T_, X_ = load_wfg(r['T_wfg'][i]), load_wfg(r[X_key][j])
                    ident = structure(T_) == structure(X_)
                    if not ident:
                        die('max cell T%d x %s%d (%s %s %s) is not structurally identical: the weight-independence claim would be false' % (
                            root_of(r['T_wfg'][i]), name, root_of(r[X_key][j]), cfg, ver, key))
                    if cfg == 'ASW_fix':
                        parts.append('T%d x %s%d' % (root_of(r['T_wfg'][i]), name, root_of(r[X_key][j])))
                        o = rec('ASW_orig', ver)
                        if o[M_key][i][j] != mx:
                            die('cell %s value differs between configs (%s vs %s)' % (key, o[M_key][i][j], mx))
            pr('     T=%s %s = %.3f  <-  %s' % (ver, key, rec('ASW_fix', ver)[key], ' and '.join(parts)))
        for M_key in ('M_V', 'M_P'):
            a, b = rec('ASW_orig', ver)[M_key], rec('ASW_fix', ver)[M_key]
            for i in range(len(a)):
                for j in range(len(a[i])):
                    ntot += 1
                    nchg += (a[i][j] != b[i][j])
                    if a[i][j] != b[i][j] and max(a[i][j], b[i][j]) >= rec('ASW_fix', ver)['sim_v' if M_key == 'M_V' else 'sim_p']:
                        die('a changed cell reaches the maximum: weight-independence claim false')
    pr('     Each pair: same node count, empty nodes, node AST vectors and edge vectors (checked on both configs)')
    pr('     => node/edge distance 0 for ANY weights (cost*(Wi+Wj)/2, cfgcmp.py:71); size, zero terms 0; sim 1.000.')
    pr('     Weights change other cells (%d of %d T x V / T x P cells); none is a max cell (checked): scores stay.' % (nchg, ntot))


def tie_rows(r):
    """T indices whose row max equals sim_v in M_V AND sim_p in M_P (the WFG that makes the tie)."""
    return [i for i in range(len(r['T_wfg']))
            if max(r['M_V'][i]) == r['sim_v'] and max(r['M_P'][i]) == r['sim_p'] and r['sim_v'] == r['sim_p']]


def screen3():
    config = 'ASW_fix'
    th = theta('vd', config)
    theta_note()
    for ver in VERS:
        r = rec(config, ver)
        sv, sp, bl = score('vd', config, ver)
        lab = label_of(ver)
        pr('  --- %s, T = %s, label %d  (scores.csv: sim_v=%.3f sim_p=%.3f blind=%s; theta=%s from metrics.csv)' % (config, ver, lab, sv, sp, bl, th))
        pairs, tc_v, tc_p = [], set(), set()
        for i in tie_rows(r):
            jv, jp = r['M_V'][i].index(max(r['M_V'][i])), r['M_P'][i].index(max(r['M_P'][i]))
            tc_v.add((i, jv))
            tc_p.add((i, jp))
            pairs.append((i, jv, jp))
        kw = dict(lw=7, cw=9) if BRIEF else dict(lw=26, cw=12)
        show_matrices([matrix_lines('T x V' if BRIEF else 'T x V  (sim_v=%.3f)' % r['sim_v'], r['M_V'], r['T_wfg'], r['V_wfg'], 'V', tc_v, **kw),
                       matrix_lines('T x P' if BRIEF else 'T x P  (sim_p=%.3f)' % r['sim_p'], r['M_P'], r['T_wfg'], r['P_wfg'], 'P', tc_p, **kw)])
        pr('     [x] = the WFG pair that makes the tie, * = other cell at the maximum')
        if BRIEF:
            pr('     ' + legend([('T', r['T_wfg']), ('V', r['V_wfg']), ('P', r['P_wfg'])]))
        else:
            for tag, files in (('T', r['T_wfg']), ('V', r['V_wfg']), ('P', r['P_wfg'])):
                for f in files:
                    t = line_text(f)
                    pr('        %s%d: %s   kw=%s' % (tag, root_of(f), t, kws(t)))
        for (i, jv, jp) in pairs:
            tf, vf, pf = r['T_wfg'][i], r['V_wfg'][jv], r['P_wfg'][jp]
            if not BRIEF:
                pr('     tie WFG: T%d (%s) -> V%d and P%d. Direct call of the original cfgcmp.py on both pairs:' % (root_of(tf), line_text(tf), root_of(vf), root_of(pf)))
            res = []
            for tag, x, stored, xn in (('T x V', vf, r['M_V'][i][jv], 'V%d' % root_of(vf)), ('T x P', pf, r['M_P'][i][jp], 'P%d' % root_of(pf))):
                val = run_cfgcmp(config, tf, x)
                ok = abs(val - stored) < 1e-9
                if not ok:
                    die('cfgcmp.py value %s differs from the stored matrix value %s (%s %s %s)' % (val, stored, ver, tag, config))
                if BRIEF:
                    res.append('cfgcmp.py T%d x %s = %s (stored %s) match' % (root_of(tf), xn, val, stored))
                else:
                    pr('     -> %s = %s   stored in matrix JSON = %s   match' % (tag, val, stored))
            if BRIEF:
                pr('     ' + ' | '.join(res))
            fv, fp = fingerprint(load_wfg(vf), src_of(vf)), fingerprint(load_wfg(pf), src_of(pf))
            same_vw = [(x[0], x[1]) for x in fv] == [(x[0], x[1]) for x in fp]
            dtext = [(x[2], y[2]) for x, y in zip(fv, fp) if x[2] != y[2]] if same_vw else []
            msg = 'V%d and P%d: same AST vector and weight on every node (after slicing): %s' % (root_of(vf), root_of(pf), 'yes' if same_vw else 'NO')
            if same_vw and dtext:
                msg += '; code text differs on %d node(s), e.g. V %r vs P %r' % (len(dtext), dtext[0][0], dtext[0][1])
            elif same_vw:
                msg += '; code text equal too'
            if BRIEF and same_vw:
                msg = 'V%d vs P%d: vector+weight equal per node: yes; ' % (root_of(vf), root_of(pf)) + (
                    'code differs on %d node: %r vs %r' % (len(dtext), dtext[0][0], dtext[0][1]) if dtext else 'code text equal too')
            pr('     ' + msg)
        if not pairs:
            pr('     no tie WFG (sim_v != sim_p)')
        pred = conditions(sv, sp, th)
        pr('     decision: ' + verdict(pred, lab, tie=(sv == sp)))
        if not BRIEF:
            pr()


def screen4():
    config = 'ASW_fix_diff'
    th = theta('vd', config)
    theta_note()
    pr('  %s: copies = V/P WFG pairs with UNROUNDED sim >= 1 - eps; V\'/P\' = WFGs left without a copy' % config)
    for ver in VERS:
        r = rec(config, ver)
        sv, sp, bl = score('vd', config, ver)
        lab = label_of(ver)
        eps = float(r['eps'])
        pr('  --- T = %s, label %d  (scores.csv: sim_v=%.3f sim_p=%.3f blind=%s; theta=%s; eps=%s)' % (ver, lab, sv, sp, bl, th, eps))
        VP = [[float(x) for x in row] for row in r['VP_raw']]
        Va, Pa = r['V_wfg_all'], r['P_wfg_all']
        rem = []
        for i, f in enumerate(Va):
            if i not in r['V_prime_idx']:
                js = [j for j in range(len(Pa)) if VP[i][j] >= 1 - eps]
                rem.append('V%d %s (copy of %s, unrounded sim %s)' % (root_of(f), line_text(f), ' '.join('P%d' % root_of(Pa[j]) for j in js), [VP[i][j] for j in js]))
        for j, f in enumerate(Pa):
            if j not in r['P_prime_idx']:
                is_ = [i for i in range(len(Va)) if VP[i][j] >= 1 - eps]
                rem.append('P%d (copy of %s)' % (root_of(f), ' '.join('V%d' % root_of(Va[i]) for i in is_)))
        pr('     REMOVED: ' + ' ; '.join(rem) if BRIEF else '\n'.join('     REMOVED: ' + x for x in rem))
        pr('     V\' = %s   P\' = %s   blind = %s (1 would mean V\' or P\' was empty and the full sets were used)' % (
            ' '.join('V%d' % root_of(f) for f in r['V_wfg']), ' '.join('P%d' % root_of(f) for f in r['P_wfg']), r['blind']))
        kw = dict(lw=7, cw=9) if BRIEF else dict(lw=26, cw=12)
        show_matrices([matrix_lines('T x V\'' if BRIEF else 'T x V\'  (sim_v=%.3f)' % r['sim_v'], r['M_V'], r['T_wfg'], r['V_wfg'], 'V', set(), **kw),
                       matrix_lines('T x P\'' if BRIEF else 'T x P\'  (sim_p=%.3f)' % r['sim_p'], r['M_P'], r['T_wfg'], r['P_wfg'], 'P', set(), **kw)])
        pred = conditions(sv, sp, th)
        pr('     decision: ' + verdict(pred, lab, tie=(sv == sp)))
        if not BRIEF:
            pr()


NOTP = "V' is built using P, so this row is not patch-free"


def method_block(method, config, title):
    th = theta(method, config)
    pr('  %s: scores person_c/scores.csv; theta (metrics.csv, %s/%s, withP, all) = %s' % (title, method, config, th))
    for ver in VERS:
        sv, sp, _ = score(method, config, ver)
        lab = label_of(ver)
        if BRIEF:
            pred, s1, s2 = conds(sv, sp, th)
            pr('   %s: sim_v %.4f sim_p %.4f | %s | %s | pred %d, label %d %s' % (
                ver, sv, sp, s1.replace('sim_v >= theta: ', '>= theta: ').split(' (')[0], s2.replace('sim_v > sim_p: ', '> sim_p: ').split(' (')[0], pred, lab,
                paint('32' if pred == lab else '31', 'CORRECT' if pred == lab else 'WRONG')))
        else:
            pr('  --- T = %s, label %d: sim_v=%.4f sim_p=%.4f' % (ver, lab, sv, sp))
            pred = conditions(sv, sp, th)
            pr('     decision: ' + verdict(pred, lab, tie=(sv == sp)))


def screen5():
    theta_note()
    method_block('token', 'default', 'token baseline (person C)')
    method_block('vuddy', 'default', 'vuddy baseline (person C)')
    pr()
    order = ['A', 'AS', 'ASW_orig', 'ASW_fix', 'ASW_fix_diff', 'ASW_fix_diff_e01']
    keep_brief = {('token', 'default'), ('vuddy', 'default'), ('vd', 'A'), ('vd', 'ASW_fix'), ('vd', 'ASW_fix_diff')}
    cfgs = [('token', 'default'), ('vuddy', 'default')] + [('vd', c) for c in order] + [('vd', c) for c in sorted({x['config'] for x in METRICS if x['method'] == 'vd'} - set(order))]
    if BRIEF:
        cfgs = [c for c in cfgs if c in keep_brief]
    pr('  Metrics, split=all, 139 pairs (results/person_c/metrics.csv). specificity = tn/(tn+fp).')
    pr('  %-26s %-6s %-5s %4s %4s %4s %4s  %-6s %-6s %-6s %-6s %-6s' % ('method/config', 'rule', 'theta', 'TP', 'FP', 'TN', 'FN', 'prec', 'recall', 'F1', 'acc', 'spec'))
    marked = False
    for method, c in cfgs:
        for rule in ('noP', 'withP'):
            x = metrics_row(method, c, rule)
            tp, fp, tn, fn = (int(x[k]) for k in ('tp', 'fp', 'tn', 'fn'))
            spec = tn / (tn + fp) if (tn + fp) else float('nan')
            dag = (method == 'vd' and c in ('ASW_fix_diff', 'ASW_fix_diff_e01') and rule == 'noP')
            marked |= dag
            pr('  %-26s %-6s %-5s %4d %4d %4d %4d  %-6.3f %-6.3f %-6.3f %-6.3f %-6.3f' % (
                method + '/' + c + (' (*)' if dag else ''), rule, x['threshold'], tp, fp, tn, fn, float(x['precision']), float(x['recall']), float(x['f1']), float(x['accuracy']), spec))
    pairs = [r for r in LABELS.values() if r['t_present'] == '1' and r['label'] in ('0', '1')]
    P1 = sum(r['label'] == '1' for r in pairs)
    N0 = len(pairs) - P1
    prec = P1 / len(pairs)
    f1 = 2 * prec / (prec + 1.0)
    pr('  %-26s %-6s %-5s %4d %4d %4d %4d  %-6.3f %-6.3f %-6.3f %-6.3f %-6.3f' % ('always vulnerable', '-', '-', P1, N0, 0, 0, prec, 1.0, f1, prec, 0.0))
    pr('  always vulnerable: computed from labels.csv (%d pairs, %d label 1, %d label 0), every pair predicted 1' % (len(pairs), P1, N0))
    if marked:
        pr('  (*) ' + NOTP)
    if not BRIEF:
        pr('  (the noP rule ignores P in the decision, but the diff configs build V\' with P; the other configs do not)')
    pr()
    figs = sorted(glob.glob(RES + '/person_c/figs/*'))
    if BRIEF:
        stems = {}
        for f in figs:
            s, e = os.path.splitext(os.path.basename(f))
            stems.setdefault(s, []).append(e[1:])
        pr('  Figures (results/person_c/figs): %s (.%s)' % (', '.join(stems), '/.'.join(sorted({x for e in stems.values() for x in e}))))
    else:
        pr('  Figures (person C):')
        for f in figs:
            pr('     ' + f)


TITLES = {
    0: 'Preflight',
    1: 'Screen 1/5  The patch: V.c vs P.c',
    2: 'Screen 2/5  One WFG: T %s, root line, nodes, weights ASW_orig vs ASW_fix' % VERS[0],
    3: 'Screen 3/5  ASW_fix: T x V and T x P matrices, the tie',
    4: 'Screen 4/5  ASW_fix_diff: WFGs removed, sim_v, sim_p and the two conditions',
    5: 'Screen 5/5  Token and vuddy baselines, metrics table',
}
if BRIEF:
    pr('== ' + TITLES[SCREEN] + ' ==')
else:
    pr('=' * 118)
    pr(TITLES[SCREEN])
    pr('=' * 118)
{0: preflight, 1: screen1, 2: screen2, 3: screen3, 4: screen4, 5: screen5}[SCREEN]()
n = flush()
if BRIEF and n > MAXLINES:
    print('FAIL: --brief screen %d has %d lines (limit %d)' % (SCREEN, n, MAXLINES), file=sys.stderr)
    sys.exit(1)
PYEOF

run_screen() {
  python3 -I -B -c "$PYCODE" "$TEAM" "$1" "$CVE" "$TAG" "$VERSIONS" "$BRIEF" || { echo "demo.sh: screen $1 failed" >&2; exit 1; }
}

run_screen 0
for n in 1 2 3 4 5; do
  if [ "$PAUSE" -eq 1 ]; then read -r -p "-- press Enter for screen $n --" _ || true; fi
  echo
  run_screen "$n"
done
echo
echo "demo.sh: done (cached results only; no file written; run_vd.py not called)"

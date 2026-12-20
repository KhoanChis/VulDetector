#!/usr/bin/python3
# A5: timing table (E4) + A0-new summary on the official run (tag kw27_o2, config ASW_fix).
# Read-only on every input; writes team/results/timing_summary.csv and prints the tables. Does NOT rerun run_vd.py.
#   python3 -I team/scripts/timing_summary.py
# Inputs : results/timing.csv, results/a4_wfg_gen_time.csv (tag kw27_o2), results/scores.csv, results/matrix/kw27_o2/<config>/*.json,
#          results/a4_wfg_gen_time.csv + results/logs/a4_weight_check.csv (tag kw27_o2), the WFG files of the cache.
# Optional: data/paper_timing.csv (columns: item,value,unit,source) with the numbers of Tables VI-VII typed in by the owner;
#          ratios are computed only from that file, nothing from the paper is hard-coded here.
import collections, csv, glob, json, os, statistics, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import matrix_lib as L
import diag_scores as D

TAG = 'kw27_o2'

# matrix_lib.staged_source matches the function name case-sensitively, but run_vd.py looks T up case-insensitively (extract_func has
# case-only name twins, e.g. CFG name BN_GF2m_mod_inv -> function file bn_gf2m_mod_inv). Wrap it for this process only (matrix_lib untouched).
_orig_staged = L.staged_source


def _staged_ci(wfg_path):
    try:
        return _orig_staged(wfg_path)
    except RuntimeError:
        d = os.path.dirname(wfg_path)
        src_dir = os.path.join(os.path.dirname(os.path.dirname(d)), 'src', os.path.relpath(d, os.path.dirname(os.path.dirname(d))))
        fpart, func = os.path.basename(wfg_path).rsplit('_', 1)[0].split('#', 1)
        want = (fpart + '#small#' + func + '#').lower()
        c = [x for x in glob.glob(os.path.join(glob.escape(src_dir), '*.c')) if os.path.basename(x).lower().startswith(want)]
        if len(c) != 1:
            raise
        return c[0]


L.staged_source = _staged_ci
CONFIGS = ['A', 'AS', 'ASW_orig', 'ASW_fix', 'ASW_fix_diff', 'ASW_fix_diff_e01']
OUT = os.path.join(L.RESULTS, 'timing_summary.csv')
rows = []          # section,item,config,role,n,median_s,mean_s,min_s,max_s,total_s,note
fail = []


def add(section, item, vals, config='', role='', note='', total=None):
    vals = [float(v) for v in vals]
    rows.append({'section': section, 'item': item, 'config': config, 'role': role, 'n': len(vals),
                 'median_s': '%.4f' % statistics.median(vals), 'mean_s': '%.4f' % (sum(vals) / len(vals)),
                 'min_s': '%.4f' % min(vals), 'max_s': '%.4f' % max(vals),
                 'total_s': '%.3f' % (sum(vals) if total is None else total), 'note': note})


def pr(title, header, body):
    print('\n== %s' % title)
    w = [max(len(str(r[i])) for r in [header] + body) for i in range(len(header))]
    for r in [header] + body:
        print('  ' + '  '.join(str(c).rjust(w[i]) if i else str(c).ljust(w[i]) for i, c in enumerate(r)))


# ---------------------------------------------------------------- 1. CFG extraction per version (timing.csv)
EXCL = ('stall', 'INVALID', 'FAILED')
tim = list(csv.DictReader(open(os.path.join(L.RESULTS, 'timing.csv'))))
used = [r for r in tim if not any(k.lower() in r['note'].lower() for k in EXCL)]
print('timing.csv: %d rows, %d used, excluded %d (note contains stall/INVALID/FAILED)' % (len(tim), len(used), len(tim) - len(used)))
for r in tim:
    if r not in used:
        print('   excluded: %s,%s,%s,%s' % (r['version'], r['step'], r['seconds'], r['note']))
versions = ['1.0.1a', '1.0.0', '1.0.0c', '1.0.1', '1.0.1i', '1.0.1s', '1.0.2']      # CLAUDE.md section 4 (versions.txt does not exist)
if sorted(versions) != sorted(os.listdir(os.path.join(L.DATA, 'cfg'))) or sorted(versions) != sorted({r['version'] for r in tim}):
    sys.exit('version list differs from team/data/cfg or timing.csv')
STEPS = ['build', 'extract_cfg', 'extract_func']
per_v = {}
for v in versions:
    for s in STEPS:
        x = [float(r['seconds']) for r in used if r['version'] == v and r['step'] == s]
        if len(x) > 1:
            fail.append('version %s step %s has %d valid rows' % (v, s, len(x)))
        per_v[(v, s)] = x[0] if x else None
n_cfg = {v: len(os.listdir(os.path.join(L.DATA, 'cfg', v))) for v in versions}
n_fn = {v: len(os.listdir(os.path.join(L.DATA, 'func', v))) for v in versions}
body = []
for v in versions:
    b, c, f = (per_v[(v, s)] for s in STEPS)
    body.append([v, n_cfg[v], n_fn[v]] + [('%.1f' % x if x is not None else 'stall') for x in (b, c, f)] +
                [('%.1f' % (b + c) if b is not None and c is not None else '-')])
    for s, x in zip(STEPS, (b, c, f)):
        if x is not None:
            add('extract_version', '%s/%s' % (v, s), [x], note='cfg_files=%d func_files=%d' % (n_cfg[v], n_fn[v]))
pr('1. CFG extraction per version (seconds; "stall" = row excluded)',
   ['version', 'cfg files', 'func files', 'build -j1', 'extract_cfg', 'extract_func', 'build+extract_cfg'], body)
med = {}
for s in STEPS:
    x = [per_v[(v, s)] for v in versions if per_v[(v, s)] is not None]
    med[s] = statistics.median(x)
    add('extract_median', s, x, note='median over versions, n=%d rows used' % len(x))
expect = {'build': (6, 389.05), 'extract_cfg': (7, 1.9), 'extract_func': (6, 991.1)}   # setup_log, rule for A5
for s in STEPS:
    n, m = expect[s]
    got = [r for r in rows if r['section'] == 'extract_median' and r['item'] == s][0]
    if int(got['n']) != n or abs(float(got['median_s']) - m) > 0.01:
        fail.append('median of %s: got n=%s median=%s, setup_log says n=%d median=%s' % (s, got['n'], got['median_s'], n, m))
pr('1b. Median over versions', ['step', 'n', 'median_s', 'setup_log'],
   [[s, [r for r in rows if r['section'] == 'extract_median' and r['item'] == s][0]['n'], '%.2f' % med[s], '%d rows, %.2f s' % expect[s]] for s in STEPS])
cfg_total_med = med['build'] + med['extract_cfg']
mean_cfg = statistics.median(n_cfg.values())
print('   CFG extraction (build + extract_cfg) median = %.1f s for a median of %d CFGs -> %.3f s per CFG' % (cfg_total_med, mean_cfg, cfg_total_med / mean_cfg))
add('extract_median', 'build+extract_cfg', [per_v[(v, 'build')] + per_v[(v, 'extract_cfg')] for v in versions
                                            if per_v[(v, 'build')] is not None and per_v[(v, 'extract_cfg')] is not None],
    note='sum per version, median')

# ---------------------------------------------------------------- 2. WFG generation (a4_wfg_gen_time.csv, tag kw27_o2)
gen = [r for r in csv.DictReader(open(os.path.join(L.RESULTS, 'a4_wfg_gen_time.csv'))) if r['tag'] == TAG]
if any(r['cached'] != '0' for r in gen):
    fail.append('tag %s has cached rows (their time is not real generation time)' % TAG)
cnt = collections.Counter((r['config'], r['role']) for r in gen)
print('\na4_wfg_gen_time.csv tag=%s: %d rows' % (TAG, len(gen)))
exp_rows = {('T',): 139, ('V',): 24, ('P',): 24, ('VxP',): 24}
for cf in CONFIGS:
    for role in ('T', 'V', 'P'):
        if cnt[(cf, role)] != exp_rows[(role,)]:
            fail.append('gen rows %s/%s = %d, expected %d' % (cf, role, cnt[(cf, role)], exp_rows[(role,)]))
    if cf.startswith('ASW_fix_diff') and cnt[(cf, 'VxP')] != 24:
        fail.append('VxP rows %s = %d' % (cf, cnt[(cf, 'VxP')]))
body = []
for cf in CONFIGS:
    for role in ('T', 'V', 'P'):
        g = [r for r in gen if r['config'] == cf and r['role'] == role]
        tot, nw = sum(float(r['gen_s']) for r in g), sum(int(r['n_wfg']) for r in g)
        add('wfg_gen', '%s/%s' % (cf, role), [r['gen_s'] for r in g], config=cf, role=role,
            note='n_wfg=%d, per WFG %.4f s (one row = one function, i.e. all its WFGs)' % (nw, tot / nw))
        body.append([cf, role, len(g), nw, '%.3f' % statistics.median(float(r['gen_s']) for r in g),
                     '%.3f' % (tot / len(g)), '%.4f' % (tot / nw), '%.1f' % tot])
pr('2. WFG generation per function (rows = functions; s)', ['config', 'role', 'rows', 'n_wfg', 'median/function', 'mean/function', 'mean/WFG', 'total'], body)
body = []
for cf in CONFIGS:
    g = [r for r in gen if r['config'] == cf and r['role'] == 'VxP']
    if g:
        add('vxp_compare', cf, [r['gen_s'] for r in g], config=cf, role='VxP',
            note='V x P copy test for the diff config, n_wfg(cells)=%d' % sum(int(r['n_wfg']) for r in g))
        body.append([cf, len(g), sum(int(r['n_wfg']) for r in g), '%.3f' % statistics.median(float(r['gen_s']) for r in g), '%.1f' % sum(float(r['gen_s']) for r in g)])
pr('2b. V x P copy test (diff configs only; one row per CVE)', ['config', 'rows', 'cells', 'median/CVE', 'total'], body)

# ---------------------------------------------------------------- 3. compare one pair (scores.csv time_s + matrix cells)
sc = [r for r in csv.DictReader(open(os.path.join(L.RESULTS, 'scores.csv')))]
if len(sc) != 139 * len(CONFIGS) or any(r['time_s'] == '' for r in sc):
    fail.append('scores.csv: %d rows (expected %d) or empty time_s' % (len(sc), 139 * len(CONFIGS)))
body = []
cells_of = {}
med_t = {}
for cf in CONFIGS:
    t, cells = [], []
    for r in sc:
        if r['config'] != cf:
            continue
        rec = json.load(open(os.path.join(L.RESULTS, 'matrix', TAG, cf, '%s__%s.json' % (r['cve'], r['version']))))   # official run: matrix/<tag>/<config>
        if rec.get('tag') != TAG:
            fail.append('matrix %s %s %s has tag %r' % (cf, r['cve'], r['version'], rec.get('tag')))
        if abs(rec['time_s'] - float(r['time_s'])) > 0.0006:
            fail.append('time_s mismatch matrix/scores %s %s %s' % (cf, r['cve'], r['version']))
        nc = sum(len(m) * len(m[0]) for m in (rec['M_V'], rec['M_P']) if m)
        t.append(float(r['time_s']))
        cells.append(nc)
    cells_of[cf] = (sum(t), sum(cells))
    med_t[cf] = statistics.median(t)
    add('compare_pair', cf, t, config=cf, note='time_s of one (CVE,version) pair = sim_v + sim_p; cells=%d, %.5f s per WFG pair' % (sum(cells), sum(t) / sum(cells)))
    body.append([cf, len(t), '%.3f' % statistics.median(t), '%.3f' % (sum(t) / len(t)), '%.3f' % max(t), sum(cells), '%.5f' % (sum(t) / sum(cells))])
pr('3. Compare one (T; V and P) pair (scores.csv time_s; WFG generation not included)',
   ['config', 'pairs', 'median_s', 'mean_s', 'max_s', 'WFG pairs', 's per WFG pair'], body)

# ---------------------------------------------------------------- 4. ratios, ours vs paper (OpenSSL-1.0.2, Tables VI-VII)
def addval(section, item, value, note='', config=''):
    rows.append({'section': section, 'item': item, 'config': config, 'role': '', 'n': '', 'median_s': '', 'mean_s': '', 'min_s': '', 'max_s': '',
                 'total_s': '%.6g' % value, 'note': note})


# 4a. our definition of "CFG extraction" (owner, 2026-12-20): build + extract_cfg + extract_func = the step that corresponds to the
#     paper's clang -ast-dump pass. Only versions with all three steps valid (stall rows excluded). The old definition is kept below.
ok_v = [v for v in versions if all(per_v[(v, s)] is not None for s in STEPS)]
sum3 = {v: sum(per_v[(v, s)] for s in STEPS) for v in ok_v}
sum2 = {v: per_v[(v, 'build')] + per_v[(v, 'extract_cfg')] for v in versions if per_v[(v, 'build')] is not None}
cfg3_med, cnt3_med = statistics.median(sum3.values()), statistics.median(n_cfg[v] for v in ok_v)
cfg2_med, cnt2_med = statistics.median(sum2.values()), statistics.median(n_cfg[v] for v in sum2)
add('cfg_extraction', 'build+extract_cfg+extract_func', list(sum3.values()),
    note='NEW definition; per version, versions with all 3 steps valid: %s; cfg files median %d' % (','.join(ok_v), cnt3_med))
for v in ok_v:
    addval('cfg_extraction_ver', v, sum3[v], 'build+extract_cfg+extract_func; cfg files=%d' % n_cfg[v])
pr('4a. CFG extraction, new definition (build + extract_cfg + extract_func), seconds',
   ['version', 'sum', 'cfg files', 's per CFG'], [[v, '%.1f' % sum3[v], n_cfg[v], '%.4f' % (sum3[v] / n_cfg[v])] for v in ok_v])
print('   median over %d versions: %.1f s, median cfg files %d -> %.4f s per CFG ; 1.0.2 alone: %.1f s / %d = %.4f s per CFG' % (
    len(ok_v), cfg3_med, cnt3_med, cfg3_med / cnt3_med, sum3['1.0.2'], n_cfg['1.0.2'], sum3['1.0.2'] / n_cfg['1.0.2']))
print('   old definition (build + extract_cfg, kept for comparison): median %.1f s over %d versions, %d CFGs -> %.4f s per CFG' % (
    cfg2_med, len(sum2), cnt2_med, cfg2_med / cnt2_med))
add('cfg_extraction_old', 'build+extract_cfg', list(sum2.values()), note='OLD definition kept for comparison; versions with build valid')

# 4b. paper numbers (data/paper_timing.csv, typed in by the owner from the paper; nothing hard-coded here)
paper = os.path.join(L.DATA, 'paper_timing.csv')
if not os.path.exists(paper):
    fail.append('data/paper_timing.csv missing')
    P = {}
else:
    P = {}
    for r in csv.DictReader(open(paper)):
        P[r['item']] = float(r['value'])
        rows.append({'section': 'paper', 'item': r['item'], 'config': '', 'role': '', 'n': '', 'median_s': '', 'mean_s': '', 'min_s': '', 'max_s': '',
                     'total_s': r['value'], 'note': '%s; %s' % (r['unit'], r['source'])})
    need = ['cfg_extraction', 'cfg_extraction_count', 'wfg_formalization', 'wfg_formalization_count', 'compare_two_wfgs',
            'compare_two_functions_vd', 'compare_two_functions_cpd']
    miss = [k for k in need if k not in P]
    if miss:
        fail.append('paper_timing.csv lacks %s' % miss)
        P = {}

gT = [r for r in gen if r['config'] == 'ASW_fix' and r['role'] == 'T']
gen_wfg = sum(float(r['gen_s']) for r in gT) / sum(int(r['n_wfg']) for r in gT)                  # s per WFG, sliced, official run
cmp_wfg = {cf: cells_of[cf][0] / cells_of[cf][1] for cf in CONFIGS}                              # s per WFG pair
cmp_fn = {cf: cells_of[cf][0] / (2 * 139) for cf in CONFIGS}                                     # s per function pair: one time_s = T x V and T x P
imp = {cf: cmp_fn[cf] / cmp_wfg[cf] for cf in CONFIGS}                                           # implied WFG pairs per function pair
print('\n== 4b. Ours vs paper (OpenSSL-1.0.2 in the paper; ours: ASW_fix, tag %s; hardware differs, compare ratios only)' % TAG)
if P:
    p_cfg = P['cfg_extraction'] / P['cfg_extraction_count']
    p_gen = P['wfg_formalization'] / P['wfg_formalization_count']
    p_fn_vd, p_fn_cpd, p_wfg = P['compare_two_functions_vd'], P['compare_two_functions_cpd'], P['compare_two_wfgs']
    o_cfg, o_cfg102 = cfg3_med / cnt3_med, sum3['1.0.2'] / n_cfg['1.0.2']
    tab = [
        ['CFG extraction per CFG/function (s)', '%.4f' % p_cfg, '%.4f' % o_cfg, '%.4f' % o_cfg102, 'paper %d functions; ours %d CFG files (median) / %d (1.0.2)' % (P['cfg_extraction_count'], cnt3_med, n_cfg['1.0.2'])],
        ['WFG generation per WFG (s)', '%.4f' % p_gen, '%.4f' % gen_wfg, '%.4f' % gen_wfg, 'paper %d graphs; ours %d WFGs (T, 139 pairs)' % (P['wfg_formalization_count'], sum(int(r['n_wfg']) for r in gT))],
        ['compare two WFGs (s)', '%.4f' % p_wfg, '%.5f' % cmp_wfg['ASW_fix'], '%.5f' % cmp_wfg['ASW_fix'], 'ours: sum time_s / cells'],
        ['compare two functions, VD, MEAN (s)', '%.3f' % p_fn_vd, '%.3f' % cmp_fn['ASW_fix'], '%.3f' % cmp_fn['ASW_fix'], 'MAIN comparison: ours mean time_s / 2 (T x V and T x P) vs paper Sec. V-E "average time of comparing any two functions"'],
        ['compare two functions, VD, median (s, secondary)', '%.3f' % p_fn_vd, '%.3f' % (med_t['ASW_fix'] / 2), '%.3f' % (med_t['ASW_fix'] / 2), 'secondary, skew of our distribution only (paper value is an average, repeated here)'],
        ['implied WFG pairs per function pair', '%.2f' % (p_fn_vd / p_wfg), '%.1f' % imp['ASW_fix'], '%.1f' % imp['ASW_fix'], '= (two functions) / (two WFGs)'],
        ['  (same, paper CPD column)', '%.2f' % (p_fn_cpd / p_wfg), '', '', 'Table VII CPD / compare_two_wfgs'],
        ['gen per WFG / CFG extraction per CFG', '%.3f' % (p_gen / p_cfg), '%.3f' % (gen_wfg / o_cfg), '%.3f' % (gen_wfg / o_cfg102), 'dimensionless'],
        ['compare two WFGs / gen per WFG', '%.3f' % (p_wfg / p_gen), '%.3f' % (cmp_wfg['ASW_fix'] / gen_wfg), '%.3f' % (cmp_wfg['ASW_fix'] / gen_wfg), 'dimensionless'],
        ['compare two functions (mean) / CFG extraction per CFG', '%.3f' % (p_fn_vd / p_cfg), '%.3f' % (cmp_fn['ASW_fix'] / o_cfg), '%.3f' % (cmp_fn['ASW_fix'] / o_cfg102), 'dimensionless'],
        ['compare two functions (median, secondary) / CFG extraction per CFG', '%.3f' % (p_fn_vd / p_cfg), '%.3f' % (med_t['ASW_fix'] / 2 / o_cfg), '%.3f' % (med_t['ASW_fix'] / 2 / o_cfg102), 'dimensionless'],
    ]
    pr('4b. table', ['quantity', 'paper', 'ours (median versions)', 'ours (1.0.2)', 'note'], tab)
    for t_ in tab:
        rows.append({'section': 'ratio_vs_paper', 'item': t_[0].strip(), 'config': 'ASW_fix', 'role': '', 'n': '', 'median_s': '', 'mean_s': '',
                     'min_s': '', 'max_s': '', 'total_s': t_[1], 'note': 'paper=%s ours_median_versions=%s ours_1.0.2=%s; %s' % (t_[1], t_[2], t_[3], t_[4])})
    print('   paper text Sec. V-E says 563 s for WFG generation, Table VI 564 s: 564 used (difference 0.2%, ratio unaffected at 3 digits)')
print('\n== 4c. Implied WFG pairs per function pair = (compare two functions) / (compare two WFGs), per config')
body = []
for cf in CONFIGS:
    body.append([cf, '%.4f' % cmp_fn[cf], '%.5f' % cmp_wfg[cf], '%.1f' % imp[cf], '%.1f' % (cells_of[cf][1] / (2 * 139))])
    rows.append({'section': 'implied_wfg_pairs', 'item': cf, 'config': cf, 'role': '', 'n': 278, 'median_s': '', 'mean_s': '%.5f' % cmp_fn[cf], 'min_s': '', 'max_s': '',
                 'total_s': '%.4f' % imp[cf], 'note': 'ours: mean s per function pair / s per WFG pair; cells/278 = %.1f (identical by construction)' % (cells_of[cf][1] / 278)})
pr('4c. ours', ['config', 'compare two functions (s)', 'compare two WFGs (s)', 'implied pairs', 'cells per function pair'], body)
if P:
    print('   paper: VD %.2f, CPD %.2f' % (p_fn_vd / p_wfg, p_fn_cpd / p_wfg))
    nT = sum(int(r['n_wfg']) for r in gT) / len(gT)
    nV = sum(int(r['n_wfg']) for r in gen if r['config'] == 'ASW_fix' and r['role'] == 'V') / 24
    print('   ours: mean WFGs per T function %.1f, per V function %.1f (O2, keywords.txt). Paper (progress.md, O2, kw): 6.1 WFGs per function.' % (nT, nV))
    print('   arithmetic only: paper 6.1 x 6.1 = %.1f all-pairs vs implied %.2f; ours %.1f x %.1f = %.0f all-pairs vs implied %.0f' % (
        6.1 * 6.1, p_fn_vd / p_wfg, nT, nV, nT * nV, imp['ASW_fix']))

# ---------------------------------------------------------------- 5. A0-new + root outside CFG on the official run
print('\n== 5. A0-new and root outside CFG, tag %s, config ASW_fix' % TAG)
wc = [r for r in csv.DictReader(open(os.path.join(L.RESULTS, 'logs', 'a4_weight_check.csv'))) if r['tag'] == TAG and r['config'] == 'ASW_fix']
print('  a4_weight_check.csv rows (tag %s, ASW_fix): %d ; code nodes %d ; code nodes with weight 0: %d' % (
    TAG, len(wc), sum(int(r['n_code_nodes']) for r in wc), sum(int(r['n_code_w0']) for r in wc)))
mult = collections.Counter()
for m in glob.glob(os.path.join(L.RESULTS, 'matrix', TAG, 'ASW_fix', '*.json')):
    rec = json.load(open(m))
    for k in ('T_wfg', 'V_wfg', 'P_wfg'):
        mult.update(rec[k])
wfgs = sorted(mult)
if sum(mult.values()) != len(wc):
    fail.append('weight_check rows %d != WFG slots in the matrix %d' % (len(wc), sum(mult.values())))
items = [{'wfg': f, 'src': L.staged_source(f), 'root': L.root_of(f)} for f in wfgs if L.root_of(f) != -1]
S = D.helper('slice', 'ASW_fix', items)
import ast, re
viol, checked, rnic, zero_nodes = [], 0, [], []
for f in wfgs:
    d = ast.literal_eval(open(f).readline())
    nd = d['node_dicts']
    root = L.root_of(f)
    in_txt = None
    if root != -1:
        in_txt = re.search(r'\.c:%d:' % root, open(D.cfg_path_of(f), errors='replace').read()) is not None
        if not in_txt:
            rnic.append(f)
    s = set(S.get(f, []))
    for nid, n in nd.items():
        if not n['blines']:
            continue
        if root != -1 and (set(n['blines']) & s):
            checked += 1
            if not (0 < n['weight'] <= 1.0):
                viol.append((f, nid, n['weight']))
        if n['weight'] == 0:
            zero_nodes.append((f, root != -1 and not in_txt))
print('  unique WFG files: %d (%d with a root line, %d full graphs with root -1); WFG slots (T+V+P per pair): %d' % (
    len(wfgs), len(items), len(wfgs) - len(items), sum(mult.values())))
print('  [A0-new] nodes with >= 1 line in S checked: %d ; violations (weight not in (0,1]): %d (expected 0)' % (checked, len(viol)))
for v in viol[:10]:
    print('     ', v)
if viol:
    fail.append('A0-new: %d violations' % len(viol))
zn_total = sum(mult[f] for f, _ in zero_nodes)
zn_m1 = sum(mult[f] for f, m1 in zero_nodes if m1)
if zn_total != sum(int(r['n_code_w0']) for r in wc):
    fail.append('zero-weight code nodes: recomputed %d vs weight_check csv %d' % (zn_total, sum(int(r['n_code_w0']) for r in wc)))


def is_comment(t):
    return t.lstrip().startswith(('/*', '*', '//'))


texts = {f: L.source_line(f) for f in rnic}
role = D.role_of
com = [f for f in rnic if is_comment(texts[f])]
code = [f for f in rnic if not is_comment(texts[f])]
slots = lambda fs: sum(mult[f] for f in fs)
print('  [root outside CFG] unique WFG files %d of %d with a root line; WFG slots %d of %d' % (len(rnic), len(items), slots(rnic), sum(mult.values())))
print('     comment line (starts with /*, * or //): %d files, %d slots ; code line: %d files, %d slots' % (len(com), slots(com), len(code), slots(code)))
print('     by role (files): %s' % dict(collections.Counter(role(f) for f in rnic)))
print('     by CVE / T function (files): %s' % dict(collections.Counter(
    os.path.basename(os.path.dirname(f)) if role(f) != 'T' else os.path.basename(f).rsplit('_', 1)[0] for f in rnic)))
for f in code[:15]:
    print('     CODE root outside CFG: %s : %s' % (os.path.relpath(f, L.RESULTS), D.short(texts[f], 70)))
print('  zero-weight code nodes (slots): %d, of which in WFG with root outside CFG (whole graph): %d, other: %d' % (zn_total, zn_m1, zn_total - zn_m1))
for name, v in (('a0_nodes_checked', checked), ('a0_violations', len(viol)), ('wfg_files_total', len(wfgs)), ('wfg_files_with_root', len(items)),
                ('root_outside_cfg_files', len(rnic)), ('root_outside_cfg_comment_files', len(com)), ('root_outside_cfg_code_files', len(code)),
                ('root_outside_cfg_slots', slots(rnic)), ('root_outside_cfg_comment_slots', slots(com)), ('root_outside_cfg_code_slots', slots(code)),
                ('wfg_slots_total', sum(mult.values())), ('zero_weight_code_nodes_slots', zn_total), ('zero_weight_in_root_outside_slots', zn_m1)):
    rows.append({'section': 'a0_check', 'item': name, 'config': 'ASW_fix', 'role': '', 'n': '', 'median_s': '', 'mean_s': '', 'min_s': '', 'max_s': '',
                 'total_s': str(v), 'note': 'tag %s (value in column total_s)' % TAG})

# ---------------------------------------------------------------- write
cols = ['section', 'item', 'config', 'role', 'n', 'median_s', 'mean_s', 'min_s', 'max_s', 'total_s', 'note']
with open(OUT, 'w', newline='') as fd:
    w = csv.DictWriter(fd, fieldnames=cols)
    w.writeheader()
    w.writerows(rows)
back = list(csv.DictReader(open(OUT)))
if len(back) != len(rows):
    fail.append('timing_summary.csv rows written %d != %d' % (len(back), len(rows)))
print('\nwrote %s (%d rows)' % (os.path.relpath(OUT, os.path.dirname(L.TEAM)), len(back)))
if fail:
    print('\nFAIL:')
    for x in fail:
        print('  -', x)
    sys.exit(1)
print('CHECKS PASS')

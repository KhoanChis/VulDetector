#!/usr/bin/python3
# Read-only diagnostics on A4 outputs (no accuracy / F1 anywhere, sim is never recomputed differently).
#   python3 -I team/scripts/diag_scores.py vp    # V-vs-P WFG matrix, class (a)/(b), join with ties.csv
#   python3 -I team/scripts/diag_scores.py a0    # new A0 check + root-not-in-CFG + classification of old zero-weight nodes
import ast, collections, csv, glob, json, os, re, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import matrix_lib as L

CVES = ['CVE-2015-1792', 'CVE-2015-0205', 'CVE-2014-3567', 'CVE-2015-3194', 'CVE-2014-0221']
HELPER = os.path.join(L.HERE, 'diag_py2_helper.py')


def helper(mode, config, payload):
    with tempfile.TemporaryDirectory() as td:
        fi, fo = os.path.join(td, 'in.json'), os.path.join(td, 'out.json')
        json.dump(payload, open(fi, 'w'))
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
        r = subprocess.run(['python2.7', HELPER, mode, config, fi, fo], env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit('helper failed:\n' + r.stdout + r.stderr)
        return json.load(open(fo))


def short(t, n=46):
    t = (t or '(full graph)')
    return t if len(t) <= n else t[:n - 1] + '~'


# ------------------------------------------------------------------ task 1
def cmd_vp():
    labels = {(r['cve'], r['version']): r['label'] for r in csv.DictReader(open(os.path.join(L.DATA, 'labels.csv')))}
    ties = list(csv.DictReader(open(os.path.join(L.RESULTS, 'ties.csv'))))
    cls = {}
    for config in ('AS', 'ASW_fix'):
        files = {}
        for cve in CVES:
            rec = json.load(open(sorted(glob.glob(os.path.join(L.RESULTS, 'matrix', config, cve + '__*.json')))[0]))
            files[cve] = {'V': rec['V_wfg'], 'P': rec['P_wfg']}
        mats = helper('vp', config, files)
        print('=' * 100)
        print('CONFIG %s : sim(V_wfg_i, P_wfg_j)   rows = WFG of V, cols = WFG of P ;  "*" = V WFG has a 1.000 copy in P' % config)
        for cve in CVES:
            V, P, M = files[cve]['V'], files[cve]['P'], mats[cve]
            print('\n%s  (patch touches V lines %s)' % (cve, ' '.join(map(str, sorted(L.patch_lines(cve)[0])))))
            print('  cols:  ' + '   '.join('P%d' % L.root_of(f) for f in P))
            for f, row in zip(V, M):
                copy = max(row) == 1.0
                print('  %s V%-5d %s | %-46s' % ('*' if copy else ' ', L.root_of(f), ' '.join('%6.3f' % x for x in row), short(L.source_line(f))))
            print('  P roots: ' + ' ; '.join('P%d %s' % (L.root_of(f), short(L.source_line(f), 36)) for f in P))
            n_copy = sum(1 for row in M if max(row) == 1.0)
            c = 'b' if n_copy == len(V) else 'a'
            cls[(config, cve)] = (c, len(V), n_copy)
            print('  -> V WFG: %d, with a 1.000 copy in P: %d => class (%s) %s' % (
                len(V), n_copy, c, 'some V WFG has no copy' if c == 'a' else 'every V WFG has a copy: representation blind to the patch'))
    with open(os.path.join(L.RESULTS, 'vp_wfg_class.csv'), 'w', newline='') as fd:
        w = csv.writer(fd, lineterminator='\n')
        w.writerow(['config', 'cve', 'class', 'n_V_wfg', 'n_V_wfg_with_copy_in_P'])
        for (config, cve), (c, n, k) in sorted(cls.items()):
            w.writerow([config, cve, c, n, k])
    print('\n' + '=' * 100)
    print('CLASS per CVE: ' + '; '.join('%s:%s=%s' % (cfg, cve[4:], cls[(cfg, cve)][0]) for cfg in ('AS', 'ASW_fix') for cve in CVES))
    # join with ties
    out = []
    for r in ties:
        if r['config'] in ('AS', 'ASW_fix'):
            r = dict(r)
            r['class'] = cls[(r['config'], r['cve'])][0]
            out.append(r)
    with open(os.path.join(L.RESULTS, 'ties_class.csv'), 'w', newline='') as fd:
        w = csv.DictWriter(fd, list(out[0].keys()), lineterminator='\n')
        w.writeheader()
        w.writerows(out)
    print('\nTIES (sim_v == sim_p) joined with class; ASW_orig not requested; A has no ties')
    print('%-8s %-10s %5s %5s %5s' % ('config', 'class', 'ties', 'lab=1', 'lab=0'))
    for config in ('AS', 'ASW_fix'):
        for c in ('a', 'b'):
            s = [r for r in out if r['config'] == config and r['class'] == c]
            print('%-8s (%s)%-6s %5d %5d %5d' % (config, c, '', len(s), sum(r['label'] == '1' for r in s), sum(r['label'] == '0' for r in s)))
    print('\nper CVE (ties / present pairs) and class:')
    pres = collections.Counter(k[0] for k, r in labels.items() if k[0] in CVES and r != '' )
    allpairs = collections.Counter(r['cve'] for r in csv.DictReader(open(os.path.join(L.DATA, 'labels.csv'))) if r['cve'] in CVES and r['t_present'] == '1')
    for config in ('AS', 'ASW_fix'):
        for cve in CVES:
            n = sum(1 for r in out if r['config'] == config and r['cve'] == cve)
            print('  %-8s %-14s class (%s)  ties %2d / %d pairs' % (config, cve, cls[(config, cve)][0], n, allpairs[cve]))
    print('\nwrote results/vp_wfg_class.csv, results/ties_class.csv')


# ------------------------------------------------------------------ task 2
def cfg_path_of(wfg):
    d = os.path.dirname(wfg)
    role = os.path.basename(os.path.dirname(d))
    key = os.path.basename(d)
    base = os.path.basename(wfg).rsplit('_', 1)[0]
    if role == 'T':
        return os.path.join(L.DATA, 'cfg', key, base)
    return os.path.join(L.DATA, 'vuln', key, base)


def role_of(wfg):
    return os.path.basename(os.path.dirname(os.path.dirname(wfg)))


def cmd_a0():
    config = 'ASW_fix'
    wfgs = {}
    for m in glob.glob(os.path.join(L.RESULTS, 'matrix', config, '*.json')):
        rec = json.load(open(m))
        for k in ('T_wfg', 'V_wfg', 'P_wfg'):
            for f in rec[k]:
                wfgs[f] = None
    wfgs = sorted(wfgs)
    items = []
    for f in wfgs:
        if L.root_of(f) != -1:
            items.append({'wfg': f, 'src': L.staged_source(f), 'root': L.root_of(f)})
    S = helper('slice', config, items)
    print('ASW_fix: %d unique WFG files (T/V/P), %d with a root line, %d full graphs (root -1)' % (
        len(wfgs), len(items), len(wfgs) - len(items)))

    viol, checked_nodes, wfg_with_nodes = [], 0, 0
    root_not_in_cfg, disagree = [], []
    old_nodes = []                       # code-line nodes with weight 0
    for f in wfgs:
        with open(f) as fd:
            d = ast.literal_eval(fd.readline())
        nd = d['node_dicts']
        root = L.root_of(f)
        union = set()
        for n in nd.values():
            union.update(n['blines'])
        in_cfg_wfg = root in union
        cfg_text = open(cfg_path_of(f), errors='replace').read()
        in_cfg_txt = re.search(r'\.c:%d:' % root, cfg_text) is not None if root != -1 else None
        if root != -1:
            if in_cfg_wfg != in_cfg_txt:
                disagree.append(f)
            if not in_cfg_txt:
                root_not_in_cfg.append(f)
        s = set(S.get(f, []))
        for nid, n in nd.items():
            if not n['blines']:
                continue
            if root != -1 and (set(n['blines']) & s):
                checked_nodes += 1
                if not (0 < n['weight'] <= 1.0):
                    viol.append((f, nid, n['weight']))
            if n['weight'] == 0:
                old_nodes.append((f, nid, root != -1 and not in_cfg_txt, bool(set(n['blines']) & s), root == -1))
    print('\n[A0-new] nodes with >=1 line in the sliced set S (lines with slicing weight > 0): checked %d' % checked_nodes)
    print('[A0-new] violations (weight not in (0,1]): %d   (expected 0)' % len(viol))
    for v in viol[:10]:
        print('   ', v)

    print('\n[root not in CFG] WFGs whose root line is not in any CFG block: %d of %d WFGs with a root line' % (len(root_not_in_cfg), len(items)))
    print('   by role: %s' % dict(collections.Counter(role_of(f) for f in root_not_in_cfg)))
    print('   by CVE/function: %s' % dict(collections.Counter(os.path.basename(os.path.dirname(f)) if role_of(f) != 'T' else os.path.basename(f).rsplit('_', 1)[0] for f in root_not_in_cfg)))
    print('   independent test (regex on the CFG file) vs test on the WFG file: %d disagreements' % len(disagree))
    txt = collections.Counter(short(L.source_line(f), 40) for f in root_not_in_cfg)
    print('   root text (top 4): %s' % txt.most_common(4))
    comment = sum(1 for f in root_not_in_cfg if L.source_line(f).lstrip().startswith(('/*', '*', '//')))
    print('   of these, root line is a comment line: %d' % comment)

    # ---- old zero-weight nodes. The earlier weight-check (2742) counted per (CVE, version) pair, so the V and P
    # WFG of a CVE were counted once per test version. Reproduce that basis with the multiplicity of each file.
    mult = collections.Counter()
    for m in glob.glob(os.path.join(L.RESULTS, 'matrix', config, '*.json')):
        rec = json.load(open(m))
        for k in ('T_wfg', 'V_wfg', 'P_wfg'):
            mult.update(rec[k])
    m1 = [x for x in old_nodes if x[2]]
    m2 = [x for x in old_nodes if not x[2] and not x[3] and not x[4]]
    rest = [x for x in old_nodes if x not in m1 and x not in m2]
    def w(xs):
        return sum(mult[x[0]] for x in xs)
    print('\n[old zero-weight nodes] nodes with code lines and weight 0 in ASW_fix')
    print('  unique WFG files : %d nodes ; per-pair basis (V/P repeated per version, as in the earlier weight-check): %d nodes (earlier total: 2742)'
          % (len(old_nodes), w(old_nodes)))
    print('  %-70s %6s %6s %5s %5s' % ('mechanism', 'unique', 'pairs', 'WFG', 'WFG*pairs'))
    for name, xs in (('1: root line not in CFG -> whole graph, no sliced line gets a weight', m1),
                     ('2: root in CFG, node has no line of S (line_weight 0)', m2),
                     ('remaining (not covered)', rest)):
        fs = {x[0] for x in xs}
        print('  %-70s %6d %6d %5d %5d' % (name, len(xs), w(xs), len(fs), sum(mult[f] for f in fs)))
    print('  covered: %d + %d = %d of %d (per-pair basis) ; remaining: %d' % (w(m1), w(m2), w(m1) + w(m2), w(old_nodes), w(rest)))
    for x in rest[:20]:
        print('   REMAINING', x)
    by = collections.Counter()
    for x in m1 + m2:
        by[('M1' if x in m1 else 'M2', role_of(x[0]))] += mult[x[0]]
    print('  per-pair basis, mechanism x role: %s' % dict(sorted(by.items())))
    bycve = collections.Counter()
    for x in m1 + m2:
        key = 'T:' + os.path.basename(x[0]).rsplit('_', 1)[0] if role_of(x[0]) == 'T' else os.path.basename(os.path.dirname(x[0]))
        bycve[('M1' if x in m1 else 'M2', key)] += mult[x[0]]
    print('  per-pair basis, mechanism x (CVE of V/P, or T function): %s' % dict(sorted(bycve.items())))
    rows_root = 0
    for f in root_not_in_cfg:
        rows_root += mult[f]
    print('\n[root not in CFG] on the per-pair basis (358 weight-check rows, 28 pairs x 3 roles): %d WFG rows' % rows_root)
    return 1 if (viol or rest or w(old_nodes) != 2742) else 0


def cmd_vpraw():
    """Unrounded sim for the V x P cells printed >= 0.99 in a4_diag_vp.txt; eps = 0 vs eps = 0.01 copy status."""
    for config in ('AS', 'ASW_fix'):
        files = {}
        for cve in CVES:
            rec = json.load(open(sorted(glob.glob(os.path.join(L.RESULTS, 'matrix', config, cve + '__*.json')))[0]))
            files[cve] = {'V': rec['V_wfg'], 'P': rec['P_wfg']}
        res = helper('vpraw', config, files)
        print('=' * 110)
        print('CONFIG %s : V x P cells with printed sim >= 0.990 (unrounded value, repr)' % config)
        print('%-14s %-7s %-7s %7s  %-22s %-9s %-9s %s' % ('cve', 'V_root', 'P_root', 'rounded', 'unrounded', 'eps=0', 'eps=0.01', ''))
        n_cells = n_diff = 0
        for cve in CVES:
            r = res[cve]
            assert not r['round_mismatch'], (cve, r['round_mismatch'])
            V, P = files[cve]['V'], files[cve]['P']
            for i, vf in enumerate(V):
                for j, pf in enumerate(P):
                    if r['norm'][i][j] >= 0.99:
                        raw = float(r['raw'][i][j])
                        c0, c1 = raw >= 1.0, raw >= 0.99
                        n_cells += 1
                        n_diff += (c0 != c1)
                        print('%-14s V%-6d P%-6d %7.3f  %-22s %-9s %-9s %s' % (
                            cve, L.root_of(vf), L.root_of(pf), r['norm'][i][j], r['raw'][i][j],
                            'copy' if c0 else '-', 'copy' if c1 else '-', '<-- differs' if c0 != c1 else ''))
        print('cells printed >= 0.99: %d ; eps=0 and eps=0.01 disagree on %d of them ; round(raw,3) == compare_wfg on every cell of every matrix: yes' % (n_cells, n_diff))
        # V' / P' sizes under both eps, from the whole matrix (no T involved, nothing of the new config is run)
        print('V\' / P\' sizes (V WFG without copy in P / P WFG without copy in V) -> blind flag if either is empty:')
        for cve in CVES:
            r = res[cve]
            R = [[float(x) for x in row] for row in r['raw']]
            nv, np_ = len(R), len(R[0])
            row = []
            for eps in (0.0, 0.01):
                vp = sum(1 for i in range(nv) if not any(R[i][j] >= 1 - eps for j in range(np_)))
                pp = sum(1 for j in range(np_) if not any(R[i][j] >= 1 - eps for i in range(nv)))
                row.append("eps=%-4s |V'|=%d/%d |P'|=%d/%d blind=%d" % (eps, vp, nv, pp, np_, int(vp == 0 or pp == 0)))
            print('  %-14s %s   %s' % (cve, row[0], row[1]))


if __name__ == '__main__':
    sys.exit({'vp': cmd_vp, 'a0': cmd_a0, 'vpraw': cmd_vpraw}[sys.argv[1]]() or 0)

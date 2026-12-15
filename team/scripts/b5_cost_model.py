#!/usr/bin/python2.7
# -*- coding: utf-8 -*-
# B5 step 2: time estimate for the full A4 runs, without running them.
# Model: compare_wfg builds two cost matrices (nodes x nodes, edges x edges) cell by cell in python, so the cost of one
# comparison is ~ alpha * (n1*n2 + e1*e2), and compare_wfg returns 0 at once when max(n1,n2) > 3*min(n1,n2).
# alpha is calibrated on the first-5-CVE run (per-pair time_s in results/matrix/<config>/*.json, WFG sizes from the cache).
# Sizes of the not-yet-generated WFGs: a root line outside the CFG (and a function without root line) gives the WHOLE
# CFG (get_subcfg returns the full graph); a root inside the CFG gives a slice whose size is drawn from the empirical
# pool of sliced WFGs of the first-5 run.
#   python2.7 scripts/b5_cost_model.py > results/logs/b5_cost_model.txt
from __future__ import print_function, division
import os, sys, json, glob, collections, csv
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
os.environ['VD_WFG_DIR'] = '/tmp/b5_cost_unused/'
os.environ['VD_KEYWORDS'] = os.environ.get('VD_KEYWORDS', '')
if not os.environ['VD_KEYWORDS']:
    del os.environ['VD_KEYWORDS']
sys.dont_write_bytecode = True
os.chdir(os.path.join(REPO, 'WFGParse'))
sys.path.insert(0, REPO); sys.path.insert(0, HERE)
import run_vd
from WFGParse.code2graph import cfg_dump, build_CFG, find_bid_by_fixedline
from WFGParse.slicing import get_start_line
from WFGParse.wfg_mngr import load_wfg
from sensitive_parse import extract_sensitive_lines

R = run_vd.RESULTS
CFGS = ['A', 'AS', 'ASW_orig', 'ASW_fix', 'ASW_fix_diff', 'ASW_fix_diff_e01']


def cells(a, b):
    (n1, e1), (n2, e2) = a, b
    if min(n1, n2) == 0 or max(n1, n2) > 3 * min(n1, n2):
        return 0.0
    return float(n1 * n2 + e1 * e2)


def size(path):
    g = load_wfg(path)
    return (len(g.nodes()), len(g.edges()))


# ---------------------------------------------------------------- calibration on the first-5 run
pool, calib = [], {}
cfg_size_cache = {}
def cfg_size(cfg_path):
    if cfg_path not in cfg_size_cache:
        g = build_CFG(cfg_dump(cfg_path), [], {})
        cfg_size_cache[cfg_path] = (len(g.nodes()), len(g.edges()))
    return cfg_size_cache[cfg_path]

for c in CFGS:
    sx = sy = 0.0
    n = 0
    per_pair = []
    for f in sorted(glob.glob(os.path.join(R, 'matrix', c, '*.json'))):
        j = json.load(open(f))
        T = [size(p) for p in j['T_wfg']]
        V = [size(p) for p in j['V_wfg']]
        P = [size(p) for p in j['P_wfg']]
        cl = sum(cells(a, b) for a in T for b in V) + sum(cells(a, b) for a in T for b in P)
        per_pair.append((cl, j['time_s']))
        sx += cl; sy += j['time_s']; n += 1
        if c == 'ASW_fix':
            tfull = None
            for s in T + V + P:
                pool.append(s)
    calib[c] = (sy / sx, per_pair, n)
# which WFGs of the pool are slices? those smaller than the whole CFG of their function: use the size distribution as is
print('CALIBRATION (first 5 CVE, 28 pairs per config): alpha = seconds per model cell')
for c in CFGS:
    a, pp, n = calib[c]
    pred = [a * cl for cl, t in pp]
    rel = [abs(p - t) / t for p, (cl, t) in zip(pred, pp) if t > 0.05]
    print('  %-17s alpha = %.3e s/cell | sum model cells %.0f | pairs with t>0.05s: median |err| %.0f%%, max %.0f%%'
          % (c, a, sum(cl for cl, t in pp), sorted(rel)[len(rel) // 2] * 100 if rel else 0, max(rel) * 100 if rel else 0))
ALPHA = calib['ASW_fix'][0]
ALPHA_A = calib['A'][0]

# slice pool: WFGs of the sliced run that are not whole functions. Use all sizes of ASW_fix WFGs but mark whole ones by n >= 25
slice_pool = [s for s in pool if s[0] < 25] or pool
print('  slice pool: %d WFGs, mean nodes %.1f, mean edges %.1f; discarded as "whole function" (>= 25 nodes): %d'
      % (len(slice_pool), sum(s[0] for s in slice_pool) / len(slice_pool), sum(s[1] for s in slice_pool) / len(slice_pool),
         len(pool) - len(slice_pool)))

# ---------------------------------------------------------------- predicted WFG lists per function
def wfg_list(cfg_path, src_path, start_name, mode):
    full = cfg_size(cfg_path)
    if mode == 'full':
        return [('F', full)]
    lines = extract_sensitive_lines(src_path)
    start = get_start_line(start_name)
    g = build_CFG(cfg_dump(cfg_path), [], {})
    out = []
    for l in lines:
        bid = find_bid_by_fixedline(g, l + start - 1, [])
        out.append(('F', full) if not bid else ('S', bid))
    if os.environ.get('B5_DEDUP') == '1':      # O2: one WFG per root node, all roots outside the CFG = ONE full-graph WFG
        out = sorted(set(out), key=lambda x: str(x))
    return out or [('F', full)]

def cost_pair(a, b):
    """expected cells of comparing two predicted WFGs"""
    (ka, sa), (kb, sb) = a, b
    if ka == 'S' and kb == 'S':
        return SS
    if ka == 'F' and kb == 'S':
        return sum(cells(sa, s) for s in slice_pool) / len(slice_pool)
    if ka == 'S' and kb == 'F':
        return sum(cells(s, sb) for s in slice_pool) / len(slice_pool)
    return cells(sa, sb)

import random
rnd = random.Random(1)
SS = sum(cells(rnd.choice(slice_pool), rnd.choice(slice_pool)) for _ in range(200000)) / 200000.0
print('  expected cells for a slice x slice comparison: %.0f' % SS)

PAIRS = []

def predict(kwname):
    tasks = run_vd.select_tasks([], [])
    seen = {}
    per_cfg = collections.OrderedDict((c, {'cmp': 0.0, 'vp': 0.0, 'nwfg': 0, 'pairs': 0}) for c in CFGS)
    ratio = {'ASW_fix_diff': 1011.0 / 1487.0, 'ASW_fix_diff_e01': 389.0 / 1487.0}   # fraction of compares kept (first-5 run)
    for t in tasks:
        cve, ver, fn = t['cve'], t['version'], t['function']
        t_func, t_cfg, _ = run_vd.find_t_files(ver, t['src_file'], fn)
        meta = run_vd.read_meta(cve)
        vdir = os.path.join(run_vd.DATA, 'vuln', cve)
        for c in CFGS:
            mode = 'full' if c == 'A' else 'sliced'
            T = wfg_list(t_cfg, t_func, t_func, mode)
            if (c, cve) not in seen:
                seen[(c, cve)] = (wfg_list(os.path.join(vdir, 'V.cfg'), os.path.join(vdir, 'V.c'), meta['v_func_file'], mode),
                                  wfg_list(os.path.join(vdir, 'P.cfg'), os.path.join(vdir, 'P.c'), meta['p_func_file'], mode))
                V, P = seen[(c, cve)]
                if c.startswith('ASW_fix_diff'):
                    per_cfg[c]['vp'] += ALPHA * 2 * sum(cost_pair(v, p) for v in V for p in P)
                per_cfg[c]['nwfg'] += len(V) + len(P)
            V, P = seen[(c, cve)]
            cl = sum(cost_pair(a, b) for a in T for b in V) + sum(cost_pair(a, b) for a in T for b in P)
            cl *= ratio.get(c, 1.0)
            per_cfg[c]['cmp'] += (ALPHA_A if c == 'A' else ALPHA) * cl
            if c == 'ASW_fix':
                PAIRS.append((kwname, cve, ver, len(T), len(V), len(P), ALPHA * cl))
            per_cfg[c]['nwfg'] += len(T)
            per_cfg[c]['pairs'] += 1
    return per_cfg

import subprocess
GEN_S = {'A': 0.023, 'else': 0.056}      # seconds per generated WFG, first-5 run (a4_wfg_gen_time.csv); WFG cache is per config
LOAD_S = 0.0     # per-pair load overhead is < 2% in the first-5 logs (wall 30.4 s vs time_s 29.9 s for ASW_fix)
out = {}
for kwname, kwfile in (('kw5', None), ('kw27', os.path.join(run_vd.DATA, 'keywords.txt'))):
    if kwfile:
        import sensitive_parse
        sensitive_parse.keywords = [l.strip() for l in open(kwfile) if l.strip() and not l.startswith('#')]
    else:
        import sensitive_parse
        sensitive_parse.keywords = ["memcpy", "strcpy", "read", "free", "buf"]
    pc = predict(kwname)
    out[kwname] = pc
    print('\nPREDICTION %s (139 pairs x 6 configs = 834 rows)' % kwname)
    print('  %-17s %9s %9s %9s %9s' % ('config', 'compare s', 'V x P s', 'gen s', 'total s'))
    tot = {}
    for c, d in pc.items():
        gen = d['nwfg'] * (GEN_S['A'] if c == 'A' else GEN_S['else'])
        tot[c] = d['cmp'] + d['vp'] + gen
        print('  %-17s %9.0f %9.0f %9.0f %9.0f' % (c, d['cmp'], d['vp'], gen, tot[c]))
    cpu = sum(tot.values())
    # wall with J parallel workers: longest-processing-time-first list scheduling
    for J in (1, 2, 3):
        loads = [0.0] * J
        for c in sorted(tot, key=lambda k: -tot[k]):
            i = loads.index(min(loads)); loads[i] += tot[c]
        print('  CPU total %.0f s = %.2f h | wall with --jobs %d: %.0f s = %.2f h' % (cpu, cpu / 3600.0, J, max(loads), max(loads) / 3600.0))

with open(os.path.join(R, 'logs', 'b5_cost_pairs_ASW_fix%s.csv' % ('_o2' if os.environ.get('B5_DEDUP') == '1' else '')), 'w') as fd:
    w = csv.writer(fd, lineterminator='\n'); w.writerow(['kwset', 'cve', 'version', 'n_T', 'n_V', 'n_P', 'pred_compare_s'])
    for r in PAIRS: w.writerow(list(r[:6]) + ['%.2f' % r[6]])

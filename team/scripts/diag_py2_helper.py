#!/usr/bin/python2.7
# -*- coding: utf-8 -*-
# Read-only helper for diag_scores.py. Calls the ORIGINAL functions, nothing is changed:
#   vp    : sim(V_wfg_i, P_wfg_j) with cfgcmp.compare_wfg, under the env of a config
#   slice : lines returned by slicing() with weight > 0 for given (function file, root line)
# usage: python2.7 diag_py2_helper.py {vp|slice} CONFIG IN.json OUT.json
from __future__ import print_function
import os, sys, json
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
import run_vd
mode, config, fin, fout = sys.argv[1:5]
os.environ.update(run_vd.worker_env(config, None, os.path.join(REPO, 'team', 'results', 'wfg_cache')))
os.chdir(os.path.join(REPO, 'WFGParse'))     # trap 1
sys.path.insert(0, REPO)
inp = json.load(open(fin))
out = {}
if mode == 'vp':
    from WFGParse.wfg_mngr import load_wfg
    from SimCompare.cfgcmp import compare_wfg
    for cve, d in inp.items():
        V = [load_wfg(f) for f in d['V']]
        P = [load_wfg(f) for f in d['P']]
        out[cve] = [[compare_wfg(v, p) for p in P] for v in V]
elif mode == 'vpraw':
    # unrounded sim: shadow the builtin round() inside the cfgcmp module namespace (original code untouched),
    # and verify round(raw, 3) == the normal compare_wfg value for every cell.
    from WFGParse.wfg_mngr import load_wfg
    import SimCompare.cfgcmp as cc
    for cve, d in inp.items():
        V = [load_wfg(f) for f in d['V']]
        P = [load_wfg(f) for f in d['P']]
        norm = [[cc.compare_wfg(v, p) for p in P] for v in V]
        cc.round = lambda x, n=0: x
        raw = [[cc.compare_wfg(v, p) for p in P] for v in V]
        del cc.round
        bad = [(i, j) for i in range(len(V)) for j in range(len(P)) if round(raw[i][j], 3) != norm[i][j]]
        out[cve] = {'raw': [[repr(float(x)) for x in r] for r in raw], 'norm': norm, 'round_mismatch': bad}
elif mode == 'slice':
    from WFGParse.slicing import slicing, get_start_line
    for it in inp:
        rel = it['root'] - get_start_line(it['src']) + 1      # same as get_cfg() under VD_FIX_SLICING=1
        d = slicing(it['src'], rel)
        out[it['wfg']] = sorted(l for l, w in d.items() if w > 0)
json.dump(out, open(fout, 'w'))

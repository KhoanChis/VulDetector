#!/usr/bin/python2.7
# -*- coding: utf-8 -*-
# Read-only helper of error_groups_sensitivity.py (rule (2)). Calls the ORIGINAL compare_wfg; nothing is changed.
# Unrounded similarity: `round` is shadowed inside the module SimCompare.cfgcmp only (same device as diag_py2_helper.py).
# For every cell the helper checks round(raw, 3) == stored matrix value (python2 round, the one compare_wfg used).
# usage: python2.7 raw_similarity_py2.py CONFIG IN.json OUT.json
#   IN : {"task id": [[t_wfg_path, x_wfg_path, stored_rounded_value], ...], ...}
#   OUT: {"raw": {"task id": [repr(raw), ...]}, "mismatch": [[task id, cell index, repr(raw), stored], ...]}
from __future__ import print_function
import os, sys, json
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
import run_vd
config, fin, fout = sys.argv[1:4]
os.environ.update(run_vd.worker_env(config, None, os.path.join(REPO, 'team', 'results', 'wfg_cache')))
os.chdir(os.path.join(REPO, 'WFGParse'))     # trap 1
sys.path.insert(0, REPO)
from WFGParse.wfg_mngr import load_wfg
import SimCompare.cfgcmp as cc
inp = json.load(open(fin))
cache = {}


def get(path):
    if path not in cache:
        cache[path] = load_wfg(path)
    return cache[path]


cc.round = lambda x, n=0: x
out, bad = {}, []
for tid, cells in inp.items():
    vals = []
    for i, (tp, xp, stored) in enumerate(cells):
        raw = cc.compare_wfg(get(tp), get(xp))
        vals.append(repr(float(raw)))
        if round(raw, 3) != stored:
            bad.append([tid, i, repr(float(raw)), stored])
    out[tid] = vals
json.dump({'raw': out, 'mismatch': bad}, open(fout, 'w'))
print('config %s: %d tasks, %d cells, %d mismatches' % (config, len(inp), sum(len(v) for v in out.values()), len(bad)))

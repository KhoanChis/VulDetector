#!/usr/bin/python2.7
# -*- coding: utf-8 -*-
# B5 step 1: count root lines / root nodes for T, V, P of the dataset WITHOUT generating WFGs.
# Uses the ORIGINAL code: SenLocate/sensitive_parse (keywords via VD_KEYWORDS, str.find), WFGParse.code2graph.build_CFG
# (full CFG, no slicing) and find_bid_by_fixedline (root line -> node). No clang call, no WFG file.
#   VD_KEYWORDS=<file or unset> python2.7 scripts/count_root_lines.py <kwset_name> > out.tsv
# columns: kwset role cve version function n_lines n_nodes n_not_in_cfg n_wfg_run
#   n_lines      = sensitive lines (= number of WFGs that run_vd.py generates; 0 lines -> 1 full-graph WFG)
#   n_nodes      = distinct root nodes after dedup (roots outside the CFG all count as ONE 'full graph' key)
#   n_not_in_cfg = root lines that are in no CFG node (comment lines, trap in A0 'root not in CFG')
#   n_wfg_run    = max(1, n_lines)
from __future__ import print_function
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
os.environ.setdefault('VD_WFG_DIR', '/tmp/b5_roots_unused/')
os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.dont_write_bytecode = True
os.chdir(os.path.join(REPO, 'WFGParse'))
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)
import run_vd                                          # select_tasks, find_t_files, read_meta (no side effects at import)
from WFGParse.code2graph import cfg_dump, build_CFG, find_bid_by_fixedline
from WFGParse.slicing import get_start_line
from sensitive_parse import extract_sensitive_lines    # SenLocate is on sys.path via code2graph


def one(role, cve, version, function, cfg_path, src_path, start_name):
    lines = extract_sensitive_lines(src_path)
    start = get_start_line(start_name)
    cfg = build_CFG(cfg_dump(cfg_path), [], {})
    keys, outside = set(), 0
    for l in lines:
        bid = find_bid_by_fixedline(cfg, l + start - 1, [])
        if not bid:                       # same test as get_subcfg: None (and node 0) -> whole graph
            outside += 1
            keys.add('FULL')
        else:
            keys.add(bid)
    if not lines:
        keys.add('FULL')
    return [role, cve, version, function, len(lines), len(keys), outside, max(1, len(lines))]


def main():
    kwset = sys.argv[1]
    tasks = run_vd.select_tasks([], [])
    rows, seen_vp = [], set()
    for t in tasks:
        cve, version, function = t['cve'], t['version'], t['function']
        t_func, t_cfg, _ = run_vd.find_t_files(version, t['src_file'], function)
        rows.append(one('T', cve, version, function, t_cfg, t_func, t_func))
        if cve not in seen_vp:
            seen_vp.add(cve)
            meta = run_vd.read_meta(cve)
            vdir = os.path.join(run_vd.DATA, 'vuln', cve)
            rows.append(one('V', cve, '-', function, os.path.join(vdir, 'V.cfg'), os.path.join(vdir, 'V.c'), meta['v_func_file']))
            rows.append(one('P', cve, '-', function, os.path.join(vdir, 'P.cfg'), os.path.join(vdir, 'P.c'), meta['p_func_file']))
    n_t = sum(1 for r in rows if r[0] == 'T')
    if n_t != len(tasks) or len(seen_vp) != len(set(t['cve'] for t in tasks)) or len(rows) != n_t + 2 * len(seen_vp):
        sys.exit('FAIL: row count mismatch')
    for r in rows:
        print('\t'.join([kwset] + [str(x) for x in r]))


if __name__ == '__main__':
    main()

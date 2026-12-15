#!/usr/bin/python2.7
# -*- coding: utf-8 -*-
# O2 limits, count only (no WFG, no clang). Uses the original sensitive_parse (str.find) and build_CFG/find_bid_by_fixedline.
#   VD_KEYWORDS=<file or unset> python2.7 scripts/b5_o2_limits.py <kwset> [--examples N] > out.tsv  (summary on stderr-free stdout)
# For every T/V/P of the dataset:
#   (1) root lines in no CFG node, split into 'comment' (the keyword matches only inside a comment: after removing
#       comments no keyword is left on the line) and 'code' (a keyword still matches in the code part: declaration,
#       signature, preprocessor, a line the CFG dump does not cover).
#   (2) per root-node group (the O2 rule of run_vd.py --dedup): is the representative decided by a TIE?
#       tie = the group has >= 2 root lines and >= 2 of them share the highest TF x DF score (kw_scores.csv);
#       the smallest line number then decides. 'all-zero' = every line of the group has score 0.
from __future__ import print_function
import os, sys, csv
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
os.environ.setdefault('VD_WFG_DIR', '/tmp/b5_roots_unused/')
os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.dont_write_bytecode = True
os.chdir(os.path.join(REPO, 'WFGParse'))
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)
import run_vd
from WFGParse.code2graph import cfg_dump, build_CFG, find_bid_by_fixedline
from WFGParse.slicing import get_start_line
import sensitive_parse as sp
from sensitive_parse import extract_sensitive_lines


def load_scores():
    sc = {}
    with open(os.path.join(REPO, 'team', 'data', 'b5', 'kw_scores.csv')) as fd:
        for r in csv.DictReader(fd):
            sc[r['keyword']] = int(r['score'])
    miss = [k for k in sp.keywords if k not in sc]
    if miss:
        sys.exit('FAIL: keywords without score: %r' % miss)
    return sc


def strip_comments(lines):
    """Return the lines with /* */ and // comments removed (state kept across lines; string literals respected)."""
    out, in_block = [], False
    for ln in lines:
        res, i, n, instr = [], 0, len(ln), None
        while i < n:
            c = ln[i]
            if in_block:
                if ln.startswith('*/', i):
                    in_block = False
                    i += 2
                else:
                    i += 1
                continue
            if instr:
                res.append(c)
                if c == '\\' and i + 1 < n:
                    res.append(ln[i + 1])
                    i += 2
                    continue
                if c == instr:
                    instr = None
                i += 1
                continue
            if ln.startswith('/*', i):
                in_block = True
                i += 2
                continue
            if ln.startswith('//', i):
                break
            if c in '"\'':
                instr = c
            res.append(c)
            i += 1
        out.append(''.join(res))
    return out


def one(role, cve, version, function, cfg_path, src_path, start_name, scores, tot, examples):
    with open(src_path) as fd:
        text = fd.read().split('\n')
    code = strip_comments(text)
    lines = extract_sensitive_lines(src_path)
    start = get_start_line(start_name)
    cfg = build_CFG(cfg_dump(cfg_path), [], {})
    groups = {}
    for l in lines:
        bid = find_bid_by_fixedline(cfg, l + start - 1, [])
        key = bid if bid else 'FULL'
        sc = sum(scores[k] for k in sp.keywords if text[l - 1].find(k) >= 0)
        groups.setdefault(key, []).append((l, sc))
        tot['lines'] += 1
        if not bid:
            tot['out'] += 1
            kind = 'code' if any(code[l - 1].find(k) >= 0 for k in sp.keywords) else 'comment'
            tot['out_' + kind] += 1
            if kind == 'code':
                examples.append((role, cve, version, function, l + start - 1, text[l - 1].strip()[:90]))
    for key, g in groups.items():
        tot['groups'] += 1
        if key == 'FULL':
            tot['groups_full'] += 1
        if len(g) >= 2:
            tot['groups_ge2'] += 1
            top = max(s for _, s in g)
            if sum(1 for _, s in g if s == top) >= 2:
                tot['tie'] += 1
                if key == 'FULL':
                    tot['tie_full'] += 1
            if top == 0:
                tot['allzero'] += 1
    tot['funcs'] += 1
    tot['funcs_noroot'] += 0 if lines else 1


def main():
    kwset = sys.argv[1]
    nex = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[2] == '--examples' else 10
    scores = load_scores()
    tasks = run_vd.select_tasks([], [])
    tots = {r: dict.fromkeys(['lines', 'out', 'out_comment', 'out_code', 'groups', 'groups_full', 'groups_ge2', 'tie', 'tie_full', 'allzero', 'funcs', 'funcs_noroot'], 0) for r in ('T', 'VP')}
    examples, seen = [], set()
    for t in tasks:
        cve, version, function = t['cve'], t['version'], t['function']
        t_func, t_cfg, _ = run_vd.find_t_files(version, t['src_file'], function)
        one('T', cve, version, function, t_cfg, t_func, t_func, scores, tots['T'], examples)
        if cve not in seen:
            seen.add(cve)
            meta = run_vd.read_meta(cve)
            vdir = os.path.join(run_vd.DATA, 'vuln', cve)
            one('V', cve, '-', function, os.path.join(vdir, 'V.cfg'), os.path.join(vdir, 'V.c'), meta['v_func_file'], scores, tots['VP'], examples)
            one('P', cve, '-', function, os.path.join(vdir, 'P.cfg'), os.path.join(vdir, 'P.c'), meta['p_func_file'], scores, tots['VP'], examples)
    if tots['T']['funcs'] != len(tasks) or tots['VP']['funcs'] != 2 * len(seen):
        sys.exit('FAIL: function count mismatch')
    for r in ('T', 'VP'):
        t = tots[r]
        if t['out'] != t['out_comment'] + t['out_code']:
            sys.exit('FAIL: split mismatch')
        print('\t'.join([kwset, r] + [k + '=' + str(t[k]) for k in sorted(t)]))
    for e in examples[:nex]:
        print('EXAMPLE\t%s\t%s' % (kwset, '\t'.join(str(x) for x in e)))
    print('N_CODE_OUTSIDE_TOTAL\t%s\t%d' % (kwset, len(examples)))


if __name__ == '__main__':
    main()

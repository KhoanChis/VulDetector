#!/usr/bin/python2.7
# -*- coding: utf-8 -*-
# A4: run VulDetector on (CVE, version) pairs and write scores.csv.
#
#   scores.csv columns (contract with C): method,config,cve,version,sim_v,sim_p,n_wfg_t,time_s
#
# Design (see CLAUDE.md, A4):
#   * one worker process per config; each worker gets its own environment (VD_USE_WEIGHT,
#     VD_FIX_SLICING, VD_WFG_DIR, and the four depth/ratio variables so that /tmp/weight is ignored);
#   * WFGs are cached on disk, per config / keyword set / role (V, P, T/<version>);
#   * sim(T,X) = max over all pairs (WFG of T, WFG of X), each pair compared by cfgcmp.compare_wfg
#     on WFGs that are always LOADED from the cache file (so the command line
#     `python2.7 cfgcmp.py <wfg1> <wfg2>` reproduces every cell of the matrix);
#   * time_s = time spent in compare_wfg for sim_v and sim_p (WFG generation is NOT included,
#     because it is cached; generation times go to results/a4_wfg_gen_time.csv);
#   * for configs with USE_WEIGHT=1 and slicing, every WFG is checked for nodes that have code
#     lines but weight 0 (count + WARN lines in the log, rows in results/logs/a4_weight_check.csv).
#
# Python 2 on purpose: it imports the original code (networkx 1.11). Run from anywhere.
from __future__ import print_function, division
import os
import sys
import csv
import json
import time
import shutil
import hashlib
import argparse
import subprocess
import traceback
import collections

HERE = os.path.dirname(os.path.abspath(__file__))
TEAM = os.path.dirname(HERE)
REPO = os.path.dirname(TEAM)
DATA = os.path.join(TEAM, 'data')
RESULTS = os.path.join(TEAM, 'results')
LOGS = os.path.join(RESULTS, 'logs')
DEFAULT_CACHE = os.path.join(RESULTS, 'wfg_cache')
DEFAULT_OUT = os.path.join(RESULTS, 'scores.csv')
MATRIX_DIR = os.path.join(RESULTS, 'matrix')
GEN_TIME_CSV = os.path.join(RESULTS, 'a4_wfg_gen_time.csv')
WEIGHT_CHECK_CSV = os.path.join(LOGS, 'a4_weight_check.csv')

METHOD = 'vd'
GEN_COLS = ['config', 'role', 'cve', 'version', 'cfg', 'n_wfg', 'gen_s', 'cached', 'tag']   # tag '' = runs before --tag existed (kw5, no dedup)
WC_COLS = ['config', 'role', 'cve', 'version', 'wfg', 'n_nodes', 'n_code_nodes', 'n_code_w0', 'max_weight', 'tag']
DEFAULT_KW_SCORES = os.path.join(DATA, 'b5', 'kw_scores.csv')
SCORE_COLS = ['method', 'config', 'cve', 'version', 'sim_v', 'sim_p', 'n_wfg_t', 'time_s', 'blind']

# Default WFG parameters. Every worker receives all four values so config.load_weight()
# ignores any stale /tmp/weight (trap 3).
PARAM_ENV = collections.OrderedDict([
    ('VD_PRED_DEPTH', '5'), ('VD_SUCC_DEPTH', '5'),
    ('VD_PRED_RATIO', '0.85'), ('VD_SUCC_RATIO', '0.85')])

CONFIGS = collections.OrderedDict([
    # full graph, no slicing
    ('A',        {'mode': 'full',   'env': {'VD_USE_WEIGHT': '0'}}),
    # sliced (sub-CFG around the keyword lines), no weights
    ('AS',       {'mode': 'sliced', 'env': {'VD_USE_WEIGHT': '0'}}),
    # sliced + weights, original code (line-number bug of trap 11 present)
    ('ASW_orig', {'mode': 'sliced', 'env': {'VD_USE_WEIGHT': '1'}}),
    # sliced + weights, after the A0 fix
    ('ASW_fix',  {'mode': 'sliced', 'env': {'VD_USE_WEIGHT': '1', 'VD_FIX_SLICING': '1'}}),
    # ASW_fix + comparison against the patch at WFG level (CLAUDE.md, A4; fixed 15/12):
    # copy = pair (V_i, P_j) with UNROUNDED sim >= 1 - eps; V' / P' = WFGs without a copy on the other side;
    # sim_v = max(T x V'), sim_p = max(T x P'); V' or P' empty -> use the full sets for both, blind = 1.
    ('ASW_fix_diff',     {'mode': 'sliced', 'env': {'VD_USE_WEIGHT': '1', 'VD_FIX_SLICING': '1'}, 'diff_eps': 0.0}),
    ('ASW_fix_diff_e01', {'mode': 'sliced', 'env': {'VD_USE_WEIGHT': '1', 'VD_FIX_SLICING': '1'}, 'diff_eps': 0.01}),
])


def kw_tag(keywords):
    if not keywords:
        return 'kw5'
    with open(keywords, 'rb') as fd:
        return 'kw_' + hashlib.sha1(fd.read()).hexdigest()[:8]


def worker_env(config, keywords, cache_root, dedup=False, kw_scores='', param_env=None):
    env = dict((k, v) for k, v in os.environ.items() if not k.startswith('VD_'))
    env['PYTHONDONTWRITEBYTECODE'] = '1'   # do not rewrite the tracked .pyc files of the original code
    env['PYTHONPATH'] = os.pathsep.join(x for x in (REPO, env.get('PYTHONPATH', '')) if x)
    env.update(param_env or PARAM_ENV)
    env.update(CONFIGS[config]['env'])
    env['VD_WFG_DIR'] = os.path.join(cache_root, config + '_' + kw_tag(keywords) + ('_o2' if dedup else '')) + '/'
    if dedup:
        env['VD_DEDUP'] = '1'            # not read by the original code; recorded in logs and matrices
    if keywords:
        env['VD_KEYWORDS'] = os.path.abspath(keywords)
    return env


def vd_env_subset(env):
    return collections.OrderedDict(sorted((k, v) for k, v in env.items() if k.startswith('VD_')))


# --------------------------------------------------------------------------- data

def read_csv(path):
    with open(path, 'rb') as fd:
        return list(csv.DictReader(fd))


def select_tasks(cves, versions):
    """Present (CVE, version) pairs from labels.csv, joined with dataset.csv."""
    dataset = collections.OrderedDict((r['cve'], r) for r in read_csv(os.path.join(DATA, 'dataset.csv')))
    tasks = []
    for r in read_csv(os.path.join(DATA, 'labels.csv')):
        if r['t_present'] != '1':
            continue
        if cves and r['cve'] not in cves:
            continue
        if versions and r['version'] not in versions:
            continue
        if r['cve'] not in dataset:
            raise SystemExit('labels.csv has CVE not in dataset.csv: ' + r['cve'])
        d = dataset[r['cve']]
        tasks.append({'cve': r['cve'], 'version': r['version'],
                      'src_file': d['src_file'], 'function': d['function']})
    return tasks


def find_t_files(version, src_file, function):
    """T = same function name in the test version; prefer src_file, else search the whole tree."""
    fdir = os.path.join(DATA, 'func', version)
    cdir = os.path.join(DATA, 'cfg', version)
    base = os.path.basename(src_file)
    names = []
    for n in os.listdir(fdir):
        if not n.endswith('.c') or '#small#' not in n:
            continue
        prefix = n[:-2].rsplit('#', 1)[0]          # <file>#small#<func>
        fpart, func = prefix.split('#small#', 1)
        if func.lower() == function.lower():   # extract_func lowercases function names in file names (ASN1_TYPE_cmp -> asn1_type_cmp)
            names.append(n)
    same = [n for n in names if n.startswith(base + '#')]
    pick = same if same else names
    if len(pick) != 1:
        raise RuntimeError('T function file for %s/%s in %s: %d candidates %r'
                           % (function, src_file, version, len(pick), pick))
    fname = pick[0]
    cfg_name = fname.split('#small#')[0] + '#' + function
    cfg_path = os.path.join(cdir, cfg_name)
    if not os.path.exists(cfg_path):
        raise RuntimeError('T CFG missing: ' + cfg_path)
    return os.path.join(fdir, fname), cfg_path, (fname.split('#small#')[0] != base)


def read_meta(cve):
    meta = {}
    with open(os.path.join(DATA, 'vuln', cve, 'meta.txt')) as fd:
        for line in fd:
            if '=' in line:
                k, v = line.rstrip('\n').split('=', 1)
                meta[k] = v
    return meta


# --------------------------------------------------------------------------- worker

class Worker(object):
    def __init__(self, args):
        self.args = args
        self.config = args.worker
        self.spec = CONFIGS[self.config]
        self.cache = os.environ['VD_WFG_DIR']
        # Original code relies on relative paths: stay in WFGParse (trap 1).
        os.chdir(os.path.join(REPO, 'WFGParse'))
        sys.path.insert(0, REPO)
        import config
        from WFGParse.code2graph import code2graph, cfg_dump, build_CFG, find_bid_by_fixedline
        from WFGParse.slicing import get_start_line
        from WFGParse.wfg_mngr import load_wfg
        from SimCompare.cfgcmp import compare_wfg
        from sensitive_parse import extract_sensitive_lines  # SenLocate is on sys.path via code2graph
        import sensitive_parse
        self.sp = sensitive_parse
        self.cfg_dump, self.build_CFG, self.find_bid = cfg_dump, build_CFG, find_bid_by_fixedline
        self.config_mod = config
        self.code2graph = code2graph
        self.get_start_line = get_start_line
        self.load_wfg = load_wfg
        self.compare_wfg = compare_wfg
        self.extract_sensitive_lines = extract_sensitive_lines
        self.gen_rows = []
        self.weight_rows = []
        self.dedup = bool(args.dedup)
        self.dedup_rows = []             # (role, cve, version, before, after, outside)
        self.kw_scores = load_kw_scores(args.kw_scores, sensitive_parse.keywords) if self.dedup else {}
        import SimCompare.cfgcmp as cfgcmp_mod
        self.cfgcmp_mod = cfgcmp_mod
        self.diff_eps = self.spec.get('diff_eps')       # None for the four plain configs
        self.vp_cache = {}                               # cve -> (raw V x P matrix, time)
        self.fix_only = (os.environ.get('VD_FIX_SLICING') == '1')
        self.use_weight = (os.environ.get('VD_USE_WEIGHT', '1') == '1')

    # -- O2 (paper, Section IV-B): one root line per root node
    def dedup_plan(self, cfg_path, src_path):
        """Return (all root lines, kept root lines, n_outside), lines relative to the function file.
        Root lines in the same root node of the full CFG form a group; the kept line is the one with the highest
        sum of TF x DF (data/b5/kw_scores.csv) over the keywords that match the line (str.find, ALL keywords, not only
        the first); ties -> the smallest line number (the paper picks at random; fixed here to be reproducible).
        Root lines that are in no CFG node (comment lines; get_subcfg would use the whole graph) form ONE group."""
        lines = self.extract_sensitive_lines(src_path)
        if not lines:
            return lines, lines, 0
        start = self.get_start_line(src_path)
        with open(src_path, 'r') as fd:
            text = fd.readlines()
        cfg = self.build_CFG(self.cfg_dump(cfg_path), [], {})
        best, outside = {}, 0
        for l in lines:
            bid = self.find_bid(cfg, l + start - 1, [])
            key = bid if bid else 'FULL'          # same test as get_subcfg: no node (or node 0) -> whole graph
            if not bid:
                outside += 1
            score = sum(self.kw_scores[k] for k in self.sp.keywords if text[l - 1].find(k) >= 0)
            cand = (-score, l)
            if key not in best or cand < best[key]:
                best[key] = cand
        keep = sorted(c[1] for c in best.values())
        return lines, keep, outside

    # -- WFG generation / cache
    def ensure_wfgs(self, role_dir, cfg_path, src_path, keep=None):
        """Return (list of absolute WFG file paths, gen_seconds, from_cache)."""
        dest = os.path.join(self.cache, role_dir)
        if not os.path.isdir(dest):
            os.makedirs(dest)
        base = os.path.basename(cfg_path)
        manifest = os.path.join(dest, base + '.manifest')
        if os.path.exists(manifest):
            with open(manifest) as fd:
                names = [l.strip() for l in fd if l.strip()]
            if names and all(os.path.exists(os.path.join(dest, n)) for n in names):
                return [os.path.join(dest, n) for n in names], 0.0, True
        self.config_mod.WFG_DIR = dest + '/'   # code2graph reads config.WFG_DIR at call time
        t0 = time.time()
        if self.spec['mode'] == 'full':
            wfgs = self.code2graph(cfg_path, 'no', '-1')
            names = [base + '_-1']
        else:
            lines = self.extract_sensitive_lines(src_path) if keep is None else keep
            start = self.get_start_line(src_path)
            names = [base + '_' + str(l + start - 1) for l in lines] or [base + '_-1']
            if keep is None or not keep:
                wfgs = self.code2graph(cfg_path, src_path, '-1')
            else:                       # --dedup: one code2graph call per kept root line (same WFG as the '-1' path gives)
                wfgs = []
                for l in keep:
                    wfgs += self.code2graph(cfg_path, src_path, str(l))
        gen = time.time() - t0
        if len(wfgs) != len(names) or not all(os.path.exists(os.path.join(dest, n)) for n in names):
            raise RuntimeError('WFG generation self-check failed for %s: %d graphs, expected files %r'
                               % (cfg_path, len(wfgs), names))
        with open(manifest, 'w') as fd:
            fd.write('\n'.join(names) + '\n')
        return [os.path.join(dest, n) for n in names], gen, False

    def stage_source(self, role_dir, src_path, as_name):
        """Copy a function file next to the cache so that slicing() can write its token dump there."""
        d = os.path.join(self.cache, 'src', role_dir)
        if not os.path.isdir(d):
            os.makedirs(d)
        dst = os.path.join(d, as_name)
        shutil.copyfile(src_path, dst)
        return dst

    def prepare(self, role, key, cfg_path, src_path, as_name, cve, version):
        """role in V/P/T; returns list of WFG file paths."""
        role_dir = role + '/' + key
        staged = self.stage_source(role_dir, src_path, as_name) if self.spec['mode'] == 'sliced' else None
        keep = None
        if self.dedup and staged is not None:
            allv, keep, outside = self.dedup_plan(cfg_path, staged)
            self.dedup_rows.append((role, cve, version, max(1, len(allv)), max(1, len(keep)), outside))
            if role == 'T':
                print('DEDUP T %s %s %s: WFG before=%d after=%d (root lines outside the CFG: %d)'
                      % (self.config, cve, version, max(1, len(allv)), max(1, len(keep)), outside))
        files, gen, cached = self.ensure_wfgs(role_dir, cfg_path, staged, keep)
        if not cached:   # only real generations are timed; a cache hit must not overwrite them
            self.gen_rows.append({'config': self.config, 'role': role, 'cve': cve, 'version': version,
                                  'cfg': os.path.basename(cfg_path), 'n_wfg': len(files),
                                  'gen_s': '%.3f' % gen, 'cached': 0, 'tag': self.args.tag})
        return files

    # -- weight check (USE_WEIGHT=1 with slicing)
    def weight_check(self, role, cve, version, path, g):
        if not self.use_weight or self.spec['mode'] != 'sliced' or self.diff_eps is not None:
            return                      # the diff configs use the same WFGs as ASW_fix: not counted twice
        code_nodes = [n for n in g.nodes() if g.node[n]['blines']]
        w0 = [n for n in code_nodes if g.node[n].get('weight', 0) == 0]
        wmax = max([g.node[n].get('weight', 0) for n in g.nodes()] or [0])
        self.weight_rows.append({'config': self.config, 'role': role, 'cve': cve, 'version': version,
                                 'wfg': os.path.basename(path), 'n_nodes': len(g.nodes()),
                                 'n_code_nodes': len(code_nodes), 'n_code_w0': len(w0),
                                 'max_weight': '%.4f' % wmax, 'tag': self.args.tag})
        if w0 and self.fix_only:   # per-WFG warnings only for ASW_fix; ASW_orig is summarised
            print('WARN weight0: config=%s %s %s %s %s: %d/%d nodes with code lines have weight 0 (nodes %r), max_weight=%.4f'
                  % (self.config, role, cve, version, os.path.basename(path), len(w0), len(code_nodes),
                     sorted(w0), wmax))

    def load_all(self, role, cve, version, files):
        graphs = []
        for f in files:
            g = self.load_wfg(f)
            if g is None:
                raise RuntimeError('cannot load WFG ' + f)
            self.weight_check(role, cve, version, f, g)
            graphs.append(g)
        return graphs

    # -- copy detection V x P (only for the diff configs)
    def vp_raw(self, cve, vg, pg, v_files, p_files):
        """Unrounded sim(V_i, P_j). round() is shadowed inside the cfgcmp module ONLY for this computation
        (compare_wfg rounds only in its final return, checked by grep); every score that goes into
        scores.csv comes from the unshadowed compare_wfg. Verified: round(raw, 3) == normal value."""
        if cve in self.vp_cache:
            return self.vp_cache[cve]
        t0 = time.time()
        norm = [[self.compare_wfg(v, p) for p in pg] for v in vg]
        cc = self.cfgcmp_mod
        cc.round = lambda x, n=0: x
        try:
            raw = [[float(self.compare_wfg(v, p)) for p in pg] for v in vg]
        finally:
            del cc.round
        assert not hasattr(cc, 'round')
        for i in range(len(vg)):
            for j in range(len(pg)):
                if round(raw[i][j], 3) != norm[i][j]:
                    raise RuntimeError('unrounded check failed %s V%d P%d: %r vs %r' % (cve, i, j, raw[i][j], norm[i][j]))
        dt = time.time() - t0
        self.gen_rows.append({'config': self.config, 'role': 'VxP', 'cve': cve, 'version': '-',
                              'cfg': 'V.cfg,P.cfg', 'n_wfg': len(vg) * len(pg), 'gen_s': '%.3f' % dt, 'cached': 0, 'tag': self.args.tag})
        self.vp_cache[cve] = raw
        return raw

    # -- one pair
    def run_pair(self, t):
        cve, version = t['cve'], t['version']
        meta = read_meta(cve)
        vdir = os.path.join(DATA, 'vuln', cve)
        t_func, t_cfg, moved = find_t_files(version, t['src_file'], t['function'])
        if moved:
            print('NOTE %s %s: function found in another file: %s' % (cve, version, os.path.basename(t_func)))
        t_files = self.prepare('T', version, t_cfg, t_func, os.path.basename(t_func), cve, version)
        v_files = self.prepare('V', cve, os.path.join(vdir, 'V.cfg'), os.path.join(vdir, 'V.c'),
                               meta['v_func_file'], cve, version)
        p_files = self.prepare('P', cve, os.path.join(vdir, 'P.cfg'), os.path.join(vdir, 'P.c'),
                               meta['p_func_file'], cve, version)
        tg = self.load_all('T', cve, version, t_files)
        vg = self.load_all('V', cve, version, v_files)
        pg = self.load_all('P', cve, version, p_files)

        blind, extra = 0, {}
        if self.diff_eps is not None:
            raw = self.vp_raw(cve, vg, pg, v_files, p_files)
            thr = 1.0 - self.diff_eps
            vi = [i for i in range(len(vg)) if not any(raw[i][j] >= thr for j in range(len(pg)))]
            pi = [j for j in range(len(pg)) if not any(raw[i][j] >= thr for i in range(len(vg)))]
            if not vi or not pi:
                blind = 1
                vi, pi = list(range(len(vg))), list(range(len(pg)))
            extra = {'eps': self.diff_eps, 'blind': blind, 'V_wfg_all': v_files, 'P_wfg_all': p_files,
                     'V_prime_idx': vi, 'P_prime_idx': pi, 'VP_raw': [[repr(x) for x in r] for r in raw]}
            vg, pg = [vg[i] for i in vi], [pg[j] for j in pi]
            v_files, p_files = [v_files[i] for i in vi], [p_files[j] for j in pi]

        t0 = time.time()
        mv = [[self.compare_wfg(a, b) for b in vg] for a in tg]
        mp = [[self.compare_wfg(a, b) for b in pg] for a in tg]
        elapsed = time.time() - t0
        sim_v = max(max(r) for r in mv)
        sim_p = max(max(r) for r in mp)

        rec = {'config': self.config, 'cve': cve, 'version': version,
               'env': vd_env_subset(os.environ), 'tag': self.args.tag, 'dedup': self.dedup, 'function': t['function'],
               'T_wfg': t_files, 'V_wfg': v_files, 'P_wfg': p_files,
               'M_V': mv, 'M_P': mp, 'sim_v': sim_v, 'sim_p': sim_p, 'time_s': elapsed}
        rec.update(extra)
        mdir = os.path.join(MATRIX_DIR, self.args.tag, self.config) if self.args.tag else os.path.join(MATRIX_DIR, self.config)
        if not os.path.isdir(mdir):
            os.makedirs(mdir)
        with open(os.path.join(mdir, '%s__%s.json' % (cve, version)), 'w') as fd:
            json.dump(rec, fd, indent=1)
        if self.args.print_matrix:
            for name, files, m in (('V', v_files, mv), ('P', p_files, mp)):
                print('MATRIX %s %s %s sim(T,%s): rows = T WFGs, cols = %s WFGs' % (self.config, cve, version, name, name))
                print('       cols: ' + ' '.join(os.path.basename(f).rsplit('_', 1)[-1] for f in files))
                for f, row in zip(t_files, m):
                    print('  %-8s ' % os.path.basename(f).rsplit('_', 1)[-1] + ' '.join('%.3f' % x for x in row))
        return {'method': METHOD, 'config': self.config, 'cve': cve, 'version': version,
                'sim_v': '%.3f' % sim_v, 'sim_p': '%.3f' % sim_p, 'n_wfg_t': len(t_files),
                'time_s': '%.3f' % elapsed, 'blind': str(blind)}

    def run(self):
        tasks = select_tasks(self.args.cves, self.args.versions)
        rows, failed = [], 0
        for t in tasks:
            t0 = time.time()
            try:
                row = self.run_pair(t)
                rows.append(row)
                print('OK %s %s %s sim_v=%s sim_p=%s n_wfg_t=%s (wall %.1fs)'
                      % (self.config, t['cve'], t['version'], row['sim_v'], row['sim_p'], row['n_wfg_t'], time.time() - t0))
            except Exception:
                failed += 1
                print('FAIL %s %s %s' % (self.config, t['cve'], t['version']))
                traceback.print_exc(file=sys.stdout)
            sys.stdout.flush()
        part = os.path.join(self.args.part_dir, 'scores_%s.csv' % self.config)
        write_csv(part, SCORE_COLS, rows)
        write_csv(os.path.join(self.args.part_dir, 'gen_%s.csv' % self.config), GEN_COLS, self.gen_rows)
        write_csv(os.path.join(self.args.part_dir, 'weight_%s.csv' % self.config), WC_COLS, self.weight_rows)
        if self.weight_rows:
            n_bad = sum(1 for r in self.weight_rows if r['n_code_w0'])
            n_nodes = sum(r['n_code_w0'] for r in self.weight_rows)
            print('WEIGHT-CHECK %s: %d WFG checked, %d WFG with code-line nodes of weight 0, %d such nodes in total'
                  % (self.config, len(self.weight_rows), n_bad, n_nodes))
        if self.dedup:
            for role in ('T', 'V', 'P'):
                sel = [r for r in self.dedup_rows if r[0] == role]
                if sel:
                    print('DEDUP-SUMMARY %s %s: %d functions, WFG before %d (mean %.2f) -> after %d (mean %.2f)'
                          % (self.config, role, len(sel), sum(r[3] for r in sel), sum(r[3] for r in sel) / len(sel),
                             sum(r[4] for r in sel), sum(r[4] for r in sel) / len(sel)))
        print('DONE %s: %d rows, %d failed' % (self.config, len(rows), failed))
        return 1 if failed else 0


# --------------------------------------------------------------------------- csv helpers

def write_csv(path, cols, rows):
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        os.makedirs(d)
    with open(path, 'wb') as fd:
        w = csv.DictWriter(fd, cols, lineterminator='\n')
        w.writeheader()
        for r in rows:
            w.writerow(r)


def load_kw_scores(path, keywords):
    """data/b5/kw_scores.csv (keyword,tf,df,score): global TF x DF of the B5 corpus. Every active keyword must be listed."""
    sc = {}
    for r in read_csv(path):
        sc[r['keyword']] = int(r['score'])
    missing = [k for k in keywords if k not in sc]
    if missing:
        raise SystemExit('FAIL: keywords without a score in %s: %r' % (path, missing))
    return sc


def append_csv(path, cols, rows, key):
    """Merge rows into a CSV, replacing rows with the same key (idempotent re-runs)."""
    old = []
    if os.path.exists(path):
        old = read_csv(path)
    new_keys = set(tuple(str(r.get(k, '')) for k in key) for r in rows)
    for r in old:
        r.setdefault('tag', '')                # rows written before the tag column existed
    kept = [r for r in old if tuple(r.get(k, '') for k in key) not in new_keys]
    write_csv(path, cols, kept + rows)


# --------------------------------------------------------------------------- parent

def parent(args):
    configs = args.configs.split(',')
    for c in configs:
        if c not in CONFIGS:
            raise SystemExit('unknown config ' + c)
    if args.dedup and not args.tag:
        raise SystemExit('--dedup needs --tag (otherwise it would overwrite the legacy matrices and logs)')
    if args.pred_depth < 1 or args.succ_depth < 1:
        raise SystemExit('predecessor/successor depth must be >= 1')
    if not (0 < args.pred_ratio <= 1) or not (0 < args.succ_ratio <= 1):
        raise SystemExit('predecessor/successor ratio must be in (0, 1]')
    param_env = collections.OrderedDict([
        ('VD_PRED_DEPTH', str(args.pred_depth)), ('VD_SUCC_DEPTH', str(args.succ_depth)),
        ('VD_PRED_RATIO', str(args.pred_ratio)), ('VD_SUCC_RATIO', str(args.succ_ratio))])
    tasks = select_tasks(args.cves, args.versions)
    if not tasks:
        raise SystemExit('no (CVE, version) pair selected')
    cache_root = os.path.abspath(args.cache)
    part_dir = os.path.join(cache_root, '_parts' + ('_' + args.tag if args.tag else ''))
    if not os.path.isdir(part_dir):
        os.makedirs(part_dir)
    for c in configs:
        for pat in ('scores_%s.csv', 'gen_%s.csv', 'weight_%s.csv'):
            p = os.path.join(part_dir, pat % c)
            if os.path.exists(p):
                os.remove(p)
    if not os.path.isdir(LOGS):
        os.makedirs(LOGS)
    expected = len(tasks) * len(configs)
    print('pairs=%d configs=%d expected rows=%d jobs=%d cache=%s keywords=%s'
          % (len(tasks), len(configs), expected, args.jobs, cache_root, args.keywords or '(original 5)'))

    running, queue, results = [], list(configs), {}
    while queue or running:
        while queue and len(running) < args.jobs:
            c = queue.pop(0)
            env = worker_env(c, args.keywords, cache_root, args.dedup, args.kw_scores, param_env)
            log_path = os.path.join(LOGS, 'a4_%s%s.log' % (args.tag + '_' if args.tag else '', c))
            cmd = [sys.executable, os.path.abspath(__file__), '--worker', c, '--part-dir', part_dir]
            if args.tag:
                cmd += ['--tag', args.tag]
            if args.dedup:
                cmd += ['--dedup', '--kw-scores', args.kw_scores]
            if args.cves:
                cmd += ['--cves', ','.join(args.cves)]
            if args.versions:
                cmd += ['--versions', ','.join(args.versions)]
            if args.print_matrix:
                cmd.append('--print-matrix')
            logfd = open(log_path, 'w')
            logfd.write('# env: %s\n' % json.dumps(vd_env_subset(env)))
            logfd.flush()
            if not os.path.isdir(args.work_dir):
                os.makedirs(args.work_dir)
            proc = subprocess.Popen(cmd, env=env, stdout=logfd, stderr=subprocess.STDOUT, cwd=args.work_dir)
            print('started worker %s pid=%d log=%s' % (c, proc.pid, log_path))
            running.append((c, proc, logfd))
        time.sleep(0.5)
        for item in list(running):
            c, proc, logfd = item
            if proc.poll() is not None:
                logfd.close()
                results[c] = proc.returncode
                running.remove(item)
                print('worker %s exit=%d' % (c, proc.returncode))

    rows, problems = [], []
    gen_rows, wc_rows = [], []
    for c in configs:
        for pat, acc in (('gen_%s.csv', gen_rows), ('weight_%s.csv', wc_rows)):
            pp = os.path.join(part_dir, pat % c)
            if os.path.exists(pp):
                acc += read_csv(pp)
        if results[c] != 0:
            problems.append('worker %s exit %d' % (c, results[c]))
        p = os.path.join(part_dir, 'scores_%s.csv' % c)
        part = read_csv(p) if os.path.exists(p) else []
        if len(part) != len(tasks):
            problems.append('config %s: %d rows, expected %d' % (c, len(part), len(tasks)))
        rows += part
    if len(rows) != expected:
        problems.append('total rows %d != expected %d' % (len(rows), expected))
    if problems:
        print('SELF-CHECK FAIL: ' + '; '.join(problems))
        print('scores.csv NOT updated')
        return 1
    append_csv(args.gen_csv, GEN_COLS, gen_rows, key=('tag', 'config', 'role', 'cve', 'version', 'cfg'))
    append_csv(args.wc_csv, WC_COLS, wc_rows, key=('tag', 'config', 'role', 'cve', 'version', 'wfg'))
    out = os.path.abspath(args.out)
    cfg_order = dict((c, i) for i, c in enumerate(CONFIGS))
    old = read_csv(out) if os.path.exists(out) else []
    new_keys = set((r['method'], r['config'], r['cve'], r['version']) for r in rows)
    for r in old:
        r.setdefault('blind', '0')          # rows written before the column existed
    kept = [r for r in old if (r['method'], r['config'], r['cve'], r['version']) not in new_keys]
    merged = sorted(kept + rows, key=lambda r: (r['method'], cfg_order.get(r['config'], 99), r['cve'], r['version']))
    write_csv(out, SCORE_COLS, merged)
    print('SELF-CHECK OK: %d rows = %d pairs x %d configs; wrote %s (%d rows total)'
          % (len(rows), len(tasks), len(configs), out, len(merged)))
    return 0


def main():
    ap = argparse.ArgumentParser(description='Run VulDetector (A4) and write scores.csv')
    ap.add_argument('--cves', default='', help='comma-separated CVE ids (default: all in dataset.csv)')
    ap.add_argument('--versions', default='', help='comma-separated test versions (default: all)')
    ap.add_argument('--configs', default=','.join(CONFIGS), help='default: ' + ','.join(CONFIGS))
    ap.add_argument('--keywords', default='', help='keyword file (one per line); default: the 5 original')
    ap.add_argument('--out', default=DEFAULT_OUT)
    ap.add_argument('--cache', default=DEFAULT_CACHE)
    ap.add_argument('--jobs', type=int, default=2, help='parallel config workers (mind free RAM)')
    ap.add_argument('--tag', default='', help='run label (kw5, kw5_o2, kw27_o2...): matrix/log paths and the tag column of the gen-time / weight-check CSV. Empty = legacy paths')
    ap.add_argument('--dedup', action='store_true', help='O2 of the paper: one root line per root node (see Worker.dedup_plan); default off')
    ap.add_argument('--kw-scores', default=DEFAULT_KW_SCORES, help='keyword,tf,df,score table used to pick the root line of a node')
    ap.add_argument('--gen-csv', default=GEN_TIME_CSV)
    ap.add_argument('--wc-csv', default=WEIGHT_CHECK_CSV)
    ap.add_argument('--pred-depth', type=int, default=5, help='WFG predecessor depth (default: 5)')
    ap.add_argument('--succ-depth', type=int, default=5, help='WFG successor depth (default: 5)')
    ap.add_argument('--pred-ratio', type=float, default=0.85, help='WFG predecessor decay ratio (default: 0.85)')
    ap.add_argument('--succ-ratio', type=float, default=0.85, help='WFG successor decay ratio (default: 0.85)')
    ap.add_argument('--work-dir', default=REPO, help='worker cwd; use a private scratch directory for rm *.plist safety')
    ap.add_argument('--print-matrix', action='store_true')
    ap.add_argument('--worker', default='', help=argparse.SUPPRESS)
    ap.add_argument('--part-dir', default='', help=argparse.SUPPRESS)
    args = ap.parse_args()
    args.cves = [c for c in args.cves.split(',') if c]
    args.versions = [v for v in args.versions.split(',') if v]
    if args.worker:
        return Worker(args).run()
    return parent(args)


if __name__ == '__main__':
    sys.exit(main())

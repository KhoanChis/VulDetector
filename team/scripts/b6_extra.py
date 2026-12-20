#!/usr/bin/python3
"""B6 supplement. Read-only: changes no label, parameter, scores.csv or metrics.csv.

RULES (written 2026-12-20 BEFORE this script was first run; the code below is added after this docstring and
must implement exactly these rules; they are not edited after seeing results).

Data: results/scores.csv (official, kw27_o2; the vd rows equal results/person_c/scores.csv), data/labels.csv,
thresholds theta(config, rule) from results/person_c/metrics.csv with split=all. Matrices: results/matrix/kw27_o2.
Rounded values = the 3-decimal values stored in scores.csv.

(1) Error classification.
    Sets: E1 = all FP and all FN of ASW_fix_diff + withP (theta 0.79); E2 = all FN of ASW_fix + withP (theta 0.5).
    withP decision = sim_v >= theta and sim_v > sim_p.
    Every pair of a set goes to EXACTLY ONE group, tested in this priority order:
      G1 blind    : the pair has blind = 1 in the scores row of that same config (ASW_fix rows are always 0).
      G2 tie      : sim_v == sim_p (rounded values equal).
      G3 margin   : 0 < |sim_v - sim_p| <= 0.001 (compared with tolerance 1e-9).
      G4 rest     : all other pairs. Descriptive sub-split of G4 only: (a) sim_v < theta, (b) sim_v >= theta
                    and sim_v < sim_p (the P side wins by more than 0.001).
                    AMENDMENT 2026-12-20, made AFTER the first run (not before): the sub-split is defined for FN only.
                    Reason: the first run stopped on my own assertion (sub-split (a)+(b) == G4 count), which failed for the
                    FP set, because an FP has sim_v > sim_p by construction and fits neither (a) nor (b). The fix changed
                    only the code: the assertion applies to FN and the FP table prints "not defined". The groups G1..G4,
                    their order and every count were not changed by this fix (the failed run had printed nothing from the table).
    Printed per set and per kind (FP / FN): count and share (%) of each group, and the same for the union.
    Descriptive proxy, fixed now: for each group also count pairs with n_wfg_t <= 1 (T has at most one WFG;
    a proxy for "no keyword root line", because a function without root lines gives one full-graph WFG).
    The 6 pairs with blind = 1 (ASW_fix_diff) are listed one by one with: label, sim_v, sim_p, and the
    prediction of ASW_fix_diff withP, ASW_fix_diff noP, ASW_fix withP, ASW_fix noP.

(2) Rounding sensitivity.
    For EVERY vd config (A, AS, ASW_orig, ASW_fix, ASW_fix_diff, ASW_fix_diff_e01), at that config's official
    thresholds from metrics.csv:
      - count pairs with |sim_v - sim_p| <= 0.001, split into exact ties (rounded equal) and 0 < margin <= 0.001;
      - count pairs with |sim_v - theta_rule| <= 0.001 (threshold edge) for rule noP and for rule withP.
    For the pairs counted above compute UNROUNDED sims: sim_raw = max over all cells (T WFG x X WFG of the same
    sets the config used: V', P' for the diff configs) of compare_wfg without its round(.,3) (the name `round`
    is shadowed inside the module SimCompare.cfgcmp of the worker process, as a4_py2_helper.py does; the
    original code is untouched). Only cells with rounded value >= (rounded max - 0.0011) are computed, because
    no other cell can hold the unrounded maximum. Check: round(raw, 3) must equal the stored cell value for
    every computed cell, else exit 1.
    Report ONLY the number of decisions that flip (official decision vs decision with unrounded sims) for
    withP and for noP, per config, and how many raw sims are still exactly tied. The official results stay.

(3) Label sensitivity, named "độ nhạy theo nhãn tranh chấp".
    Labels copy in the scratchpad (labels.csv is never written): the 3 pairs CVE-2015-0205 with versions 1.0.0,
    1.0.0c, 1.0.1 get label 1 (official label 0). Tables for EVERY vd config and the baselines (token, vuddy),
    both rules, two variants:
      A) thresholds kept as in metrics.csv (no re-selection): TP FP TN FN, precision, recall, F1;
      B) thresholds re-selected by exactly the rule of eval.py (sweep 0.50..0.99, best F1, smallest on tie)
         on the modified labels.
    Sanity: with the official labels, variant B must reproduce metrics.csv (split=all) exactly, else exit 1.
    Written to results/b6_label_sensitivity.csv with a column `variant`.
"""

import csv, importlib.util, json, os, subprocess, sys, tempfile
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
TEAM = os.path.dirname(HERE)
MATRIX = os.path.join(TEAM, 'results', 'matrix', 'kw27_o2')
CONFIGS = ('A', 'AS', 'ASW_orig', 'ASW_fix', 'ASW_fix_diff', 'ASW_fix_diff_e01')
DISPUTED = [('CVE-2015-0205', v) for v in ('1.0.0', '1.0.0c', '1.0.1')]
TOL = 1e-9
SCRATCH = os.environ.get('B6_SCRATCH', tempfile.gettempdir())


def load_all():
    labels = {}
    for r in csv.DictReader(open(os.path.join(TEAM, 'data/labels.csv'))):
        if r['t_present'] == '1':
            labels[(r['cve'], r['version'])] = int(r['label'])
    assert len(labels) == 139
    sc = {}
    for r in csv.DictReader(open(os.path.join(TEAM, 'results/scores.csv'))):
        sc[(r['config'], r['cve'], r['version'])] = dict(sv=float(r['sim_v']), sp=float(r['sim_p']),
                                                          blind=int(r['blind']), n=int(r['n_wfg_t']))
    assert len(sc) == 834
    thr = {}
    for r in csv.DictReader(open(os.path.join(TEAM, 'results/person_c/metrics.csv'), newline='')):
        if r['method'] == 'vd' and r['split'] == 'all':
            thr[(r['config'], r['rule'])] = float(r['threshold'])
    return labels, sc, thr


def decide(s, rule, theta):
    return s['sv'] >= theta and (rule == 'noP' or s['sv'] > s['sp'])


def group_of(s):
    if s['blind'] == 1:
        return 'G1 blind'
    if s['sv'] == s['sp']:
        return 'G2 tie'
    if abs(s['sv'] - s['sp']) <= 0.001 + TOL:
        return 'G3 margin<=0.001'
    return 'G4 rest'


def part1(labels, sc, thr):
    print('=' * 100 + '\n(1) ERROR CLASSIFICATION (rule order: blind -> tie -> margin <= 0.001 -> rest)')
    sets = []
    for config, want in (('ASW_fix_diff', ('FP', 'FN')), ('ASW_fix', ('FN',))):
        th = thr[(config, 'withP')]
        for p in sorted(labels):
            s = sc[(config,) + p]
            d = decide(s, 'withP', th)
            kind = 'TP' if d and labels[p] else 'FP' if d else 'FN' if labels[p] else 'TN'
            if kind in want:
                sets.append((config, kind, p, s, th))
    groups = ['G1 blind', 'G2 tie', 'G3 margin<=0.001', 'G4 rest']
    seen = set()
    for config, kind in (('ASW_fix_diff', 'FP'), ('ASW_fix_diff', 'FN'), ('ASW_fix', 'FN')):
        sub = [x for x in sets if x[0] == config and x[1] == kind]
        cnt = Counter(group_of(x[3]) for x in sub)
        n1 = Counter(group_of(x[3]) for x in sub if x[3]['n'] <= 1)
        g4a = sum(1 for x in sub if group_of(x[3]) == 'G4 rest' and x[3]['sv'] < x[4])
        g4b = sum(1 for x in sub if group_of(x[3]) == 'G4 rest' and x[3]['sv'] >= x[4] and x[3]['sv'] < x[3]['sp'])
        assert sum(cnt.values()) == len(sub)
        assert kind == 'FP' or g4a + g4b == cnt['G4 rest']   # the sub-split is defined for FN only (an FP has sim_v > sim_p)
        print('\n%s + withP (theta %.2f), %s: %d pairs' % (config, sub[0][4] if sub else thr[(config, 'withP')], kind, len(sub)))
        for g in groups:
            print('   %-18s %3d  %5.1f%%   (with n_wfg_t <= 1: %d)' % (g, cnt[g], 100.0 * cnt[g] / len(sub) if sub else 0, n1[g]))
        if kind == 'FN':
            print('   G4 sub-split: (a) sim_v < theta: %d ; (b) sim_v >= theta and sim_v < sim_p: %d' % (g4a, g4b))
        else:
            print('   G4 sub-split: not defined for FP (an FP has sim_v > sim_p by construction)')
    for config, th_kind in (('ASW_fix_diff', 'FP+FN'), ('ASW_fix', 'FN')):
        sub = [x for x in sets if x[0] == config]
        cnt = Counter(group_of(x[3]) for x in sub)
        n1 = Counter(group_of(x[3]) for x in sub if x[3]['n'] <= 1)
        print('\n%s + withP, ALL errors in scope (%s): %d pairs' % (config, th_kind, len(sub)))
        for g in groups:
            print('   %-18s %3d  %5.1f%%   (with n_wfg_t <= 1: %d)' % (g, cnt[g], 100.0 * cnt[g] / len(sub), n1[g]))
    out = [dict(config=x[0], kind=x[1], cve=x[2][0], version=x[2][1], label=labels[x[2]], sim_v=x[3]['sv'], sim_p=x[3]['sp'],
                blind=x[3]['blind'], n_wfg_t=x[3]['n'], group=group_of(x[3])) for x in sets]
    path = os.path.join(TEAM, 'results/b6_error_groups.csv')
    with open(path, 'w', newline='') as fd:
        w = csv.DictWriter(fd, fieldnames=list(out[0])); w.writeheader(); w.writerows(out)
    print('\nwrote', path, len(out), 'rows')
    print('\nthe pairs with blind = 1 in ASW_fix_diff (eps 0):')
    bl = [p for p in sorted(labels) if sc[('ASW_fix_diff',) + p]['blind'] == 1]
    assert len(bl) == 6
    for p in bl:
        s, f = sc[('ASW_fix_diff',) + p], sc[('ASW_fix',) + p]
        o = lambda c, rule, ss: ('TP' if labels[p] else 'FP') if decide(ss, rule, thr[(c, rule)]) else ('FN' if labels[p] else 'TN')
        print('   %s %-6s label=%d  diff sim_v=%.3f sim_p=%.3f | diff withP: %s  diff noP: %s | ASW_fix withP: %s  ASW_fix noP: %s' % (
            p[0], p[1], labels[p], s['sv'], s['sp'], o('ASW_fix_diff', 'withP', s), o('ASW_fix_diff', 'noP', s),
            o('ASW_fix', 'withP', f), o('ASW_fix', 'noP', f)))


# ----------------------------------------------------------------------------- part 2
def cells_for(config, p, sv, sp):
    """Cells that can hold the unrounded maximum, for T x V-side and T x P-side."""
    d = json.load(open(os.path.join(MATRIX, config, '%s__%s.json' % p)))
    res = {}
    for side, key, mk in (('V', 'V_wfg', 'M_V'), ('P', 'P_wfg', 'M_P')):
        M = d[mk]
        mx = max(max(r) for r in M)
        assert abs(mx - (sv if side == 'V' else sp)) < 1e-9, (config, p, side, mx)
        cells = []
        for i, row in enumerate(M):
            for j, x in enumerate(row):
                if x >= mx - 0.0011:
                    cells.append([d['T_wfg'][i], d[key][j], x])
        res[side] = cells
    return res


def part2(labels, sc, thr):
    print('\n' + '=' * 100 + '\n(2) ROUNDING SENSITIVITY (|sim_v - sim_p| <= 0.001 and threshold edge <= 0.001)')
    plan = {}
    stats = {}
    for c in CONFIGS:
        thn, thw = thr[(c, 'noP')], thr[(c, 'withP')]
        tie = marg = edge_n = edge_w = 0
        interest = []
        for p in sorted(labels):
            s = sc[(c,) + p]
            m = abs(s['sv'] - s['sp'])
            is_m = m <= 0.001 + TOL
            en = abs(s['sv'] - thn) <= 0.001 + TOL
            ew = abs(s['sv'] - thw) <= 0.001 + TOL
            tie += s['sv'] == s['sp']
            marg += is_m and s['sv'] != s['sp']
            edge_n += en; edge_w += ew
            if is_m or en or ew:
                interest.append(p)
        stats[c] = dict(ties=tie, margin=marg, edge_noP=edge_n, edge_withP=edge_w, interest=len(interest))
        plan[c] = interest
        print('  %-18s decisions with |sim_v-sim_p|<=0.001: %3d (exact ties %3d, 0<margin<=0.001 %2d) | threshold edge: noP %2d, withP %2d | pairs to recompute: %d' % (
            c, tie + marg, tie, marg, edge_n, edge_w, len(interest)))
    # build tasks
    work = {}
    total = 0
    for c in CONFIGS:
        tasks = {}
        for p in plan[c]:
            s = sc[(c,) + p]
            cc_ = cells_for(c, p, s['sv'], s['sp'])
            tasks['%s|%s|V' % p] = cc_['V']; tasks['%s|%s|P' % p] = cc_['P']
            total += len(cc_['V']) + len(cc_['P'])
        work[c] = tasks
    print('  unrounded cells to compute: %d' % total)
    if os.environ.get('B6_PLAN_ONLY'):
        return None
    raw = {}
    for c in CONFIGS:
        fin = os.path.join(SCRATCH, 'b6_raw_in_%s.json' % c); fout = os.path.join(SCRATCH, 'b6_raw_out_%s.json' % c)
        json.dump(work[c], open(fin, 'w'))
        r = subprocess.run(['python2.7', os.path.join(HERE, 'b6_py2_raw.py'), c, fin, fout], capture_output=True, text=True)
        print('  ' + r.stdout.strip().replace('\n', '\n  '))
        if r.returncode != 0:
            sys.exit('FAIL: py2 helper %s\n%s' % (c, r.stderr[-2000:]))
        o = json.load(open(fout))
        if o['mismatch']:
            sys.exit('FAIL: round(raw,3) != stored value for %d cells in %s, e.g. %s' % (len(o['mismatch']), c, o['mismatch'][:3]))
        raw[c] = {k: max(float(x) for x in v) for k, v in o['raw'].items()}
    rows = []
    print('\n  flips of the official decision when sims are NOT rounded (official results unchanged):')
    for c in CONFIGS:
        thn, thw = thr[(c, 'noP')], thr[(c, 'withP')]
        fl = Counter(); rt = 0; ex = []
        for p in plan[c]:
            s = sc[(c,) + p]
            r = dict(sv=raw[c]['%s|%s|V' % p], sp=raw[c]['%s|%s|P' % p], blind=0, n=0)
            rt += r['sv'] == r['sp']
            for rule, th in (('withP', thw), ('noP', thn)):
                a, b = decide(s, rule, th), decide(r, rule, th)
                if a != b:
                    fl[rule] += 1
                    ex.append((rule, p, labels[p], s['sv'], s['sp'], r['sv'], r['sp']))
        n_dec = len(plan[c])
        print('  %-18s withP flips: %2d | noP flips: %2d | raw still exactly tied: %3d (of %d recomputed pairs)' % (c, fl['withP'], fl['noP'], rt, n_dec))
        for e in ex[:6]:
            print('       flip %s %s/%s label=%d  rounded %.3f/%.3f  raw %.6f/%.6f' % ((e[0],) + e[1] + e[2:]))
        rows.append(dict(config=c, **stats[c], withP_flips=fl['withP'], noP_flips=fl['noP'], raw_still_tied=rt))
    path = os.path.join(TEAM, 'results/b6_rounding_sensitivity.csv')
    with open(path, 'w', newline='') as fd:
        w = csv.DictWriter(fd, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print('  wrote', path)
    return rows


# ----------------------------------------------------------------------------- part 3
def part3(labels):
    print('\n' + '=' * 100 + '\n(3) độ nhạy theo nhãn tranh chấp: CVE-2015-0205 at 1.0.0, 1.0.0c, 1.0.1 relabelled 1 (labels.csv untouched)')
    spec = importlib.util.spec_from_file_location('eval_mod', os.path.join(HERE, 'eval.py'))
    ev = importlib.util.module_from_spec(spec); spec.loader.exec_module(ev)
    groups = defaultdict(dict)
    for r in csv.DictReader(open(os.path.join(TEAM, 'results/person_c/scores.csv'), newline='')):
        groups[(r['method'], r['config'])][(r['cve'], r['version'])] = (float(r['sim_v']), float(r['sim_p']))
    metrics = {}
    for r in csv.DictReader(open(os.path.join(TEAM, 'results/person_c/metrics.csv'), newline='')):
        if r['split'] == 'all':
            metrics[(r['method'], r['config'], r['rule'])] = r
    pairs = sorted(labels)
    assert all(p in labels and labels[p] == 0 for p in DISPUTED)
    mod = dict(labels)
    for p in DISPUTED:
        mod[p] = 1
    # sanity: variant B on official labels reproduces metrics.csv
    for (m, c), sc_ in sorted(groups.items()):
        for rule in ('noP', 'withP'):
            rows = [(labels[p], *sc_[p]) for p in pairs]
            t, res = ev.best_threshold(rows, rule)
            ref = metrics[(m, c, rule)]
            got = (t, res[0], res[1], res[2], res[3])
            want = (float(ref['threshold']), int(ref['tp']), int(ref['fp']), int(ref['tn']), int(ref['fn']))
            if got != want:
                sys.exit('FAIL: eval.py rule does not reproduce metrics.csv for %s %s %s: %s != %s' % (m, c, rule, got, want))
    print('  sanity PASS: the eval.py threshold rule reproduces metrics.csv (split=all) for %d (method, config, rule) rows' % len(metrics))
    out = []
    fmt = lambda x: 'NaN' if x != x else '%.3f' % x
    print('  %-8s %-18s %-5s | official (theta, P, R, F1) | A: theta kept, relabelled (TP FP TN FN, P, R, F1) | B: theta re-selected (theta, P, R, F1)' % ('method', 'config', 'rule'))
    for (m, c), sc_ in sorted(groups.items()):
        for rule in ('noP', 'withP'):
            ref = metrics[(m, c, rule)]; th0 = float(ref['threshold'])
            rows0 = [(labels[p], *sc_[p]) for p in pairs]
            rows1 = [(mod[p], *sc_[p]) for p in pairs]
            a0 = ev.metrics(rows0, rule, th0)
            a1 = ev.metrics(rows1, rule, th0)
            tb, b1 = ev.best_threshold(rows1, rule)
            for variant, label_set, th, res in (('A_theta_kept', 'official', th0, a0), ('A_theta_kept', '0205_as_1', th0, a1),
                                                 ('B_theta_reselected', 'official', th0, a0), ('B_theta_reselected', '0205_as_1', tb, b1)):
                out.append(dict(variant=variant, label_set=label_set, method=m, config=c, rule=rule, threshold=th, tp=res[0], fp=res[1],
                                tn=res[2], fn=res[3], precision=res[4], recall=res[5], f1=res[6], accuracy=res[7]))
            print('  %-8s %-18s %-5s | %.2f %s %s %s | %3d %3d %3d %3d %s %s %s | %.2f %s %s %s' % (
                m, c, rule, th0, fmt(a0[4]), fmt(a0[5]), fmt(a0[6]), a1[0], a1[1], a1[2], a1[3], fmt(a1[4]), fmt(a1[5]), fmt(a1[6]),
                tb, fmt(b1[4]), fmt(b1[5]), fmt(b1[6])))
    path = os.path.join(TEAM, 'results/b6_label_sensitivity.csv')
    with open(path, 'w', newline='') as fd:
        w = csv.DictWriter(fd, fieldnames=list(out[0])); w.writeheader(); w.writerows(out)
    print('  wrote', path, len(out), 'rows')


def main():
    labels, sc, thr = load_all()
    part1(labels, sc, thr)
    part2(labels, sc, thr)
    if not os.environ.get('B6_PLAN_ONLY'):
        part3(labels)


if __name__ == '__main__':
    main()

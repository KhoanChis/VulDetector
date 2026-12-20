#!/usr/bin/python3
"""B6 supplement 2. Read-only: changes no label, parameter, scores.csv or metrics.csv.

RULES (written 2026-12-20 BEFORE this script was first run; not edited after seeing results).
Data and thresholds as in error_groups_sensitivity.py (official scores.csv kw27_o2, labels.csv, theta from person_c/metrics.csv split=all).

(a) noP without the 6 blind pairs.
    The 6 pairs with blind = 1 in ASW_fix_diff (CVE-2016-2105 at 1.0.0, 1.0.0c, 1.0.1, 1.0.1i, 1.0.1s, 1.0.2; all label 1).
    For EVERY vd config (A, AS, ASW_orig, ASW_fix, ASW_fix_diff, ASW_fix_diff_e01), rule noP (sim_v >= theta):
      - for each of the 6 pairs print sim_v and the outcome (TP/FN) at the config's own theta;
      - TP FP TN FN, precision, recall, F1 on all 139 pairs and on the 133 pairs without these 6 (theta kept);
      - the same with theta re-selected by the eval.py rule (sweep 0.50..0.99, best F1, smallest on tie) on the 133 pairs.
    Written to results/noP_without_blind.csv.

(c) CVE-2016-2178, ASW_fix_diff (eps 0), all present pairs (1.0.0, 1.0.0c, 1.0.1, 1.0.1i, 1.0.1s, 1.0.2).
    Print rounded sim_v, sim_p and UNROUNDED sim_v_raw, sim_p_raw (same method as rule (2) of error_groups_sensitivity.py: max over the cells
    that can hold the maximum, compare_wfg with round() shadowed in the worker process; check round(raw,3) == stored value).
    Report raw margin = sim_v_raw - sim_p_raw and whether it is < 0.001. Also check the logical claim: rounding is monotone, so
    rounded sim_v > rounded sim_p implies raw sim_v > raw sim_p (the strict inequality cannot be reversed by rounding).
"""
import csv, importlib.util, json, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import error_groups_sensitivity as X

TEAM = X.TEAM
BLIND = [('CVE-2016-2105', v) for v in ('1.0.0', '1.0.0c', '1.0.1', '1.0.1i', '1.0.1s', '1.0.2')]


def load_eval():
    spec = importlib.util.spec_from_file_location('eval_mod', os.path.join(HERE, 'eval.py'))
    ev = importlib.util.module_from_spec(spec); spec.loader.exec_module(ev)
    return ev


def part_a(labels, sc, thr):
    ev = load_eval()
    print('=' * 100 + '\n(a) noP WITHOUT the 6 blind pairs (CVE-2016-2105 x 6, label 1)')
    bl = [p for p in sorted(labels) if sc[('ASW_fix_diff',) + p]['blind'] == 1]
    assert bl == sorted(BLIND), bl
    assert all(labels[p] == 1 for p in bl)
    pairs = sorted(labels)
    rest = [p for p in pairs if p not in set(bl)]
    assert len(rest) == 133
    out = []
    f = lambda x: 'NaN' if x != x else '%.3f' % x
    for c in X.CONFIGS:
        th = thr[(c, 'noP')]
        outc = ['%s:%.3f=%s' % (p[1], sc[(c,) + p]['sv'], 'TP' if sc[(c,) + p]['sv'] >= th else 'FN') for p in bl]
        print('\n%s noP (theta %.2f): the 6 blind pairs: %s' % (c, th, ' '.join(outc)))
        r_all = [(labels[p], sc[(c,) + p]['sv'], sc[(c,) + p]['sp']) for p in pairs]
        r_rest = [(labels[p], sc[(c,) + p]['sv'], sc[(c,) + p]['sp']) for p in rest]
        a = ev.metrics(r_all, 'noP', th); b = ev.metrics(r_rest, 'noP', th)
        tb, b2 = ev.best_threshold(r_rest, 'noP')
        print('   139 pairs, theta kept        : TP %3d FP %3d TN %3d FN %3d  P %s R %s F1 %s' % (a[0], a[1], a[2], a[3], f(a[4]), f(a[5]), f(a[6])))
        print('   133 pairs, theta kept        : TP %3d FP %3d TN %3d FN %3d  P %s R %s F1 %s' % (b[0], b[1], b[2], b[3], f(b[4]), f(b[5]), f(b[6])))
        print('   133 pairs, theta re-selected : theta %.2f TP %3d FP %3d TN %3d FN %3d  P %s R %s F1 %s' % (tb, b2[0], b2[1], b2[2], b2[3], f(b2[4]), f(b2[5]), f(b2[6])))
        for var, pset, t, res in (('139_theta_kept', 139, th, a), ('133_theta_kept', 133, th, b), ('133_theta_reselected', 133, tb, b2)):
            out.append(dict(config=c, variant=var, n_pairs=pset, threshold=t, tp=res[0], fp=res[1], tn=res[2], fn=res[3],
                            precision=res[4], recall=res[5], f1=res[6], accuracy=res[7]))
    path = os.path.join(TEAM, 'results/noP_without_blind.csv')
    with open(path, 'w', newline='') as fd:
        w = csv.DictWriter(fd, fieldnames=list(out[0])); w.writeheader(); w.writerows(out)
    print('\nwrote', path, len(out), 'rows')


def part_c(labels, sc):
    print('\n' + '=' * 100 + '\n(c) CVE-2016-2178, ASW_fix_diff: rounded vs unrounded sim')
    c = 'ASW_fix_diff'
    pairs = [p for p in sorted(labels) if p[0] == 'CVE-2016-2178']
    assert len(pairs) == 6
    tasks = {}
    for p in pairs:
        s = sc[(c,) + p]
        cc = X.cells_for(c, p, s['sv'], s['sp'])
        tasks['%s|%s|V' % p] = cc['V']; tasks['%s|%s|P' % p] = cc['P']
    fin = os.path.join(X.SCRATCH, 'b6_raw2_in.json'); fout = os.path.join(X.SCRATCH, 'b6_raw2_out.json')
    json.dump(tasks, open(fin, 'w'))
    r = subprocess.run(['python2.7', os.path.join(HERE, 'raw_similarity_py2.py'), c, fin, fout], capture_output=True, text=True)
    print(r.stdout.strip())
    if r.returncode != 0:
        sys.exit('FAIL: py2 helper\n' + r.stderr[-2000:])
    o = json.load(open(fout))
    if o['mismatch']:
        sys.exit('FAIL: round(raw,3) != stored value for %d cells' % len(o['mismatch']))
    for p in pairs:
        s = sc[(c,) + p]
        rv = max(float(x) for x in o['raw']['%s|%s|V' % p]); rp = max(float(x) for x in o['raw']['%s|%s|P' % p])
        mono = (s['sv'] > s['sp']) <= (rv > rp)           # rounded strict > implies raw strict >
        print('   %s %-6s rounded %.3f / %.3f (margin %.3f) | raw %.10f / %.10f | raw margin %.6f  (< 0.001: %s)  strict inequality kept by raw: %s' % (
            p[0], p[1], s['sv'], s['sp'], s['sv'] - s['sp'], rv, rp, rv - rp, rv - rp < 0.001, mono))
        if not mono:
            sys.exit('FAIL: rounding would have reversed a strict inequality (impossible for a monotone rounding)')


def main():
    labels, sc, thr = X.load_all()
    part_a(labels, sc, thr)
    part_c(labels, sc)


if __name__ == '__main__':
    main()

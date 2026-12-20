#!/usr/bin/python3
"""B6 step 1: choose 5 false positives and 5 false negatives. Read-only; changes no label, score or parameter.

SELECTION CRITERIA (fixed 2026-12-20, written before this script was first run):

  K0  Data: results/person_c/scores.csv (the vd rows equal results/scores.csv, kw27_o2 official run),
      data/labels.csv (sha1 b782142a...), thresholds read from results/person_c/metrics.csv with split=all
      (the thresholds eval.py chose; nothing is re-tuned here).
  K1  False negatives (5): pool = pairs with label 1 that ASW_fix_diff + withP (sim_v >= 0.79 and sim_v > sim_p)
      does NOT flag. Draw 5 distinct CVEs with random.Random(SEED).sample over the sorted CVE list of the pool;
      for each CVE take its first pair in (cve, version) order.
  K2  False positives (5): ASW_fix + withP has 0 FP at its threshold (0.5), so ASW_fix can only give FPs
      without P. Therefore:
        - all FPs of ASW_fix_diff + withP (threshold 0.79)  -> the full decision rule of the paper;
        - fill up to 5 from the FPs of ASW_fix + noP (threshold 0.98), excluding CVEs already chosen, drawn with
          random.Random(SEED).sample over the sorted pair list of that pool. These cases are FP of the rule
          "sim_v >= theta" only; they are labelled as such.
  K3  Every chosen pair is reported with BOTH configs (ASW_fix, ASW_fix_diff) and BOTH rules (noP, withP).
  SEED = 20261220 (the date of the session). One draw, no redraw.
"""
import csv, os, random, sys

HERE = os.path.dirname(os.path.abspath(__file__))
TEAM = os.path.dirname(HERE)
SEED = 20261220


def load():
    labels = {}
    for r in csv.DictReader(open(os.path.join(TEAM, 'data/labels.csv'))):
        if r['t_present'] == '1':
            labels[(r['cve'], r['version'])] = int(r['label'])
    scores = {}
    for r in csv.DictReader(open(os.path.join(TEAM, 'results/person_c/scores.csv'), newline='')):
        if r['method'] == 'vd':
            scores[(r['config'], r['cve'], r['version'])] = (float(r['sim_v']), float(r['sim_p']), r['blind'].strip())
    thr = {}
    for r in csv.DictReader(open(os.path.join(TEAM, 'results/person_c/metrics.csv'), newline='')):
        if r['method'] == 'vd' and r['split'] == 'all':
            thr[(r['config'], r['rule'])] = (float(r['threshold']), int(r['tp']), int(r['fp']), int(r['tn']), int(r['fn']))
    return labels, scores, thr


def pred(scores, thr, config, rule, pair):
    sv, sp, _ = scores[(config,) + pair]
    t = thr[(config, rule)][0]
    return sv >= t and (rule == 'noP' or sv > sp)


def main():
    labels, scores, thr = load()
    assert len(labels) == 139
    pairs = sorted(labels)
    out = []
    # sanity: confusion counts recomputed from scores == metrics.csv
    for (config, rule), (t, tp, fp, tn, fn) in sorted(thr.items()):
        c = [0, 0, 0, 0]
        for p in pairs:
            y, d = labels[p], pred(scores, thr, config, rule, p)
            c[0] += d and y == 1; c[1] += d and y == 0; c[2] += (not d) and y == 0; c[3] += (not d) and y == 1
        if c != [tp, fp, tn, fn]:
            sys.exit('FAIL: confusion %s %s recomputed %s != metrics.csv %s' % (config, rule, c, [tp, fp, tn, fn]))
    print('confusion matrices of all vd config/rule recomputed == metrics.csv: PASS')

    fn_pool = [p for p in pairs if labels[p] == 1 and not pred(scores, thr, 'ASW_fix_diff', 'withP', p)]
    cves = sorted({p[0] for p in fn_pool})
    fn_cves = random.Random(SEED).sample(cves, 5)
    fn_pick = [next(p for p in fn_pool if p[0] == c) for c in fn_cves]

    fp_a = [p for p in pairs if labels[p] == 0 and pred(scores, thr, 'ASW_fix_diff', 'withP', p)]
    fp_pool_b = [p for p in pairs if labels[p] == 0 and pred(scores, thr, 'ASW_fix', 'noP', p)
                 and p[0] not in {q[0] for q in fp_a}]
    fp_b = random.Random(SEED).sample(fp_pool_b, 5 - len(fp_a))
    print('FN pool (ASW_fix_diff withP): %d pairs, %d CVEs' % (len(fn_pool), len(cves)))
    print('FP pool A (ASW_fix_diff withP): %d pairs; pool B (ASW_fix noP, other CVEs): %d pairs' % (len(fp_a), len(fp_pool_b)))

    rows = []
    for kind, src, ps in (('FN', 'ASW_fix_diff/withP', fn_pick), ('FP', 'ASW_fix_diff/withP', fp_a), ('FP', 'ASW_fix/noP', fp_b)):
        for p in ps:
            row = {'kind': kind, 'source': src, 'cve': p[0], 'version': p[1], 'label': labels[p]}
            for config in ('ASW_fix', 'ASW_fix_diff'):
                sv, sp, bl = scores[(config,) + p]
                row[config + '_sim_v'] = sv; row[config + '_sim_p'] = sp; row[config + '_blind'] = bl
                for rule in ('noP', 'withP'):
                    row['%s_%s' % (config, rule)] = int(pred(scores, thr, config, rule, p))
            rows.append(row)
    path = os.path.join(TEAM, 'results/error_cases.csv')
    with open(path, 'w', newline='') as fd:
        w = csv.DictWriter(fd, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    assert len(rows) == 10 and len({(r['cve'], r['version']) for r in rows}) == 10
    for r in rows:
        print(r['kind'], r['source'].ljust(20), r['cve'], r['version'].ljust(6), 'label=%d' % r['label'],
              ' fix: v=%.3f p=%.3f pred(noP,withP)=%d,%d' % (r['ASW_fix_sim_v'], r['ASW_fix_sim_p'], r['ASW_fix_noP'], r['ASW_fix_withP']),
              '| diff: v=%.3f p=%.3f pred=%d,%d blind=%s' % (r['ASW_fix_diff_sim_v'], r['ASW_fix_diff_sim_p'], r['ASW_fix_diff_noP'], r['ASW_fix_diff_withP'], r['ASW_fix_diff_blind']))
    print('wrote', path)


if __name__ == '__main__':
    main()

#!/usr/bin/python3
"""B6 (a): ties (sim_v == sim_p) and blind flags per config on the official run; read-only.
usage: python3 -I team/scripts/tie_counts.py"""
import csv, os
from collections import Counter
TEAM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
lab = {(r['cve'], r['version']): int(r['label']) for r in csv.DictReader(open(os.path.join(TEAM, 'data/labels.csv'))) if r['t_present'] == '1'}
sc = {}
for r in csv.DictReader(open(os.path.join(TEAM, 'results/scores.csv'))):
    sc[(r['config'], r['cve'], r['version'])] = (float(r['sim_v']), float(r['sim_p']), int(r['blind']), int(r['n_wfg_t']))
assert len(lab) == 139 and len(sc) == 834
print('%-18s %5s %9s %9s %9s %11s %9s %9s' % ('config', 'ties', 'tie@1.000', 'tie<1.000', 'ties lab1', 'ties lab0', 'blind=1', 'sim_v>sim_p'))
for c in ('A', 'AS', 'ASW_orig', 'ASW_fix', 'ASW_fix_diff', 'ASW_fix_diff_e01'):
    ties = [p for p in lab if sc[(c,) + p][0] == sc[(c,) + p][1]]
    t1 = [p for p in ties if sc[(c,) + p][0] >= 0.9995]
    print('%-18s %5d %9d %9d %9d %11d %9d %9d' % (c, len(ties), len(t1), len(ties) - len(t1),
          sum(lab[p] for p in ties), sum(1 - lab[p] for p in ties), sum(sc[(c,) + p][2] for p in lab),
          sum(1 for p in lab if sc[(c,) + p][0] > sc[(c,) + p][1])))
print('\nASW_fix ties: %d/139 = %.1f%%' % (sum(1 for p in lab if sc[('ASW_fix',) + p][0] == sc[('ASW_fix',) + p][1]),
      100.0 * sum(1 for p in lab if sc[('ASW_fix',) + p][0] == sc[('ASW_fix',) + p][1]) / 139))
# transitions ASW_fix -> ASW_fix_diff (pairs)
tr = Counter()
for p in lab:
    a, b = sc[('ASW_fix',) + p], sc[('ASW_fix_diff',) + p]
    ka = 'tie' if a[0] == a[1] else ('v>p' if a[0] > a[1] else 'v<p')
    kb = 'tie' if b[0] == b[1] else ('v>p' if b[0] > b[1] else 'v<p')
    tr[(ka, kb, lab[p])] += 1
print('\nASW_fix -> ASW_fix_diff relation sim_v vs sim_p, by label (count):')
for k, v in sorted(tr.items()):
    print('  fix=%-4s diff=%-4s label=%d : %d' % (k + (v,)))
print('\nblind=1 pairs (ASW_fix_diff, eps 0):', sorted(p for p in lab if sc[('ASW_fix_diff',) + p][2]))
print('blind=1 pairs (ASW_fix_diff_e01):', len([p for p in lab if sc[('ASW_fix_diff_e01',) + p][2]]))

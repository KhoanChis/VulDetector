#!/usr/bin/python3
"""B6 (a): mechanism of the ASW_fix ties on the official run (kw27_o2). Read-only.
A V WFG is a 'copy' when ASW_fix_diff (eps 0) put it outside V' (it has an identical WFG in P).
For each ASW_fix tie, test whether sim(T,V) = max is reached ONLY at copy WFGs of V ('unpatched region'),
and whether sim(T,P) = max is reached at a P copy WFG.  usage: python3 -I team/scripts/tie_mechanism.py"""
import csv, json, os, sys
from collections import Counter
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import matrix_lib as L
M = os.path.join(L.RESULTS, 'matrix', 'kw27_o2')
lab = {(r['cve'], r['version']): int(r['label']) for r in csv.DictReader(open(os.path.join(L.DATA, 'labels.csv'))) if r['t_present'] == '1'}


def rec(c, p):
    return json.load(open(os.path.join(M, c, '%s__%s.json' % p)))


cls = Counter(); lab_cls = Counter(); n = 0
copy_frac = {}
for p in sorted(lab):
    f, d = rec('ASW_fix', p), rec('ASW_fix_diff', p)
    if f['sim_v'] != f['sim_p']:
        continue
    n += 1
    vroots = [L.root_of(x) for x in f['V_wfg']]; proots = [L.root_of(x) for x in f['P_wfg']]
    v_new = {L.root_of(x) for x in d['V_wfg']}; p_new = {L.root_of(x) for x in d['P_wfg']}
    assert len(vroots) == len(d['V_wfg_all']) and len(proots) == len(d['P_wfg_all'])
    mv, mp = max(max(r) for r in f['M_V']), max(max(r) for r in f['M_P'])
    cols_v = {vroots[j] for r in f['M_V'] for j, x in enumerate(r) if x == mv}
    cols_p = {proots[j] for r in f['M_P'] for j, x in enumerate(r) if x == mp}
    v_only_copy = not (cols_v & v_new)       # max reached only at copy WFGs of V
    p_only_copy = not (cols_p & p_new)
    k = ('V-max only at copies' if v_only_copy else 'V-max also at V\'') + ' / ' + ('P-max only at copies' if p_only_copy else 'P-max also at P\'')
    cls[k] += 1; lab_cls[(k, lab[p])] += 1
print('ASW_fix ties analysed: %d' % n)
for k, v in cls.most_common():
    print('  %-60s %3d   (label1 %d, label0 %d)' % (k, v, lab_cls[(k, 1)], lab_cls[(k, 0)]))
# share of V WFGs that have a copy in P, per CVE (independent of T)
tot_all = tot_new = 0; per = []
for cve in sorted({c for c, _ in lab}):
    p = next(q for q in sorted(lab) if q[0] == cve)
    d = rec('ASW_fix_diff', p)
    per.append((cve, len(d['V_wfg_all']), len(d['V_wfg']), len(d['P_wfg_all']), len(d['P_wfg'])))
    tot_all += len(d['V_wfg_all']); tot_new += len(d['V_wfg'])
print('\nV WFGs per CVE (all / V\' / P all / P\'): total V all %d, V\' %d -> %.1f%% of V WFGs have an exact copy in P' % (tot_all, tot_new, 100.0 * (tot_all - tot_new) / tot_all))
for r in per:
    print('  %-14s V %3d V\' %3d | P %3d P\' %3d' % r)

#!/usr/bin/python3
# Checks after adding ASW_fix_diff / ASW_fix_diff_e01 (A4). Read-only.
#   python3 -I team/scripts/check_fix_diff_configs.py --backup team/results/scores.backup_before_diff.csv
import argparse, collections, csv, os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); TEAM = os.path.dirname(HERE)
OLD = ['A', 'AS', 'ASW_orig', 'ASW_fix']; NEW = ['ASW_fix_diff', 'ASW_fix_diff_e01']
ap = argparse.ArgumentParser(); ap.add_argument('--backup', required=True)
ap.add_argument('--scores', default=os.path.join(TEAM, 'results', 'scores.csv')); a = ap.parse_args()
rows = list(csv.DictReader(open(a.scores))); bak = list(csv.DictReader(open(a.backup)))
key = lambda r: (r['method'], r['config'], r['cve'], r['version'])
fail = 0
def check(name, ok, detail=''):
    global fail
    fail += (not ok); print('[%s] %s %s' % ('PASS' if ok else 'FAIL', name, detail))
labels = list(csv.DictReader(open(os.path.join(TEAM, 'data', 'labels.csv'))))
present = [(r['cve'], r['version']) for r in labels if r['t_present'] == '1' and r['cve'] in {x['cve'] for x in bak}]
check('columns', list(rows[0].keys()) == ['method', 'config', 'cve', 'version', 'sim_v', 'sim_p', 'n_wfg_t', 'time_s', 'blind'], str(list(rows[0].keys())))
check('row count = present pairs x 6', len(rows) == len(present) * 6, '%d rows, %d pairs x 6 = %d' % (len(rows), len(present), 6 * len(present)))
check('no empty values', not [r for r in rows for v in r.values() if v in ('', None)])
dup = [k for k, n in collections.Counter(key(r) for r in rows).items() if n != 1]
check('no duplicate keys', not dup, '%d duplicates' % len(dup))
check('every (config, pair) present', all(('vd', c, cve, ver) in {key(r) for r in rows} for c in OLD + NEW for cve, ver in present))
# regression of the 4 old configs against the backup
new_old = {key(r): r for r in rows if r['config'] in OLD}
diffs = []
for b in bak:
    n = new_old.get(key(b))
    if n is None: diffs.append((key(b), 'missing')); continue
    for col in ('sim_v', 'sim_p', 'n_wfg_t'):
        if n[col] != b[col]: diffs.append((key(b), col, b[col], n[col]))
check('regression: %d old rows identical to backup in sim_v, sim_p, n_wfg_t (time_s ignored)' % len(bak), not diffs and len(new_old) == len(bak), '%d differences' % len(diffs))
for d in diffs[:10]: print('   ', d)
check('old configs have blind=0 on every row', all(r['blind'] == '0' for r in rows if r['config'] in OLD))
# 3194: diff == ASW_fix
by = {key(r): r for r in rows}
for c in NEW:
    bad = [(cve, ver) for cve, ver in present if cve == 'CVE-2015-3194' and
           (by[('vd', c, cve, ver)]['sim_v'], by[('vd', c, cve, ver)]['sim_p']) != (by[('vd', 'ASW_fix', cve, ver)]['sim_v'], by[('vd', 'ASW_fix', cve, ver)]['sim_p'])]
    n = sum(1 for cve, ver in present if cve == 'CVE-2015-3194')
    check('CVE-2015-3194: %s == ASW_fix on sim_v, sim_p (%d pairs)' % (c, n), not bad)
# blind
for c in NEW:
    ones = sorted({r['cve'] for r in rows if r['config'] == c and r['blind'] == '1'})
    n1 = sum(1 for r in rows if r['config'] == c and r['blind'] == '1')
    n_3567 = sum(1 for cve, ver in present if cve == 'CVE-2014-3567')
    check('blind=1 only for CVE-2014-3567 in %s' % c, ones == ['CVE-2014-3567'] and n1 == n_3567,
          'blind=1 rows: %d (CVE-2014-3567 has %d present pairs); CVEs with blind=1: %s' % (n1, n_3567, ones))
check('blind=1 only in the diff configs', {r['config'] for r in rows if r['blind'] == '1'} <= set(NEW))
print('RESULT: %s' % ('PASS' if not fail else 'FAIL (%d)' % fail)); sys.exit(1 if fail else 0)

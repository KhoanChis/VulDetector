#!/usr/bin/env python3
"""Summary of count_root_lines.py output, plus two validations against the first-5-CVE run (kw5):
(1) n_wfg_run of every T pair == n_wfg_t in results/scores.csv (config ASW_fix);
(2) distinct root nodes vs distinct WFG file contents in results/wfg_cache/ASW_fix_kw5."""
import collections, csv, glob, hashlib, os, statistics, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'results')
rows = []
for name in ('kw5', 'kw27'):
    for l in open(os.path.join(R, 'logs', 'b5_roots_%s.tsv' % name)):
        f = l.rstrip('\n').split('\t')
        rows.append(dict(kw=f[0], role=f[1], cve=f[2], ver=f[3], fn=f[4], lines=int(f[5]), nodes=int(f[6]),
                         out=int(f[7]), run=int(f[8])))
def stat(xs):
    return '%5.1f  max %3d' % (statistics.mean(xs), max(xs))
print('%-5s %-3s %4s | %-16s | %-16s | %-16s | %s' % ('kw', 'role', 'n', 'root lines (mean)', 'WFG after dedup', 'WFG generated', 'functions with 0 root line / roots outside CFG'))
for kw in ('kw5', 'kw27'):
    for role in ('T', 'V', 'P', 'V+P'):
        sel = [r for r in rows if r['kw'] == kw and (r['role'] == role or (role == 'V+P' and r['role'] in 'VP'))]
        print('%-5s %-3s %4d | %-16s | %-16s | %-16s | %d (%.1f%%) / %d of %d root lines' % (
            kw, role, len(sel), stat([r['lines'] for r in sel]), stat([r['nodes'] for r in sel]), stat([r['run'] for r in sel]),
            sum(r['lines'] == 0 for r in sel), 100.0 * sum(r['lines'] == 0 for r in sel) / len(sel),
            sum(r['out'] for r in sel), sum(r['lines'] for r in sel)))
# totals that drive the cost
for kw in ('kw5', 'kw27'):
    t = [r for r in rows if r['kw'] == kw and r['role'] == 'T']
    print('%s: sum n_wfg(T) over the %d pairs = %d' % (kw, len(t), sum(r['run'] for r in t)))
# validation 1
sc = {(r['cve'], r['version']): int(r['n_wfg_t']) for r in csv.DictReader(open(os.path.join(R, 'scores.csv'))) if r['config'] == 'ASW_fix'}
mine = {(r['cve'], r['ver']): r['run'] for r in rows if r['kw'] == 'kw5' and r['role'] == 'T'}
bad = [(k, v, mine[k]) for k, v in sc.items() if mine.get(k) != v]
print('validation 1: %d pairs in scores.csv (ASW_fix), mismatch with n_wfg_run: %d %s' % (len(sc), len(bad), bad[:3]))
# validation 2
cache = os.path.join(R, 'wfg_cache', 'ASW_fix_kw5', 'T')
cmp_ = collections.Counter()
for r in rows:
    if r['kw'] != 'kw5' or r['role'] != 'T' or (r['cve'], r['ver']) not in sc:
        continue
    manifests = glob.glob(os.path.join(cache, r['ver'], '*.manifest'))
    names = []
    for m in manifests:
        names += [l.strip() for l in open(m) if l.strip()]
    # manifests of this version hold several CVE functions: keep the ones of this function
    names = [n for n in names if n.split('#')[1].rsplit('_', 1)[0].lower() == r['fn'].lower()]
    contents = {hashlib.md5(open(os.path.join(cache, r['ver'], n), 'rb').read()).hexdigest() for n in names}
    cmp_[('nodes==contents' if len(contents) == r['nodes'] else 'nodes!=contents', len(names) == r['lines'] or r['lines'] == 0)] += 1
print('validation 2 (distinct root nodes vs distinct WFG file contents, first-5 T pairs):', dict(cmp_))

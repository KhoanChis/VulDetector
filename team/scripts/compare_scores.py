#!/usr/bin/env python3
"""Compare two scores.csv files cell by cell, ignoring time_s.

usage: python3 -I team/scripts/compare_scores.py <official.csv> <rerun.csv> [--cves CVE-A,CVE-B]
The rows of <official.csv> are restricted to --cves (default: the CVEs present in <rerun.csv>).
Prints the number of rows and cells compared and every mismatch; exit 1 on any mismatch,
on a different key set (method, config, cve, version) or a different row order.
"""
import argparse, csv, sys


def rows(p):
    with open(p, newline='') as f:
        return list(csv.DictReader(f))


ap = argparse.ArgumentParser()
ap.add_argument('official')
ap.add_argument('rerun')
ap.add_argument('--cves', default='')
a = ap.parse_args()
new, old = rows(a.rerun), rows(a.official)
cves = set(a.cves.split(',')) if a.cves else {r['cve'] for r in new}
old = [r for r in old if r['cve'] in cves]
key = lambda r: (r['method'], r['config'], r['cve'], r['version'])
cols = [c for c in new[0] if c != 'time_s']
print('columns compared: ' + ','.join(cols) + '  (time_s ignored)')
print('rows: official(restricted to %d CVE) %d, rerun %d' % (len(cves), len(old), len(new)))
bad = []
if [key(r) for r in old] != [key(r) for r in new]:
    bad.append('key set or row order differs')
O = {key(r): r for r in old}
cells = 0
for r in new:
    o = O.get(key(r))
    if o is None:
        continue
    for c in cols:
        cells += 1
        if o[c] != r[c]:
            bad.append('%s %s: official %r rerun %r' % (key(r), c, o[c], r[c]))
print('cells compared: %d, mismatches: %d' % (cells, len(bad)))
for b in bad[:20]:
    print('  ' + b)
sys.exit(1 if bad else 0)

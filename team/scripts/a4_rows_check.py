#!/usr/bin/env python3
"""Check a scores csv: header, row count == expected, no empty value, no duplicate (method,config,cve,version),
6 configs x same set of pairs. Exit 1 on any problem.  usage: a4_rows_check.py <csv> <expected_rows>"""
import collections, csv, sys
path, expected = sys.argv[1], int(sys.argv[2])
cols = ['method', 'config', 'cve', 'version', 'sim_v', 'sim_p', 'n_wfg_t', 'time_s', 'blind']
rows = list(csv.DictReader(open(path)))
hdr = open(path).readline().strip().split(',')
bad = []
if hdr != cols: bad.append('header %r' % hdr)
if len(rows) != expected: bad.append('%d rows, expected %d' % (len(rows), expected))
if any(v in (None, '') for r in rows for v in r.values()): bad.append('empty value')
keys = collections.Counter((r['method'], r['config'], r['cve'], r['version']) for r in rows)
if any(c > 1 for c in keys.values()): bad.append('duplicate key')
per = collections.defaultdict(set)
for r in rows: per[r['config']].add((r['cve'], r['version']))
if len(per) != 6 or len({frozenset(v) for v in per.values()}) != 1: bad.append('configs/pairs not uniform: %s' % {k: len(v) for k, v in per.items()})
print('%s: %d rows, configs %s, pairs per config %s -> %s' % (path, len(rows), sorted(per), sorted({len(v) for v in per.values()}), 'FAIL: ' + '; '.join(bad) if bad else 'PASS'))
sys.exit(1 if bad else 0)

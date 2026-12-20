#!/usr/bin/python3
"""B6: textual distance (changed TOKENS after comment removal (identifiers, numbers, punctuation)) between T, V and P.
Read-only; usage: python3 -I team/scripts/token_drift.py CVE:VERSION ...   Output: dTV dTP dVP and which of V/P is closer to T."""
import csv, difflib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vdnorm
TEAM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ds = {r['cve']: r for r in csv.DictReader(open(os.path.join(TEAM, 'data/dataset.csv')))}


import re


def lines(text):
    # token list instead of lines: robust to the 2015 re-indentation / brace-placement reformat
    return re.findall(r'\w+|[^\w\s]', vdnorm.strip_comments(text))


def dist(a, b):
    n = 0
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag != 'equal':
            n += max(i2 - i1, j2 - j1)
    return n


for arg in sys.argv[1:]:
    cve, ver = arg.split(':')
    d = ds[cve]; base = os.path.basename(d['src_file']); fn = d['function']
    want = ('%s#small#%s#' % (base, fn)).lower()
    f = [x for x in os.listdir(os.path.join(TEAM, 'data/func', ver)) if x.lower().startswith(want)]
    assert len(f) == 1, (cve, ver, f)
    T = lines(open(os.path.join(TEAM, 'data/func', ver, f[0]), errors='replace').read())
    V = lines(open(os.path.join(TEAM, 'data/vuln', cve, 'V.c'), errors='replace').read())
    P = lines(open(os.path.join(TEAM, 'data/vuln', cve, 'P.c'), errors='replace').read())
    tv, tp, vp = dist(T, V), dist(T, P), dist(V, P)
    print('%-14s %-7s tokens T/V/P=%d/%d/%d  changed tokens: T-V %3d  T-P %3d  V-P %3d  -> T is %s' % (
        cve, ver, len(T), len(V), len(P), tv, tp, vp, 'closer to V' if tv < tp else ('closer to P' if tp < tv else 'equidistant')))

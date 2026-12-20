#!/usr/bin/env python3
"""B5b: keyword coverage on team/data/func/<ver>. Same rule as SenLocate/sensitive_parse.py:
line index 0 and 1 (signature) are skipped, a line matches if keyword occurs by str.find (case-sensitive).
usage: keyword_coverage.py <func_dir> <keywords_file> [--tsv out.tsv]
Prints: % functions with >= 1 match, mean matched lines per function (all / matching ones), top-5 keywords by matched lines.
"""
import collections
import os
import sys


def main():
    d, kwf = sys.argv[1], sys.argv[2]
    tsv = sys.argv[sys.argv.index('--tsv') + 1] if '--tsv' in sys.argv else None
    kws = [l.strip() for l in open(kwf) if l.strip() and not l.startswith('#')]
    files = sorted(os.listdir(d))
    n_hit, tot_lines, tot_all_lines = 0, 0, 0
    per_kw_lines = collections.Counter()    # lines containing the keyword (independent of other keywords)
    per_kw_first = collections.Counter()    # lines attributed to the first matching keyword (sensitive_parse behaviour)
    per_kw_funcs = collections.Counter()
    rows = []
    for f in files:
        with open(os.path.join(d, f), errors='replace') as fd:
            lines = fd.readlines()
        body = lines[2:]
        tot_all_lines += len(body)
        m = 0
        seen = set()
        for l in body:
            first = None
            for k in kws:
                if l.find(k) >= 0:
                    per_kw_lines[k] += 1
                    seen.add(k)
                    if first is None:
                        first = k
            if first:
                m += 1
                per_kw_first[first] += 1
        for k in seen:
            per_kw_funcs[k] += 1
        rows.append((f, m))
        n_hit += m > 0
        tot_lines += m
    n = len(files)
    print('keywords (%d): %s' % (len(kws), ' '.join(kws)))
    print('functions %d | with >= 1 keyword: %d = %.1f%%' % (n, n_hit, 100.0 * n_hit / n))
    print('matched lines per function: mean over all %.2f, mean over matching functions %.2f; share of body lines %.1f%%'
          % (tot_lines / n, tot_lines / max(n_hit, 1), 100.0 * tot_lines / tot_all_lines))
    print('top-5 keywords by lines containing them (independent count):')
    for k, c in per_kw_lines.most_common(5):
        print('   %-10s %7d lines  in %5d functions  (first-match attribution: %d)' % (k, c, per_kw_funcs[k], per_kw_first[k]))
    zero = [k for k in kws if per_kw_lines[k] == 0]
    print('keywords with 0 matching lines: %s' % (' '.join(zero) or '-'))
    if tsv:
        with open(tsv, 'w') as fd:
            for f, m in rows:
                fd.write('%s\t%d\n' % (f, m))
    if n != len(os.listdir(d)):
        sys.exit(1)


if __name__ == '__main__':
    main()

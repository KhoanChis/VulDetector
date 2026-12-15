#!/usr/bin/env python3
"""B5: keyword candidates by TF x DF from the fix diffs of OpenSSL CVEs that are NOT in dataset.csv.

Corpus : every CVE of candidates.csv that is not in dataset.csv and has >= 1 commit on the 1_0_1 branch
         (candidates.csv column commits_1_0_1; the 10 CVE without a commit are skipped, nothing is guessed).
Diff   : `git show -U0` of each commit, .c/.h files only, test/ excluded.
Tokens : identifiers on '-' and '+' lines (comments and string literals removed), split on '_', lower case.
TF     : total occurrences in the group.   DF: number of CVE of the group that contain the token.
Score  : TF * DF.   Top-N per CWE group, then union.

Nothing here reads scores.csv or any test-set result.
"""
import argparse
import collections
import csv
import os
import random
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, '..', 'data')
GIT = os.path.expanduser('~/openssl-git')

# CWE families of the B1 list (119, 20, 399, 310, 200, 189, 476). Child CWE -> family.
# Anything else (CWE-362, NVD-CWE-*) goes to OTHER and is NOT used for the union unless --include-other.
FAMILY = {'CWE-119': '119', 'CWE-125': '119', 'CWE-20': '20', 'CWE-399': '399', 'CWE-401': '399',
          'CWE-310': '310', 'CWE-326': '310', 'CWE-200': '200', 'CWE-189': '189', 'CWE-190': '189',
          'CWE-476': '476'}
FAMILIES = ['119', '20', '399', '310', '200', '189', '476']

# C reserved words / basic types only. No domain words are removed here.
C_STOP = set('''auto break case char const continue default do double else enum extern float for goto if inline int
long register restrict return short signed sizeof static struct switch typedef union unsigned void volatile while
define include ifdef ifndef endif elif undef defined pragma error warning line'''.split())


def read_csv(name):
    with open(os.path.join(DATA, name), newline='') as fd:
        return list(csv.DictReader(fd))


def fix_diff(commit):
    """Return list of (path, [removed lines], [added lines]) for .c/.h files outside test/."""
    out = subprocess.run(['git', '-C', GIT, 'show', '--format=', '-U0', '--no-color', commit, '--',
                          '*.c', '*.h', ':(exclude)test/*', ':(exclude)*/test/*'],
                         check=True, capture_output=True, text=True, errors='replace').stdout
    files, cur = [], None
    for line in out.splitlines():
        if line.startswith('diff --git '):
            cur = [line.split(' b/', 1)[-1], [], []]
            files.append(cur)
        elif cur is None or line.startswith(('+++', '---', '@@', 'index ', 'new file', 'deleted file')):
            continue
        elif line.startswith('-'):
            cur[1].append(line[1:])
        elif line.startswith('+'):
            cur[2].append(line[1:])
    return files


def norm(s):
    return re.sub(r'\s+', '', s)


def changed_lines(files):
    """Drop lines that occur on both sides of the same file (re-indent / re-wrap only), keep the rest.
    Returns (kept_lines, n_dropped)."""
    kept, dropped = [], 0
    for _path, rem, add in files:
        nr, na = collections.Counter(map(norm, rem)), collections.Counter(map(norm, add))
        both = nr & na
        budget_r, budget_a = collections.Counter(both), collections.Counter(both)
        for tag, lines, budget in (('-', rem, budget_r), ('+', add, budget_a)):
            for l in lines:
                n = norm(l)
                if n and budget[n] > 0:
                    budget[n] -= 1
                    dropped += 1
                else:
                    kept.append((tag, l))
    return kept, dropped


def strip_noise(line):
    line = re.sub(r'/\*.*?\*/', ' ', line)
    line = re.sub(r'//.*', ' ', line)
    line = re.sub(r'"(\\.|[^"\\])*"', ' ', line)
    line = re.sub(r"'(\\.|[^'\\])+'", ' ', line)
    s = line.strip()
    if s.startswith(('/*', '*', '*/')):  # comment continuation lines (only visible with -U0 as whole lines)
        return ''
    return line


def identifiers(line):
    return re.findall(r'[A-Za-z_][A-Za-z0-9_]*', strip_noise(line))


def tokens_of_identifier(ident):
    toks = []
    for t in ident.lower().split('_'):
        if len(t) >= 3 and not t.isdigit() and t not in C_STOP:
            toks.append(t)
    return toks


def load_merge(path):
    """File format: one line per canonical keyword: `canon: variant variant ...`. Returns variant -> canon."""
    m = {}
    if not path:
        return m
    for l in open(path):
        l = l.split('#', 1)[0].strip()
        if not l:
            continue
        canon, _, rest = l.partition(':')
        canon = canon.strip()
        m[canon] = canon
        for v in rest.split():
            if canon not in v:
                sys.exit('FAIL: merge line "%s": canon %r is not a substring of variant %r (str.find rule)' % (l, canon, v))
            m[v] = canon
    return m


def load_list(path):
    if not path:
        return set()
    return {l.split('#', 1)[0].strip() for l in open(path) if l.split('#', 1)[0].strip()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--top', type=int, default=15, help='rows printed per group')
    ap.add_argument('--union-top', type=int, default=10, help='top-N per group that enter the union')
    ap.add_argument('--merge', help='merge file (canon: variants)')
    ap.add_argument('--stop-a', help='stoplist A (library/module prefixes), applied after merge, before top-N')
    ap.add_argument('--stop-b', help='stoplist B (boilerplate), applied after merge, before top-N')
    ap.add_argument('--min-df', type=int, default=1, help='a token needs DF >= this inside its group to enter the union')
    ap.add_argument('--include-other', action='store_true', help='OTHER group (CWE-362, NVD-CWE-*) joins the union')
    ap.add_argument('--sample', type=int, default=0, help='print N sample diffs with extracted identifiers')
    ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--out', help='write the union to this keywords file')
    ap.add_argument('--score-kw', nargs='+', help='keyword files; with --score-out write their GLOBAL TF/DF/score over the whole corpus (used by run_vd --dedup)')
    ap.add_argument('--score-out', help='csv keyword,tf,df,score')
    ap.add_argument('--csv', help='write per-group token table (group,token,tf,df,score)')
    a = ap.parse_args()

    ds = {r['cve'] for r in read_csv('dataset.csv')}
    cwe = {r['cve']: r['cwe_all'] for r in read_csv('cwe_nvd.csv')}
    cands = read_csv('candidates.csv')
    corpus = [r for r in cands if r['cve'] not in ds]
    n_nocommit = sum(1 for r in corpus if not r['commits_1_0_1'])
    corpus = [r for r in corpus if r['commits_1_0_1']]
    assert not ({r['cve'] for r in corpus} & ds), 'leak: corpus CVE inside dataset.csv'
    print('candidates %d, in dataset %d, outside dataset %d, without 1_0_1 commit %d (skipped), corpus %d CVE'
          % (len(cands), len(ds), len(cands) - len(ds), n_nocommit, len(corpus)))

    merge = load_merge(a.merge)
    stop_a, stop_b = load_list(a.stop_a), load_list(a.stop_b)
    if stop_a & stop_b:
        sys.exit('FAIL: token in both stoplists: %s' % sorted(stop_a & stop_b))
    stop_all = stop_a | stop_b
    per_cve = {}   # cve -> Counter(token)
    info = {}
    for r in corpus:
        files, tot_drop, kept = [], 0, []
        for c in r['commits_1_0_1'].split(';'):
            f = fix_diff(c)
            k, d = changed_lines(f)
            files += f
            kept += k
            tot_drop += d
        cnt = collections.Counter()
        for _tag, l in kept:
            for ident in identifiers(l):
                for t in tokens_of_identifier(ident):
                    cnt[merge.get(t, t)] += 1
        per_cve[r['cve']] = cnt
        info[r['cve']] = (files, kept, tot_drop)

    # groups
    groups = collections.defaultdict(list)
    for r in corpus:
        fams = {FAMILY.get(c) for c in cwe[r['cve']].split(';')} - {None}
        for g in (fams or {'OTHER'}):
            groups[g].append(r['cve'])
    print('group sizes (CVE; a multi-CWE CVE counts in each family):',
          ', '.join('%s=%d' % (g, len(groups[g])) for g in FAMILIES + ['OTHER']))

    if a.sample:
        rnd = random.Random(a.seed)
        pool = sorted(c for c, (f, k, d) in info.items() if 8 <= len(k) <= 30)
        for cve in rnd.sample(pool, a.sample):
            files, kept, drop = info[cve]
            print('\n' + '=' * 78)
            print('%s  CWE %s  commits %s' % (cve, cwe[cve], next(r['commits_1_0_1'] for r in corpus if r['cve'] == cve)))
            print('files: %s ; kept lines %d ; dropped (same line on both sides) %d' % (
                ', '.join(f[0] for f in files), len(kept), drop))
            allt = collections.Counter()
            for tag, l in kept:
                ids = identifiers(l)
                toks = [t for i in ids for t in tokens_of_identifier(i)]
                allt.update(merge.get(t, t) for t in toks)
                print('%s%s' % (tag, l.rstrip()))
                print('      ids=%s  tokens=%s' % (ids, toks))
            print('tokens of this CVE (TF):', dict(allt.most_common()))

    rows, union = [], collections.OrderedDict()
    excluded = {'A': collections.OrderedDict(), 'B': collections.OrderedDict()}   # token -> [(group, tf, df, rank_before)]
    detail = {}   # (group, token) -> (tf, df)
    for g in FAMILIES + ['OTHER']:
        cves = groups.get(g, [])
        tf, df = collections.Counter(), collections.Counter()
        for c in cves:
            tf.update(per_cve[c])
            df.update(per_cve[c].keys())
        ranked_all = sorted(tf, key=lambda t: (-tf[t] * df[t], -df[t], t))
        ranked = [t for t in ranked_all if t not in stop_all]
        # which stoplist words would have been in this group's top-N (eligible = DF >= min-df) without the stoplists
        elig = [t for t in ranked_all if df[t] >= a.min_df][:a.union_top]
        for t in elig:
            if t in stop_all:
                excluded['A' if t in stop_a else 'B'].setdefault(t, []).append((g, tf[t], df[t]))
        title = ('CWE-%s' % g) if g != 'OTHER' else 'OTHER (CWE-362, NVD-CWE-*)'
        print('\n--- %s  (%d CVE)  top %d by TF x DF, after merge and stoplists' % (title, len(cves), a.top))
        print('%-4s %-14s %6s %4s %8s' % ('rank', 'token', 'TF', 'DF', 'TFxDF'))
        for i, t in enumerate(ranked, 1):
            rows.append((g, t, tf[t], df[t], tf[t] * df[t]))
            if i <= a.top:
                print('%-4d %-14s %6d %4d %8d%s' % (i, t, tf[t], df[t], tf[t] * df[t],
                                                   '  *' if i <= a.union_top and df[t] >= a.min_df else ''))
        if g != 'OTHER' or a.include_other:
            for t in [t for t in ranked if df[t] >= a.min_df][:a.union_top]:
                union.setdefault(t, []).append(g)
                detail[(g, t)] = (tf[t], df[t])

    print('\nFINAL: union of top-%d per group (DF >= %d, %s): %d tokens' % (
        a.union_top, a.min_df, 'with OTHER' if a.include_other else 'without OTHER', len(union)))
    print('  %-12s %s' % ('keyword', 'CWE family: TF/DF after merge'))
    for t, gs in union.items():
        print('  %-12s %s' % (t, '  '.join('%s: %d/%d' % (g, *detail[(g, t)]) for g in gs)))

    for name, sl in (('A (library/module prefixes)', 'A'), ('B (boilerplate)', 'B')):
        words = sorted(stop_a if sl == 'A' else stop_b)
        print('\nSTOPLIST %s: %s' % (name, ' '.join(words)))
        print('  removed from a group top-%d (DF >= %d) that would otherwise contain them:' % (a.union_top, a.min_df))
        for t in words:
            hits = excluded[sl].get(t, [])
            print('   %-8s %s' % (t, ', '.join('%s %d/%d' % h for h in hits) if hits else '(in no group top-%d)' % a.union_top))

    if a.score_out:
        gtf, gdf = collections.Counter(), collections.Counter()
        for c in per_cve:
            gtf.update(per_cve[c])
            gdf.update(per_cve[c].keys())
        kws = []
        for f in a.score_kw:
            kws += [l.strip() for l in open(f) if l.strip() and not l.startswith('#')]
        with open(a.score_out, 'w', newline='') as fd:
            w = csv.writer(fd, lineterminator='\n')
            w.writerow(['keyword', 'tf', 'df', 'score'])
            for k in sorted(set(kws)):
                w.writerow([k, gtf[k], gdf[k], gtf[k] * gdf[k]])
        print('wrote global scores of %d keywords (%d corpus CVE) to %s' % (len(set(kws)), len(per_cve), a.score_out))

    if a.csv:
        with open(a.csv, 'w', newline='') as fd:
            w = csv.writer(fd)
            w.writerow(['group', 'token', 'tf', 'df', 'score'])
            w.writerows(rows)
    if a.out:
        with open(a.out, 'w') as fd:
            for t in union:
                fd.write(t + '\n')
        n = sum(1 for _ in open(a.out))
        if n != len(union):
            print('FAIL: wrote %d lines, expected %d' % (n, len(union)))
            sys.exit(1)
        print('wrote %d keywords to %s' % (n, a.out))


if __name__ == '__main__':
    main()

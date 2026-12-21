#!/usr/bin/env python3
"""Copy, byte for byte, the files demo.sh needs but git does not track, into team/demo_data/.

Why: matrix JSON and WFG/staged-source files live in team/results/{matrix,wfg_cache}/, which are not in git
(about 32 MB and 290 MB). demo.sh needs 6 matrix JSON of one CVE and the files they reference.

Needs the original team/results/matrix and wfg_cache (so it only works on the machine that ran run_vd.py).
Layout (mirrors team/results, without the cache's own tag-dependent parts):
    demo_data/matrix/<tag>/<config>/<CVE>__<ver>.json
    demo_data/wfg_cache/<config cache dir>/{T,V,P}/...        (WFG files named in the JSON)
    demo_data/wfg_cache/<config cache dir>/src/{T,V,P}/...    (staged function file next to each WFG, see demo.sh src_of)
    demo_data/MANIFEST.sha1                                   (sha1 of the ORIGINAL file, relative path under team/results)
Nothing is modified: JSON content is copied as is (absolute paths inside are re-prefixed by demo.sh when it reads).

usage: python3 -I team/scripts/make_demo_data.py [--cve CVE-2015-1792] [--tag kw27_o2] [--versions 1.0.1i,1.0.1s]
Self-check: exit 1 if a source file is missing, a copy differs from its original, or the file count differs from the plan.
"""
import argparse, glob, hashlib, json, os, shutil, sys

CONFIGS = ['ASW_orig', 'ASW_fix', 'ASW_fix_diff']
PATH_KEYS = ('T_wfg', 'V_wfg', 'P_wfg', 'V_wfg_all', 'P_wfg_all')


def sha1(p):
    h = hashlib.sha1()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def src_of(wfg):
    # same rule as demo.sh src_of()
    d = os.path.dirname(wfg)
    base = os.path.dirname(os.path.dirname(d))
    srcd = os.path.join(base, 'src', os.path.relpath(d, base))
    b = os.path.basename(wfg).rsplit('_', 1)[0]
    if b in ('V.cfg', 'P.cfg'):
        c = glob.glob(os.path.join(glob.escape(srcd), '*.c'))
    else:
        fp, fn = b.split('#', 1)
        c = glob.glob(os.path.join(glob.escape(srcd), glob.escape(fp) + '#small#' + glob.escape(fn) + '#*.c'))
    if len(c) != 1:
        sys.exit('FAIL: staged source of %s not found in %s: %r' % (wfg, srcd, c))
    return c[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--cve', default='CVE-2015-1792')
    ap.add_argument('--tag', default='kw27_o2')
    ap.add_argument('--versions', default='1.0.1i,1.0.1s')
    a = ap.parse_args()
    team = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    res, out = team + '/results', team + '/demo_data'
    files = {}   # source path -> destination path
    for c in CONFIGS:
        for v in a.versions.split(','):
            j = '%s/matrix/%s/%s/%s__%s.json' % (res, a.tag, c, a.cve, v)
            if not os.path.isfile(j):
                sys.exit('FAIL: missing ' + j)
            files[j] = j.replace(res, out, 1)
            rec = json.load(open(j))
            for k in PATH_KEYS:
                for p in rec.get(k, []):
                    for q in (p, src_of(p)):
                        if not q.startswith(res + '/wfg_cache/'):
                            sys.exit('FAIL: %s is not under %s/wfg_cache/ (JSON written on another machine?)' % (q, res))
                        files[q] = q.replace(res, out, 1)
    if os.path.exists(out):
        sys.exit('FAIL: %s exists; remove it by hand first (this script never overwrites)' % out)
    man = []
    for s in sorted(files):
        d = files[s]
        os.makedirs(os.path.dirname(d), exist_ok=True)
        shutil.copyfile(s, d)
        a1, b1 = sha1(s), sha1(d)
        if a1 != b1:
            sys.exit('FAIL: copy differs from original: ' + s)
        man.append('%s  %s' % (a1, os.path.relpath(s, res)))
    with open(out + '/MANIFEST.sha1', 'w') as f:
        f.write('\n'.join(man) + '\n')
    n = len(glob.glob(out + '/**/*', recursive=True))
    nf = sum(1 for p in glob.glob(out + '/**/*', recursive=True) if os.path.isfile(p))
    if nf != len(files) + 1:
        sys.exit('FAIL: %d files in demo_data, plan %d + MANIFEST' % (nf, len(files)))
    print('copied %d files (+ MANIFEST.sha1); every copy has the sha1 of its original' % len(files))


main()

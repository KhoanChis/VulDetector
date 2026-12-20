#!/usr/bin/python3
# A4 evidence: sim_v / sim_p in scores.csv == max of the sim matrix, and the command line
# `python2.7 cfgcmp.py <wfg_T> <wfg_X>` reproduces every cell (in particular the argmax cell).
# Usage: python3 -I team/scripts/verify_scores_vs_cfgcmp.py --cve CVE-2015-1792 --version 1.0.1s [--configs A,AS,...]
import argparse, csv, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
TEAM = os.path.dirname(HERE)
REPO = os.path.dirname(TEAM)


def cli_sim(f1, f2, env_vd):
    env = {k: v for k, v in os.environ.items() if not k.startswith('VD_')}
    env.update(env_vd)
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    cmd = ['python2.7', 'cfgcmp.py', f1, f2]
    r = subprocess.run(cmd, cwd=os.path.join(REPO, 'SimCompare'), env=env,
                       capture_output=True, text=True)
    m = re.search(r'Similarity of two WFGs:\s+([0-9.]+)', r.stdout)
    if r.returncode != 0 or not m:
        raise SystemExit('cfgcmp CLI failed: %r\n%s\n%s' % (cmd, r.stdout, r.stderr))
    return float(m.group(1)), 'cd SimCompare && ' + ' '.join(
        '%s=%s' % kv for kv in sorted(env_vd.items())) + ' ' + ' '.join("'%s'" % c if '#' in c else c for c in cmd)


def label(path):
    return os.path.basename(path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--cve', required=True)
    ap.add_argument('--version', required=True)
    ap.add_argument('--configs', default='A,AS,ASW_orig,ASW_fix')
    ap.add_argument('--scores', default=os.path.join(TEAM, 'results', 'scores.csv'))
    ap.add_argument('--matrix-dir', default=os.path.join(TEAM, 'results', 'matrix'))
    a = ap.parse_args()
    with open(a.scores) as fd:
        scores = {(r['config'], r['cve'], r['version']): r for r in csv.DictReader(fd)}
    bad = 0
    for cfg in a.configs.split(','):
        row = scores[(cfg, a.cve, a.version)]
        rec = json.load(open(os.path.join(a.matrix_dir, cfg, '%s__%s.json' % (a.cve, a.version))))
        print('=' * 78)
        print('config %s  %s  %s   env=%s' % (cfg, a.cve, a.version, rec['env']))
        for X, key_m, key_f, col in (('V', 'M_V', 'V_wfg', 'sim_v'), ('P', 'M_P', 'P_wfg', 'sim_p')):
            M, TF, XF = rec[key_m], rec['T_wfg'], rec[key_f]
            print('-- sim(T,%s) matrix (rows: T WFG, cols: %s WFG, name = root line in the function file)' % (X, X))
            print('   %-10s' % '' + ' '.join('%8s' % label(f).rsplit('_', 1)[-1] for f in XF))
            for f, r in zip(TF, M):
                print('   %-10s' % label(f).rsplit('_', 1)[-1] + ' '.join('%8.3f' % x for x in r))
            mx = max(max(r) for r in M)
            cells = [(i, j) for i, r in enumerate(M) for j, x in enumerate(r) if x == mx]
            csv_val = float(row[col])
            ok1 = abs(csv_val - mx) < 5e-4 and ('%.3f' % mx) == row[col]
            print('   max(matrix) = %.3f at %s ; scores.csv %s = %s -> %s'
                  % (mx, ['T%s x %s%s' % (label(TF[i]).rsplit('_', 1)[-1], X, label(XF[j]).rsplit('_', 1)[-1]) for i, j in cells],
                     col, row[col], 'EQUAL' if ok1 else 'MISMATCH'))
            bad += (not ok1)
            # command-line reproduction of every cell; the argmax cell(s) are flagged
            for i, r in enumerate(M):
                for j, x in enumerate(r):
                    v, cmdline = cli_sim(TF[i], XF[j], rec['env'])
                    ok = (v == x)
                    bad += (not ok)
                    tag = 'ARGMAX' if (i, j) in cells else '      '
                    print('   %s cell[%d][%d] matrix=%.3f cli=%.3f %s' % (tag, i, j, x, v, 'OK' if ok else 'MISMATCH'))
                    if (i, j) == cells[0]:
                        print('          cmd: ' + cmdline.replace(TEAM, 'team').replace(REPO + '/', ''))
        n_t = len(rec['T_wfg'])
        ok3 = str(n_t) == row['n_wfg_t']
        bad += (not ok3)
        print('-- n_wfg_t: csv=%s json=%d -> %s' % (row['n_wfg_t'], n_t, 'OK' if ok3 else 'MISMATCH'))
    print('=' * 78)
    print('RESULT: %s (%d mismatches)' % ('PASS' if bad == 0 else 'FAIL', bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())

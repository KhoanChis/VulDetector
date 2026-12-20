#!/usr/bin/python3
# Print the sim matrices of one (CVE, version, config) with the source text of every root line,
# plus the lines the patch (V -> P) changes. Read-only.
import argparse, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import matrix_lib as L


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--cve', required=True)
    ap.add_argument('--version', required=True)
    ap.add_argument('--config', default='ASW_fix')
    a = ap.parse_args()
    rec = L.load_rec(a.config, a.cve, a.version)
    vl, pl = L.patch_lines(a.cve)
    print('%s %s %s  sim_v=%.3f sim_p=%.3f' % (a.config, a.cve, a.version, rec['sim_v'], rec['sim_p']))
    print('patch V->P touches: V lines %s ; P lines %s' % (sorted(vl), sorted(pl)))
    for role, key, m in (('T', None, None), ('V', 'V_wfg', 'M_V'), ('P', 'P_wfg', 'M_P')):
        if role == 'T':
            continue
        print('\nroot lines of %s WFGs:' % role)
        for f in rec[key]:
            print('  %s%-5d | %s' % (role, L.root_of(f), L.source_line(f)))
    print('\nroot lines of T WFGs:')
    for f in rec['T_wfg']:
        print('  T%-5d | %s' % (L.root_of(f), L.source_line(f)))
    for role, key, m in (('V', 'V_wfg', 'M_V'), ('P', 'P_wfg', 'M_P')):
        M = rec[m]
        print('\nsim(T,%s)   cols = %s roots' % (role, role))
        print('        ' + ''.join('%8s' % ('%s%d' % (role, L.root_of(f))) for f in rec[key]))
        for f, row in zip(rec['T_wfg'], M):
            print('  T%-5d' % L.root_of(f) + ''.join('%8.3f' % x for x in row))
        print('  max = %.3f' % max(max(r) for r in M))
    print()


if __name__ == '__main__':
    main()

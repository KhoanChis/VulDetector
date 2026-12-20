#!/usr/bin/python3
# A4 summary of scores.csv (read-only on scores; writes results/ties.csv).
#   python3 -I team/scripts/summarize_scores.py --cves CVE-A,CVE-B,...
# Does NOT change how sim is computed; it only reads scores.csv and the matrix JSON files.
import argparse, collections, csv, os, statistics, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import matrix_lib as L

CONFIGS = ['A', 'AS', 'ASW_orig', 'ASW_fix', 'ASW_fix_diff', 'ASW_fix_diff_e01']
TIE_COLS = ['config', 'cve', 'version', 'label', 'sim_v', 'sim_p', 'tie_at_1',
            'v_n_argmax_cells', 'v_T_root', 'v_V_root', 'v_T_text', 'v_V_text', 'v_V_wfg_touches_patch',
            'p_n_argmax_cells', 'p_T_root', 'p_P_root', 'p_T_text', 'p_P_text', 'p_P_wfg_touches_patch',
            'patch_V_lines', 'patch_P_lines']


def argmax(M):
    mx = max(max(r) for r in M)
    cells = [(i, j) for i, r in enumerate(M) for j, x in enumerate(r) if x == mx]
    return mx, cells


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--cves', required=True)
    ap.add_argument('--scores', default=os.path.join(L.RESULTS, 'scores.csv'))
    ap.add_argument('--ties-out', default=os.path.join(L.RESULTS, 'ties.csv'))
    a = ap.parse_args()
    cves = a.cves.split(',')
    labels = {(r['cve'], r['version']): r for r in csv.DictReader(open(os.path.join(L.DATA, 'labels.csv')))}
    present = [k for k, r in labels.items() if k[0] in cves and r['t_present'] == '1']
    rows = [r for r in csv.DictReader(open(a.scores)) if r['cve'] in cves]
    ok = True

    print('== self-check')
    print('present pairs = %d ; expected rows = %d x %d = %d ; rows in scores.csv for these CVEs = %d'
          % (len(present), len(present), len(CONFIGS), len(CONFIGS) * len(present), len(rows)))
    ok &= (len(rows) == len(CONFIGS) * len(present))
    empty = [(r['config'], r['cve'], r['version'], k) for r in rows for k in L_COLS if r.get(k, '') in ('', None)]
    print('empty values: %d' % len(empty))
    ok &= (not empty)
    keys = collections.Counter((r['config'], r['cve'], r['version']) for r in rows)
    dup = [k for k, n in keys.items() if n != 1]
    miss = [(c,) + k for k in present for c in CONFIGS if (c, k[0], k[1]) not in keys]
    print('duplicate keys: %d ; missing (config, cve, version): %d' % (len(dup), len(miss)))
    ok &= (not dup and not miss)
    print('per config rows: ' + ', '.join('%s=%d' % (c, sum(1 for r in rows if r['config'] == c)) for c in CONFIGS))
    print('SELF-CHECK: %s' % ('PASS' if ok else 'FAIL'))

    print('\n== summary sim_v / sim_p per config (all %d present pairs)' % len(present))
    print('%-16s %3s | %-24s | %-24s | %5s %5s %5s' % ('config', 'n', 'sim_v mean [min,max]', 'sim_p mean [min,max]', 'v>p', 'v=p', 'v<p'))
    for c in CONFIGS:
        rs = [r for r in rows if r['config'] == c]
        v = [float(r['sim_v']) for r in rs]
        p = [float(r['sim_p']) for r in rs]
        print('%-16s %3d | %.3f [%.3f,%.3f]       | %.3f [%.3f,%.3f]       | %5d %5d %5d' % (
            c, len(rs), statistics.mean(v), min(v), max(v), statistics.mean(p), min(p), max(p),
            sum(x > y for x, y in zip(v, p)), sum(x == y for x, y in zip(v, p)), sum(x < y for x, y in zip(v, p))))

    print('\n== ties per config (tie: sim_v == sim_p at 3 decimals), split by label')
    print('%-9s %-7s %5s %9s %10s' % ('config', 'label', 'pairs', 'sim_v=p', 'sim_v=p=1'))
    tie_rows = []
    for c in CONFIGS:
        rs = [r for r in rows if r['config'] == c]
        for lab in ('all', '1', '0'):
            sel = [r for r in rs if lab == 'all' or labels[(r['cve'], r['version'])]['label'] == lab]
            t = [r for r in sel if r['sim_v'] == r['sim_p']]
            t1 = [r for r in t if r['sim_v'] == '1.000']
            print('%-9s %-7s %5d %9d %10d' % (c, lab if lab == 'all' else 'label=' + lab, len(sel), len(t), len(t1)))
        for r in rs:
            if r['sim_v'] != r['sim_p']:
                continue
            tie_rows.append(tie_record(r, labels[(r['cve'], r['version'])]['label']))
    with open(a.ties_out, 'w', newline='') as fd:
        w = csv.DictWriter(fd, TIE_COLS, lineterminator='\n')
        w.writeheader()
        w.writerows(tie_rows)
    print('\nwrote %d tie rows -> %s' % (len(tie_rows), a.ties_out))

    print('\n== does the tie region touch the patch? (WFG of the argmax cell: any block line in a line changed by V->P)')
    print('%-9s %-7s %5s | V-argmax WFG touches patch: yes/no | P-argmax WFG touches patch: yes/no | both no' % ('config', 'label', 'ties'))
    for c in CONFIGS:
        for lab in ('1', '0'):
            t = [r for r in tie_rows if r['config'] == c and r['label'] == lab]
            vy = sum(r['v_V_wfg_touches_patch'] == 1 for r in t)
            py = sum(r['p_P_wfg_touches_patch'] == 1 for r in t)
            both_no = sum(r['v_V_wfg_touches_patch'] == 0 and r['p_P_wfg_touches_patch'] == 0 for r in t)
            print('%-9s label=%s %5d | %12d / %-12d | %12d / %-12d | %d' % (c, lab, len(t), vy, len(t) - vy, py, len(t) - py, both_no))
    return 0 if ok else 1


L_COLS = ['sim_v', 'sim_p', 'n_wfg_t', 'time_s', 'method', 'config', 'cve', 'version', 'blind']


def tie_record(r, label):
    rec = L.load_rec(r['config'], r['cve'], r['version'])
    vl, pl = L.patch_lines(r['cve'])
    out = {'config': r['config'], 'cve': r['cve'], 'version': r['version'], 'label': label,
           'sim_v': r['sim_v'], 'sim_p': r['sim_p'], 'tie_at_1': int(r['sim_v'] == '1.000'),
           'patch_V_lines': ' '.join(map(str, sorted(vl))), 'patch_P_lines': ' '.join(map(str, sorted(pl)))}
    for tag, key_m, key_f, plines in (('v', 'M_V', 'V_wfg', vl), ('p', 'M_P', 'P_wfg', pl)):
        mx, cells = argmax(rec[key_m])
        i, j = cells[0]                       # first cell in row-major order; n cells recorded
        tf, xf = rec['T_wfg'][i], rec[key_f][j]
        X = 'V' if tag == 'v' else 'P'
        out['%s_n_argmax_cells' % tag] = len(cells)
        out['%s_T_root' % tag] = L.root_of(tf)
        out['%s_%s_root' % (tag, X)] = L.root_of(xf)
        out['%s_T_text' % tag] = L.source_line(tf) or '(full graph)'
        out['%s_%s_text' % (tag, X)] = L.source_line(xf) or '(full graph)'
        out['%s_%s_wfg_touches_patch' % (tag, X)] = int(bool(L.wfg_blines(xf) & plines))
    return out


if __name__ == '__main__':
    sys.exit(main())

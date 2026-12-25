#!/usr/bin/env python3
"""Build report tables from committed labels, scores, metrics, and dataset metadata."""
import csv
import os
import sys
from collections import defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
TEAM = os.path.join(ROOT, 'team')
RESULTS = os.path.join(ROOT, 'results')


def read_csv(path):
    with open(path, newline='', encoding='utf-8') as f:
        return list(csv.DictReader(f))


def write_csv(path, fields, rows):
    with open(path, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def fdiv(a, b):
    return a / b if b else 0.0


def main():
    os.makedirs(RESULTS, exist_ok=True)
    data = {r['cve']: r for r in read_csv(os.path.join(TEAM, 'data', 'dataset.csv'))}
    labels = {(r['cve'], r['version']): int(r['label'])
              for r in read_csv(os.path.join(TEAM, 'data', 'labels.csv'))
              if r['t_present'] == '1' and r['label'] in ('0', '1')}
    scores = read_csv(os.path.join(TEAM, 'results', 'scores.csv'))
    metrics = read_csv(os.path.join(TEAM, 'results', 'person_c', 'metrics.csv'))
    thresholds = {(r['method'], r['config'], r['rule']): float(r['threshold'])
                  for r in metrics if r['split'] == 'all'}
    groups = defaultdict(lambda: [0, 0, 0, 0, 0])  # n, positives, tp, fp, fn
    for r in scores:
        if r['method'] != 'vd' or (r['cve'], r['version']) not in labels:
            continue
        cwe = data[r['cve']]['cwe']
        y = labels[(r['cve'], r['version'])]
        sv, sp = float(r['sim_v']), float(r['sim_p'])
        for rule in ('noP', 'withP'):
            pred = sv >= thresholds[('vd', r['config'], rule)]
            if rule == 'withP':
                pred = pred and sv > sp
            g = groups[(cwe, r['config'], rule)]
            g[0] += 1
            g[1] += y
            g[2] += int(y == 1 and pred)
            g[3] += int(y == 0 and pred)
            g[4] += int(y == 1 and not pred)
    rows = []
    for (cwe, config, rule), (n, pos, tp, fp, fn) in sorted(groups.items()):
        tn = n - pos - fp
        p, recall = fdiv(tp, tp + fp), fdiv(tp, tp + fn)
        rows.append(dict(cwe=cwe, config=config, rule=rule, n=n, positives=pos,
                         negatives=n-pos, tp=tp, fp=fp, tn=tn, fn=fn,
                         precision='%.6f' % p, recall='%.6f' % recall,
                         f1='%.6f' % fdiv(2*p*recall, p+recall)))
    fields = ['cwe', 'config', 'rule', 'n', 'positives', 'negatives', 'tp', 'fp', 'tn', 'fn', 'precision', 'recall', 'f1']
    csv_path = os.path.join(RESULTS, 'table_III_by_cwe.csv')
    md_path = os.path.join(RESULTS, 'table_III_by_cwe.md')
    write_csv(csv_path, fields, rows)
    with open(md_path, 'w', encoding='utf-8') as f:
        f.write('# Bảng III — chỉ số theo CWE (dữ liệu repo)\n\n')
        f.write('CWE lấy từ `team/data/dataset.csv`; ngưỡng toàn cục lấy từ `metrics.csv` (`split=all`). '
                'Mỗi hàng gộp các cặp CVE/phiên bản thuộc CWE đó; đây là kết quả in-sample.\n\n')
        f.write('| ' + ' | '.join(fields) + ' |\n')
        f.write('| ' + ' | '.join(['---'] * len(fields)) + ' |\n')
        for r in rows:
            f.write('| ' + ' | '.join(str(r[k]) for k in fields) + ' |\n')
    print('Wrote %s (%d rows)' % (csv_path, len(rows)))
    print('Wrote %s' % md_path)
    print('Source rows: scores=%d, labeled-present pairs=%d, CWE=%d' %
          (len(scores), len(labels), len(set(data[c]['cwe'] for c, _ in labels))))


if __name__ == '__main__':
    main()

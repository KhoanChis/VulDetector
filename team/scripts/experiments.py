"""Run B1 bootstrap and B2 CVE-held-out evaluation from the team's CSVs."""

import argparse
import csv
import math
import random
import statistics
from collections import defaultdict
from pathlib import Path

from eval import METRIC_COLUMNS, best_threshold, evaluate, load_inputs, metrics, rates, write_outputs


RULES = ("noP", "withP")
B1_GROUPS = (("token", "default"), ("vd", "A"), ("vd", "ASW_orig"), ("vd", "ASW_fix"))


def group_by_cve(labels, scores, eligible):
    clusters = defaultdict(list)
    for pair in eligible:
        clusters[pair[0]].append((labels[pair], *scores[pair]))
    return clusters


def interval(values):
    values = sorted(value for value in values if math.isfinite(value))
    if not values:
        return math.nan, math.nan, 0

    def quantile(probability):
        position = (len(values) - 1) * probability
        lo, hi = math.floor(position), math.ceil(position)
        return values[lo] + (values[hi] - values[lo]) * (position - lo)

    return quantile(0.025), quantile(0.975), len(values)


def bootstrap(clusters, overall):
    groups = [group for group in B1_GROUPS if group in clusters]
    if not groups:
        return []
    rng = random.Random(0)
    cves = sorted(clusters[groups[0]])
    samples = [rng.choices(cves, k=len(cves)) for _ in range(1000)]
    points = {}
    draws = {}
    for group in groups:
        for rule in RULES:
            threshold, f1 = overall[group, rule]
            counts = {cve: metrics(rows, rule, threshold)[:4]
                      for cve, rows in clusters[group].items()}
            points[group, rule] = f1
            draws[group, rule] = [
                rates(*(sum(column) for column in zip(*(counts[cve] for cve in sample))))[2]
                for sample in samples
            ]
    output = []
    for group in groups:
        no_p, with_p = points[group, "noP"], points[group, "withP"]
        deltas = [after - before for after, before in
                  zip(draws[group, "withP"], draws[group, "noP"])]
        output.append(("patch_delta", "/".join(group), no_p, with_p,
                       with_p - no_p, *interval(deltas)))
    vd, token = ("vd", "ASW_fix"), ("token", "default")
    if vd in groups and token in groups:
        vd_f1, token_f1 = points[vd, "withP"], points[token, "withP"]
        deltas = [left - right for left, right in zip(draws[vd, "withP"], draws[token, "withP"])]
        output.append(("withP_gap", "vd/ASW_fix - token/default", math.nan, math.nan,
                       vd_f1 - token_f1, *interval(deltas)))
    return output


def cross_validate(clusters, overall):
    cv_metrics, folds, summary = [], [], []
    for group, by_cve in sorted(clusters.items()):
        cves = sorted(by_cve)
        if len(cves) < 2:
            raise ValueError("B2 requires at least two eligible CVEs")
        for rule in RULES:
            scores = []
            for seed in range(10):
                order = cves.copy()
                random.Random(seed).shuffle(order)
                middle = len(order) // 2
                halves = order[:middle], order[middle:]
                rows = [[row for cve in half for row in by_cve[cve]] for half in halves]
                split = f"cv2_seed{seed}"
                counts = []
                for train, test in ((0, 1), (1, 0)):
                    threshold, _ = best_threshold(rows[train], rule)
                    result = metrics(rows[test], rule, threshold)
                    counts.append(result[:4])
                    folds.append((*group, rule, split, test + 1, threshold, len(rows[test]),
                                  " ".join(sorted(halves[test])), result[6]))
                pooled = tuple(sum(column) for column in zip(*counts))
                result = rates(*pooled)
                cv_metrics.append((*group, rule, split, math.nan, *pooled, *result))
                scores.append(result[2])
            defined = [score for score in scores if math.isfinite(score)]
            mean = statistics.mean(defined) if defined else math.nan
            std = statistics.stdev(defined) if len(defined) > 1 else math.nan
            full = overall[group, rule][1]
            summary.append((*group, rule, full, mean, std, full - mean, len(defined)))
    return cv_metrics, folds, summary


def main():
    team = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--labels", type=Path, default=team / "data/labels.csv")
    parser.add_argument("--scores", type=Path, default=team / "results/scores.csv")
    parser.add_argument("--out-dir", type=Path, default=team / "results")
    args = parser.parse_args()
    try:
        labels, groups, eligible = load_inputs(args.labels, args.scores)
        all_metrics, _ = evaluate(labels, groups, eligible, None)
        overall = {((m, c), rule): (theta, values[6])
                   for m, c, rule, _, theta, *values in all_metrics}
        clusters = {group: group_by_cve(labels, scores, eligible)
                    for group, scores in groups.items()}
        b1 = bootstrap(clusters, overall)
        cv_metrics, folds, summary = cross_validate(clusters, overall)
        files = [
            ("metrics.csv", METRIC_COLUMNS, all_metrics + cv_metrics),
            ("b1_bootstrap.csv", ("contrast", "group", "f1_noP", "f1_withP", "delta_f1",
                                  "ci_low", "ci_high", "n_defined"), b1),
            ("b2_folds.csv", ("method", "config", "rule", "split", "test_fold", "threshold",
                              "n_test", "test_cves", "f1"), folds),
            ("b2_summary.csv", ("method", "config", "rule", "f1_all", "f1_cv_mean",
                                "f1_cv_sd", "all_minus_cv", "n_seeds_defined"), summary),
        ]
        outputs = [(args.out_dir / name, columns, rows) for name, columns, rows in files]
        inputs = {args.labels.resolve(), args.scores.resolve()}
        if any(path.resolve() in inputs for path, _, _ in outputs):
            raise ValueError("an output path aliases an input CSV")
        write_outputs(args.out_dir, outputs)
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"Error: {error}\n")
    if ("token", "default") not in groups or ("vd", "ASW_fix") not in groups:
        print("B1 withP gap pending: both token/default and vd/ASW_fix are required.")
    print(f"Wrote {len(b1)} B1 contrasts, {len(folds)} B2 folds, and {len(cv_metrics)} B2 metrics rows.")


if __name__ == "__main__":
    main()

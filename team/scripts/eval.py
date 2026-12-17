"""Evaluate scored CVE/version pairs against the team's ground truth."""

import argparse
import csv
import math
import os
import sys
import tempfile
from collections import defaultdict
from fractions import Fraction
from pathlib import Path


PAIR = ("cve", "version")
LABEL_COLUMNS = (*PAIR, "t_present", "label", "how", "checker")
SCORE_COLUMNS = ("method", "config", *PAIR, "sim_v", "sim_p", "n_wfg_t", "time_s")
METRIC_COLUMNS = (
    "method", "config", "rule", "split", "threshold", "tp", "fp", "tn", "fn",
    "precision", "recall", "f1", "accuracy",
)
VERSION_COLUMNS = ("method", "config", "rule", "split", "threshold", "version", "n", "accuracy")


def read_rows(path, columns):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        header = reader.fieldnames or ()
        if len(header) != len(set(header)):
            raise ValueError(f"{path}: duplicate column names")
        missing = set(columns) - set(reader.fieldnames or ())
        if missing:
            raise ValueError(f"{path}: missing columns: {', '.join(sorted(missing))}")
        for row in reader:
            where = f"{path}:{reader.line_num}"
            if None in row or any(value is None for value in row.values()):
                raise ValueError(f"{where}: row length differs from header")
            yield where, {name: row[name].strip() for name in columns}


def unit_interval(value):
    number = float(value)
    if not 0 <= number <= 1:
        raise ValueError(f"expected a finite number in [0, 1], got {value!r}")
    return number


def load_inputs(labels_path, scores_path):
    labels = {}
    absent = unknown = 0
    for where, row in read_rows(labels_path, LABEL_COLUMNS):
        pair = row["cve"], row["version"]
        present, label = row["t_present"], row["label"]
        if not all(pair) or pair in labels:
            raise ValueError(f"{where}: empty or duplicate label key {pair}")
        if present not in {"0", "1"} or label not in {"0", "1", "NA"}:
            raise ValueError(f"{where}: invalid t_present or label")
        absent += present == "0"
        unknown += present == "1" and label == "NA"
        labels[pair] = int(label) if present == "1" and label != "NA" else None

    eligible = {pair for pair, label in labels.items() if label is not None}
    groups = defaultdict(dict)
    for where, row in read_rows(scores_path, SCORE_COLUMNS):
        pair = row["cve"], row["version"]
        group = row["method"], row["config"]
        if not all(group) or pair not in labels:
            raise ValueError(f"{where}: empty method/config or missing label key {pair}")
        if pair in groups[group]:
            raise ValueError(f"{where}: duplicate score key {(*group, *pair)}")
        try:
            groups[group][pair] = unit_interval(row["sim_v"]), unit_interval(row["sim_p"])
        except ValueError as error:
            raise ValueError(f"{where}: invalid similarity: {error}") from error

    if not eligible or not groups:
        raise ValueError("evaluation requires eligible labels and at least one score group")
    for group, scores in groups.items():
        missing = eligible - scores.keys()
        if missing:
            examples = ", ".join(f"{cve}/{version}" for cve, version in sorted(missing)[:5])
            raise ValueError(f"{group}: missing {len(missing)} eligible score pairs: {examples}")

    print(f"Eligible pairs: {len(eligible)}; excluded t_present=0: {absent}; "
          f"excluded label=NA with t_present=1: {unknown}")
    return labels, groups, sorted(eligible)


def metrics(rows, rule, threshold):
    tp = fp = tn = fn = 0
    for label, sim_v, sim_p in rows:
        predicted = sim_v >= threshold and (rule == "noP" or sim_v > sim_p)
        tp += predicted and label == 1
        fp += predicted and label == 0
        tn += not predicted and label == 0
        fn += not predicted and label == 1
    return tp, fp, tn, fn, *rates(tp, fp, tn, fn)


def rates(tp, fp, tn, fn):
    precision = tp / (tp + fp) if tp + fp else math.nan
    recall = tp / (tp + fn) if tp + fn else math.nan
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else math.nan
    accuracy = (tp + tn) / (tp + fp + tn + fn)
    return precision, recall, f1, accuracy


def f1_rank(candidate):
    _, result = candidate
    if math.isnan(result[6]):
        return -math.inf
    tp, fp, _, fn = result[:4]
    return Fraction(2 * tp, 2 * tp + fp + fn)


def best_threshold(rows, rule):
    # max keeps the first candidate on a tie, and thresholds are ascending.
    return max(((i / 100, metrics(rows, rule, i / 100)) for i in range(50, 100)),
               key=f1_rank)


def evaluate(labels, groups, eligible, fixed_threshold):
    overall, by_version = [], []
    for (method, config), scores in sorted(groups.items()):
        versions = defaultdict(list)
        rows = []
        for pair in eligible:
            row = (labels[pair], *scores[pair])
            rows.append(row)
            versions[pair[1]].append(row)

        for rule in ("noP", "withP"):
            if fixed_threshold is None:
                threshold, result = best_threshold(rows, rule)
            else:
                threshold = fixed_threshold
                result = metrics(rows, rule, threshold)
            key = (method, config, rule, "all", threshold)
            for name, value in zip(("precision", "recall", "f1"), result[4:7]):
                if math.isnan(value):
                    print(f"Warning: {method}/{config}/{rule} at {threshold:g}: "
                          f"{name} is undefined", file=sys.stderr)
            overall.append((*key, *result))
            for version, subset in sorted(versions.items()):
                accuracy = metrics(subset, rule, threshold)[-1]
                by_version.append((*key, version, len(subset), accuracy))
    return overall, by_version


def write_outputs(out_dir, outputs):
    for path, _, _ in outputs:
        if path.exists() and not path.is_file():
            raise ValueError(f"{path}: output destination is not a file")
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out_dir) as staging:
        for path, columns, rows in outputs:
            with (Path(staging) / path.name).open("w", encoding="utf-8", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(columns)
                for row in rows:
                    writer.writerow("NaN" if isinstance(value, float) and math.isnan(value)
                                    else value for value in row)
        for path, _, _ in outputs:
            os.replace(Path(staging) / path.name, path)


def main():
    team = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scores", type=Path, default=team / "results/scores.csv")
    parser.add_argument("--labels", type=Path, default=team / "data/labels.csv")
    parser.add_argument("--out-dir", type=Path, default=team / "results")
    parser.add_argument("--threshold", help="Fixed threshold in [0, 1]; defaults to a sweep.")
    args = parser.parse_args()
    try:
        threshold = unit_interval(args.threshold) if args.threshold is not None else None
        paths = [args.out_dir / name for name in ("metrics.csv", "acc_by_version.csv")]
        inputs = {args.labels.resolve(), args.scores.resolve()}
        if any(path.resolve() in inputs for path in paths):
            raise ValueError("an output path aliases an input CSV")
        labels, groups, eligible = load_inputs(args.labels, args.scores)
        overall, by_version = evaluate(labels, groups, eligible, threshold)
        expected = 2 * len(groups)
        expected_versions = expected * len({version for _, version in eligible})
        if len(overall) != expected or len(by_version) != expected_versions:
            raise ValueError("unexpected number of output rows")
        write_outputs(args.out_dir, [
            (paths[0], METRIC_COLUMNS, overall),
            (paths[1], VERSION_COLUMNS, by_version),
        ])
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"Error: {error}\n")
    print(f"Wrote {len(overall)} metrics rows and {len(by_version)} version rows in {args.out_dir}.")


if __name__ == "__main__":
    main()

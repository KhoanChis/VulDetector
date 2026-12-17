"""Import and validate binary VUDDY-style benchmark scores for C1."""

import argparse
import csv
import math
from pathlib import Path

from token_sim import LABEL_COLUMNS, read_rows, update_scores


INPUT_COLUMNS = ("cve", "version", "sim_v", "sim_p", "time_s")


def load_scores(labels_path, input_path):
    labels = {}
    for where, row in read_rows(labels_path, LABEL_COLUMNS):
        pair = row["cve"], row["version"]
        if not all(pair) or pair in labels:
            raise ValueError(f"{where}: empty or duplicate label pair {pair}")
        present, label = row["t_present"], row["label"]
        if present not in {"0", "1"} or label not in {"0", "1", "NA"}:
            raise ValueError(f"{where}: invalid t_present or label")
        labels[pair] = present == "1"

    scores = {}
    for where, row in read_rows(input_path, INPUT_COLUMNS):
        pair = row["cve"], row["version"]
        if pair not in labels:
            raise ValueError(f"{where}: unknown pair {pair}")
        if not labels[pair]:
            raise ValueError(f"{where}: no target function for {pair}")
        if pair in scores:
            raise ValueError(f"{where}: duplicate score pair {pair}")
        sim_v, sim_p = row["sim_v"], row["sim_p"]
        if sim_v not in {"0", "1"} or sim_p not in {"0", "1"}:
            raise ValueError(f"{where}: sim_v and sim_p must each be 0 or 1")
        try:
            seconds = float(row["time_s"])
        except ValueError as error:
            raise ValueError(f"{where}: invalid time_s") from error
        if not math.isfinite(seconds) or seconds < 0:
            raise ValueError(f"{where}: time_s must be finite and nonnegative")
        scores[pair] = ("vuddy", "default", *pair, sim_v, sim_p, "", seconds)

    if not scores:
        raise ValueError(f"{input_path}: no VUDDY scores")
    missing = sorted(pair for pair, present in labels.items() if present and pair not in scores)
    if missing:
        examples = ", ".join(f"{cve}/{version}" for cve, version in missing[:5])
        raise ValueError(f"{input_path}: missing {len(missing)} score pairs: {examples}")
    return [scores[pair] for pair in sorted(scores)]


def main():
    team = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="Precomputed binary score CSV")
    parser.add_argument("--labels", type=Path, default=team / "data/labels.csv")
    parser.add_argument("--scores", type=Path, default=team / "results/scores.csv")
    args = parser.parse_args()
    try:
        if args.scores.resolve() in {args.input.resolve(), args.labels.resolve()}:
            raise ValueError("scores output must differ from both input files")
        scores = load_scores(args.labels, args.input)
        update_scores(args.scores, scores, method="vuddy")
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"Error: {error}\n")
    print(f"Wrote {len(scores)} vuddy score rows to {args.scores}")


if __name__ == "__main__":
    main()

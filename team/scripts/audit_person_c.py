"""Check archived CSV consistency without scoring or changing any results."""
import csv
import hashlib
from collections import defaultdict
from pathlib import Path


def records(path, required):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        names = reader.fieldnames or []
        if not required.issubset(names) or len(names) != len(set(names)):
            raise ValueError(f"Invalid columns in {path}")
        for row in reader:
            if None in row or None in row.values() or not row["cve"] or not row["version"]:
                raise ValueError(f"Malformed row in {path}:{reader.line_num}")
            yield (row["cve"], row["version"]), row


def vd_rows(path):
    data = {}
    for pair, row in records(path, {"method", "config", "cve", "version", "blind"}):
        if row["method"] != "vd":
            continue
        key = row["config"], pair
        if not key[0] or key in data or row["blind"] not in {"0", "1"}:
            raise ValueError(f"Duplicate or invalid entry in {path}: {key}")
        data[key] = row
    if not data:
        raise ValueError(f"No vd rows in {path}")
    return data


def audit(team):
    path = team / "data/labels.csv"
    seen, labels = set(), {}
    for pair, row in records(path, {"cve", "version", "label", "t_present"}):
        if pair in seen or row["t_present"] not in {"0", "1"} or row["label"] not in {"0", "1", "NA"}:
            raise ValueError(f"Duplicate or invalid label: {pair}")
        seen.add(pair)
        if row["t_present"] == "1" and row["label"] != "NA":
            labels[pair] = int(row["label"])
    official = vd_rows(team / "results/scores.csv")
    if official != vd_rows(team / "results/person_c/scores.csv"):
        raise ValueError("Archived vd rows differ from official scores")
    groups = defaultdict(dict)
    for (config, pair), row in official.items():
        groups[config][pair] = int(row["blind"])
    for config, group in groups.items():
        if group.keys() != labels.keys():
            raise ValueError(f"Pair coverage mismatch for {config}")
    digest = hashlib.sha1(path.read_bytes(), usedforsecurity=False).hexdigest()
    total, positive = len(labels), sum(labels.values())
    print(f"labels.csv SHA1 {digest}")
    print(f"Matching vd rows: {len(official)}. Excluded labels: {len(seen)-total}")
    print(f"Always positive accuracy: {positive}/{total} = {positive/total:.6f}")
    for config, group in sorted(groups.items()):
        print(f"{config} blind=1: {sum(group.values())}/{len(group)}")


if __name__ == "__main__":
    try:
        audit(Path(__file__).resolve().parents[1])
    except (OSError, ValueError, csv.Error) as error:
        raise SystemExit(str(error))

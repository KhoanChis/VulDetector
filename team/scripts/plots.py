"""Create E1/E2 figures and a paper comparison from C1 outputs."""

import argparse
import csv
import math
from pathlib import Path

from eval import LABEL_COLUMNS, METRIC_COLUMNS, VERSION_COLUMNS, read_rows


METHODS = {
    ("vd", "ASW_fix", "withP"): "VulDetector",
    ("vd", "A", "noP"): "Full graph",
    ("token", "default", "noP"): "Token",
    ("vuddy", "default", "noP"): "VUDDY-style",
}
CONFIGS = ("A", "AS", "ASW_orig", "ASW_fix")
FIELDS = ("precision", "recall", "f1", "accuracy")
PAPER = {
    "VulDetector": ("VulDetector", "0.72", "0.91", "0.80", "0.82"),
    "Full graph": ("vGenius", "≈0.63", "≈0.84", "0.72", "≈0.76"),
    "Token": ("CPD", "0.52", "≈0.56", "≈0.54", "≈0.68"),
    "VUDDY-style": ("VUDDY", "1.00", "0.62", "≈0.77", "≈0.77"),
}
VERSIONS = ("1.0.0", "1.0.0c", "1.0.1", "1.0.1i", "1.0.1s", "1.0.2")


def metrics_index(path, columns, by_version=False):
    index = {}
    for where, row in read_rows(path, columns):
        if row["split"] != "all":
            continue
        key = (row["method"], row["config"], row["rule"])
        if by_version:
            key = (*key, row["version"])
        if key in index:
            raise ValueError(f"{where}: duplicate row {key}")
        index[key] = row
    return index


def save(plt, fig, axis, folder, name, title, ylabel, caption):
    axis.set(title=title, ylabel=ylabel, ylim=(0, 1.08))
    axis.grid(axis="y", alpha=0.25)
    axis.set_axisbelow(True)
    if axis.get_legend_handles_labels()[0]:
        axis.legend(loc="upper left", bbox_to_anchor=(1.01, 1))
    fig.text(0.5, 0.025, caption, ha="center", fontsize=9)
    fig.tight_layout(rect=(0, 0.07, 1, 1))
    fig.savefig(folder / f"{name}.png", dpi=220)
    fig.savefig(folder / f"{name}.pdf")
    plt.close(fig)


def draw(results, output, labels_path, scope):
    import matplotlib

    matplotlib.use("Agg")
    from matplotlib import pyplot as plt

    overall = metrics_index(results / "metrics.csv", METRIC_COLUMNS)
    versions = metrics_index(results / "acc_by_version.csv", VERSION_COLUMNS, True)
    labels = [row for _, row in read_rows(labels_path, LABEL_COLUMNS)]
    eligible = [row for row in labels if row["t_present"] == "1" and row["label"] != "NA"]
    present = {key: name for key, name in METHODS.items() if key in overall}
    if not eligible or not present:
        raise ValueError("no eligible pairs or E1 methods in C1 outputs")
    cve_count = len({row["cve"] for row in eligible})
    counts = [sum(int(overall[key][field]) for field in ("tp", "fp", "tn", "fn"))
              for key in present]
    if any(count != len(eligible) for count in counts):
        raise ValueError("metrics and labels use different evaluation populations")
    absent = sum(row["t_present"] == "0" for row in labels)
    unknown = len(labels) - len(eligible) - absent
    caption = (f"{cve_count} CVEs, {len(eligible)} eligible pairs, "
               f"{absent} absent and {unknown} unknown excluded. {scope}").rstrip()
    folder = output / "figs"
    folder.mkdir(parents=True, exist_ok=True)

    version_ids = {key[-1] for key in versions if key[:3] in present}
    order = [v for v in VERSIONS if v in version_ids] + sorted(version_ids - set(VERSIONS))
    if not order:
        raise ValueError("no matching per-version metrics")
    fig, axis = plt.subplots(figsize=(8, 4.4))
    for key, name in present.items():
        values = [float(versions.get((*key, version), {}).get("accuracy", "nan"))
                  for version in order]
        axis.plot(order, values, marker="o", label=name)
    save(plt, fig, axis, folder, "e1_accuracy_by_version",
         "E1 · Accuracy by OpenSSL version", "Accuracy", caption)

    fig, axis = plt.subplots(figsize=(8, 4.4))
    for i, field in enumerate(FIELDS):
        positions = [j + (i - 1.5) * 0.19 for j in range(len(present))]
        values = [float(overall[key][field]) for key in present]
        axis.bar(positions, values, width=0.18, label=field.capitalize())
    axis.set_xticks(range(len(present)), list(present.values()))
    save(plt, fig, axis, folder, "e1_overall", "E1 · Overall performance", "Score", caption)

    fig, axis = plt.subplots(figsize=(8, 4.4))
    for offset, rule in ((-0.18, "noP"), (0.18, "withP")):
        values = [float(overall.get(("vd", config, rule), {}).get("f1", "nan"))
                  for config in CONFIGS]
        axis.bar([i + offset for i in range(len(CONFIGS))], values, width=0.34, label=rule)
    axis.set_xticks(range(len(CONFIGS)), CONFIGS)
    save(plt, fig, axis, folder, "e2_ablation", "E2 · VulDetector ablation", "F1", caption)

    report = [
        "# Đối chiếu E1 với bài báo", "", caption, "",
        "Bài báo dùng 72 CVE và 16 phiên bản. Nhóm dùng tập nhỏ hơn, "
        "và phương pháp đối chứng có thể khác hiện thực của bài báo.",
        "Dấu ≈ chỉ giá trị đọc gần đúng từ Hình 7.", "",
        "| Phương pháp | Nguồn | Precision | Recall | F1 | Accuracy |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for key, name in METHODS.items():
        paper_name, *paper_values = PAPER[name]
        report.append(f"| {paper_name} | Bài báo | " + " | ".join(paper_values) + " |")
        row = overall.get(key)
        if row:
            formatted = []
            for field in FIELDS:
                value = float(row[field])
                formatted.append(f"{value:.3f}" if math.isfinite(value) else "NA")
            report.append(f"| {name} | Nhóm | " + " | ".join(formatted) + " |")
        else:
            report.append(f"| {name} | Nhóm (chờ điểm) | — | — | — | — |")
    report.extend(["", "Nguồn số liệu nhóm là metrics.csv, split=all."])
    (output / "compare_paper.md").write_text("\n".join(report) + "\n", encoding="utf-8")


def main():
    team = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=team / "results")
    parser.add_argument("--labels", type=Path, default=team / "data/labels.csv")
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--scope", default="", help="Additional caption, such as an incomplete run.")
    args = parser.parse_args()
    try:
        draw(args.results, args.out_dir or args.results, args.labels, args.scope)
    except (OSError, ValueError, csv.Error, ImportError) as error:
        parser.exit(1, f"Error: {error}\n")
    print("Wrote three E1/E2 figures in PNG and PDF, plus compare_paper.md.")


if __name__ == "__main__":
    main()

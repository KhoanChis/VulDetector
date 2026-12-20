#!/usr/bin/env python3
"""B4: draw the cross-check sample and export the blind labelling sheet for C.

Command (from anywhere):  python3 -I team/scripts/crosscheck_sample.py
Seeds: SAMPLE_SEED = 42 (random part), SHUFFLE_SEED = 20261217 (row order of the sheet).

Population: every (cve, version) with t_present=1 in data/labels.csv (the label column is never used here),
sorted by (cve, version). Random part: round(20%) of it. Purposive part: the pairs of labels/manual_labels.csv
and labels/reviewed.csv, plus EXTRA_PURPOSIVE (the sixth oscillating row of labeling_notes.md section 3,
committed there for B4 and not hit by the random draw). A pair in both parts appears once in the sheet (group=random in the key, in_purposive=1).

Writes:
  data/crosscheck_for_C.csv     the sheet for C (empty label and note columns)
  data/crosscheck_key.csv       NOT for C: cve,version,group,in_purposive
  data/crosscheck_diffs/        one fix diff per sampled CVE
  data/crosscheck_bundle.tar.gz sheet + guide + every file the sheet points to (func/ is not in git)
Refuses to overwrite a sheet that already holds labels. Exit 1 on any count or file mismatch.
"""
import csv
import importlib.util
import os
import random
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
TEAM = os.path.dirname(HERE)
ROOT = os.path.dirname(TEAM)
sys.path.insert(0, HERE)

SAMPLE_SEED = 42
SHUFFLE_SEED = 20261217
FRACTION = 0.2
EXPECT_POP, EXPECT_MANUAL, EXPECT_REVIEWED = 139, 8, 11
EXTRA_PURPOSIVE = [("CVE-2014-3572", "1.0.1i")]  # oscillating row, labeling_notes.md sections 3 and 7

SHEET = os.path.join(TEAM, "data/crosscheck_for_C.csv")
KEY = os.path.join(TEAM, "data/crosscheck_key.csv")
DIFFS = os.path.join(TEAM, "data/crosscheck_diffs")
BUNDLE = os.path.join(TEAM, "data/crosscheck_bundle.tar.gz")
GUIDE = os.path.join(TEAM, "docs/crosscheck_guide.md")
SHEET_COLS = ["cve", "version", "src_file", "function", "t_file", "v_file", "p_file", "diff_file", "label", "note"]
KEY_COLS = ["cve", "version", "group", "in_purposive"]
FILE_COLS = ["t_file", "v_file", "p_file", "diff_file"]


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def rows_of(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def check(ok, msg):
    if not ok:
        print("ERROR: " + msg, file=sys.stderr)
        sys.exit(1)


def rel(path):
    return os.path.relpath(path, ROOT)


def main():
    lab = load("label")  # func_file(), cv.git(), cv.fix_commits()
    if os.path.exists(SHEET):
        check(not any((r.get("label") or "").strip() for r in rows_of(SHEET)),
              "%s already holds labels; move it away first" % SHEET)

    pop = sorted((r["cve"], r["version"]) for r in rows_of(os.path.join(TEAM, "data/labels.csv"))
                 if r["t_present"] == "1")
    check(len(pop) == len(set(pop)) == EXPECT_POP, "population %d, expected %d" % (len(pop), EXPECT_POP))

    n_random = int(round(FRACTION * len(pop)))
    rand = set(random.Random(SAMPLE_SEED).sample(pop, n_random))
    manual = [(r["cve"], r["version"]) for r in rows_of(os.path.join(TEAM, "labels/manual_labels.csv"))]
    reviewed = [(r["cve"], r["version"]) for r in rows_of(os.path.join(TEAM, "labels/reviewed.csv"))]
    check(len(manual) == EXPECT_MANUAL and len(reviewed) == EXPECT_REVIEWED,
          "manual %d reviewed %d, expected %d %d" % (len(manual), len(reviewed), EXPECT_MANUAL, EXPECT_REVIEWED))
    purp = set(manual) | set(reviewed) | set(EXTRA_PURPOSIVE)
    check(len(purp) == EXPECT_MANUAL + EXPECT_REVIEWED + len(EXTRA_PURPOSIVE) and purp <= set(pop),
          "purposive pairs overlap or unknown")

    order = sorted(rand | purp)
    random.Random(SHUFFLE_SEED).shuffle(order)

    dataset = {r["cve"]: r for r in rows_of(os.path.join(TEAM, "data/dataset.csv"))}
    detail = {(r["cve"], r["version"]): r for r in rows_of(os.path.join(TEAM, "results/labels_detail.csv"))}
    os.makedirs(DIFFS, exist_ok=True)
    diffs = {}
    for cve in sorted(set(c for c, _ in order)):
        row = dataset[cve]
        first = lab.cv.fix_commits(row)[0]
        text = lab.cv.git("diff", "--no-color", "-U10", first + "^", row["fix_commit"], "--", row["src_file"])
        check(text.startswith("diff --git"), "empty diff for " + cve)
        diffs[cve] = os.path.join(DIFFS, cve + ".diff")
        with open(diffs[cve], "w", encoding="utf-8") as f:
            f.write(text)

    sheet = []
    for cve, ver in order:
        row = dataset[cve]
        t = lab.func_file(ver, detail[(cve, ver)]["path"], row["function"])
        check(t is not None, "no function file for %s %s" % (cve, ver))
        vdir = os.path.join(TEAM, "data/vuln", cve)
        sheet.append({"cve": cve, "version": ver, "src_file": row["src_file"], "function": row["function"],
                      "t_file": rel(t), "v_file": rel(os.path.join(vdir, "V.c")),
                      "p_file": rel(os.path.join(vdir, "P.c")), "diff_file": rel(diffs[cve]),
                      "label": "", "note": ""})
    for r in sheet:
        for c in FILE_COLS:
            p = os.path.join(ROOT, r[c])
            check(os.path.isfile(p) and os.path.getsize(p) > 0, "missing or empty " + r[c])

    key = [{"cve": c, "version": v, "group": "random" if (c, v) in rand else "purposive",
            "in_purposive": int((c, v) in purp)} for c, v in sorted(rand | purp)]
    for path, cols, rows in ((SHEET, SHEET_COLS, sheet), (KEY, KEY_COLS, key)):
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(rows)

    overlap = len(rand & purp)
    check(len(rows_of(SHEET)) == len(rows_of(KEY)) == n_random + len(purp) - overlap, "row count mismatch")

    check(os.path.isfile(GUIDE), "guide missing: " + GUIDE)
    members = sorted(set(r[c] for r in sheet for c in FILE_COLS)) + [rel(SHEET), rel(GUIDE)]
    with tarfile.open(BUNDLE, "w:gz") as tar:
        for m in members:
            tar.add(os.path.join(ROOT, m), arcname=m)
    with tarfile.open(BUNDLE) as tar:
        check(sorted(tar.getnames()) == sorted(members), "bundle content mismatch")

    print("python %s  SAMPLE_SEED=%d  SHUFFLE_SEED=%d" % (sys.version.split()[0], SAMPLE_SEED, SHUFFLE_SEED))
    print("population %d  random %d  purposive %d  in both %d  ->  sheet rows %d"
          % (len(pop), n_random, len(purp), overlap, len(sheet)))
    print("CVE in sheet: %d  bundle members: %d" % (len(diffs), len(members)))
    print("wrote %s, %s, %s, %s" % (rel(SHEET), rel(KEY), rel(DIFFS), rel(BUNDLE)))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""B4: agreement between data/labels.csv and the blind labels returned by C.

  python3 -I team/scripts/crosscheck_agreement.py path/to/crosscheck_from_C.csv [--key K] [--labels L]

Reports observed agreement and Cohen's kappa (categories 0, 1, NA; an NA from C against our 0/1 is a
disagreement) for: the random sample (the unbiased estimate), the purposive rows that are not in the random
sample, all purposive rows (only if some are in both), and lists every disagreement.
--drop "CVE:ver,CVE:ver" adds a sensitivity block: the random part without those pairs (they must be in it).
Read-only. Exit 1 if the sheet is incomplete or malformed (nothing is computed then).
"""
import argparse
import csv
import os
import sys
from collections import Counter

TEAM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATS = ["1", "0", "NA"]


def read(path, need):
    with open(path, newline="", encoding="utf-8-sig") as f:  # Excel adds a BOM
        first = f.readline()
        f.seek(0)
        delim = ";" if first.count(";") > first.count(",") else ","  # Excel in some locales
        rd = csv.DictReader(f, delimiter=delim)
        missing = [c for c in need if c not in (rd.fieldnames or [])]
        if missing:
            sys.exit("ERROR: %s lacks column(s) %s" % (path, ",".join(missing)))
        return list(rd)


def by_pair(rows, path):
    out = {}
    for r in rows:
        k = (r["cve"].strip(), r["version"].strip())
        if k in out:
            sys.exit("ERROR: %s: duplicate pair %s %s" % (path, k[0], k[1]))
        out[k] = r
    return out


def stats(pairs):
    """[(ours, theirs)] -> (n, agreements, p_o, p_e, kappa or None)."""
    n = len(pairs)
    agree = sum(1 for a, b in pairs if a == b)
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    po = agree / n
    pe = sum(ca[c] * cb[c] for c in CATS) / (n * n)
    same_single = sum(ca[c] * cb[c] for c in CATS) == n * n  # both used one and the same category
    return n, agree, po, pe, None if same_single else (po - pe) / (1 - pe)


def show(title, keys, ours, theirs):
    print("\n== %s" % title)
    if not keys:
        print("   no rows")
        return
    pairs = [(ours[k]["label"], theirs[k]) for k in keys]
    n, agree, po, pe, kappa = stats(pairs)
    print("   n=%d  agree=%d  agreement=%.1f%%  p_e=%.3f  kappa=%s"
          % (n, agree, 100 * po, pe, "undefined (one category only)" if kappa is None else "%.3f" % kappa))
    table = Counter(pairs)
    print("   ours \\ C   " + "".join("%5s" % c for c in CATS))
    for a in ["1", "0"]:
        print("   %-10s" % a + "".join("%5d" % table[(a, b)] for b in CATS))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("filled")
    ap.add_argument("--key", default=os.path.join(TEAM, "data/crosscheck_key.csv"))
    ap.add_argument("--drop", default="", help="comma-separated CVE:version pairs removed from the random part (sensitivity)")
    ap.add_argument("--labels", default=os.path.join(TEAM, "data/labels.csv"))
    args = ap.parse_args()

    key = by_pair(read(args.key, ["cve", "version", "group", "in_purposive"]), args.key)
    ours = by_pair(read(args.labels, ["cve", "version", "label", "how", "checker"]), args.labels)
    filled = by_pair(read(args.filled, ["cve", "version", "label"]), args.filled)

    errors = []
    for k in sorted(set(key) - set(filled)):
        errors.append("missing in C's file: %s %s" % k)
    for k in sorted(set(filled) - set(key)):
        errors.append("not in the sample: %s %s" % k)
    theirs, notes = {}, {}
    for k, r in sorted(filled.items()):
        if k not in key:
            continue
        v = (r.get("label") or "").strip().upper()
        if v not in CATS:
            errors.append("%s %s: label %r is not 1, 0 or NA" % (k[0], k[1], r.get("label")))
        theirs[k], notes[k] = v, (r.get("note") or "").strip()
    for k in sorted(key):
        if k not in ours or ours[k]["label"] not in ("0", "1"):
            errors.append("labels.csv has no 0/1 label for %s %s" % k)
        if key[k]["group"] not in ("random", "purposive"):
            errors.append("key: unknown group %r for %s %s" % (key[k]["group"], k[0], k[1]))
    if errors:
        for e in errors:
            print("ERROR: " + e, file=sys.stderr)
        sys.exit(1)

    keys = sorted(key)
    rand = [k for k in keys if key[k]["group"] == "random"]
    purp_only = [k for k in keys if key[k]["group"] == "purposive"]
    purp_all = [k for k in keys if key[k]["in_purposive"] == "1"]
    print("rows: %d  (random %d, purposive only %d, purposive total %d)" % (len(keys), len(rand), len(purp_only), len(purp_all)))
    show("RANDOM sample (estimate for the whole labelled set)", rand, ours, theirs)
    if args.drop:
        drop = [tuple(x.strip().split(":")) for x in args.drop.split(",")]
        bad_drop = [d for d in drop if d not in rand]
        if bad_drop or len(set(drop)) != len(drop):
            sys.exit("ERROR: --drop pairs not (all distinct and) in the random part: %s" % bad_drop)
        show("RANDOM sample minus %d dropped pairs (sensitivity)" % len(drop), [k for k in rand if k not in drop], ours, theirs)
    show("PURPOSIVE rows not in the random sample", purp_only, ours, theirs)
    if len(purp_all) != len(purp_only):
        show("PURPOSIVE, all rows (overlaps the random sample)", purp_all, ours, theirs)

    bad = [k for k in keys if ours[k]["label"] != theirs[k]]
    print("\n== disagreements: %d" % len(bad))
    for k in bad:
        print("   %s %-7s %-9s ours=%s (%s/%s)  C=%s  note: %s"
              % (k[0], k[1], key[k]["group"], ours[k]["label"], ours[k]["how"], ours[k]["checker"],
                 theirs[k], notes[k] or "-"))
    for k in keys:
        if theirs[k] == "NA" and not notes[k]:
            print("WARNING: %s %s is NA without a reason" % k)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""B4 follow-up: date screen of data/labels.csv (read-only; does not read any scores file).

For each of the present pairs: tag date of the tested version vs date of the fix.
  tag date = committer date (%cI) of the commit the tag OpenSSL_<ver> points to, in ~/openssl-git.
  fix date = committer date (%cI) of dataset.csv fix_commit (on OpenSSL_1_0_1-stable).
Compared as calendar days. List (a): label 1 and tag AFTER the fix; list (b): label 0 and tag BEFORE the fix;
list (c): same day. A date is only a flag: the 1.0.0 / 1.0.1 / 1.0.2 branches are patched by separate commits
and the fix on 1_0_1-stable says nothing about when another branch got it.
Usage: python3 -I team/scripts/label_date_screen.py [--csv OUT]
"""
import argparse
import csv
import os
import subprocess as sp
import sys

TEAM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GIT = os.path.expanduser("~/openssl-git")
VERS = ["1.0.0", "1.0.0c", "1.0.1", "1.0.1i", "1.0.1s", "1.0.2"]


def git(*a):
    r = sp.run(["git", "-C", GIT] + list(a), capture_output=True)
    if r.returncode:
        sys.exit("git %s: %s" % (" ".join(a), r.stderr.decode()))
    return r.stdout.decode().strip()


def rows(p):
    return list(csv.DictReader(open(os.path.join(TEAM, p), newline="", encoding="utf-8")))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv")
    args = ap.parse_args()
    ds = {r["cve"]: r for r in rows("data/dataset.csv")}
    lab = rows("data/labels.csv")
    det = {(r["cve"], r["version"]): r["reason"] for r in rows("results/labels_detail.csv")}
    tag = {v: git("log", "-1", "--format=%cI", "OpenSSL_" + v.replace(".", "_") + "^{commit}") for v in VERS}
    fix = {c: git("log", "-1", "--format=%cI", r["fix_commit"]) for c, r in ds.items()}
    print("tag dates (committer date of the tagged commit):")
    for v in VERS:
        print("  %-7s %s" % (v, tag[v][:10]))
    out, n = [], 0
    for l in lab:
        if l["t_present"] != "1":
            continue
        n += 1
        t, f = tag[l["version"]][:10], fix[l["cve"]][:10]
        flag = "" if (l["label"] == "1") == (t <= f) or t == f else ("a" if l["label"] == "1" else "b")
        if t == f:
            flag = "c"
        out.append({"cve": l["cve"], "version": l["version"], "label": l["label"], "how": l["how"], "tag_date": t,
                    "fix_date": f, "flag": flag, "reason": det[(l["cve"], l["version"])]})
    assert n == 139, n
    for name, key in (("(a) label 1 and tag after the fix", "a"), ("(b) label 0 and tag before the fix", "b"),
                      ("(c) tag and fix on the same day", "c")):
        sel = [o for o in out if o["flag"] == key]
        print("\n%s: %d" % (name, len(sel)))
        for o in sel:
            print("  %-14s %-7s label=%s (%s) tag %s fix %s | %s" % (o["cve"], o["version"], o["label"], o["how"],
                                                                 o["tag_date"], o["fix_date"], o["reason"][:150]))
    ok = [o for o in out if not o["flag"]]
    print("\nconsistent with the dates: %d of %d" % (len(ok), n))
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(out[0]))
            w.writeheader()
            w.writerows(out)


if __name__ == "__main__":
    main()

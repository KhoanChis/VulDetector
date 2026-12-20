#!/usr/bin/env python3
"""B4 follow-up: scope of a patch that is not found in the body of T (labeling_notes.md section 11, "Scope rule").

Read-only. For a (cve, version) pair it prints
  - the A / R lines of the fix (from the cumulative diff, comments stripped, like label.py),
  - T with line numbers (T line n = line S+n-1 of the source file at the tag),
  - the functions of the SAME source file that T calls directly (identifier followed by '(' in the body of T and
    defined in that file at the tag), with their line range in the file, and the code of each one.
It does not decide anything: whether A or equivalent logic is present is judged by reading.
Usage: python3 -I team/scripts/label_scope_check.py CVE-2015-3194 [--version 1.0.2] [--max-lines 60]
Does not read any scores file.
"""
import argparse
import csv
import glob
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TEAM = os.path.dirname(HERE)
sys.path.insert(0, HERE)

KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "else", "do", "case", "defined", "goto"}


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cve")
    ap.add_argument("--version", default="1.0.2")
    ap.add_argument("--max-lines", type=int, default=60)
    args = ap.parse_args()
    lab, b1, b2 = load("label"), load("build_candidates"), load("select_dataset_cves")
    row = next(r for r in csv.DictReader(open(os.path.join(TEAM, "data/dataset.csv"), encoding="utf-8")) if r["cve"] == args.cve)
    src, func, ver = row["src_file"], row["function"], args.version
    tag = b2.TAG[ver]

    commits = lab.cv.fix_commits(row)
    rem, add = lab.cv.changed_lines(commits[0], row["fix_commit"], src, func)
    print("== %s %s %s  (file %s, tag %s)" % (args.cve, func, ver, src, tag))
    print("fix commits: %s" % ",".join(c[:10] for c in commits))
    for kind, lines in (("R (removed)", rem), ("A (added)", add)):
        print("%s:" % kind)
        for n, t in lines:
            if t.strip():
                print("   fix-tree line %d: %s" % (n, t.strip()))

    loc = b2.locate(tag, src, func)
    if loc is None:
        sys.exit("ERROR: %s not found at %s" % (func, tag))
    path = loc[0]
    text = lab.cv.git("show", "%s:%s" % (tag, path))
    funcs, _ = b1.parse_functions(text)
    lines = text.split("\n")
    mine = [(s, e) for n, s, e in funcs if n == func]
    if len(mine) != 1:
        sys.exit("ERROR: %d definitions of %s in %s at %s" % (len(mine), func, path, tag))
    s0, e0 = mine[0]
    # T as the function file VulDetector reads (extract_func output), for the record
    tfile = lab.func_file(ver, path, func)
    print("\nT: %s lines %d-%d of %s at %s (VulDetector func file: %s)" % (func, s0, e0, path, tag, os.path.basename(tfile) if tfile else "-"))
    for i in range(s0, e0 + 1):
        print("  %5d  %s" % (i, lines[i - 1]))

    body = "\n".join(lines[s0 - 1:e0])
    called = []
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", lab.vdnorm.strip_comments(body)):
        nm = m.group(1)
        if nm not in KEYWORDS and nm != func and nm not in called:
            called.append(nm)
    defs = {}
    for n, s, e in funcs:
        defs.setdefault(n, []).append((s, e))
    inside = [(nm, defs[nm]) for nm in called if nm in defs]
    print("\nidentifiers called in T: %d; defined in the same file at the tag: %d" % (len(called), len(inside)))
    for nm, rngs in inside:
        for s, e in rngs:
            print("\n-- callee %s: lines %d-%d of %s" % (nm, s, e, path))
            for i in range(s, min(e, s + args.max_lines - 1) + 1):
                print("  %5d  %s" % (i, lines[i - 1]))
            if e - s + 1 > args.max_lines:
                print("  ... (%d more lines not shown)" % (e - s + 1 - args.max_lines))
    if not inside:
        print("(no function of this file is called by T)")
    print("\ncalled but defined elsewhere: %s" % ", ".join(nm for nm in called if nm not in defs))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""B2 step 1: check the 31 B1-kept CVEs against 1.0.1a and the test versions, apply the
extraction exclusion rule, compute diff(V, parent(fix_commit)) per function.

Output: team/data/dataset_selection.csv (one row per kept CVE, with decision + reason) and a printed table.
Reads: team/data/{candidates_filter,candidates}.csv, team/data/cfg|func/<ver>/, team/results/logs/<ver>_cfg_collisions.txt,
       git repo ~/openssl-git (tags OpenSSL_<ver>).
Self-check: exit 1 if #output rows != #GIỮ rows in candidates_filter.csv.
"""
import csv
import difflib
import glob
import importlib.util
import os
import re
import subprocess as sp
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TEAM = os.path.dirname(HERE)
REPO = os.path.expanduser("~/openssl-git")
VERSIONS = ["1.0.0", "1.0.0c", "1.0.1", "1.0.1a", "1.0.1i", "1.0.1s", "1.0.2"]
TEST_VERSIONS = [v for v in VERSIONS if v != "1.0.1a"]
TAG = {v: "OpenSSL_" + v.replace(".", "_") for v in VERSIONS}
TARGET_CWE = ["CWE-119", "CWE-20", "CWE-399", "CWE-310", "CWE-200", "CWE-189", "CWE-476"]
FIX_BRANCH = "OpenSSL_1_0_1-stable"
# fix_commit chosen by hand where B1 left '?' (several 1_0_1 commits); reason goes to the note column
MANUAL = {
    "CVE-2016-2178": ("3681a4558c13198944e6f7f149c4be188e076e14",
                      "2 commits on 1_0_1 touch dsa_sign_setup: d168705e11526a4b487640c7cac5b53ee3646cbc (2016-05-23, first fix) and "
                      "3681a4558c13198944e6f7f149c4be188e076e14 (2016-06-07, 'More fix'); fix_commit = the later one so P is the fully "
                      "patched function (owner confirmed). B3 MUST use the cumulative diff d168705e11^..3681a4558c, not the single commit"),
    "CVE-2015-0293": ("cd56a08d4e1dcae6a0ad8a5b39512fb80ccd1b73",
                      "2 commits on 1_0_1: cd56a08d4e (2015-03-04, the fix, also edits s2_lib.c) and "
                      "8ca79fcbf4 (2015-03-19, only signed/unsigned warnings); took cd56a08d4e"),
}

spec = importlib.util.spec_from_file_location("b1", os.path.join(HERE, "build_candidates.py"))
b1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b1)


def git_show(rev, path):
    r = sp.run(["git", "-C", REPO, "show", "%s:%s" % (rev, path)], capture_output=True)
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None


def find_def(src, func):
    """(start, end, signature_text) of the definition of func in src, or None."""
    funcs, ok = b1.parse_functions(src)
    lines = src.split("\n")
    for name, s, e in funcs:
        if name == func:
            sig = " ".join(lines[s - 1:s + 5])
            return s, e, sig, "\n".join(lines[s - 1:e])
    return None


def returns_fn_ptr(sig, func):
    # `ret (*func(args))(args2)` : the name is preceded by "(*"
    return re.search(r"\(\s*\*\s*" + re.escape(func) + r"\s*\(", sig) is not None


def locate(tag, src_file, func):
    """Find func in tag: first in src_file, otherwise anywhere in the tree (git grep + parse).
    Returns (path, start, end, sig, body) or None."""
    src = git_show(tag, src_file)
    if src is not None:
        d = find_def(src, func)
        if d:
            return (src_file,) + d
    r = sp.run(["git", "-C", REPO, "grep", "-l", "-w", func, tag, "--", "*.c"], capture_output=True)
    for line in r.stdout.decode().splitlines():
        path = line.split(":", 1)[1]
        if path == src_file or "/test" in path or "/asm/" in path:
            continue
        s = git_show(tag, path)
        d = find_def(s, func) if s else None
        if d:
            return (path,) + d
    return None


def norm_lines(body):
    body = re.sub(r"/\*.*?\*/", " ", body, flags=re.S)
    body = re.sub(r"//[^\n]*", " ", body)
    out = []
    for l in body.split("\n"):
        l = " ".join(l.split())
        if l:
            out.append(l)
    return out


def diff_count(a, b):
    """removed + added lines between two function bodies (comments dropped, whitespace normalised)."""
    la, lb = norm_lines(a), norm_lines(b)
    n = 0
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, la, lb, autojunk=False).get_opcodes():
        if tag != "equal":
            n += (i2 - i1) + (j2 - j1)
    return n


def has_files(ver, src_file, func):
    base = os.path.basename(src_file)
    cfg = os.path.exists(os.path.join(TEAM, "data/cfg", ver, "%s#%s" % (base, func)))
    fn = [p for p in glob.glob(os.path.join(TEAM, "data/func", ver, glob.escape("%s#small#" % base) + "*"))
          if os.path.basename(p).split("#")[2].lower() == func.lower()]
    return cfg, bool(fn)


def load_collisions():
    names, files = set(), {}
    for ver in VERSIONS:
        p = os.path.join(TEAM, "results/logs/%s_cfg_collisions.txt" % ver)
        for line in open(p):
            if line.startswith("#") or not line.strip():
                continue
            f = line.rstrip("\n").split("\t")
            names.add(f[0])
            for kv in f[1:]:
                if kv.startswith("candidate_src="):
                    for s in kv[len("candidate_src="):].split(","):
                        files.setdefault(s, set()).add(f[0])
    return names, files


# first 5 CVEs for A3 (hand-chosen by criteria, not by test-set results): short function, small diff(V,parent),
# present in all 6 test versions, no extraction caveat, different CWEs, CVE-2015-1792 is the demo/A4 hand-check CVE.
FIRST5 = ["CVE-2015-1792", "CVE-2015-0205", "CVE-2014-3567", "CVE-2015-3194", "CVE-2014-0221"]
# 5th = smallest diff(V,parent) left outside the first 4 (owner rule): three CVEs have diff 0 (3511, 0221, 3470);
# tie broken by the shortest function (len_v 125 / 401 / 709) -> CVE-2014-0221. CVE-2015-1789 stays in the dataset.
N_SELECT = 25
# CVE removed after the A3 check (check_vp.py): the removed line of the patch is not in V, because an earlier
# commit (before the fix) renamed ASN1_INTEGER_free -> ASN1_STRING_clear_free, so P differs from V by more than the fix.
# Picked together with the other 24 first (so the selection of the 24 does not shift), then removed: dataset has 24 rows.
A3_EXCLUDE = {
    "CVE-2016-0705": "A3: dòng R không có trong V do đổi tên hàm trước bản vá "
                     "(1.0.1a dùng ASN1_INTEGER_free(privkey), commit trước bản vá đổi thành ASN1_STRING_clear_free); "
                     "check_vp.py: R 5/6, P khác V nhiều hơn bản vá; còn 24 CVE",
}


def pick_cwe(cwe_field):
    parts = cwe_field.split(";")
    for p in parts:
        if p in TARGET_CWE:
            return p
    return parts[0]


def select_and_write(rows):
    """Selection rule (fixed before looking at any score): from the eligible CVEs drop those whose function is
    missing a CFG in some test version (compiled out), then drop the largest diff(V, parent) until N_SELECT remain."""
    elig = [r for r in rows if r["decision"] == "ĐỦ ĐIỀU KIỆN" or r["cve"] in A3_EXCLUDE]
    dropped = []
    for r in list(elig):
        if r["missing_in_test"]:
            elig.remove(r)
            dropped.append((r["cve"], "bỏ khỏi 25: " + r["missing_in_test"]))
    elig.sort(key=lambda r: int(r["diff_v_parent"]))
    for r in elig[N_SELECT:]:
        dropped.append((r["cve"], "bỏ khỏi 25: diff(V,parent)=%s lớn nhất" % r["diff_v_parent"]))
    chosen = elig[:N_SELECT]
    for c in A3_EXCLUDE:
        if any(r["cve"] == c for r in chosen):
            dropped.append((c, "bỏ sau A3: " + A3_EXCLUDE[c]))
    chosen = [r for r in chosen if r["cve"] not in A3_EXCLUDE]
    ids = [r["cve"] for r in chosen]
    assert all(c in ids for c in FIRST5), "FIRST5 not all in selection"
    order = FIRST5 + sorted([c for c in ids if c not in FIRST5], key=lambda c: int(next(r for r in chosen if r["cve"] == c)["diff_v_parent"]))
    by = {r["cve"]: r for r in chosen}
    cwe_nvd = {r["cve"]: r for r in rows}
    out = os.path.join(TEAM, "data/dataset.csv")
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["cve", "cwe", "src_file", "function", "fix_commit", "fix_branch", "fixed_in", "note"])
        for i, c in enumerate(order):
            r = by[c]
            note = []
            if c in FIRST5:
                note.append("first5#%d" % (FIRST5.index(c) + 1))
            note.append("diff_V_parent=%s" % r["diff_v_parent"])
            if ";" in r["cwe"]:
                note.append("cwe_nvd=%s" % r["cwe"])
            if c == "CVE-2014-3567":
                note.append("backup=CVE-2016-6302 (same function tls_decrypt_ticket)")
            if c == "CVE-2016-2178":
                note.append("B6 candidate (hypothesis written 2026-12-14 before any score): net change V->P is ONE added line "
                            "(BN_set_flags(&kq, BN_FLG_CONSTTIME), check_vp.py), so expect sim_v ~ sim_p, i.e. a likely false positive/negative")
            if r["fnote"]:
                note.append("fix_commit by hand: " + r["fnote"])
            w.writerow([c, pick_cwe(r["cwe"]), r["src_file"], r["function"], r["fix_commit"], FIX_BRANCH,
                        r["fixed_in"], "; ".join(note)])
    n = sum(1 for _ in csv.DictReader(open(out, encoding="utf-8")))
    if n != N_SELECT - len(A3_EXCLUDE):
        print("FAIL: dataset rows %d != %d" % (n, N_SELECT - len(A3_EXCLUDE)), file=sys.stderr)
        sys.exit(1)
    print("\nwrote %s (%d rows)" % (out, n))
    print("dropped from the 25 (and after A3):", *dropped, sep="\n  ")
    from collections import Counter
    print("CWE spread:", dict(Counter(pick_cwe(by[c]["cwe"]) for c in order)))


def main():
    flt = [r for r in csv.DictReader(open(os.path.join(TEAM, "data/candidates_filter.csv"), encoding="utf-8"))
           if r["decision"] == "GIỮ"]
    cand = {r["cve"]: r for r in csv.DictReader(open(os.path.join(TEAM, "data/candidates.csv"), encoding="utf-8"))}
    col_names, col_files = load_collisions()
    rows = []
    for f in flt:
        cve = f["cve"]
        c = cand[cve]
        src_file, func = f["main_function"].split("#")
        fix, fnote = c["fix_commit"], ""
        if fix == "?":
            fix, fnote = MANUAL[cve]
        r = dict(cve=cve, cwe=f["cwe"], src_file=src_file, function=func, fix_commit=fix,
                 fixed_in=c["fixed_in_git"], len_v=f["len_1_0_1a"], fnote=fnote)
        reasons = []
        # --- V in 1.0.1a
        v = locate(TAG["1.0.1a"], src_file, func)
        if v is None:
            reasons.append("hàm không có trong 1.0.1a")
        else:
            r["v_path"] = v[0]
            if v[0] != src_file:
                reasons.append("hàm nằm ở %s, không phải %s" % (v[0], src_file))
            cfg, fn = has_files("1.0.1a", v[0], func)
            r["v_cfg"], r["v_func"] = cfg, fn
            if not (cfg and fn):
                reasons.append("thiếu file %s ở 1.0.1a" % ("CFG+func" if not cfg and not fn else "CFG" if not cfg else "func"))
            if returns_fn_ptr(v[3], func):
                reasons.append("hàm trả về con trỏ hàm")
        if "%s#%s" % (os.path.basename(src_file), func) in col_names:
            reasons.append("nằm trong danh sách va chạm")
        r["same_file_as_collision"] = ",".join(sorted(col_files.get(src_file, [])))
        # --- test versions
        pres, miss = [], []
        for ver in TEST_VERSIONS:
            t = locate(TAG[ver], src_file, func)
            if t is None:
                continue
            pres.append(ver)
            cfg, fn = has_files(ver, t[0], func)
            if not (cfg and fn):
                miss.append("%s(%s)" % (ver, "CFG" if not cfg else "func"))
            if t[0] != src_file:
                miss.append("%s:moved-to-%s" % (ver, t[0]))
        r["present"] = ";".join(pres)
        r["n_present"] = len(pres)
        r["missing_in_test"] = ";".join(miss)
        # --- diff V vs parent of fix_commit
        pv = locate(fix + "^", src_file, func)
        if v is None or pv is None:
            r["diff_v_parent"] = "NA"
        else:
            r["diff_v_parent"] = diff_count(v[4], pv[4])
        # --- diff P vs parent (size of the patch inside the function), for information
        pp = locate(fix, src_file, func)
        r["diff_parent_p"] = diff_count(pv[4], pp[4]) if pv and pp else "NA"
        r["decision"] = "LOẠI" if reasons else "ĐỦ ĐIỀU KIỆN"
        r["reason"] = "; ".join(reasons)
        rows.append(r)

    # (a) duplicate function: keep the CVE the owner chose, the other one is a backup
    seen = {}
    for r in rows:
        seen.setdefault((r["src_file"], r["function"]), []).append(r["cve"])
    for k, cves in seen.items():
        if len(cves) > 1:
            print("duplicate function", k, cves, file=sys.stderr)
    for r in rows:
        if r["cve"] == "CVE-2016-6302":
            r["decision"], r["reason"] = "DỰ PHÒNG", "trùng hàm tls_decrypt_ticket với CVE-2014-3567 (giữ CVE-2014-3567)"

    for r in rows:
        if r["cve"] in A3_EXCLUDE:
            r["decision"], r["reason"] = "LOẠI", A3_EXCLUDE[r["cve"]]

    cols = ["cve", "cwe", "src_file", "function", "fix_commit", "fixed_in", "len_v", "n_present", "present",
            "missing_in_test", "diff_v_parent", "diff_parent_p", "same_file_as_collision", "decision", "reason", "fnote"]
    out = os.path.join(TEAM, "data/dataset_selection.csv")
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    if len(rows) != len(flt):
        print("FAIL: rows %d != GIỮ %d" % (len(rows), len(flt)), file=sys.stderr)
        sys.exit(1)
    print("wrote %s (%d rows)" % (out, len(rows)))
    for r in rows:
        print("%-14s %-24s %-28s n=%d diffV=%-4s diffP=%-3s %s %s" % (
            r["cve"], r["cwe"], r["function"], r["n_present"], r["diff_v_parent"], r["diff_parent_p"],
            r["decision"], r["reason"]))
    select_and_write(rows)


if __name__ == "__main__":
    main()

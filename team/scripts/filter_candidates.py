#!/usr/bin/env python3
"""B1: filter candidates.csv by the B1 criteria in CLAUDE.md and print a table.

Criteria (CLAUDE.md B1):
  C1 affects 1.0.1a            -> already applied when candidates.csv was built
  C2 has a fix commit          -> n_commits >= 1 (several commits: fix_commit chosen by hand)
  C3 fix changes mainly ONE function
        = n_functions == 1, or one function holds >= DOMINANT of the changed lines
          (DOMINANT is an operational reading of "chu yeu"; shown in the table so it can be changed)
        and no assembly/perlasm file (.pl/.s/.S) is changed by the fix
  C4 that function is longer than 10 lines in 1.0.1a
  C5 CWE spread (119,20,399,310,200,189,476) -> reported as a count, not a per-CVE filter
"""
import csv
import importlib.util
import os
import re
import sys
from collections import OrderedDict, Counter

DOMINANT = 0.80
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("b1", os.path.join(HERE, "build_candidates.py"))
b1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b1)

WANT = ["119", "20", "399", "310", "200", "189", "476"]


def changed_per_function(repo, commit):
    """{(file, func): changed line count (removed + added)} for one commit."""
    res = Counter()
    for st, path in b1.changed_files(repo, commit):
        if not b1.is_src(path):
            continue
        old_src, new_src = b1.blob(repo, commit + "^", path), b1.blob(repo, commit, path)
        old_l, new_l = b1.hunks(repo, commit, path)
        for src, lines in ((old_src, old_l), (new_src, new_l)):
            if src is None or not lines:
                continue
            fs, _ = b1.parse_functions(src)
            for ln in lines:
                f = [x for x in fs if x[1] <= ln <= x[2]]
                if f:
                    res[(path, f[0][0])] += 1
    return res


def main():
    repo, cand, funcs_csv, cwe_csv, out = sys.argv[1:6]
    cands = list(csv.DictReader(open(cand, encoding="utf-8")))
    cwe = {r["cve"]: r for r in csv.DictReader(open(cwe_csv, encoding="utf-8"))}
    rows = []
    for r in cands:
        cve = r["cve"]
        cw = cwe[cve]["cwe_primary"]
        cw_all = cwe[cve]["cwe_all"]
        n_fn = r["n_functions"]
        main_fn, length, share, reason, keep = "", "", "", [], True
        if int(r["n_commits"]) == 0:
            keep = False
            reason.append("không tìm thấy bằng git log --grep")
        elif n_fn == "0":
            keep = False
            reason.append("bản vá không sửa thân hàm nào (chỉ macro/biến toàn cục)")
        else:
            cnt = Counter()
            for h in r["commits_1_0_1"].split(";"):
                cnt.update(changed_per_function(repo, h))
            cnt = Counter({k: v for k, v in cnt.items()})
            total = sum(cnt.values())
            ranked = cnt.most_common()
            (mf, mc) = ranked[0]
            tie = len(ranked) > 1 and ranked[1][1] == mc
            main_fn = "%s#%s" % mf
            share = "%d/%d" % (mc, total)
            if tie and len(ranked) > 1:
                main_fn = "?"
            n_int = int(n_fn)
            if n_int > 1:
                if tie or mc / total < DOMINANT:
                    keep = False
                    reason.append("sửa %d hàm, hàm chính chỉ %s dòng đổi (< %d%%)" %
                                  (n_int, share, DOMINANT * 100))
            # C3 asm
            asm = [o for o in r["other_files"].split(";")
                   if "/asm/" in o and re.search(r"\.(pl|s|S)$", o)]
            if asm:
                keep = False
                reason.append("bản vá còn sửa asm/perlasm: " + ",".join(asm))
            # C4 length in 1.0.1a
            if main_fn not in ("", "?"):
                f, fn = main_fn.split("#", 1)
                src = b1.blob(repo, "OpenSSL_1_0_1a", f)
                found = [x for x in b1.parse_functions(src)[0] if x[0] == fn] if src else []
                if not found:
                    keep = False
                    length = "vắng"
                    reason.append("hàm không có trong %s của 1.0.1a" % f)
                else:
                    length = str(found[0][2] - found[0][1] + 1)
                    if int(length) <= 10:
                        keep = False
                        reason.append("hàm chỉ %s dòng (cần > 10)" % length)
            if keep:
                reason.append("1 hàm" if n_int == 1 else "hàm chính %s dòng đổi" % share)
            if int(r["n_commits"]) > 1:
                reason.append("nhiều commit 1_0_1: chọn fix_commit tay")
            if "MISMATCH" in r["note"]:
                reason.append("fixed_in git≠web")
        rows.append(OrderedDict(cve=cve, cwe=cw, cwe_all=cw_all, main_function=main_fn,
                                n_functions=n_fn, len_1_0_1a=length, decision="GIỮ" if keep else "LOẠI",
                                reason="; ".join(reason)))
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    assert len(rows) == len(cands)
    print("rows", len(rows), "keep", sum(r["decision"] == "GIỮ" for r in rows))


if __name__ == "__main__":
    main()

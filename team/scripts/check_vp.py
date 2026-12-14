#!/usr/bin/env python3
"""A3 check: does diff(V.c, P.c) contain the +/- lines of the fix commit(s) inside the function?

For each CVE of team/data/dataset.csv:
  1. R/A lines = lines removed/added by the fix inside the function, from
        git diff -U0 <first_commit>^ <fix_commit> -- <src_file>
     (cumulative when `note` names several commits, e.g. CVE-2016-2178). Removed lines are taken in the old
     file inside the old function range, added lines in the new file inside the new function range.
  2. Normalisation = team/scripts/vdnorm.py (the same rules B3 label.py must use): comments dropped, ALL
     whitespace removed, a line shorter than 6 chars skipped. Reason: OpenSSL auto-reformatted everything in
     2015, so line-by-line comparison fails; we test substrings of the whole-function string instead.
  3. A line that is both removed and added after normalisation (pure re-indent / brace move) cancels out
     (style-only); it is not evidence of a change and is not checked.
  4. V_s, P_s = normalised strings of team/data/vuln/<CVE>/V.c and P.c.
        R line is in diff(V,P) as "-"  <=>  V_s.count(R) > P_s.count(R)   (it is in V and no longer in P)
        A line is in diff(V,P) as "+"  <=>  P_s.count(A) > V_s.count(A)   (it is in P and not (as often) in V)
     Counting occurrences (not just "in") so that a line which occurs elsewhere in the function is not
     wrongly passed or failed.
  5. Subsumed lines: when a patch line is a substring of ANOTHER patch line of the opposite sign
     (`&& param->type == X) {` -> `&& param && param->type == X) {`; `else if (c)` -> `if (c)`), substring
     counting cannot tell the two apart (the short line survives inside the long one in both V and P).
     The short line is then skipped and the longer line carries the check. Added AFTER seeing 5 strict
     failures that all had this cause (see setup_log), so both verdicts are reported: verdict_strict (no
     subsumption) and verdict (with subsumption).
  Verdict: khop (all checked lines pass, at least one checked), khong_khop (some fails), khong_kiem_duoc
  (nothing checkable: only short/style-only lines).
Extra columns: diff_VP = removed+added lines between V.c and P.c (line diff on whitespace-normalised
lines, informational); src_V/src_P = does V.c/P.c equal the function body parsed from git
(OpenSSL_1_0_1a / fix_commit) after normalisation; the parsed body may start with a few extra lines
(macro invocations such as IMPLEMENT_STACK_OF(...) before the function), so V.c must be a SUFFIX of it (sanity check that the right function was extracted).

Output: table on stdout, team/results/a3_vp_check.csv, team/results/logs/a3_vp_check_detail.txt.
Self-check: exit 1 on any error, if rows != dataset rows, or if any CVE is not 'khop'.
"""
import csv
import difflib
import importlib.util
import os
import re
import subprocess as sp
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
TEAM = os.path.dirname(HERE)
GIT = os.path.expanduser(os.environ.get("VD_OPENSSL_GIT", "~/openssl-git"))
VTAG = "OpenSSL_1_0_1a"

sys.path.insert(0, HERE)
import vdnorm  # noqa: E402

spec = importlib.util.spec_from_file_location("b1", os.path.join(HERE, "b1_candidates.py"))
b1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b1)


def git(*args):
    r = sp.run(["git", "-C", GIT] + list(args), capture_output=True)
    if r.returncode != 0:
        raise RuntimeError("git %s: %s" % (" ".join(args), r.stderr.decode("utf-8", "replace")))
    return r.stdout.decode("utf-8", "replace")


def find_def(text, func):
    funcs, _ = b1.parse_functions(text)
    hits = [(s, e) for name, s, e in funcs if name == func]
    if len(hits) != 1:
        raise RuntimeError("%d definitions of %s" % (len(hits), func))
    return hits[0]


def fix_commits(row):
    """All commits of the fix, oldest first: fix_commit plus other 40-hex hashes named in `note`."""
    fc = row["fix_commit"]
    hs = {fc} | set(re.findall(r"\b[0-9a-f]{40}\b", row["note"]))
    return sorted(hs, key=lambda h: int(git("log", "-1", "--format=%ct", h).strip()))


def changed_lines(first, last, src_file, func):
    """(removed, added): lists of (line_no, comment-stripped text) inside the function."""
    old_rev = first + "^"
    old_txt, new_txt = git("show", "%s:%s" % (old_rev, src_file)), git("show", "%s:%s" % (last, src_file))
    os_, oe = find_def(old_txt, func)
    ns, ne = find_def(new_txt, func)
    old_l = vdnorm.strip_comments(old_txt).split("\n")
    new_l = vdnorm.strip_comments(new_txt).split("\n")
    d = git("diff", "-U0", "--no-color", old_rev, last, "--", src_file)
    rem, add = [], []
    for m in re.finditer(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", d, re.M):
        a, b = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
        c, dd = int(m.group(3)), int(m.group(4) if m.group(4) is not None else 1)
        for n in range(a, a + b):
            if os_ <= n <= oe:
                rem.append((n, old_l[n - 1]))
        for n in range(c, c + dd):
            if ns <= n <= ne:
                add.append((n, new_l[n - 1]))
    return rem, add


def norm_lines_of(text):
    out = []
    for l in vdnorm.strip_comments(text).split("\n"):
        l = " ".join(l.split())
        if l:
            out.append(l)
    return out


def line_diff(a, b):
    la, lb = norm_lines_of(a), norm_lines_of(b)
    n = 0
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, la, lb, autojunk=False).get_opcodes():
        if tag != "equal":
            n += (i2 - i1) + (j2 - j1)
    return n


def check_one(row, detail):
    cve, src, func = row["cve"], row["src_file"], row["function"]
    d = os.path.join(TEAM, "data/vuln", cve)
    V = open(os.path.join(d, "V.c"), encoding="utf-8", errors="replace").read()
    P = open(os.path.join(d, "P.c"), encoding="utf-8", errors="replace").read()
    Vs, Ps = vdnorm.body_string(V), vdnorm.body_string(P)

    commits = fix_commits(row)
    first, last = commits[0], row["fix_commit"]
    rem, add = changed_lines(first, last, src, func)

    # normalise; drop empty (blank/comment-only), count short
    def prep(lines):
        keep, short = [], 0
        for n, t in lines:
            s = vdnorm.norm_line(t)
            if not s:
                continue
            if vdnorm.too_short(s):
                short += 1
                continue
            keep.append((n, s))
        return keep, short

    R, short_r = prep(rem)
    A, short_a = prep(add)
    cr, ca = Counter(s for _, s in R), Counter(s for _, s in A)
    cancel = {s: min(cr[s], ca[s]) for s in cr if s in ca}
    n_style = sum(cancel.values())          # pairs cancelled
    Rc, Ac = [], []
    used = Counter()
    for n, s in R:
        if used[("r", s)] < cancel.get(s, 0):
            used[("r", s)] += 1
            continue
        Rc.append((n, s))
    for n, s in A:
        if used[("a", s)] < cancel.get(s, 0):
            used[("a", s)] += 1
            continue
        Ac.append((n, s))

    detail.append("== %s %s  commits=%s" % (cve, func, ",".join(c[:10] for c in commits)))

    def evaluate(Rl, Al):
        res = []
        for n, s in Rl:
            res.append(("R", n, s, Vs.count(s) > Ps.count(s)))
        for n, s in Al:
            res.append(("A", n, s, Ps.count(s) > Vs.count(s)))
        return res

    def verdict_of(res):
        if not res:
            return "khong_kiem_duoc"
        return "khop" if all(r[3] for r in res) else "khong_khop"

    strict = evaluate(Rc, Ac)
    # subsumption: a line contained in a line of the opposite sign is skipped
    Rk = [(n, s) for n, s in Rc if not any(s in a for _, a in Ac)]
    Ak = [(n, s) for n, s in Ac if not any(s in r for _, r in Rc)]
    n_sub = (len(Rc) - len(Rk)) + (len(Ac) - len(Ak))
    final = evaluate(Rk, Ak)
    for kind, n, s, ok in final:
        cnt = (Vs.count(s), Ps.count(s))
        detail.append("  %s %s:%d %-4s V=%d P=%d  %s" % (kind, "old" if kind == "R" else "new", n,
                                                        "ok" if ok else "FAIL", cnt[0], cnt[1], s[:110]))
    for n, s in Rc:
        if (n, s) not in Rk:
            detail.append("  R old:%d subsumed by an added line  %s" % (n, s[:110]))
    for n, s in Ac:
        if (n, s) not in Ak:
            detail.append("  A new:%d subsumed by a removed line  %s" % (n, s[:110]))
    r_ok = sum(1 for k, _, _, ok in final if k == "R" and ok)
    a_ok = sum(1 for k, _, _, ok in final if k == "A" and ok)
    n_r = sum(1 for k, _, _, _ in final if k == "R")
    n_a = len(final) - n_r
    verdict, verdict_strict = verdict_of(final), verdict_of(strict)

    # sanity: V.c / P.c are the function bodies git has
    def src_ok(ref, text):
        s, e = find_def(git("show", "%s:%s" % (ref, src)), func)
        body = "\n".join(git("show", "%s:%s" % (ref, src)).split("\n")[s - 1:e])
        return vdnorm.body_string(body).endswith(vdnorm.body_string(text))

    return {
        "cve": cve, "function": func, "n_commits": len(commits),
        "R_ok": r_ok, "R": n_r, "A_ok": a_ok, "A": n_a,
        "style_only": n_style, "short_skipped": short_r + short_a, "subsumed": n_sub,
        "diff_VP": line_diff(V, P), "src_V": int(src_ok(VTAG, V)), "src_P": int(src_ok(last, P)),
        "verdict_strict": verdict_strict, "verdict": verdict,
    }


def main():
    rows = list(csv.DictReader(open(os.path.join(TEAM, "data/dataset.csv"), encoding="utf-8")))
    detail, out = [], []
    for r in rows:
        try:
            out.append(check_one(r, detail))
        except Exception as e:  # noqa: BLE001
            print("ERROR %s: %s" % (r["cve"], e), file=sys.stderr)
            sys.exit(1)

    cols = ["cve", "function", "n_commits", "R_ok", "R", "A_ok", "A", "style_only", "short_skipped", "subsumed",
            "diff_VP", "src_V", "src_P", "verdict_strict", "verdict"]
    res = os.path.join(TEAM, "results/a3_vp_check.csv")
    with open(res, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(out)
    with open(os.path.join(TEAM, "results/logs/a3_vp_check_detail.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(detail) + "\n")

    print("%-14s %-30s %3s %7s %7s %5s %5s %4s %7s %3s %3s  %-11s %s" %
          ("CVE", "function", "#c", "R ok/n", "A ok/n", "style", "short", "subs", "diffVP", "sV", "sP",
           "strict", "verdict"))
    for o in out:
        print("%-14s %-30s %3d %3d/%-3d %3d/%-3d %5d %5d %4d %7d %3d %3d  %-11s %s" % (
            o["cve"], o["function"], o["n_commits"], o["R_ok"], o["R"], o["A_ok"], o["A"],
            o["style_only"], o["short_skipped"], o["subsumed"], o["diff_VP"], o["src_V"], o["src_P"],
            o["verdict_strict"], o["verdict"]))
    cnt = Counter(o["verdict"] for o in out)
    print("\nCHECK rows=%d dataset=%d  verdict=%s  strict=%s  src_V ok=%d src_P ok=%d" % (
        len(out), len(rows), dict(cnt), dict(Counter(o["verdict_strict"] for o in out)),
        sum(o["src_V"] for o in out), sum(o["src_P"] for o in out)))
    print("wrote %s and results/logs/a3_vp_check_detail.txt" % res)
    if len(out) != len(rows) or cnt.get("khop", 0) != len(rows):
        sys.exit(1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""B1: build team/data/candidates.csv (+ candidates_funcs.csv) for OpenSSL CVEs.

Inputs
  - official OpenSSL page "Vulnerabilities 1.0.1" (saved HTML, see --html)
  - a clone of https://github.com/openssl/openssl (see --repo)
Method
  1. parse CVE entries from the page; keep those whose 1.0.1 range contains 1.0.1a
  2. git log --all -i --grep=<CVE>; keep commits reachable from origin/OpenSSL_1_0_1-stable
  3. for each such commit, list changed C files (.c/.h, not test/) and map the
     changed lines (git diff -U0) to function extents, parsed from the old and
     the new version of the file with a small brace-depth parser
Anything that cannot be decided is written as "?" (nothing is guessed).
"""
import argparse
import csv
import json
import re
import subprocess as sp
import sys
from collections import OrderedDict

WEB_URL = "https://openssl-library.org/news/vulnerabilities-1.0.1/"


def git(repo, *args, check=True):
    r = sp.run(["git", "-C", repo] + list(args), capture_output=True, text=True,
               errors="replace")
    if check and r.returncode != 0:
        raise RuntimeError("git %s: %s" % (" ".join(args), r.stderr.strip()))
    return r.stdout


# ---------------------------------------------------------------- web page
def parse_page(path):
    t = open(path, encoding="utf-8").read()
    parts = re.split(r'<a href="#(CVE-\d+-\d+)">', t)
    out = []
    for i in range(1, len(parts), 2):
        cve, b = parts[i], parts[i + 1]

        def field(label):
            m = re.search(label + r'</span></div>\s*<div class="col-span-5[^"]*">(.*?)</div>',
                          b, re.S)
            if not m:
                return None
            return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", m.group(1))).strip()

        aff = re.search(r"Affected</span>.*?<ul>(.*?)</ul>", b, re.S)
        affl = [re.sub(r"\s+", " ", x).strip()
                for x in re.findall(r"<li>(.*?)</li>", aff.group(1), re.S)] if aff else []
        out.append(OrderedDict(cve=cve, severity=field("Severity"),
                               published=field("Published at"), affected=affl))
    return out


def letter(v):
    m = re.fullmatch(r"1\.0\.1([a-z]?)", v)
    if not m:
        raise ValueError(v)
    return m.group(1)


def range_101(entry):
    r = [a for a in entry["affected"] if a.startswith("from 1.0.1")]
    if len(r) != 1:
        raise ValueError((entry["cve"], entry["affected"]))
    m = re.fullmatch(r"from (1\.0\.1[a-z]?) before (1\.0\.1[a-z]?)", r[0])
    if not m:
        raise ValueError((entry["cve"], r[0]))
    return r[0], letter(m.group(1)), letter(m.group(2))


# ---------------------------------------------------------- C function parser
def mask(src):
    """Blank out comments, string/char literals and preprocessor lines, keep newlines."""
    out = []
    i, n = 0, len(src)
    bol = True  # only whitespace seen since start of line
    while i < n:
        c = src[i]
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join(ch if ch == "\n" else " " for ch in src[i:j]))
            i = j
        elif src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
            out.append("".join(ch if ch == "\n" else " " for ch in src[i:j]))
            i = j
            bol = False
        elif c == "#" and bol:
            j = i
            while j < n:  # honour line continuations
                k = src.find("\n", j)
                if k < 0:
                    j = n
                    break
                if src[k - 1] == "\\":
                    j = k + 1
                    continue
                j = k
                break
            seg = src[i:j]
            # a comment may start inside the directive and span lines: handled
            # earlier only when it starts at top level, so blank the directive here.
            # Conditionals leave a one-char marker so the parser can keep braces
            # balanced across #if/#else/#endif (both branches are scanned).
            mk = " "
            dm = re.match(r"#\s*(\w+)", seg)
            if dm:
                kw = dm.group(1)
                mk = {"if": "\x01", "ifdef": "\x01", "ifndef": "\x01",
                      "else": "\x02", "elif": "\x02", "endif": "\x03"}.get(kw, " ")
            out.append(mk + "".join(ch if ch == "\n" else " " for ch in seg[1:]))
            i = j
        else:
            out.append(c)
            if c == "\n":
                bol = True
            elif not c.isspace():
                bol = False
            i += 1
    return "".join(out)


def parse_functions(src):
    """Return (funcs, ok). funcs = [(name, start_line, end_line)], 1-based, inclusive.
    name is '?' when it cannot be read (e.g. function returning a function pointer)."""
    m = mask(src)
    funcs = []
    depth = 0
    line = 1
    last_end_line = 0      # line of last ';' or '}' at depth 0
    start_line = None      # first token line after last_end
    open_info = None
    cond = []
    i, n = 0, len(m)
    while i < n:
        c = m[i]
        if c == "\n":
            line += 1
        elif c == "\x01":
            cond.append([(depth, open_info, start_line), None])
        elif c == "\x02":
            if cond:
                if cond[-1][1] is None:
                    cond[-1][1] = (depth, open_info, start_line)
                depth, open_info, start_line = cond[-1][0]
        elif c == "\x03":
            if cond:
                top = cond.pop()
                if top[1] is not None:
                    depth, open_info, start_line = top[1]
        elif not c.isspace():
            if depth == 0 and start_line is None:
                start_line = line
            if c == "{":
                if depth == 0:
                    k = i - 1
                    while k >= 0 and m[k].isspace():
                        k -= 1
                    if k >= 0 and m[k] == ")":
                        # find matching '('
                        d, p = 0, k
                        while p >= 0:
                            if m[p] == ")":
                                d += 1
                            elif m[p] == "(":
                                d -= 1
                                if d == 0:
                                    break
                            p -= 1
                        q = p - 1
                        while q >= 0 and m[q].isspace():
                            q -= 1
                        e = q
                        while q >= 0 and (m[q].isalnum() or m[q] == "_"):
                            q -= 1
                        name = m[q + 1:e + 1] if e > q else "?"
                        if name and name[0].isdigit():
                            name = "?"
                        open_info = (name or "?", start_line)
                    else:
                        open_info = None
                depth += 1
            elif c == "}":
                depth -= 1
                if depth < 0:
                    return funcs, False
                if depth == 0:
                    if open_info:
                        funcs.append((open_info[0], open_info[1], line))
                    open_info = None
                    start_line = None
            elif c == ";" and depth == 0:
                start_line = None
        i += 1
    return funcs, depth == 0


def funcs_for_lines(funcs, lines):
    hit, outside = [], 0
    for ln in lines:
        f = [x for x in funcs if x[1] <= ln <= x[2]]
        if f:
            if f[0][0] not in hit:
                hit.append(f[0][0])
        else:
            outside += 1
    return hit, outside


# --------------------------------------------------------------- git helpers
def is_src(path):
    """C source/header that is not a test (test/ dir or a file with 'test' in its name)."""
    base = path.rsplit("/", 1)[-1]
    return (path.endswith((".c", ".h")) and not path.startswith("test/")
            and "test" not in base)


def changed_files(repo, c):
    out = git(repo, "diff-tree", "--no-commit-id", "--name-status", "-r", "--root", "-m",
              "--first-parent", c)
    res = []
    for l in out.splitlines():
        st, *p = l.split("\t")
        res.append((st[0], p[-1]))
    return res


def blob(repo, rev, path):
    r = sp.run(["git", "-C", repo, "show", "%s:%s" % (rev, path)], capture_output=True)
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None


def hunks(repo, c, path):
    out = git(repo, "diff", "-U0", "--no-color", c + "^", c, "--", path)
    old, new = [], []
    for m in re.finditer(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", out, re.M):
        a, b = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
        cc, d = int(m.group(3)), int(m.group(4) if m.group(4) is not None else 1)
        old += list(range(a, a + b))
        new += list(range(cc, cc + d))
    return old, new


def analyse_commit(repo, c):
    """-> (src_rows, other_files, problems)
    src_rows = [(file, func, sides)], other_files = [path]"""
    rows, other, problems = [], [], []
    for st, path in changed_files(repo, c):
        if not is_src(path):
            other.append(path)
            continue
        old_src = blob(repo, c + "^", path)
        new_src = blob(repo, c, path)
        old_l, new_l = hunks(repo, c, path)
        sides = OrderedDict()
        out_n = 0
        if old_src is not None and old_l:
            fs, ok = parse_functions(old_src)
            if not ok:
                problems.append("%s(old): unbalanced braces" % path)
            h, o = funcs_for_lines(fs, old_l)
            out_n += o
            for f in h:
                sides.setdefault(f, set()).add("old")
        if new_src is not None and new_l:
            fs, ok = parse_functions(new_src)
            if not ok:
                problems.append("%s(new): unbalanced braces" % path)
            h, o = funcs_for_lines(fs, new_l)
            out_n += o
            for f in h:
                sides.setdefault(f, set()).add("new")
        for f, s in sides.items():
            rows.append((path, f, "+".join(sorted(s))))
        if out_n:
            rows.append((path, "<outside_function>", "%d_lines" % out_n))
    return rows, other, problems


def key101(tag):
    m = re.fullmatch(r"OpenSSL_1_0_1([a-z]?)", tag)
    return None if not m else m.group(1)


def fixed_in(repo, c):
    tags = [t for t in git(repo, "tag", "--contains", c).split() if key101(t) is not None]
    if not tags:
        return "?"
    return "1.0.1" + min(key101(t) for t in tags)


# -------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--html", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--out-funcs", required=True)
    ap.add_argument("--access-date", required=True)
    ap.add_argument("--branch", default="origin/OpenSSL_1_0_1-stable")
    ap.add_argument("--cwe", help="cwe_nvd.csv from fetch_cwe_nvd.py (fills column cwe)")
    a = ap.parse_args()

    entries = parse_page(a.html)
    kept, dropped = [], []
    for e in entries:
        rng, lo, hi = range_101(e)
        (kept if lo <= "a" < hi else dropped).append((e, rng, hi))
    print("page entries=%d kept(affect 1.0.1a)=%d dropped=%s" %
          (len(entries), len(kept), [(e["cve"], r) for e, r, _ in dropped]))

    cwe_map = {}
    if a.cwe:
        cwe_map = {r["cve"]: r["cwe_primary"] for r in csv.DictReader(open(a.cwe, encoding="utf-8"))}
    branch_set = set(git(a.repo, "rev-list", a.branch).split())
    head = git(a.repo, "rev-parse", a.branch).strip()

    cols = ["cve", "severity", "published", "affected_1_0_1", "fixed_in_web", "cwe",
            "fix_commit", "commits_1_0_1", "n_commits", "fixed_in_git", "src_files",
            "n_src_files", "functions", "n_functions", "other_files", "note"]
    rows, frows = [], []
    for e, rng, hi in kept:
        cve = e["cve"]
        notes = []
        log = git(a.repo, "log", "--all", "-i", "--grep=" + cve, "--format=%H|%s")
        hits = [l.split("|", 1) for l in log.splitlines()]
        on_br = [(h, s) for h, s in hits if h in branch_set]
        other_br = [h[:10] for h, s in hits if h not in branch_set]
        src_commits, nosrc_commits = [], []
        funcs = OrderedDict()   # (file, func) -> None
        files, others = [], []
        problems = []
        for h, s in on_br:
            r, oth, pr = analyse_commit(a.repo, h)
            problems += ["%s: %s" % (h[:10], p) for p in pr]
            real = [x for x in r if x[1] != "<outside_function>"]
            srcf = {x[0] for x in r}
            if srcf:
                src_commits.append((h, s))
                for f, fn, side in r:
                    frows.append([cve, h, f, fn, side])
                    if fn != "<outside_function>":
                        funcs[(f, fn)] = None
                    if f not in files:
                        files.append(f)
            else:
                nosrc_commits.append((h, s))
            for o in oth:
                if o not in others:
                    others.append(o)
        if not on_br:
            notes.append("không tìm thấy bằng git log --grep (git log --all -i --grep=%s: "
                         "không có commit nào trên 1_0_1-stable)" % cve)
        if nosrc_commits:
            notes.append("1_0_1 commits without C src change (not counted): " +
                         ",".join("%s(%s)" % (h[:10], s[:40]) for h, s in nosrc_commits))
        if len(src_commits) > 1:
            notes.append("several 1_0_1 commits: fix_commit left ?, choose manually")
        if other_br and not on_br:
            notes.append("commits only on other branches: " + ",".join(other_br))
        if problems:
            notes.append("PARSER: " + "; ".join(problems))
        outside = [(f, fn, sd) for (c_, _h, f, fn, sd) in frows
                   if c_ == cve and fn == "<outside_function>"]
        if outside:
            notes.append("lines changed outside any function body (macros/globals/decls): " +
                         ",".join("%s:%s" % (f, sd) for f, _, sd in outside))
        if src_commits and not funcs:
            notes.append("no function body changed (only macros/globals): n_functions=0")
        if any(fn == "?" for _, fn in funcs):
            notes.append("function name '?' (function-pointer return or unparsed): see candidates_funcs.csv")
        fi = "?"
        if src_commits:
            fi_all = [fixed_in(a.repo, h) for h, _ in src_commits]
            fi = "?" if "?" in fi_all else sorted(fi_all)[-1]
        fi_web = "1.0.1" + hi
        if fi != "?" and fi != fi_web:
            notes.append("MISMATCH fixed_in git=%s web=%s" % (fi, fi_web))
        notes.append("web=%s accessed %s; git=%s@%s" % (WEB_URL, a.access_date, a.branch, head[:10]))
        fn_list = ["%s#%s" % k for k in funcs]
        rows.append([
            cve, e["severity"] if e["severity"] not in (None, "None") else "?",
            e["published"] or "?", rng, fi_web, cwe_map.get(cve, "?"),
            src_commits[0][0] if len(src_commits) == 1 else "?",
            ";".join(h for h, _ in src_commits), len(src_commits), fi,
            ";".join(files), len(files), ";".join(fn_list),
            len(fn_list) if src_commits else "?",
            ";".join(others), " | ".join(notes)])

    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(cols)
        w.writerows(rows)
    with open(a.out_funcs, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["cve", "commit", "src_file", "function", "side"])
        w.writerows(frows)

    # self-check: one row per kept CVE
    assert len(rows) == len(kept), (len(rows), len(kept))
    with open(a.out, newline="", encoding="utf-8") as f:
        back = list(csv.reader(f))
    if len(back) - 1 != len(kept) or any(len(r) != len(cols) for r in back):
        print("FAIL: row/column count mismatch", file=sys.stderr)
        sys.exit(1)
    print("wrote %d rows -> %s, %d function rows -> %s" % (len(rows), a.out, len(frows), a.out_funcs))


if __name__ == "__main__":
    main()

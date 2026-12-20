#!/usr/bin/env python3
"""B3: label every (CVE, test version) pair of team/data/dataset.csv.

label = 1 (T still vulnerable), 0 (T patched), NA (undecidable automatically; owner reviews by hand).

RULE VERSION v3 = FINAL (2026-12-14, frozen before scores.csv exists; a change after this only through B4).
History:
  v1 substring: keep A iff not a substring of V, R iff not a substring of P, label by presence. It could not label
     CVE-2014-3567 and CVE-2014-3470: their added lines (`EVP_CIPHER_CTX_cleanup(&ctx);`, `goto err;`...) already
     occur elsewhere in V, so every A line was dropped and the self-check T=V->1 / T=P->0 failed.
  v2 counts occurrences for every line (like check_vp.py, A3). It fixed those two CVEs but moved 6 other rows
     (CVE-2014-3511 x2, CVE-2014-0195 x3, CVE-2014-3572 x1) to NA: boilerplate lines (`#endif`, `goto err;`) have
     c_V close to c_P and their count in T moves with unrelated parts of the function.
  v3 hybrid (this file): two tiers, decided per CVE.
     tier 1 lines = A lines with c_V == 0 (c_P > 0) and R lines with c_P == 0 (c_V > 0): the line exists only on one
        side, so presence (c_T >= 1) is a reliable signal. If a CVE has at least one tier-1 line, ONLY tier-1 lines
        are used (v1 behaviour; tier-2 lines of that CVE are ignored) -> tier 1.
     tier 2 lines = A with 0 < c_V < c_P and R with 0 < c_P < c_V. Used (with the v2 counting rule) only for a CVE
        that has no tier-1 line -> tier 2. Tier 2 is weaker: it assumes the rest of the function keeps the same
        number of occurrences of the line.
     Anything v3 cannot decide stays NA (hand labelling, B3b). The rule is not changed again.

How:
  1. R / A lines of the fix, inside the function, from the CUMULATIVE diff `git diff <first_commit>^ <fix_commit>`
     (first_commit = oldest 40-hex hash among fix_commit and the hashes named in `note`; CVE-2016-2178 has two).
     Reused from check_vp.py (changed_lines / fix_commits) so A3 and B3 see the same lines.
  2. Normalisation = vdnorm.py: comments dropped, ALL whitespace removed (newlines too), so the 2015 auto-reformat
     cannot break the match. Matching is on the whole normalised function body (count of non-overlapping
     occurrences of the normalised line), never line by line. Normalised lines shorter than 6 chars are skipped.
  3. Distinguishing lines, with c_X = occurrences of the line in the normalised body of X (V = 1.0.1a, P = fix):
        A line (added by the fix)   distinguishing iff c_P > c_V   (tier 1 if c_V == 0, else tier 2)
        R line (removed by the fix) distinguishing iff c_V > c_P   (tier 1 if c_P == 0, else tier 2)
     (a line moved/re-indented has c_V == c_P and drops out.)
  4. State of each used line in T (c_T):
        tier 1: A line new if c_T >= 1 else old ; R line old if c_T >= 1 else new   (presence, no "partial")
        tier 2: A line: old if c_T <= c_V ; new if c_T >= c_P ; partial if c_V < c_T < c_P
                R line: old if c_T >= c_V ; new if c_T <= c_P ; partial if c_P < c_T < c_V
  5. Label per version:
        function absent                                      -> t_present=0, label NA, not evaluated
        no distinguishing line at all                        -> NA
        any line partial                                     -> NA "vá một phần"
        all A new (nA > 0)                                   -> 0   ("has A")
        some A new, some old                                 -> NA  (partial A)
        no A new: all R old (nR > 0), or R empty (nA > 0)    -> 1
        no A new: R mixed old/new                            -> NA
        no A new: all R new (nR > 0)                         -> NA  (R gone, nothing confirms a patch)
  6. Self-check: T = V (V.c) must give 1 and T = P (P.c) must give 0 for all CVE; violations are listed and the
     script exits 1.
  7. Migration check (--old FILE --expect CVE,CVE [--expect-changed N] [--v2 FILE]): compares the new labels with an
     older labels file and prints every row that changed with both reasons. If a row of a CVE not in --expect
     changes, or the number of changed rows is not N, labels.csv is NOT written (the candidate goes to
     results/labels_v3_candidate.csv) and the script exits 2. --v2 prints the rows on which v1 and v2 disagreed.
  8. Presence is decided by git (select_dataset_cves.locate on the tag) and cross-checked against team/data/func/<ver>/; the
     text labelled is the func file (exactly what VulDetector will read), checked to be inside the git body.

  9. Hand labels (B3b), applied AFTER the automatic labelling and after the migration check (which therefore still
     compares the pure automatic output):
        team/labels/manual_labels.csv  cve,version,label,checker,note_ref   -> label, how=manual, checker from file.
            Each row must match exactly one existing (cve,version) pair with t_present=1, label 0 or 1, no duplicate,
            and the automatic label of that pair must be NA (a manual label never silently overrides an automatic
            0/1: the list of such pairs is printed and must be empty, else exit 1).
        team/labels/reviewed.csv       cve,version,checker,note_ref        -> "looked at by hand, label unchanged":
            only checker is set; label and how keep their value. Pair must exist, t_present=1, label not NA, and not
            also be in manual_labels.csv.
     Re-running this script reproduces labels.csv byte for byte (deterministic); manual labels are never lost.

 10. Corrections (B4), applied AFTER the manual overrides:
        team/labels/corrections.csv    cve,version,label,checker,note_ref   -> label, how=manual, checker from file.
            For a pair whose AUTOMATIC label is wrong (found by the cross-check with C, owner approved). Each row must
            match exactly one existing pair with t_present=1, label 0 or 1, no duplicate; the pair must not be in
            manual_labels.csv or reviewed.csv; its current label must be an automatic 0/1 (not NA, how=auto) and
            different from the corrected one. Anything else: exit 1, nothing written.

Limit (tier 2 only): the rule assumes that the rest of the function keeps the same number of occurrences of a line; a
line that is also added or deleted elsewhere in T by an unrelated change shifts c_T and can flip a label. Tier 1 can
still be fooled by a line that appears in T for an unrelated reason (a coincidental substring).

Output: team/data/labels.csv (contract with C: cve,version,t_present,label,how,checker),
        team/results/labels_detail.csv (tier, state counts and reason per row), team/results/logs/b3_detail.txt.
Exit 1 on any error, on row count != 6 * |dataset|, or on a self-check violation.
"""
import argparse
import csv
import glob
import importlib.util
import os
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
TEAM = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import vdnorm  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


cv = load("check_vp")      # git(), fix_commits(), changed_lines()
b2 = load("select_dataset_cves")     # locate(), VERSIONS, TEST_VERSIONS, TAG

OUT_LABELS = os.path.join(TEAM, "data/labels.csv")
OUT_CAND = os.path.join(TEAM, "results/labels_v3_candidate.csv")
OUT_DETAIL = os.path.join(TEAM, "results/labels_detail.csv")
OUT_LOG = os.path.join(TEAM, "results/logs/b3_detail.txt")
LABEL_COLS = ["cve", "version", "t_present", "label", "how", "checker"]
MANUAL = os.path.join(TEAM, "labels/manual_labels.csv")
REVIEWED = os.path.join(TEAM, "labels/reviewed.csv")
CORRECTIONS = os.path.join(TEAM, "labels/corrections.csv")
MANUAL_COLS = ["cve", "version", "label", "checker", "note_ref"]
REVIEWED_COLS = ["cve", "version", "checker", "note_ref"]


def read(path):
    return open(path, encoding="utf-8", errors="replace").read()


def func_file(ver, path, func):
    """Single func file of <func> from source file <path> in version <ver>, or None."""
    base = os.path.basename(path)
    hits = [p for p in glob.glob(os.path.join(TEAM, "data/func", ver, glob.escape(base + "#small#") + "*"))
            if os.path.basename(p).split("#")[2].lower() == func.lower()]  # extract_func lowercases names
    if len(hits) > 1:
        raise RuntimeError("%s %s: %d func files %s" % (ver, func, len(hits), hits))
    return hits[0] if hits else None


def patch_lines(row, Vs, Ps):
    """R, A: lists of (line_no, normalised, original, c_V, c_P) for the distinguishing lines, + counters."""
    commits = cv.fix_commits(row)
    rem, add = cv.changed_lines(commits[0], row["fix_commit"], row["src_file"], row["function"])
    info = {"commits": commits, "raw_R": len(rem), "raw_A": len(add)}

    def prep(lines):
        keep, short, blank = [], 0, 0
        for n, t in lines:
            s = vdnorm.norm_line(t)
            if not s:
                blank += 1
            elif vdnorm.too_short(s):
                short += 1
            else:
                keep.append((n, s, t.strip()))
        return keep, short, blank

    R0, sr, br = prep(rem)
    A0, sa, ba = prep(add)
    info.update(short_R=sr, short_A=sa, blank_R=br, blank_A=ba)

    def dedupe(lines):
        seen, out = set(), []
        for n, s, t in lines:
            if s not in seen:
                seen.add(s)
                out.append((n, s, t))
        return out

    R1, A1 = dedupe(R0), dedupe(A0)
    info["dup_R"], info["dup_A"] = len(R0) - len(R1), len(A0) - len(A1)
    R = [(n, s, t, Vs.count(s), Ps.count(s)) for n, s, t in R1 if Vs.count(s) > Ps.count(s)]
    A = [(n, s, t, Vs.count(s), Ps.count(s)) for n, s, t in A1 if Ps.count(s) > Vs.count(s)]
    info["filt_R"], info["filt_A"] = len(R1) - len(R), len(A1) - len(A)
    R_t1 = [x for x in R if x[4] == 0]      # c_P == 0
    A_t1 = [x for x in A if x[3] == 0]      # c_V == 0
    if R_t1 or A_t1:
        info["tier"] = 1
        info["ignored_t2"] = (len(R) - len(R_t1)) + (len(A) - len(A_t1))
        return R_t1, A_t1, info
    info["tier"] = 2 if (R or A) else 0
    info["ignored_t2"] = 0
    return R, A, info


def state(kind, cV, cP, cT, tier):
    if tier == 1:
        present = cT >= 1
        return ("new" if present else "old") if kind == "A" else ("old" if present else "new")
    if kind == "A":
        return "old" if cT <= cV else ("new" if cT >= cP else "part")
    return "old" if cT >= cV else ("new" if cT <= cP else "part")


def classify(Ts, R, A, tier):
    """-> (label '1'/'0'/'NA', reason, counts dict)."""
    sR = [state("R", cV, cP, Ts.count(s), tier) for _, s, _, cV, cP in R]
    sA = [state("A", cV, cP, Ts.count(s), tier) for _, s, _, cV, cP in A]
    nR, nA = len(R), len(A)
    cnt = {"R_old": sR.count("old"), "R_new": sR.count("new"), "R_part": sR.count("part"),
           "A_old": sA.count("old"), "A_new": sA.count("new"), "A_part": sA.count("part")}
    tag = "R old/new/part %d/%d/%d, A old/new/part %d/%d/%d" % (
        cnt["R_old"], cnt["R_new"], cnt["R_part"], cnt["A_old"], cnt["A_new"], cnt["A_part"])
    if nR == 0 and nA == 0:
        return "NA", tag + ": no distinguishing line", cnt
    if cnt["R_part"] or cnt["A_part"]:
        return "NA", tag + ": vá một phần (c_V < c_T < c_P)", cnt
    if nA > 0 and cnt["A_new"] == nA:
        extra = " (R lines all old too: T has both old and new)" if nR > 0 and cnt["R_old"] == nR else ""
        return "0", tag + ": all A new" + extra, cnt
    if cnt["A_new"] > 0:
        return "NA", tag + ": partial A (some new, some old)", cnt
    if nR == 0:
        return "1", tag + ": add-only patch, A not applied", cnt
    if cnt["R_old"] == nR:
        return "1", tag + ": all R old, no A new", cnt
    if cnt["R_new"] == nR:
        return "NA", tag + ": R gone, no A new (function rewritten differently)", cnt
    return "NA", tag + ": R mixed old/new, no A new", cnt


def read_override_file(path, cols):
    """Rows of an override CSV, or exit 1 on a wrong header / duplicate pair / empty field."""
    with open(path, newline="", encoding="utf-8") as f:
        rd = csv.DictReader(f)
        if rd.fieldnames != cols:
            print("ERROR: %s header %s, expected %s" % (path, rd.fieldnames, cols), file=sys.stderr)
            sys.exit(1)
        rows = list(rd)
    seen = set()
    for r in rows:
        k = (r["cve"], r["version"])
        if k in seen:
            print("ERROR: %s: duplicate pair %s" % (path, k), file=sys.stderr)
            sys.exit(1)
        seen.add(k)
        if any(not (r[c] or "").strip() for c in cols):
            print("ERROR: %s: empty field in row %s" % (path, k), file=sys.stderr)
            sys.exit(1)
    return rows


def apply_overrides(labels, details):
    """Apply manual_labels.csv and reviewed.csv in place. Exit 1 on any inconsistency. Returns report lines."""
    idx = {}
    for i, l in enumerate(labels):
        idx[(l["cve"], l["version"])] = i
    if len(idx) != len(labels) or len(labels) != len(details):
        print("ERROR: duplicate (cve,version) in labels or labels/details length mismatch", file=sys.stderr)
        sys.exit(1)
    errors, non_na = [], []
    manual = read_override_file(MANUAL, MANUAL_COLS)
    reviewed = read_override_file(REVIEWED, REVIEWED_COLS)
    mkeys = set((r["cve"], r["version"]) for r in manual)
    for r in manual:
        k = (r["cve"], r["version"])
        if k not in idx:
            errors.append("manual %s matches no (cve,version) pair" % (k,))
            continue
        l = labels[idx[k]]
        if r["label"] not in ("0", "1"):
            errors.append("manual %s: label %r is not 0 or 1" % (k, r["label"]))
        if l["t_present"] != 1:
            errors.append("manual %s: function absent in that version (t_present=0)" % (k,))
        if l["label"] != "NA":
            non_na.append((k, l["label"]))
    for r in reviewed:
        k = (r["cve"], r["version"])
        if k not in idx:
            errors.append("reviewed %s matches no (cve,version) pair" % (k,))
        elif k in mkeys:
            errors.append("reviewed %s is also in manual_labels.csv" % (k,))
        elif labels[idx[k]]["t_present"] != 1 or labels[idx[k]]["label"] == "NA":
            errors.append("reviewed %s: absent or NA, nothing to confirm" % (k,))
    report = ["manual rows in file: %d" % len(manual), "reviewed rows in file: %d" % len(reviewed),
              "pairs where the automatic label before the override was not NA (must be empty): %s" % (non_na or "[]")]
    if errors or non_na:
        for e in errors:
            report.append("ERROR: " + e)
        return report, False
    for r in manual:
        i = idx[(r["cve"], r["version"])]
        auto_reason = details[i]["reason"]
        labels[i].update(label=r["label"], how="manual", checker=r["checker"])
        details[i].update(label=r["label"], reason="manual (%s): was NA, %s" % (r["note_ref"], auto_reason))
    for r in reviewed:
        i = idx[(r["cve"], r["version"])]
        labels[i]["checker"] = r["checker"]
    report.append("manual overrides applied: %d" % len(manual))
    report.append("reviewed marks applied (checker only, label and how unchanged): %d" % len(reviewed))

    # corrections of wrong automatic labels (after the manual overrides, which they must not touch)
    corrections = read_override_file(CORRECTIONS, MANUAL_COLS)
    rkeys = set((r["cve"], r["version"]) for r in reviewed)
    cerrors = []
    for r in corrections:
        k = (r["cve"], r["version"])
        if k not in idx:
            cerrors.append("correction %s matches no (cve,version) pair" % (k,))
            continue
        l = labels[idx[k]]
        if r["label"] not in ("0", "1"):
            cerrors.append("correction %s: label %r is not 0 or 1" % (k, r["label"]))
        if l["t_present"] != 1:
            cerrors.append("correction %s: function absent in that version (t_present=0)" % (k,))
        elif k in mkeys or k in rkeys or l["how"] != "auto":
            cerrors.append("correction %s: pair is in manual_labels.csv or reviewed.csv (how=%s)" % (k, l["how"]))
        elif l["label"] == "NA":
            cerrors.append("correction %s: automatic label is NA (use manual_labels.csv)" % (k,))
        elif l["label"] == r["label"]:
            cerrors.append("correction %s: automatic label already %s" % (k, l["label"]))
    if cerrors:
        report.extend("ERROR: " + e for e in cerrors)
        return report, False
    done = []
    for r in corrections:
        i = idx[(r["cve"], r["version"])]
        was = labels[i]["label"]
        done.append("%s %s %s->%s" % (r["cve"], r["version"], was, r["label"]))
        auto_reason = details[i]["reason"]
        labels[i].update(label=r["label"], how="manual", checker=r["checker"])
        details[i].update(label=r["label"], reason="correction (%s): automatic label was %s, %s" % (r["note_ref"], was, auto_reason))
    report.append("corrections applied (automatic 0/1 replaced): %d %s" % (len(corrections), done))
    return report, True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", help="older labels.csv to compare with (migration check)")
    ap.add_argument("--old-detail", help="its labels_detail.csv (for the reasons)")
    ap.add_argument("--expect", default="", help="comma-separated CVEs allowed to change label")
    ap.add_argument("--expect-changed", type=int, help="exact number of rows that must change vs --old")
    ap.add_argument("--v2", help="labels file of the v2 rule: print the rows where it disagrees with --old")
    args = ap.parse_args()
    expect = set(x for x in args.expect.split(",") if x)

    rows = list(csv.DictReader(open(os.path.join(TEAM, "data/dataset.csv"), encoding="utf-8")))
    log, labels, details, violations = [], [], [], []
    per_cve = {}
    for row in rows:
        cve, src, func = row["cve"], row["src_file"], row["function"]
        vdir = os.path.join(TEAM, "data/vuln", cve)
        V, P = read(os.path.join(vdir, "V.c")), read(os.path.join(vdir, "P.c"))
        Vs, Ps = vdnorm.body_string(V), vdnorm.body_string(P)
        R, A, info = patch_lines(row, Vs, Ps)
        per_cve[cve] = (R, A, info)
        log.append("== %s %s  commits=%s" % (cve, func, ",".join(c[:10] for c in info["commits"])))
        log.append("   raw R=%d A=%d | blank R/A=%d/%d short(<%d) R/A=%d/%d dup R/A=%d/%d | not distinguishing (c_V==c_P or wrong direction): R=%d A=%d"
                   " | kept R=%d A=%d" % (info["raw_R"], info["raw_A"], info["blank_R"], info["blank_A"], vdnorm.MIN_LEN,
                                          info["short_R"], info["short_A"], info["dup_R"], info["dup_A"],
                                          info["filt_R"], info["filt_A"], len(R), len(A)))
        for n, s, t, cV, cP in R:
            log.append("   R old:%d (c_V=%d c_P=%d) %s" % (n, cV, cP, t[:100]))
        for n, s, t, cV, cP in A:
            log.append("   A new:%d (c_V=%d c_P=%d) %s" % (n, cV, cP, t[:100]))

        tier = info["tier"]
        lv, rv, _ = classify(Vs, R, A, tier)
        lp, rp, _ = classify(Ps, R, A, tier)
        log.append("   tier %d (tier-2 lines ignored because tier-1 lines exist: %d)" % (tier, info["ignored_t2"]))
        log.append("   self-check T=V -> %s (%s) | T=P -> %s (%s)" % (lv, rv, lp, rp))
        if lv != "1" or lp != "0":
            violations.append((cve, lv, rv, lp, rp))

        for ver in b2.TEST_VERSIONS:
            tag = b2.TAG[ver]
            loc = b2.locate(tag, src, func)
            ff = func_file(ver, loc[0], func) if loc else None
            if loc is None:
                if func_file(ver, src, func) is not None:
                    raise RuntimeError("%s %s: git says absent but func file exists" % (cve, ver))
                labels.append({"cve": cve, "version": ver, "t_present": 0, "label": "NA", "how": "auto", "checker": "label.py"})
                details.append({"cve": cve, "version": ver, "tier": tier or "", "path": "", "nR": len(R), "nA": len(A), "R_old": "", "R_new": "",
                                "R_part": "", "A_old": "", "A_new": "", "A_part": "", "label": "NA", "reason": "function absent"})
                log.append("   %-7s absent" % ver)
                continue
            if ff is None:
                raise RuntimeError("%s %s: present in git (%s) but no func file" % (cve, ver, loc[0]))
            Ts = vdnorm.body_string(read(ff))
            if Ts not in vdnorm.body_string(loc[4]):
                raise RuntimeError("%s %s: func file is not inside the git body" % (cve, ver))
            lab, reason, cnt = classify(Ts, R, A, tier)
            labels.append({"cve": cve, "version": ver, "t_present": 1, "label": lab, "how": "auto", "checker": "label.py"})
            d = {"cve": cve, "version": ver, "tier": tier or "", "path": loc[0], "nR": len(R), "nA": len(A), "label": lab, "reason": reason}
            d.update(cnt)
            details.append(d)
            log.append("   %-7s label=%-2s %s" % (ver, lab, reason))

    if len(labels) != len(rows) * len(b2.TEST_VERSIONS):
        print("ERROR: %d label rows, expected %d" % (len(labels), len(rows) * len(b2.TEST_VERSIONS)), file=sys.stderr)
        sys.exit(1)

    # ---- migration check against an older labels file
    unexpected = []
    if args.old:
        old = {(r["cve"], r["version"]): r for r in csv.DictReader(open(args.old, encoding="utf-8"))}
        old_why = {}
        if args.old_detail:
            old_why = {(r["cve"], r["version"]): r["reason"] for r in csv.DictReader(open(args.old_detail, encoding="utf-8"))}
        new_why = {(d["cve"], d["version"]): d["reason"] for d in details}
        if set(old) != set((l["cve"], l["version"]) for l in labels):
            print("ERROR: old and new label files cover different (cve, version) pairs", file=sys.stderr)
            sys.exit(1)
        changed = []
        cross = Counter()
        for l in labels:
            k = (l["cve"], l["version"])
            o = old[k]
            if o["t_present"] != str(l["t_present"]):
                print("ERROR: t_present changed for %s" % (k,), file=sys.stderr)
                sys.exit(1)
            cross[(o["label"], l["label"])] += 1
            if o["label"] != l["label"]:
                changed.append((k, o["label"], l["label"]))
        print("MIGRATION CHECK --old file vs new labels, %d rows compared" % len(labels))
        print("cross-table old -> new (count of rows):")
        for (a, b), n in sorted(cross.items()):
            print("   old %-2s -> new %-2s : %3d%s" % (a, b, n, "" if a == b else "   <- changed"))
        print("rows changed: %d" % len(changed))
        for (cve, ver), a, b in changed:
            tag = "expected" if cve in expect else "UNEXPECTED"
            print("  [%s] %s %s: %s -> %s" % (tag, cve, ver, a, b))
            print("      old: %s" % old_why.get((cve, ver), "?"))
            print("      new: %s" % new_why[(cve, ver)])
            if cve not in expect:
                unexpected.append((cve, ver))
        print("expected CVE: %s; rows changed in other CVE: %d" % (",".join(sorted(expect)) or "-", len(unexpected)))
        if args.expect_changed is not None and len(changed) != args.expect_changed:
            print("rows changed = %d but %d expected" % (len(changed), args.expect_changed))
            unexpected.append(("count", len(changed)))
        if args.v2:
            v2 = {(r["cve"], r["version"]): r["label"] for r in csv.DictReader(open(args.v2, encoding="utf-8"))}
            new = {(l["cve"], l["version"]): l["label"] for l in labels}
            osc = [(k, old[k]["label"], v2[k], new[k]) for k in old if old[k]["label"] != v2[k] and k[0] not in expect]
            print("rows where v1 and v2 disagree outside the expected CVE (must return to v1 in v3): %d" % len(osc))
            for (cve, ver), a, b, c3 in osc:
                print("  %s %s: v1=%s v2=%s v3=%s %s" % (cve, ver, a, b, c3, "OK" if a == c3 else "NOT BACK TO v1"))
                if a != c3:
                    unexpected.append((cve, ver))
        print()

    # ---- hand labels (B3b): only after the migration check, which must see the pure automatic labels
    if not unexpected:
        report, ok = apply_overrides(labels, details)
        print("HAND LABELS (labels/manual_labels.csv, labels/reviewed.csv)")
        for line in report:
            print("  " + line)
        print()
        if not ok:
            print("STOP: inconsistent override file(s); nothing written", file=sys.stderr)
            sys.exit(1)

    target = OUT_CAND if unexpected else OUT_LABELS
    with open(target, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=LABEL_COLS)
        w.writeheader()
        w.writerows(labels)
    with open(OUT_DETAIL, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["cve", "version", "tier", "path", "nR", "nA", "R_old", "R_new", "R_part",
                                          "A_old", "A_new", "A_part", "label", "reason"])
        w.writeheader()
        w.writerows(details)
    with open(OUT_LOG, "w", encoding="utf-8") as f:
        f.write("\n".join(log) + "\n")

    # ---- statistics
    present = [l for l in labels if l["t_present"] == 1]
    c = Counter(l["label"] for l in present)
    print("rows=%d (24 CVE x 6 versions expected %d)" % (len(labels), len(rows) * len(b2.TEST_VERSIONS)))
    print("absent (t_present=0): %d" % (len(labels) - len(present)))
    print("present pairs: %d  ->  label 1: %d   label 0: %d   NA: %d" % (len(present), c["1"], c["0"], c["NA"]))
    print("\nper version (1 / 0 / NA / absent):")
    for ver in b2.TEST_VERSIONS:
        ls = [l for l in labels if l["version"] == ver]
        cc = Counter(l["label"] if l["t_present"] else "abs" for l in ls)
        print("  %-7s %3d %3d %3d %3d" % (ver, cc["1"], cc["0"], cc["NA"], cc["abs"]))
    na_reasons = Counter(d["reason"].split(": ", 1)[1] if ": " in d["reason"] else d["reason"]
                         for d in details if d["label"] == "NA" and d["reason"] != "function absent")
    print("\nNA by reason:")
    for k, v in na_reasons.most_common():
        print("  %3d  %s" % (v, k))
    print("\nNA rows (cve version reason):")
    for d in details:
        if d["label"] == "NA" and d["reason"] != "function absent":
            print("  %s %s  %s" % (d["cve"], d["version"], d["reason"]))
    print("\nlines skipped / filtered per CVE (short<6 R/A, not distinguishing R/A, kept R/A):")
    for cve, (R, A, i) in per_cve.items():
        print("  %-14s short %d/%d  filtered %d/%d  kept %d/%d" % (cve, i["short_R"], i["short_A"], i["filt_R"], i["filt_A"], len(R), len(A)))

    print("\nSELF-CHECK T=V must be 1 and T=P must be 0, %d CVE" % len(rows))
    if violations:
        for cve, lv, rv, lp, rp in violations:
            print("  VIOLATION %s: T=V -> %s (%s) ; T=P -> %s (%s)" % (cve, lv, rv, lp, rp))
    else:
        print("  all %d CVE pass" % len(rows))
    print("wrote %s, %s, %s" % (target, OUT_DETAIL, OUT_LOG))
    if unexpected:
        print("STOP: %d unexpected difference(s); labels.csv NOT written" % len(unexpected))
        sys.exit(2)
    if violations:
        sys.exit(1)


if __name__ == "__main__":
    main()

# Labeling notes (B3)

Script: `team/scripts/label.py` (python3). Output: `team/data/labels.csv` (contract with C, columns unchanged:
`cve,version,t_present,label,how,checker`), `team/results/labels_detail.csv` (adds `tier`, state counts, reason per row),
`team/results/logs/b3_detail.txt` (R/A lines of each CVE, one line per version), `team/results/logs/b3_run_v3.txt` (stdout of the final run).

## 1. Rule v3 (FINAL, frozen 2026-12-14, before `results/scores.csv` exists)

Input per CVE: R lines (removed) and A lines (added) of the fix inside the function, from the **cumulative** diff
`git diff <first_commit>^ <fix_commit>` (CVE-2016-2178: `d168705e11^..3681a4558c`). Lines are normalised by `vdnorm.py`
(comments dropped, all whitespace removed, lines shorter than 6 characters skipped) and searched as substrings of the
normalised function body, never line by line (the 2015 auto-reformat moves line breaks and braces).
`c_X(line)` = number of occurrences in the normalised body of X (V = 1.0.1a, P = function at `fix_commit`, T = tested version).

A line is *distinguishing* when `c_P > c_V` (A) or `c_V > c_P` (R). Two tiers, decided **per CVE**:

| tier | lines used | state in T | when |
|---|---|---|---|
| 1 | A with `c_V = 0`; R with `c_P = 0` (line exists on one side only) | presence: A new if `c_T >= 1`; R old if `c_T >= 1` | CVE has at least one such line; tier-2 lines of that CVE are ignored |
| 2 | A with `0 < c_V < c_P`; R with `0 < c_P < c_V` | counts: A old if `c_T <= c_V`, new if `c_T >= c_P`, partial in between (R mirrored) | CVE has no tier-1 line |

Label per (CVE, version): function absent -> `t_present=0`, label NA. Otherwise: any tier-2 line *partial* -> NA ("vá một phần");
all A new (and nA > 0) -> 0; some A new, some old -> NA; no A new and all R old (or R empty with nA > 0) -> 1; R mixed or all R new with
no A new -> NA. "Has A" means **all** A lines, "no A" means **no** A line (a half-applied patch is NA, not 0; my reading of CLAUDE.md, it decided 0 rows).
`how=auto`, `checker=label.py` for every row. NA rows are for hand labelling (B3b).
Self-check: T = V (`V.c`) must give 1 and T = P (`P.c`) must give 0 for every CVE -> **24/24 pass**.

## 2. History v1 -> v2 -> v3 (all on 2026-12-14)

- **v1 (substring)**: keep A iff it is not a substring of V, R iff not a substring of P; label by presence. Self-check failed for 2 CVE
  (CVE-2014-3567, CVE-2014-3470): their added lines (`EVP_CIPHER_CTX_cleanup(&ctx);`, `goto err;`, `SSLerr(...)`) already occur elsewhere in V, so
  every A line was dropped -> "no distinguishing line", both T=V and T=P gave NA (12 rows). Result kept in `results/labels_v1_substring.csv`.
- **v2 (count)**: every line counted like `check_vp.py` (A3). Self-check passed 24/24, but 6 rows outside those two CVE went from a label to NA:
  CVE-2014-3511 (1.0.0, 1.0.0c; `#endif` c_V=5, c_P=4), CVE-2014-0195 (1.0.1i, 1.0.1s, 1.0.2; `goto err;` c_V=6, c_P=7), CVE-2014-3572 (1.0.1i; `goto f_err;` c_V=24, c_P=39).
  Boilerplate lines whose count differs by 1 between V and P are counted in T together with unrelated code, so their c_T moves for reasons that have nothing to do with the patch.
  Evidence: `results/labels_v2_count.csv`, `labels_detail_v2_count.csv`, `logs/b3_detail_v2_count.txt`.
- **v3 (hybrid, final)**: trust presence where a line exists on one side only (tier 1), use counts only when nothing else is left (tier 2).
  Owner decision: not changed again; whatever v3 cannot decide stays NA for hand labelling.

Disclosure: v2 and v3 were chosen after seeing the **labels** of v1/v2 (not any similarity score: `results/scores.csv` did not exist), exactly as the
subsumption rule of A3 was added after seeing 5 strict failures. The aim was to make the labels internally consistent (T=V -> 1, T=P -> 0), not to improve a detector.

## 3. Comparison v1 -> v3 (144 rows, `--old results/labels_v1_substring.csv --expect-changed 11`)

| v1 -> v3 | rows |
|---|---|
| 0 -> 0 | 24 |
| 1 -> 1 | 96 |
| NA -> NA | 13 |
| NA -> 1 | 6 |
| NA -> 0 | 5 |
| 1 -> 0, 0 -> 1, label -> NA | 0 |

Exactly the 11 expected rows changed: CVE-2014-3567 (1.0.0, 1.0.0c, 1.0.1 -> 1; 1.0.1s, 1.0.2 -> 0) and CVE-2014-3470 (1.0.0, 1.0.0c, 1.0.1 -> 1; 1.0.1i, 1.0.1s, 1.0.2 -> 0).
The 6 rows on which v1 and v2 disagreed are back to the v1 label (they are the **oscillating rows**, B4 must check them):

| CVE | version | v1 | v2 | v3 |
|---|---|---|---|---|
| CVE-2014-3511 | 1.0.0 | 1 | NA | 1 |
| CVE-2014-3511 | 1.0.0c | 1 | NA | 1 |
| CVE-2014-0195 | 1.0.1i | 0 | NA | 0 |
| CVE-2014-0195 | 1.0.1s | 0 | NA | 0 |
| CVE-2014-0195 | 1.0.2 | 0 | NA | 0 |
| CVE-2014-3572 | 1.0.1i | 1 | NA | 1 |

## 4. Result (final `labels.csv`)

144 rows = 24 CVE x 6 test versions. Absent: 5 (`t_present=0`). Present pairs: 139 -> label 1: 102, label 0: 29, NA: 8.

| version | 1 | 0 | NA | absent |
|---|---|---|---|---|
| 1.0.0 | 19 | 0 | 2 | 3 |
| 1.0.0c | 20 | 0 | 2 | 2 |
| 1.0.1 | 23 | 0 | 1 | 0 |
| 1.0.1i | 17 | 6 | 1 | 0 |
| 1.0.1s | 7 | 16 | 1 | 0 |
| 1.0.2 | 16 | 7 | 1 | 0 |

Tier: 22 CVE are tier 1 (127 present rows), 2 CVE are tier 2 (CVE-2014-3567, CVE-2014-3470; 12 rows).

The 8 NA rows (hand labelling, B3b):

| CVE | versions | reason |
|---|---|---|
| CVE-2015-0205 | 1.0.0, 1.0.0c, 1.0.1, 1.0.1s | R line gone and A line absent: function rewritten differently |
| CVE-2015-1788 | 1.0.0, 1.0.0c | same (both R lines gone, none of the 6 A lines present) |
| CVE-2014-3572 | 1.0.2 | same (R line gone, the A line absent) |
| CVE-2014-3567 | 1.0.1i | tier 2, partial: `c_V < c_T < c_P` |

CVE-2015-1792 (hand-check case): R `while (f != upto);`, A `while (f && f != upto);`; 1.0.0, 1.0.0c, 1.0.1, 1.0.1i, 1.0.2 -> 1; 1.0.1s -> 0.

## 5. Lines skipped (per CVE: short <6 chars R/A, not distinguishing R/A, kept R/A, tier)

| CVE | short | not distinguishing | kept | tier |
|---|---|---|---|---|
| CVE-2015-1792 | 0/0 | 0/0 | 1/1 | 1 |
| CVE-2015-0205 | 0/0 | 0/0 | 1/1 | 1 |
| CVE-2014-3567 | 0/2 | 0/0 | 0/1 | 2 |
| CVE-2015-3194 | 0/0 | 1/0 | 0/1 | 1 |
| CVE-2014-0221 | 0/1 | 0/0 | 2/1 | 1 |
| CVE-2014-3511 | 2/2 | 0/1 | 2/1 | 1 |
| CVE-2014-3470 | 0/2 | 0/0 | 0/4 | 2 |
| CVE-2014-0195 | 0/4 | 0/0 | 0/1 | 1 |
| CVE-2013-4353 | 0/0 | 0/0 | 0/2 | 1 |
| CVE-2014-3509 | 0/2 | 7/7 | 0/1 | 1 |
| CVE-2015-0286 | 0/0 | 0/0 | 0/2 | 1 |
| CVE-2015-0288 | 0/0 | 0/0 | 0/1 | 1 |
| CVE-2016-6303 | 0/0 | 0/0 | 1/1 | 1 |
| CVE-2016-2105 | 0/0 | 0/0 | 1/1 | 1 |
| CVE-2016-2182 | 0/0 | 1/0 | 2/6 | 1 |
| CVE-2016-2106 | 0/0 | 0/0 | 1/1 | 1 |
| CVE-2016-2178 | 0/0 | 1/1 | 0/1 | 1 |
| CVE-2015-1789 | 1/1 | 1/0 | 6/22 | 1 |
| CVE-2016-2109 | 1/2 | 6/6 | 2/9 | 1 |
| CVE-2016-0800 | 0/0 | 0/0 | 0/1 | 1 |
| CVE-2015-0287 | 0/3 | 0/0 | 0/8 | 1 |
| CVE-2015-1788 | 0/2 | 2/1 | 2/6 | 1 |
| CVE-2014-3572 | 0/2 | 2/2 | 1/1 | 1 |
| CVE-2016-2176 | 0/0 | 0/0 | 2/3 | 1 |

"Not distinguishing" = lines with `c_V == c_P` (moved, re-indented, or present equally on both sides) or pointing the wrong way after the cumulative diff.
Blank/comment-only lines and duplicates inside a patch are dropped silently (counts in `b3_detail.txt`). CVE-2016-2178: the net change V -> P is one added line (A3 note), the cumulative R/A includes lines that cancel out.

## 6. Limits

- **Tier 2 assumes the rest of the function keeps the same number of occurrences of the line.** A line that is also added or deleted elsewhere in T by an unrelated change
  shifts `c_T` and can flip the label (this is what broke v2). Only CVE-2014-3567 and CVE-2014-3470 depend on it (12 rows); all their A lines also occur elsewhere in V
  (`EVP_CIPHER_CTX_cleanup(&ctx);`, `goto err;`...). Their labels are weaker than tier 1.
- **Tier 1 can be fooled by a coincidental substring** (a line that reappears in T for an unrelated reason) and ignores the tier-2 lines of the same CVE.
- Substring on whitespace-free text can match across token boundaries (`ab` + `c`); lines shorter than 6 characters are skipped to reduce this.
- A fix applied in a different way (rewritten function, other statements) is not recognised: R gone and no A line -> NA, never guessed.
- "All A new -> 0" does not look at R: a T that contains both the old and the new lines is labelled 0 (no such row in this dataset).
- The labels describe the function, not the whole CVE: a different location of the same CVE (another function patched by the same commit) is not looked at.
- `V` is 1.0.1a and `P` is the function at `fix_commit` on `OpenSSL_1_0_1-stable`; the diff for R/A comes from the cumulative fix, so lines of earlier unrelated commits
  are excluded by the `c_V` / `c_P` test (A3 found one such case in CVE-2016-0705, which was removed).

## 7. Follow-up

- **Rule frozen before A4**: no change to rule or labels after `scores.csv` exists, except through B4 (cross-check with C's blind labels).
- **B3b**: hand-label every tier-2 row (12) and every NA row (8, one is also tier 2: 19 distinct rows); write the reason here and set `how=manual`.
- **B4**: the cross-check sample must contain all tier-2 rows (12) and the 6 oscillating rows of section 3, in addition to the random 20% (seed written down).

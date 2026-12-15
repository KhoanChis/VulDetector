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
`how=auto`, `checker=label.py` for every row at this stage (hand labels and review marks are added later, sections 8-9). NA rows are for hand labelling (B3b).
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
- **B3b (done 2026-12-15)**: the 8 NA rows are hand labels (section 8, `labels/manual_labels.csv`); the 11 other tier-2 rows were reviewed and kept (section 9, `labels/reviewed.csv`).
- **B4**: the cross-check sample must contain all tier-2 rows (12) and the 6 oscillating rows of section 3, in addition to the random 20% (seed written down).

## 8. B3b: hand labels for the 8 NA rows (2026-12-15)

Labels set by hand, applied by `scripts/label.py` from `labels/manual_labels.csv` (cve, version, label, checker, note_ref; 8 rows) after the automatic labelling: `how=manual`,
`checker=Khoan`. Each row must match exactly one existing pair with `t_present=1` whose automatic label was NA, otherwise `label.py` exits 1; it prints the number of overrides applied and the (empty)
list of pairs whose automatic label was not NA. Evidence was re-checked verbatim in `~/openssl-git` (clone of the OpenSSL repo) before writing. Re-running `label.py` reproduces `labels.csv` byte for byte.

| CVE | version | label | reason |
|---|---|---|---|
| CVE-2015-0205 | 1.0.0, 1.0.0c, 1.0.1 | 0 | The upstream advisory lists 1.0.0 and 1.0.1 as affected (Sources below), but in these three versions the line is `if ((peer != NULL) && (type \| EVP_PKT_SIGN))`: `type \| EVP_PKT_SIGN` is non-zero, so the condition is equivalent to `peer != NULL`, i.e. the behaviour of P. The `\|` -> `&` change is commit `c2770c0e0e` (2012-04-15, PR 2538, `ssl/s3_srvr.c` 1 line, on `OpenSSL_1_0_1-stable`; first tag `OpenSSL_1_0_1a`); the same typo fix is `0041925844` on 1.0.0-stable, `09f17419a6` on 1.0.2-stable, `3b1fb1a022` on master. The CVE fix `98a0f9660d` then reverts to `peer != NULL`. Tags: `OpenSSL_1_0_0` line 2700, `1_0_0c` line 2712, `1_0_1` line 2933 all `\|`; `1_0_1a` line 2933 `&`. Deliberately a label by semantics, not by advisory: **disagrees with the advisory's version list**. |
| CVE-2015-0205 | 1.0.1s | 0 | Function rewritten after the fix: it returns early when `s->session->peer == NULL` and no longer depends on `type & EVP_PKT_SIGN` at the `reuse_message` check. Equivalent to P. |
| CVE-2014-3567 | 1.0.1i | 1 | The HMAC-mismatch branch `if (CRYPTO_memcmp(tick_hmac, etick + eticklen, mlen)) return 2;` still has no `EVP_CIPHER_CTX_cleanup(&ctx);` (the A line). **This is a wrong tier-2 case from drifting occurrence counts**: T has 4 cleanups (V 3, P 5) because another, unrelated leak fix added a cleanup in the decrypt-fail branch, so `c_V < c_T < c_P` gave "partial". Tier 2 assumed the rest of the function keeps its count (section 6); here it did not. The 1.0.1s and 1.0.2 rows stay 0 (auto). |
| CVE-2015-1788 | 1.0.0, 1.0.0c | 1 | Different implementation (no `ubits/vbits/udp[]`, so R and A cannot match). Same defect: no `BN_is_zero(u)` guard inside `while (!BN_is_odd(u))`, so `u == 0` (after `BN_GF2m_add(u,u,v)`) loops forever. The guard was added on 1.0.0-stable by `419a530194` (2011-06-22, PR 2540, 1 line in `bn_gf2m.c`: `+ if (BN_is_zero(u)) goto err;`); first 1.0.0 tag containing it is `OpenSSL_1_0_0e`. Upstream advisory: 1.0.0d and earlier affected (Sources below). Label from code reading and the advisory, no program was run. |
| CVE-2014-3572 | 1.0.2 | 0 | A is present under new names: `if (alg_k & (SSL_kDHE \| SSL_kECDHE))` reject (`SSL_R_UNEXPECTED_MESSAGE`); in 1.0.2 `ssl/ssl_locl.h:300` `# define SSL_kDHE SSL_kEDH` and `:310` `# define SSL_kECDHE SSL_kEECDH`, so it is P's `alg_k & (SSL_kEDH\|SSL_kEECDH)`. The string match failed only because of the macro rename. |

Effect on `labels.csv` (139 present pairs): NA 8 -> 0, label 1: 102 -> 105, label 0: 29 -> 34.

Sources for the advisory version lines (found by web search, 2026-12-15; the affected-version sentence was read on the page and compared with the code evidence above):
- CVE-2015-0205: "OpenSSL Security Advisory [08 Jan 2015]", section "DH client certificates accepted without verification [Server] (CVE-2015-0205)", Severity: Low:
  "This issue affects OpenSSL versions: 1.0.1 and 1.0.0." Fix: "OpenSSL 1.0.1 users should upgrade to 1.0.1k." and "OpenSSL 1.0.0 users should upgrade to 1.0.0p." Read at
  https://openssl-library.org/news/secadv/20150108.txt (HTTP 200). The mailing-list copy https://mta.openssl.org/pipermail/openssl-dev/2015-January/000325.html is listed by the search engine but
  returned HTTP 404 when fetched, so it was not read; it is kept as the reference given by the owner.
- CVE-2015-1788: https://bugzilla.redhat.com/show_bug.cgi?id=1228600 (read; the description starts with "The following was reported by OpenSSL upstream:"; bug opened 2015-06-05):
  "This issue affects OpenSSL versions: 1.0.2 and 1.0.1." "Recent 1.0.0 and 0.9.8 versions are not affected." "1.0.0d and 0.9.8r and below are affected." Fix: "OpenSSL 1.0.0d (and below) users should upgrade to 1.0.0s".
  This agrees with the code: the 1.0.0 guard `419a530194` first appears in tag `OpenSSL_1_0_0e`, so 1.0.0 and 1.0.0c (<= 1.0.0d) are affected.
- Note: the advisory's affected-version lines say nothing about the `|` typo. The 0205 labels for 1.0.0, 1.0.0c and 1.0.1 are 0 by the code argument above, which **contradicts** the advisory's "1.0.1 and 1.0.0 affected".

## 9. B3b: tier-2 rows reviewed by hand, label unchanged (2026-12-15)

The 11 remaining tier-2 rows (CVE-2014-3567 x5, CVE-2014-3470 x6; the 12th, CVE-2014-3567 1.0.1i, is in section 8) were read by hand and the automatic label is correct in all 11.
They are listed in `labels/reviewed.csv` (cve, version, checker, note_ref): `label.py` sets `checker=Khoan` and keeps `label` and `how=auto`.

| Pair | Label | What T contains |
|---|---|---|
| CVE-2014-3567 1.0.0, 1.0.0c | 1 | `if (memcmp(tick_hmac, ...)) goto tickerr;` and `tickerr:` does not clean `ctx` (leak). Fixed on 1.0.0-stable by `74f77d40a9` (2014-10-15), tag `OpenSSL_1_0_0o`, not in `1_0_0n`. |
| CVE-2014-3567 1.0.1 | 1 | `if (memcmp(tick_hmac, ...)) return 2;` with no `EVP_CIPHER_CTX_cleanup`. |
| CVE-2014-3567 1.0.1s, 1.0.2 | 0 | The mismatch branch calls `EVP_CIPHER_CTX_cleanup(&ctx);` before `return 2;`. |
| CVE-2014-3470 1.0.0, 1.0.0c, 1.0.1 | 1 | ECDH branch (`alg_k & (SSL_kEECDH\|SSL_kECDHr\|SSL_kECDHe)`) has no `sess_cert == NULL` guard (only the DH branch has one). |
| CVE-2014-3470 1.0.1i, 1.0.1s, 1.0.2 | 0 | ECDH branch starts with the `sess_cert == NULL` guard (`ssl3_send_alert`, `SSLerr`, `goto err`). |

Only one of the 12 tier-2 rows was wrong (CVE-2014-3567 1.0.1i, section 8), so the weakness described in section 6 shows up in 1 of 12 rows.

## 10. Tái lập (reproduce)

Needs `~/openssl-git` (OpenSSL clone, tags), `data/dataset.csv`, `data/vuln/*`, `data/func/*`, `labels/manual_labels.csv`, `labels/reviewed.csv`, and the two migration files below (tracked in git).
Command, run verbatim from `~/VulDetector/team` (about 2 minutes; exit 0):
```
python3 -I scripts/label.py --old results/labels_v1_substring.csv --expect CVE-2014-3567,CVE-2014-3470 --expect-changed 11 --v2 results/labels_v2_count.csv
```
Writes `data/labels.csv`, `results/labels_detail.csv`, `results/logs/b3_detail.txt`. A second run gives byte-identical stdout and files (checked 2026-12-15).
Stdout of the run that produced the committed `labels.csv`: `results/logs/b3_run_manual.txt` (log, not committed). Expected summary: 144 rows, 5 absent, 139 present -> label 1: 105, 0: 34, NA: 0; manual overrides applied: 8; reviewed marks applied: 11.
Consistency (2026-12-15): `dataset.csv` has 24 CVE and `labels.csv` has the same 24 (none missing either way); CVE-2016-0705, which B2 had selected (25 CVE), was removed from `dataset.csv` after A3 (`A3_EXCLUDE` in `b2_select.py`, commit `10e27dc`).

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
Stdout of the run that produced the committed `labels.csv`: `results/logs/b3_run_manual.txt` (log, not committed). Expected summary (after the B4 correction, section 11): 144 rows, 5 absent, 139 present -> label 1: 104, 0: 35, NA: 0; manual overrides applied: 8; reviewed marks applied: 11; corrections applied: 1 (`labels/corrections.csv` is a further input). Before the correction it was 105 / 34 (`results/logs/b3_run_manual.txt`); stdout of the current run: `results/logs/b3_run_corrected.txt`.
Consistency (2026-12-15): `dataset.csv` has 24 CVE and `labels.csv` has the same 24 (none missing either way); CVE-2016-0705, which B2 had selected (25 CVE), was removed from `dataset.csv` after A3 (`A3_EXCLUDE` in `select_dataset_cves.py`, commit `10e27dc`).

## 11. B4: cross-check sample (2026-12-17)

Script `scripts/crosscheck_sample.py` (command `python3 -I team/scripts/crosscheck_sample.py`, python 3.8.10). **C must not open this file before returning the labels.**

- **Frame:** the 139 pairs with `t_present=1` in `labels.csv` (only filter; the `label` column is not used), sorted by (cve, version).
- **Random part:** 28 pairs (round(20% of 139)), uniform without replacement, `random.Random(42).sample`. `SAMPLE_SEED = 42`; `SHUFFLE_SEED = 20261217` (row order of the sheet).
- **Purposive part:** 20 pairs = 8 hand labels (section 8) + 11 reviewed tier-2 rows (section 9) + CVE-2014-3572 1.0.1i. The last one was added after the draw, before the sheet was sent to C, because sections 3 and 7 commit B4 to all 6 oscillating rows.
- **Overlap:** 3 pairs are in both parts, so the sheet has **45 rows** (25 random only, 3 both, 17 purposive only). In `data/crosscheck_key.csv` the 3 overlaps have `group=random`, `in_purposive=1`.
- **Coverage:** all 12 tier-2 rows and all 6 oscillating rows are in the sheet.
- **Oscillating rows in the random part:** 5 of the 6 (CVE-2014-3511 1.0.0, 1.0.0c; CVE-2014-0195 1.0.1i, 1.0.1s, 1.0.2), none of them in manual or reviewed. Expected number 6 x 28/139 = 1.21; hypergeometric P(5 or more of 6) = 0.0013 (N=139, K=6, n=28; computed after the draw). Checks: an independent redraw gives the same 28 pairs; over 20000 other seeds the inclusion frequency per pair is 0.194 to 0.209 (expected 0.201), so the sampler is not biased. Seed 42 was fixed before the draw and is kept.
- **Consequence:** the random part holds more of these unstable rows than a typical draw would, so its agreement may be lower than the average over all 139 pairs. It is still reported as drawn.
- **Scoring:** `python3 -I team/scripts/crosscheck_agreement.py <file from C>`: agreement and Cohen's kappa for the random part and the purposive part separately, plus the list of disagreements.

### Result of the cross-check (2026-12-20)

C returned `data/crosscheck_C_labels.csv` (kept in `data/`, not edited). Checked before any computation: 45 rows, same (cve, version) set and row order as the sheet sent, columns other than `label`/`note` unchanged (version strings intact), no empty label, 45/45 rows have a note, C used no NA. The file does not say whether C had seen `labels.csv` before labelling (the guide asked for this; to be confirmed with C and stated in the report).
Command (stdout in `results/logs/b4_agree.txt`; `labels.csv` untouched, sha1 80f73c01...):
`python3 -I team/scripts/crosscheck_agreement.py team/data/crosscheck_C_labels.csv --drop CVE-2014-3511:1.0.0,CVE-2014-3511:1.0.0c,CVE-2014-0195:1.0.1i,CVE-2014-0195:1.0.1s,CVE-2014-0195:1.0.2`
(`--drop` added to `crosscheck_agreement.py` on 2026-12-20 for the sensitivity run below; tested on synthetic data, n=8 all agree gives kappa 1.0 and p_e 0.531 as computed by hand).

| Part | n | agree | agreement | kappa | ours 1 / C 1, ours 1 / C 0, ours 0 / C 1, ours 0 / C 0 |
|---|---|---|---|---|---|
| random (headline, unbiased estimate) | 28 | 27 | 96.4% (Wilson 95%: about 82-99%) | 0.900 | 21, 1, 0, 6 |
| random without the 5 oscillating rows (sensitivity, 23 pairs) | 23 | 22 | 95.7% | 0.832 | 19, 1, 0, 3 |
| purposive, rows not in the random part | 17 | 17 | 100% | 1.000 | 7, 0, 0, 10 |
| purposive, all 20 (3 overlap the random part) | 20 | 20 | 100% | 1.000 | 10, 0, 0, 10 |

- The sensitivity run (random part without the 5 oscillating rows) was asked for by the owner on 2026-12-20, before any agreement figure had been computed; the headline figure stays the 28-pair one. The 5 oscillating rows in the random part and CVE-2014-3572 1.0.1i all agree, so the instability of those rows under rule v2 did not lower the agreement here.
- All 12 tier-2 rows and all 8 hand-labelled rows agree with C (inside the purposive 20).
- **One disagreement in 45 rows:** CVE-2014-3509 1.0.2 (ours 1, C 0; random part). C's note: in 1.0.2 the function only calls `ssl_scan_serverhello_tlsext`, and that helper updates the EC point format list only when `!s->hit`. Analysis and decision: next subsection.
- Limits: 28 pairs with one disagreement give a wide interval; kappa depends on the label mix (6 label-0 pairs in the random part); agreement between two labellers shows consistency, not truth (both read the same code and diff).

### Correction of CVE-2014-3509 1.0.2 (owner approved 2026-12-20)

**Label 1 -> 0**, `how=manual`, `checker=Khoan`, applied by `label.py` from `labels/corrections.csv` (cve, version, label, checker, note_ref; rule 10 in the `label.py` docstring: the pair must be an automatic 0/1 label that differs from the corrected one, not in `manual_labels.csv` or `reviewed.csv`, otherwise exit 1; tested on 10 synthetic cases). Effect on `labels.csv`: exactly one row changed; label 1: 105 -> 104, label 0: 34 -> 35.
- **Why the automatic label was wrong:** the fix adds `if (!s->hit)` around the update of `tlsext_ecpointformatlist` (add-only patch, R empty). In 1.0.2 `ssl_parse_serverhello_tlsext` is a 17-line wrapper that calls `ssl_scan_serverhello_tlsext`; the guarded update is in that static helper (tag `OpenSSL_1_0_2`, `ssl/t1_lib.c` line 2554, same code as line A). B3 looks only at the body of T, found no A line and applied "add-only patch, A not applied -> 1". The helper does not exist in 1.0.1a, 1.0.1i or 1.0.1s, so no other row of this CVE is affected.
- **Limit of rule v3 shown by this row:** a patch line that moved into a function called by T is invisible to the rule; add-only patches (R empty) are the most exposed, because "A absent" is the only evidence for label 1.
- **Date screen** (`scripts/label_date_screen.py`, output `results/logs/b4_date_screen.txt`, `.csv`; it does not read any scores file). Tag date = committer date of the commit the tag `OpenSSL_<ver>` points to; fix date = committer date of `fix_commit` in `~/openssl-git`. Tags: 1.0.0 2010-03-29, 1.0.0c 2010-12-02, 1.0.1 2012-03-14, 1.0.2 2015-01-22, 1.0.1i 2014-08-06, 1.0.1s 2016-03-01.
  - (a) label 1 and tag after the fix: **0 rows** after the correction. On the labels before the correction the rule gave exactly 1 row, CVE-2014-3509 1.0.2 (tag 2015-01-22, fix 2014-08-06), so the screen finds this kind of error.
  - (b) label 0 and tag before the fix: 3 rows, all CVE-2015-0205 (1.0.0, 1.0.0c, 1.0.1; hand labels, section 8: the old condition `type | EVP_PKT_SIGN` is always true, so it behaves like P; this contradicts the advisory's version list on purpose). All three were in C's blind sheet and C also gave 0.
  - (c) same day: 3 rows (CVE-2014-3511 and CVE-2014-3509 at 1.0.1i, CVE-2016-0800 at 1.0.1s), all label 0 with all A lines present: these tags are the releases that contain the fix.
  - **Limit:** all 104 label-1 rows have a tag before the fix date (15 of them are 1.0.2, tag 2015-01-22, fix dates 2015-03-02 to 2016-08-24). The screen cannot say anything about them: the fix commit is on `OpenSSL_1_0_1-stable`, and 1.0.2 is a different branch whose code may have been rewritten, as in CVE-2014-3509. So it does not clear the other add-only 1.0.2 rows; only a code check can.

### Scope rule for a patch that is not found in the body of T (fixed 2026-12-20, before the 5 add-only 1.0.2 rows were read)

For a pair whose automatic label is 1 only because no A line was found in the body of T (CVE-2015-3194, 2015-0286, 2015-0288, 2016-2178, 2016-0800 at 1.0.2; the ca of CVE-2014-3509 1.0.2 above is the model), the question is whether T still contains the defect. **Scope = the body of T plus the functions in the same source file that T calls directly** (one level; not their callees, not other files).
- The code that A guards (the vulnerable statement or branch) is in scope and A or equivalent logic is **absent** -> keep label 1.
- A or equivalent logic is **present** in scope -> propose 0.
- The guarded code is **not found** in scope -> NA, reported to the owner, nothing is guessed.
Equivalent logic is judged on behaviour, not on the text. This rule only proposes; a change goes through `labels/corrections.csv` after the owner approves.

### The 5 add-only 1.0.2 rows checked with the scope rule (2026-12-20; proposal only, `corrections.csv` not changed)

Tool: `scripts/label_scope_check.py <CVE>` (prints A/R, T with file line numbers, the same-file functions T calls directly). Tag `OpenSSL_1_0_2`. Conclusion for all five: **keep label 1** (guarded code in scope, A and equivalent logic absent); no NA.

| CVE | A (what it guards) | Where the guarded code is in 1.0.2 | Absent |
|---|---|---|---|
| CVE-2015-3194 | `&& param &&` before `param->type` (NULL dereference of `maskGenAlgorithm->parameter`) | T `rsa_pss_decode` (`crypto/rsa/rsa_ameth.c` 283-304) calls the same-file helper `rsa_mgf1_decode(pss->maskGenAlgorithm)` at line 301; the dereference is `alg->parameter->type` at line 275 (helper lines 267-281) | helper checks `alg == NULL` (271) but not `alg->parameter`; the check on line 292 of T is on the outer `alg->parameter`, a different pointer |
| CVE-2015-0286 | `case V_ASN1_BOOLEAN:` in the switch of `ASN1_TYPE_cmp` | T (`crypto/asn1/a_type.c` 111-154): `switch` at 118, BOOLEAN falls into `default:` at 147, `ASN1_STRING_cmp(a->value.ptr, ...)` at 148-149 | no BOOLEAN case; no same-file function called |
| CVE-2015-0288 | `if (pktmp == NULL) goto err;` after `X509_get_pubkey` | T (`crypto/x509/x509_req.c` 70-108): `pktmp = X509_get_pubkey(x)` at 94, used in `X509_REQ_set_pubkey(ret, pktmp)` at 95 | no NULL check; `X509_REQ_set_pubkey` is in `x509rset.c`, outside the scope, not read |
| CVE-2016-2178 | `BN_set_flags(&kq, BN_FLG_CONSTTIME);` after `BN_copy(&kq, &k)` | T (`crypto/dsa/dsa_ossl.c` 222-313): `BN_copy(&kq, &k)` at 264, `K = &kq` at 281, used as exponent in `DSA_BN_MOD_EXP` at 285 | only `k` gets the flag (line 252); no same-file function called |
| CVE-2016-0800 | `ret->options \|= SSL_OP_NO_SSLv2;` (SSLv2 off by default) | T `SSL_CTX_new` (`ssl/ssl_lib.c` 1861-2058): options set at 2049, `return (ret)` at 2051 | no `SSL_OP_NO_SSLv2`; the only same-file callee is `SSL_CTX_free` (cleanup) |

Tool note: for 3194 the helper is also what makes this row different from CVE-2014-3509: there the helper contained A, here it does not.

### Number of label-1 rows whose only evidence is "add-only patch, A not applied" (for the limits section of the report)

From `labels.csv` (after the 3509 correction) and `labels_detail.csv`; `how=auto` rows with label 1 and the reason "add-only patch, A not applied" (R empty: the patch only adds lines, so label 1 means only that no A line was found in T).

| version | label 1 | add-only | in C's blind sheet (C agreed) | checked above | not checked by code or by C |
|---|---|---|---|---|---|
| 1.0.0 | 20 | 8 | 4 | 0 | 4 |
| 1.0.0c | 21 | 9 | 4 | 0 | 5 |
| 1.0.1 | 23 | 11 | 4 | 0 | 7 |
| 1.0.1i | 18 | 6 | 0 | 0 | 6 |
| 1.0.1s | 7 | 1 | 0 | 0 | 1 |
| 1.0.2 | 15 | 6 | 1 | 5 | 0 |
| **total** | **104** | **41** | **13** | **5** | **23** |

41 of the 104 label-1 rows (39%) rest on add-only evidence; they come from 11 of the 24 CVE. The other 60 label-1 rows are "all R old" (the removed line is still in T) and 3 are hand labels. The 23 rows not checked are on 1.0.0, 1.0.0c, 1.0.1, 1.0.1i and 1.0.1s, whose function bodies are close to V (the move of code into a helper found for CVE-2014-3509 and the structure checked here are 1.0.2 features), so they are less exposed, but they were not checked.

### The 23 remaining add-only rows (1.0.0, 1.0.0c, 1.0.1, 1.0.1i, 1.0.1s), same scope rule (2026-12-20; proposal only)

Tools: `scripts/label_scope_check.py <CVE> --version <v>` and, for locating the guarded code and the same-file callees at a tag, an ad-hoc helper (scratchpad, not kept). **Result: all 23 keep label 1; no NA; no pair is in the "guarded code does not exist in this version" branch** (the CVE-2015-1788 / CVE-2015-0205 case): in every 1.0.0 / 1.0.0c row the code that A guards is present, with the line numbers below. `corrections.csv` unchanged.

Mechanical criterion used first: for 15 of the 23 rows the source file at the tag is **byte-identical to the same file at 1.0.1a** (same git blob hash). Then T, and every function of the file T calls, is identical to V; V is vulnerable by construction of the dataset and A is absent from it (tier-1 line, `c_V = 0`), so label 1 follows. The 8 rows whose file differs from 1.0.1a were read by hand.

| CVE | Version (file vs 1.0.1a) | Guarded code in scope (file lines at the tag) | A / equivalent |
|---|---|---|---|
| 2013-4353 | 1.0.1 (identical) | `ssl3_take_mac` 207-224: `final_finish_mac` called at 222 with no `new_cipher == NULL` test | absent |
| 2014-0195 | 1.0.0c (differs) | `dtls1_reassemble_fragment` 597-697: `frag = item->data` 636, `frag->reassembly` 641; no `msg_len` comparison; same-file callees `dtls1_hm_fragment_new/_free` only allocate/free | absent |
| 2014-0195 | 1.0.1 (identical) | 584-684: `frag = item->data` 623, `frag->reassembly` 628 | absent |
| 2014-3509 | 1.0.0 (differs) | `ssl_parse_serverhello_tlsext` 984-1171: EC point format update 1032-1040; branch condition 1021-1022 only tests `version != DTLS1_VERSION`; no same-file callee | no `!s->hit` |
| 2015-0286 | 1.0.0, 1.0.0c, 1.0.1i (identical) | `ASN1_TYPE_cmp` 116-159: `switch` 122, `default:` 152, `ASN1_STRING_cmp(a->value.ptr...)` 153; no same-file callee | no `case V_ASN1_BOOLEAN` |
| 2015-0287 | 1.0.0c, 1.0.1, 1.0.1i (identical) | `ASN1_item_ex_d2i` 154-526: CHOICE branch allocates only `if (!*pval ...)` at 315 (no `asn1_get_choice_selector`, no free of an existing value); SEQUENCE: "Get each field entry" loop at 410-411 with no ADB-free loop before it; `ASN1_template_free` at 460 and 495 frees absent OPTIONAL fields (also in V); same-file callee `asn1_template_ex_d2i` frees only on its error path (614) | absent |
| 2015-0288 | 1.0.0, 1.0.1, 1.0.1i (identical) | `X509_to_X509_REQ` 70-108: `pktmp = X509_get_pubkey(x)` 94, used at 95; no same-file callee | no `pktmp == NULL` test |
| 2015-3194 | 1.0.1 (identical) | `rsa_pss_decode` 268-299: `param->type` at 290 | no `param &&` |
| 2015-3194 | 1.0.1i (differs) | same function 268-299, `param->type` at 290 | no `param &&` |
| 2016-0800 | 1.0.0c (differs) | `SSL_CTX_new` 1511-1698: `options` set at 1638 (`NO_TICKET`) and 1690 (`LEGACY_SERVER_CONNECT`); only same-file callee `SSL_CTX_free` (cleanup) | no `SSL_OP_NO_SSLv2` |
| 2016-0800 | 1.0.1 (identical) | 1674-1876: 1809, 1868 | no `SSL_OP_NO_SSLv2` |
| 2016-0800 | 1.0.1i (differs) | 1685-1889: 1822, 1881 | no `SSL_OP_NO_SSLv2` |
| 2016-2178 | 1.0.0, 1.0.0c (differ) | `dsa_sign_setup` 211-300: `BN_copy(&kq,&k)` 256, `K = &kq` 270, `DSA_BN_MOD_EXP` 276; flag only on `k` (241); no same-file callee | no `BN_set_flags(&kq,...)` |
| 2016-2178 | 1.0.1, 1.0.1i (identical) | 216-305: 261, 275, 281; flag on `k` 246 | no `BN_set_flags(&kq,...)` |
| 2016-2178 | 1.0.1s (differs) | 222-313: 264, 281, 285; flag on `k` 252 | no `BN_set_flags(&kq,...)` |

**Status of the add-only evidence (for the limits section of the report):** all 41 label-1 rows resting on "add-only patch, A not applied" have now been looked at: **28 by this scope rule** (5 on 1.0.2 above, 23 here) and **13 by C's blind labels** (C judged by behaviour, not by this rule; all 13 agree). The 28 give label 1 with no change; the only error found in this class was CVE-2014-3509 at 1.0.2 (corrected, label 0).
Limits that remain: the rule looks one level of same-file callees; code that moves to another file is not followed (not seen in any of the 28 rows); and for "all R old" rows (60) the only checks are tier-1 presence, the date screen and the C sample.

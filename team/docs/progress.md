# Progress (updated 2026-12-14)

## Done
- A0 (code): bug confirmed; `VD_FIX_SLICING` added in `WFGParse/code2graph.py` `get_cfg()`.
  Criterion (owner-adjusted): root weight 1, every node with code lines in (0,1], empty nodes 0 by design. Checks: fix ON gives root weight 1.0; fix OFF leaves `git status data/wfgs` clean.

- A1 (code): env vars added (VD_USE_WEIGHT, VD_WFG_DIR, VD_KEYWORDS, VD_PRED/SUCC_DEPTH/RATIO); no-env run byte-identical, cfgcmp 0.876. Final checks a/b/c pass (setup_log.md).

- A2 (extraction): **7/7 versions extracted, all PASS** (`team/results/logs/a2_summary.txt`, `a2_all.log`). `team/scripts/extract_version.sh`, `run_all_versions.sh`, `extract_cfg_desc.py` (team copy).
  | version | ENTRY | cfg | func | collision names |
  |---|---|---|---|---|
  | 1.0.0 | 6118 | 5299 | 5543 | 4 |
  | 1.0.0c | 6120 | 5301 | 5546 | 4 |
  | 1.0.1 | 6387 | 5584 | 5795 | 4 |
  | 1.0.1a | 6387 | 5584 | 5795 | 4 |
  | 1.0.1i | 6410 | 5607 | 5781 | 4 |
  | 1.0.1s | 6470 | 5583 | 5794 | 4 |
  | 1.0.2 | 6850 | 5988 | 6204 | 4 |
  1.0.1 and 1.0.1a have equal counts but are different sources (sha256, 30 .c/.h files, CVE-2012-2110 in `asn1_d2i_read_bio`; see setup_log).
  Timing: 2 rows invalid because of a VM stall (`1.0.1,build` and `1.0.1s,extract_func`, noted in timing.csv; evidence in setup_log). A5 uses the median without rows noted `stall`
  (build -j1 389.05 s, extract_func 991.1 s). Not rerun.

- B1 (candidates, 2026-12-14): **75 CVE affecting 1.0.1a -> 31 kept** by the B1 criteria. OpenSSL clone at `~/openssl-git`.
  Scripts: `team/scripts/b1_candidates.py`, `b1_fetch_cwe.py`, `b1_filter.py`. Data: `team/data/candidates.csv` (75 rows), `candidates_funcs.csv` (187 rows, one per CVE/commit/function),
  `cwe_nvd.csv` (CWE from NVD API, source URL per row), `b1_filter.csv` (decision + reason per CVE).
  - Source of the list: https://openssl-library.org/news/vulnerabilities-1.0.1/ (78 entries, accessed 2026-12-14); 3 dropped because 1.0.1a is outside their range (CVE-2015-1793, CVE-2014-3569, CVE-2012-2110).
  - Rules (owner confirmed 80% threshold): has a 1_0_1 commit; one function, or one function with >= 80% of changed lines; no asm under `/asm/`; function > 10 lines in 1.0.1a.
  - 10 CVE rejected with reason "không tìm thấy bằng git log --grep" (owner decided not to search further): 2016-0703, 2016-0704, 2015-3196, 2014-8176, 2015-0292, 2014-3512, 2014-0198, 2010-5298, 2012-2686, 2013-0169.
  - All 7 CWEs of the B1 list appear among the 31 kept (119: 2, 20: 4, 399: 4, 310: 5, 200: 3, 189: 1, 476: 2).

- B2 (2026-12-14): `team/scripts/b2_select.py` -> `team/data/b2_eval.csv` (31 rows) and `team/data/dataset.csv` (**25 CVE**, first 5 marked `first5#k` in `note`).
  Excluded: 1 by the extraction rule (2016-2107), 1 duplicate function (2016-6302, backup), 2 compiled out of 1.0.1s (no-ssl2), 2 largest diff (1790, 6304). Details in setup_log.
  Owner confirmed (2026-12-14): fix_commit CVE-2016-2178 = 3681a4558c (B3 must use cumulative diff `d168705e11^..3681a4558c`); first 5 = 2015-1792, 2015-0205, 2014-3567, 2015-3194, 2014-0221 (1789 stays in the dataset).
  Findings no-ssl2 (1.0.1s) and 2015 reformat inflating diff are in setup_log. Next: A3 for the first 5; B3 `label.py`.

## Open
- **A3** (next): extract V and P for the first 5 CVE (2015-1792, 2015-0205, 2014-3567, 2015-3194, 2014-0221), then the other 20. P at `fix_commit` (CVE-2016-2178: 3681a4558c).
- **B3** `label.py`: for CVE-2016-2178 use the cumulative diff `d168705e11^..3681a4558c`. For versions 1.0.1s the s2_srvr.c functions are not an issue in the 25 (none left).
- A2 condition (every present pair has CFG + func): **checked on the 25 -> OK** (145 pairs, 0 missing; see setup_log). Mark A2 fully done when the owner agrees.
- Backup CVE for the duplicate function: CVE-2016-6302 (same function as CVE-2014-3567). Dropped from the 25 by rule: 2015-3197, 2015-0293 (no CFG in 1.0.1s), 2015-1790, 2016-6304 (largest diff).
- Near-threshold B1 rejects (70-79%): 2016-2181, 2014-3510, 2013-6450, 2015-3195, 2014-3571. Threshold kept at 80% by owner decision.
- A4-A6: not started. B4-B6: not started.
- The HTML of the OpenSSL page is only in the session scratchpad (a deny rule blocked `mkdir team/data/web`); re-download from the URL above if needed.
- Owner commits the A2, B1 and B2 files.

## Running in tmux
- Nothing. `tmux ls` reports no server (the old `cfg_all` session is gone; A2 had finished).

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

## Open
- B1 -> B2: choose 20-25 CVE from the 31 for `dataset.csv`; **first 5 CVE are needed so A3 can start** (the owner decides which). B2 must also apply the exclusion rule
  (collision lists of ANY version, function-pointer-returning functions, functions without CFG+func file in 1.0.1a; see setup_log). The 31 have NOT been through that rule yet.
- 8 kept/rejected CVE have several 1_0_1 commits (`fix_commit` = `?`, list in `commits_1_0_1`); for the kept ones (2016-2178, 2015-0293) pick `fix_commit` by hand in B2.
- Near-threshold rejects (70-79%): 2016-2181, 2014-3510, 2013-6450, 2015-3195, 2014-3571. Threshold kept at 80% by owner decision.
- A2 condition "every (CVE, version) pair whose function is present has a CFG file and a function file": **waiting for B2** (dataset.csv). Extraction itself is finished.
- A3-A6: not started. B3-B6: not started.
- The HTML of the OpenSSL page is only in the session scratchpad (a deny rule blocked `mkdir team/data/web`); re-download from the URL above if needed.
- Owner commits the A2 and B1 files (list at end of session).

## Running in tmux
- Nothing. `tmux ls` reports no server (the old `cfg_all` session is gone; A2 had finished).

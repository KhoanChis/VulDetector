# Progress (updated 2026-12-11, evening)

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

## Open
- A2 condition "every (CVE, version) pair whose function is present has a CFG file and a function file": **waiting for B2** (dataset.csv). Extraction itself is finished.
- B2 must still apply the exclusion rule (collision lists of ANY version, function-pointer-returning functions; setup_log).
- A3-A6: not started.
- Owner commits the A2 files (list at end of session).

## Running in tmux
- `cfg_all` finished; it still waits for Enter at the end (`tmux kill-session -t cfg_all` when you no longer need it).

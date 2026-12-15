# Progress (updated 2026-12-15, end of A4 session: first 5 CVE, 6 configs)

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
  Findings no-ssl2 (1.0.1s) and 2015 reformat inflating diff are in setup_log.
  **Update after A3: CVE-2016-0705 removed (owner decision) -> `dataset.csv` = 24 CVE** (139 (CVE, test version) pairs = 145 - 6). `b2_select.py` reproduces it (`A3_EXCLUDE`); `b2_eval.csv` row = `LOẠI` + reason.

- A3 (2026-12-14): V and P for all 24 CVE in `team/data/vuln/<CVE>/{V.cfg,V.c,P.cfg,P.c,meta.txt}` (`meta.txt` is an extra file: func file names carry the start line for `slicing()`).
  Scripts: `team/scripts/extract_vp.sh` (P per-file at `fix_commit`), `check_vp.py`, `vdnorm.py` (normalisation shared with B3). Results: `team/results/a3_vp_check.csv`, `logs/a3_vp_check_detail.txt`.
  - Per-file mode validated: `extract_vp.sh --validate-v` -> V re-extracted from tag 1.0.1a is identical to the A2 whole-project output for 25/25 (func byte-identical, CFG equal after normalising `0x`).
  - Check diff(V.c,P.c) vs fix +/- lines: `python3 team/scripts/check_vp.py` -> **24/24 khop, exit 0**; strict (no subsumption rule) 19/24. The subsumption rule was added after seeing 5 strict failures (disclosed in the script and setup_log).
  - Manual check of 3 CVE (2015-1792, 2014-0221, 2015-0205): P differs from V exactly at the fix; 2015-0205 also differs at `516 -> SSL3_RT_MAX_PLAIN_LENGTH` (an earlier commit, not the fix).
  - CVE-2016-2178: net change V->P is one added line; hypothesis (written before any score) sim_v ~ sim_p, candidate for B6 (also in `note` of `dataset.csv`).

- B3 (2026-12-14): `team/scripts/label.py` -> `team/data/labels.csv` (144 rows = 24 CVE x 6 versions; columns unchanged) + `results/labels_detail.csv` (adds `tier`, state counts, reason). Rule v3 (hybrid), details and history in `docs/labeling_notes.md`.
  - Automatic result (before B3b): 5 absent; 139 present pairs -> label 1: 102, 0: 29, NA: 8. Self-check T=V -> 1 and T=P -> 0 passes 24/24 (`python3 -I scripts/label.py --old results/labels_v1_substring.csv --expect CVE-2014-3567,CVE-2014-3470 --expect-changed 11 --v2 results/labels_v2_count.csv`, exit 0; stdout in `results/logs/b3_run_v3.txt`).
  - v1 (substring) -> v3: exactly 11 rows changed (CVE-2014-3567 x5, CVE-2014-3470 x6, all NA -> 1/0); the 6 rows where v2 (count) had gone to NA are back to the v1 label. Evidence kept: `results/labels_v1_substring.csv`, `results/labels_v2_count.csv` (+ detail and log copies).
  - Tier 1 (presence, lines on one side only) for 22 CVE (127 rows); tier 2 (counts) for CVE-2014-3567 and CVE-2014-3470 (12 rows), weaker: it assumes the rest of the function keeps the same occurrence count.
- **LABEL RULE FROZEN (v3, 2026-12-14), before A4 and before `scores.csv` exists.** No rule or label changes after this, except through B4 (cross-check with C's blind labels).

- B3b (2026-12-15): **done.** 8 NA rows hand-labelled in `team/labels/manual_labels.csv` (CVE-2015-0205 x4 -> 0, CVE-2014-3572 1.0.2 -> 0, CVE-2014-3567 1.0.1i -> 1, CVE-2015-1788 1.0.0 and 1.0.0c -> 1); 11 other tier-2 rows reviewed, labels kept (`team/labels/reviewed.csv`, checker=Khoan). `label.py` applies both files after the automatic labelling, with self-checks (override pair must exist, auto label must be NA, else exit 1).
  - Final `labels.csv`: 144 rows, 5 absent, 139 present -> **label 1: 105, 0: 34, NA: 0**; how: 120 auto/label.py, 11 auto/Khoan, 8 manual/Khoan. Two runs of `label.py` byte-identical; self-check T=V/T=P 24/24; `dataset.csv` 24 CVE = `labels.csv` 24 CVE.
  - Reproduce: command in `docs/labeling_notes.md` section 10 (stdout copy `results/logs/b3_run_manual.txt`). Reasons, sources and the disagreement with the advisory for CVE-2015-0205 (1.0.0, 1.0.0c, 1.0.1): `docs/labeling_notes.md` sections 8-9.

- A4 (partly done, 2026-12-15): `team/scripts/run_vd.py` (python2; one worker process per config, WFG cache, matrices in `results/matrix/`) -> `team/results/scores.csv`. **5 first CVE x all versions x 6 configs = 168 rows (28 present pairs x 6), no empty value, no duplicate key** (`python3 -I team/scripts/a4_check_diff.py --backup team/results/scores.backup_before_diff.csv`: PASS; stdout in `results/logs/a4_check_diff.txt`).
  - Contract change (owner approved): `scores.csv` has a last column `blind` (0/1); 6 configs: `A, AS, ASW_orig, ASW_fix, ASW_fix_diff, ASW_fix_diff_e01` (definition in CLAUDE.md, A4, fixed 15/12). **C must be told.** Old configs: 112 rows identical to the backup (sim_v, sim_p, n_wfg_t), blind=0.
  - Evidence tools: `a4_verify.py` (sim in scores.csv == max of the matrix, `cfgcmp.py` command line reproduces each cell), `a4_summary.py`, `a4_show.py`, `a4_diag.py` (+ `a4_py2_helper.py`): V x P class (a)/(b), new A0 check (0 violations in 1962 nodes), root line not in CFG (34/151 WFG, all comments; 74/358 rows), 2742 old zero-weight nodes = 2662 + 80.
  - Ties (`sim_v == sim_p`, 28 pairs): ASW_fix 21, ASW_fix_diff 10, ASW_fix_diff_e01 6. No accuracy/F1 computed.
  - The diff configs have their own WFG cache (not shared with ASW_fix); the WFG files are byte-identical (157/157).

## Open
- **B4 sample (next for B):** the 20% random sample (seed written down) is **in addition to** all 12 tier-2 rows and the 6 oscillating rows (CVE-2014-3511 1.0.0 and 1.0.0c; CVE-2014-0195 1.0.1i, 1.0.1s, 1.0.2; CVE-2014-3572 1.0.1i, which v1/v2 labelled differently). Export without the label column for C.
- A3 cleanup: done (`team/data/vuln/` has the 24 CVE directories; `CVE-2016-0705` is gone).
- **A4 (next):** day 6 full run, 24 CVE x 6 configs with the original 5 keywords (`str.find`); day 7 official run with `keywords.txt` (needs B5). Estimate for the full kw5 run: 5-10 min wall with `--jobs 3` (setup_log, session summary 2026-12-15); `keywords.txt` not measured, test on the first 5 CVE first. Use tmux. Threat to validity: P is compiled with the flags of its own tree (1.0.1n has no `-DTERMIO`). Open decision of the owner: which of eps = 0 / 0.01 is reported as the main diff config (CLAUDE.md says eps = 0 main, 0.01 sensitivity).
- A2 condition (every present pair has CFG + func): checked on the 25 -> OK (145 pairs, 0 missing; 139 after dropping CVE-2016-0705). Mark A2 fully done when the owner agrees.
- Backup CVE for the duplicate function: CVE-2016-6302 (same function as CVE-2014-3567). Dropped from the 25 by rule: 2015-3197, 2015-0293 (no CFG in 1.0.1s), 2015-1790, 2016-6304 (largest diff).
- Near-threshold B1 rejects (70-79%): 2016-2181, 2014-3510, 2013-6450, 2015-3195, 2014-3571. Threshold kept at 80% by owner decision.
- A5-A6: not started. B4 (see sample rule above), B5, B6: not started.
- The HTML of the OpenSSL page is only in the session scratchpad (a deny rule blocked `mkdir team/data/web`); re-download from the URL above if needed.
- Owner commits (A4 session): see the list printed at the end of the A4 session (scripts `run_vd.py`, `a4_*.py`; `results/scores.csv`, `a4_ties*.csv`, `a4_vp_class.csv`, `a4_wfg_gen_time.csv`; `docs/setup_log.md`, `docs/progress.md`; not `wfg_cache/`, `matrix/`, logs). Earlier B3/B3b files (already committed if `git log` shows them): `team/scripts/label.py`, `team/labels/manual_labels.csv`, `team/labels/reviewed.csv`, `team/data/labels.csv`, `team/docs/labeling_notes.md`, `team/results/labels_detail.csv` (v1/v2 files are already tracked).

## Running in tmux
- Nothing. `tmux ls` reports no server (checked at the end of the A4 session; the last tmux session `a4_six` ended, EXIT=0, 71 s).

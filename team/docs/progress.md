# Progress (updated 2026-12-15 evening, end of the B5 / Phase 13 / Phase 15 queue session)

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

- B5 (2026-12-15): **done, `team/data/keywords.txt` frozen** (27 words, sha1 90dee3c7...). Script `scripts/keywords_tfdf.py`, decisions in `docs/setup_log.md` (B5 sections), files in `data/b5/`. Corpus = 41 CVE outside `dataset.csv` (10 skipped: no 1_0_1 commit). Coverage on `func/1.0.2`: kw5 37.5% of functions, keywords.txt 72.2% (the paper's 72% is a coincidence, noted). CWE-476 has no keyword (0 corpus CVE).
- Root lines (2026-12-15): mean root lines / WFG after dedup per function: kw5 T 9.9 / 6.6, keywords.txt T 34.7 / 17.9 (paper kw: 10.6 / 6.1). `run_vd.py` had no O2 (dedup); decision: add it as `--dedup` (see CLAUDE.md A4). Bug fixed in `run_vd.py`: T lookup was case-sensitive (64/139 pairs would have failed).
- O2 + `--tag` (2026-12-15): written in `scripts/run_vd_new.py` (a copy, because Phase 13 was running). Tests: no-dedup run on the first 5 CVE reproduces `scores.csv` 168/168; dedup T WFG 116 -> 86. Merge and the two runs are done by the driver below.
- O2 limits (2026-12-15, count only, rule unchanged; `scripts/b5_o2_limits.py`, section in `setup_log.md`): roots outside the CFG are 22-23% of all root lines, of which 30-37% are code lines, not comments (kw5 T 117/315, keywords.txt T 322/1067). Tie-decided representatives: 14-15% of all O2 groups, but 71% (kw5) / 39% (keywords.txt) of the groups with >= 2 root lines. Only `strcpy` has score 0 (memcpy 10, read 9). 6 case-only function-name twins (limit of `extract_func`, none in the dataset).

## Open
- **Status of the runs (2026-12-15 20:37):** Phase 13 (A4c, kw5, no O2, `scores_kw5.csv`, tmux `a4_kw5_full`, started 19:09, estimate 2.7 h, plausible 2.1-4 h) was at A 139/139, AS 119, ASW_orig 118, ASW_fix 118, the two diff configs not started, 0 FAIL. Phase 15 (A4d, tmux `a4_phase15`, `scripts/run_phase15.sh`) waits for `a4_kw5_full.end`, then merges `run_vd_new.py` into `run_vd.py` and runs kw5 + `--dedup` (`scores_kw5_o2.csv`, about 0.15 h) and `keywords.txt` + `--dedup` (`scores.csv`, official, about 0.8 h), `--jobs 3`. A5 (timing table) comes after Phase 15 and is not started.
- **Morning check (in this order; evaluation `eval.py` is NOT run yet):**
  1. `tmux ls` and `cat team/results/logs/a4_kw5_full.end` (exists only when Phase 13 is done).
  2. `tail -30 team/results/logs/phase15_driver.log` must end with `PHASE 15 DONE` and `DRIVER_EXIT=0`; a line `STOP:` means a check failed, then read the line and do not rerun anything.
  3. `python3 -I team/scripts/a4_rows_check.py team/results/scores.csv 834` and the same for `team/results/scores_kw5_o2.csv` and `team/results/scores_kw5.csv`: all three must pass (834 rows = 139 pairs x 6 configs, no empty value, no duplicate key).
  4. `sha1sum team/data/keywords.txt` = `90dee3c7c1547b281cc8511304b9f5e772a1b4f2`; `git status data/wfgs SenLocate WFGParse` clean.
  5. Only then tell C (below), then A5 and A6.
- **RULE: after Phase 15 there is no rerun with other parameters** (keywords, depth, decay, thresholds, tie rule, epsilon, `--dedup` choices). If a run fails for a reason with evidence (bug), report it to the owner before anything is rerun; the three scores files are the final set: `scores.csv` (keywords.txt + O2, official), `scores_kw5_o2.csv` and `scores_kw5.csv` (ablations).
- **Tell C:** `scores.csv` now holds all 24 CVE with `keywords.txt` + O2 (`n_wfg_t` = WFGs after dedup); `scores_kw5.csv` (no O2) and `scores_kw5_o2.csv` are ablations; format unchanged (9 columns, last column `blind`). The old 168-row `scores.csv` is in `results/logs/first5_kw5_backup/`.
- Then A5 (timing table from `timing.csv` and `scores.csv`; `time_s` is compare time only, WFG generation time is in `a4_wfg_gen_time.csv`, which now has a `tag` column) and A6.
- B4 sample (next for B): the 20% random sample (seed written down) **in addition to** all 12 tier-2 rows and the 6 oscillating rows (CVE-2014-3511 1.0.0 and 1.0.0c; CVE-2014-0195 1.0.1i, 1.0.1s, 1.0.2; CVE-2014-3572 1.0.1i). Export without the label column for C. B6 not started.
- A2 condition (every present pair has CFG + func): OK (139 pairs, 0 missing); mark A2 fully done when the owner agrees. Open decision of the owner: which of eps = 0 / 0.01 is the main diff config (CLAUDE.md: eps = 0 main).
- Known limits for the report: P is compiled with the flags of its own tree; 22-23% of the root lines are comment lines outside the CFG (whole-graph WFG); 6 case-only function-name twins in OpenSSL (none in the dataset); `keywords.txt` matching is case-sensitive.
- Owner commits (this session): `team/scripts/keywords_tfdf.py`, `b5_coverage.py`, `b5_py2_count.py`, `b5_roots.py`, `b5_roots_summary.py`, `b5_cost_model.py`, `b5_o2_limits.py`, `a4_rows_check.py`, `run_phase15.sh`, `run_vd.py` (case fix + O2 once merged), `run_vd_pre_o2.py` (optional), `team/data/keywords.txt`, `team/data/b5/*`, `team/docs/setup_log.md`, `team/docs/progress.md`. Not: `CLAUDE.md` (never committed), logs, `results/matrix`, `wfg_cache`, `first5_kw5_backup`, `o2_test`.

## Running in tmux
- `a4_kw5_full` (Phase 13) and `a4_phase15` (waiting for it). Do not touch them. Watch: `tmux attach -t a4_kw5_full` (leave with Ctrl-b d); `cd ~/VulDetector/team/results/logs && for c in A AS ASW_orig ASW_fix ASW_fix_diff ASW_fix_diff_e01; do echo "$c $(grep -c '^OK' a4_$c.log)/139 $(grep -c '^FAIL' a4_$c.log) FAIL"; done`; `tail -f phase15_driver.log`. Phase 15 logs: `a4_kw5_o2_<config>.log`, `a4_kw27_o2_<config>.log`, `phase15_run1_parent.log`, `phase15_run2_parent.log`.

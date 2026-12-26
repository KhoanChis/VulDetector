# Progress (updated 2026-12-26, end of the Experiment 2 pilot session; previous: 2026-12-22, A6 session; B6 / A5 / B4 text of 2026-12-20; the A4 / B5 details below were written on 2026-12-15)

## Status by code (2026-12-22)
- **Done:** A0, A1, A2 (7/7 versions PASS; the owner still has to say that A2 is fully closed), A3, A4 (runs finished 2026-12-15: three scores files of 834 rows), B1, B2, B3, B3b, B4, B5, **A5** (2026-12-20, waiting for the owner's OK to close), **B6 draft** (2026-12-20, see below; the owner has not yet read or approved it), **A6** (2026-12-22, `team/scripts/demo.sh`, waiting for the owner's OK to close).
- **Not started:** nothing from the A/B list.
- **B6 left open:** FP1 (CVE-2014-3511/1.0.1s) not explained (why V WFG 266/268 are only 0.917/0.910 like any P WFG); unrounded sim of the T x X cells exists only for pairs with margin <= 0.001 or near theta; the 5-FP list covers 3 CVE (3 pairs are CVE-2015-0205); the draft has not been read by C.
- **Waiting for the owner:** whether C used `labels.csv` before the blind labelling; whether C has the final `labels.csv`; which of eps 0 / 0.01 is the main diff config; the commit of this session's files (list in `setup_log.md`, B4 follow-up).
- **tmux:** no session, no background job (`tmux ls`: no server; `ps` shows no `run_vd`, `label.py`, `eval.py`, `experiments.py`, `demo.sh` or analysis-script process; checked 2026-12-22 at the end of the A6 session; the longest command of the session was `demo.sh`, 0.6 s).
- **A6 open:** `demo.sh` is untracked (not committed); `CLAUDE.md` section A6 is not marked done (owner edits it); the failure-branch test copies and helpers (`mk_copy.sh`, `mutate.py`) were only in the session scratch directory, not in the repo; the owner has not yet run the demo by hand with pauses (only `--no-pause` was run; the pause path was run with a piped stdin).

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
  Scripts: `team/scripts/build_candidates.py`, `fetch_cwe_nvd.py`, `filter_candidates.py`. Data: `team/data/candidates.csv` (75 rows), `candidates_funcs.csv` (187 rows, one per CVE/commit/function),
  `cwe_nvd.csv` (CWE from NVD API, source URL per row), `candidates_filter.csv` (decision + reason per CVE).
  - Source of the list: https://openssl-library.org/news/vulnerabilities-1.0.1/ (78 entries, accessed 2026-12-14); 3 dropped because 1.0.1a is outside their range (CVE-2015-1793, CVE-2014-3569, CVE-2012-2110).
  - Rules (owner confirmed 80% threshold): has a 1_0_1 commit; one function, or one function with >= 80% of changed lines; no asm under `/asm/`; function > 10 lines in 1.0.1a.
  - 10 CVE rejected with reason "không tìm thấy bằng git log --grep" (owner decided not to search further): 2016-0703, 2016-0704, 2015-3196, 2014-8176, 2015-0292, 2014-3512, 2014-0198, 2010-5298, 2012-2686, 2013-0169.
  - All 7 CWEs of the B1 list appear among the 31 kept (119: 2, 20: 4, 399: 4, 310: 5, 200: 3, 189: 1, 476: 2).

- B2 (2026-12-14): `team/scripts/select_dataset_cves.py` -> `team/data/dataset_selection.csv` (31 rows) and `team/data/dataset.csv` (**25 CVE**, first 5 marked `first5#k` in `note`).
  Excluded: 1 by the extraction rule (2016-2107), 1 duplicate function (2016-6302, backup), 2 compiled out of 1.0.1s (no-ssl2), 2 largest diff (1790, 6304). Details in setup_log.
  Owner confirmed (2026-12-14): fix_commit CVE-2016-2178 = 3681a4558c (B3 must use cumulative diff `d168705e11^..3681a4558c`); first 5 = 2015-1792, 2015-0205, 2014-3567, 2015-3194, 2014-0221 (1789 stays in the dataset).
  Findings no-ssl2 (1.0.1s) and 2015 reformat inflating diff are in setup_log.
  **Update after A3: CVE-2016-0705 removed (owner decision) -> `dataset.csv` = 24 CVE** (139 (CVE, test version) pairs = 145 - 6). `select_dataset_cves.py` reproduces it (`A3_EXCLUDE`); `dataset_selection.csv` row = `LOẠI` + reason.

- A3 (2026-12-14): V and P for all 24 CVE in `team/data/vuln/<CVE>/{V.cfg,V.c,P.cfg,P.c,meta.txt}` (`meta.txt` is an extra file: func file names carry the start line for `slicing()`).
  Scripts: `team/scripts/extract_vp.sh` (P per-file at `fix_commit`), `check_vp.py`, `vdnorm.py` (normalisation shared with B3). Results: `team/results/vp_check.csv`, `logs/a3_vp_check_detail.txt`.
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

- A4 (partly done, 2026-12-15): `team/scripts/run_vd.py` (python2; one worker process per config, WFG cache, matrices in `results/matrix/`) -> `team/results/scores.csv`. **5 first CVE x all versions x 6 configs = 168 rows (28 present pairs x 6), no empty value, no duplicate key** (`python3 -I team/scripts/check_fix_diff_configs.py --backup team/results/scores.backup_before_diff.csv`: PASS; stdout in `results/logs/a4_check_diff.txt`).
  - Contract change (owner approved): `scores.csv` has a last column `blind` (0/1); 6 configs: `A, AS, ASW_orig, ASW_fix, ASW_fix_diff, ASW_fix_diff_e01` (definition in CLAUDE.md, A4, fixed 15/12). **C must be told.** Old configs: 112 rows identical to the backup (sim_v, sim_p, n_wfg_t), blind=0.
  - Evidence tools: `verify_scores_vs_cfgcmp.py` (sim in scores.csv == max of the matrix, `cfgcmp.py` command line reproduces each cell), `summarize_scores.py`, `show_sim_matrix.py`, `diag_scores.py` (+ `diag_py2_helper.py`): V x P class (a)/(b), new A0 check (0 violations in 1962 nodes), root line not in CFG (34/151 WFG, all comments; 74/358 rows), 2742 old zero-weight nodes = 2662 + 80.
  - Ties (`sim_v == sim_p`, 28 pairs): ASW_fix 21, ASW_fix_diff 10, ASW_fix_diff_e01 6. No accuracy/F1 computed.
  - The diff configs have their own WFG cache (not shared with ASW_fix); the WFG files are byte-identical (157/157).

- B5 (2026-12-15): **done, `team/data/keywords.txt` frozen** (27 words, sha1 90dee3c7...). Script `scripts/keywords_tfdf.py`, decisions in `docs/setup_log.md` (B5 sections), files in `data/b5/`. Corpus = 41 CVE outside `dataset.csv` (10 skipped: no 1_0_1 commit). Coverage on `func/1.0.2`: kw5 37.5% of functions, keywords.txt 72.2% (the paper's 72% is a coincidence, noted). CWE-476 has no keyword (0 corpus CVE).
- Root lines (2026-12-15): mean root lines / WFG after dedup per function: kw5 T 9.9 / 6.6, keywords.txt T 34.7 / 17.9 (paper kw: 10.6 / 6.1). `run_vd.py` had no O2 (dedup); decision: add it as `--dedup` (see CLAUDE.md A4). Bug fixed in `run_vd.py`: T lookup was case-sensitive (64/139 pairs would have failed).
- O2 + `--tag` (2026-12-15): written in `scripts/run_vd_new.py` (a copy, because Phase 13 was running). Tests: no-dedup run on the first 5 CVE reproduces `scores.csv` 168/168; dedup T WFG 116 -> 86. Merge and the two runs are done by the driver below.
- O2 limits (2026-12-15, count only, rule unchanged; `scripts/o2_limits.py`, section in `setup_log.md`): roots outside the CFG are 22-23% of all root lines, of which 30-37% are code lines, not comments (kw5 T 117/315, keywords.txt T 322/1067). Tie-decided representatives: 14-15% of all O2 groups, but 71% (kw5) / 39% (keywords.txt) of the groups with >= 2 root lines. Only `strcpy` has score 0 (memcpy 10, read 9). 6 case-only function-name twins (limit of `extract_func`, none in the dataset).

- B4 (2026-12-17 to 2026-12-20): **done.** Sheet for C: 45 pairs = 28 random (`random.Random(42).sample` on the 139 present pairs, sorted) + 20 purposive (8 manual + 11 reviewed + CVE-2014-3572 1.0.1i), 3 overlap; all 12 tier-2 and all 6 oscillating rows are in. Scripts `crosscheck_sample.py`, `crosscheck_agreement.py`; guide `docs/crosscheck_guide.md`; key `data/crosscheck_key.csv`. 5 of the 6 oscillating rows landed in the random part by chance (P = 0.0013), kept as drawn.
  - C's blind labels (`data/crosscheck_C_labels.csv`): random 27/28 = 96.4%, kappa 0.900 (without the 5 oscillating rows 22/23 = 95.7%, kappa 0.832); purposive 20/20, kappa 1.000. One disagreement, CVE-2014-3509 1.0.2, C was right: the patch code moved into a helper in 1.0.2. **Corrected 1 -> 0** through the new `labels/corrections.csv` (rule 10 of `label.py`). **Final `labels.csv`: 139 present pairs, label 1: 104, label 0: 35, NA: 0** (sha1 b782142a...). C's note about whether C had seen `labels.csv` before: not stated in the file; ask C and put it in the report.
  - Checks after the correction (no `scores*.csv` opened): date screen (`label_date_screen.py`: 0 label-1 rows with tag after the fix; the only one before the correction was 3509), scope check of the 41 add-only label-1 rows (`label_scope_check.py`, rule in `labeling_notes.md` section 11): 28 read with the rule, all keep 1; the other 13 were in C's sheet and agree. Details, tables and limits: `labeling_notes.md` section 11, `setup_log.md` (B4 sections).

- A5 (2026-12-20): `team/scripts/timing_summary.py` -> `team/results/timing_summary.csv` (93 rows), stdout `results/logs/a5_timing.txt`, paper numbers in `team/data/paper_timing.csv` (typed by the owner, Tables VI-VII, Sec. V-E). Does not rerun `run_vd.py`. Exit 0, `CHECKS PASS`.
  - CFG extraction (new definition, owner: build + extract_cfg + extract_func = equivalent of the paper's `clang -Xclang -ast-dump` pass, checked in `search_include.py:40`): median 1377.9 s over 5 versions (1.0.1 and 1.0.1s excluded by `stall`), 0.247 s per CFG (1.0.2: 1824.8 s, 0.305 s). Old definition (build + extract_cfg: 0.070 s per CFG) kept in the CSV.
  - Ours vs paper (ASW_fix, `kw27_o2`): WFG generation 0.133 vs 0.156 s per WFG; compare two WFGs 0.0096 vs 0.088 s; **compare two functions, mean 5.719 vs 0.49 s (11.7x slower; paper Sec. V-E = average)**, median 2.144 s secondary; implied WFG pairs per function pair 597 vs 5.57 (ours 17.9 WFGs per function, paper 6.1). Hardware differs, so only ratios count.
  - A0-new on the official run: 0 violations in 40075 nodes; root outside CFG 122 of 3373 WFG files (96 comment, 26 code line). On the full dataset 21% of them are code lines (macros, `#ifdef`), not only comments as in the first 5 CVE.
  - Details, tables, errors: `setup_log.md`, section "A5" (3 subsections).

- A6 (2026-12-22): `team/scripts/demo.sh [--no-pause] [--brief]`, bash + embedded python3, original `cfgcmp.py` called through `python2.7`; cached `kw27_o2` results only, no `run_vd.py`, writes no file. Preflight + 5 screens for CVE-2015-1792 (T = 1.0.1i label 1, 1.0.1s label 0): diff V/P, one WFG with weights ASW_orig vs ASW_fix, tie matrices of ASW_fix with a direct `cfgcmp.py` call, ASW_fix_diff conditions, token and vuddy plus the metrics table. 0.62 s from the repo root and from `/tmp`; `--brief` output 115 lines, <= 110 columns, identical from both directories; sha1 of `scores.csv`, `labels.csv`, `metrics.csv`, `keywords.txt` and `git status` (103 lines) unchanged, `git status data/wfgs` clean.
  - Why the tie: all four scores (sim_v and sim_p of 1.0.1i and 1.0.1s) are 1.000 in ASW_orig and ASW_fix, from WFG pairs with identical node and edge vectors (so weights cannot change them; they change 6 of 16 other cells, none a max cell). V147 and P136 (`BIO_free_all(f)`) are the same WFG, so ASW_fix cannot separate V from P. ASW_fix_diff drops that pair and uses the `BIO_free(f)` WFG: V141 x P131 = 0.794 because P131 has 9 nodes (the `&&` splits the `while` condition into 3) against 7 in V141; V147 x P131 = 0 because 4/9 < 0.5 (`cfgcmp.py:58`, `:97-98`).
  - Failure tests on minimal `/tmp` copies (removed afterwards): matrix/scores mismatch -> preflight exit 1; stored sim edited in both configs -> `cfgcmp.py` value differs -> exit 1 (screen 3); a token changed outside the `while` in P.c -> screen 1 reports it, exit 1. Details and 8 errors fixed along the way: `setup_log.md`, section "A6".
  - To say in the report: theta in `metrics.csv` split=all is chosen in-sample on the same 139 pairs (ASW_fix: 0.5, the grid floor); withP F1 of ASW_orig 0.092 and ASW_fix 0.222 is below "always vulnerable" 0.856; `b1_bootstrap.csv` has no ASW_fix_diff or vuddy row; the CVE-2015-1792 1.0.1s decision under ASW_fix_diff has sim_v 0.794 against theta 0.79.

- B6 (2026-12-20, DRAFT): `team/docs/error_analysis.md` (7 sections). Scripts `select_error_cases.py` (choose cases; criteria K0-K3 in its docstring, seed 20261220), `error_case_evidence.py` (evidence of one pair), `tie_counts.py`, `tie_mechanism.py`, `token_drift.py`, `error_groups_sensitivity.py` + `raw_similarity_py2.py` (error groups, unrounded sims), `noP_without_blind.py` (noP without the 6 blind pairs, CVE-2016-2178 raw margin). Results `team/results/error_cases.csv`, `error_groups.csv`, `rounding_sensitivity.csv`, `label_sensitivity.csv`, `noP_without_blind.csv`; stdout in `results/logs/b6_*.txt`. Nothing official changed: `labels.csv` sha1 b782142a..., `keywords.txt` 90dee3c7..., `scores.csv` b6ea4d23..., `git status data/wfgs` clean.
  - Cases: 5 FN of `ASW_fix_diff` withP (CVE-2014-3567, 2016-0800, 2014-0195, 2014-3572, 2015-1788); 5 FP = all 4 FP of `ASW_fix_diff` withP (CVE-2014-3511/1.0.1s, CVE-2015-0205 x 3) + CVE-2015-3194/1.0.1s from `ASW_fix` noP.
  - Ties: `ASW_fix` ties 117/139 (84.2%), `ASW_fix_diff` 14 (10.1%): effect of the config. `blind=1` 18 -> 6: effect of the keyword set (kw5 -> `keywords.txt`), not of the diff config. `ASW_fix` withP has 0 FP only because ties are predicted negative (recall 0.125).
  - Error groups (`ASW_fix_diff` withP, 25 errors): blind 6 (one CVE, 2016-2105), tie 5, margin <= 0.001 3, rest 11; `ASW_fix` withP 91 FN: tie 89, rest 2. No error pair has `n_wfg_t <= 1`.
  - Rounding: 4 withP decisions flip for `ASW_fix_diff` (CVE-2014-0195 x 2, CVE-2014-3572 x 2, all FN -> TP), 2 for `ASW_fix`; 0 flips for noP. CVE-2016-2178 stays TP: raw margin 0.000561.
  - Label dispute CVE-2015-0205 (3 pairs as label 1): `ASW_fix_diff` withP P 0.954 -> 0.989, F1 0.869 -> 0.887; the token baseline stays above every `vd` config.
  - The 6 CVE-2016-2105 pairs are TP in noP with no mechanism; without them F1 noP drops 0.005-0.008 in every config.

- **Exp2 (2026-12-25/26, pilot of Section V-C, outside the repo in `~/vd_exp/exp2`): done.** 3379 target functions of OpenSSL 1.0.2, 24 V, methods token / vd/A / vd/ASW_fix (kw5, O2), ranked by `sim(T,V)`, top 20 per V. Answer key 32 CVE (NARROW 28 / WIDE 32). Found (NARROW / WIDE): token 10 / 20, A 10 / 20, ASW_fix 8 / 19; random 4.07 [1-8] / 9.42 [5-14]; same-budget random 3.57 / 3.25 / 2.72 (NARROW); the K longest functions find 14 (NARROW) and 25 (WIDE). CVE-2015-0290: found by A and ASW_fix, not by token. 81,096 rows per method, 0 failures, run 67 min. Gate checks: token 139/139 vs `person_c/scores.csv`, self-check 24/24. Details: `setup_log.md` section "Experiment 2 pilot"; files `~/vd_exp/exp2/{RULES.md,full/rank_output.txt,full/extra_output.txt}`.

## Open
- **Status of the runs:** Phase 13 and Phase 15 finished on 2026-12-15 (`results/logs/phase15_driver.log` ends with `PHASE 15 DONE`, `DRIVER_EXIT=0`, 23:59); `scores.csv`, `scores_kw5_o2.csv`, `scores_kw5.csv` each have 834 rows (139 pairs x 6 configs) and the driver log shows the row check PASS for each (read 2026-12-17, not rerun since); `keywords.txt` sha1 still 90dee3c7...; `tmux ls`: no session (checked 2026-12-17). The morning-check list that was here is done. `eval.py` (C) is not run by this side.
- **RULE: after Phase 15 there is no rerun with other parameters** (keywords, depth, decay, thresholds, tie rule, epsilon, `--dedup` choices). If a run fails for a reason with evidence (bug), report it to the owner before anything is rerun; the three scores files are the final set: `scores.csv` (keywords.txt + O2, official), `scores_kw5_o2.csv` and `scores_kw5.csv` (ablations).
- **Tell C:** `scores.csv` now holds all 24 CVE with `keywords.txt` + O2 (`n_wfg_t` = WFGs after dedup); `scores_kw5.csv` (no O2) and `scores_kw5_o2.csv` are ablations; format unchanged (9 columns, last column `blind`). The old 168-row `scores.csv` is in `results/logs/first5_kw5_backup/`. (Not confirmed in this session whether C was told.) **C must also use the final `labels.csv` (104 / 35), not an older copy: the label of CVE-2014-3509 / 1.0.2 changed from 1 to 0.**
- A6 is done (see above); waiting for the owner's OK.
- B6 `error_analysis.md` is a draft (see Done). The two known candidates were checked: CVE-2015-0205 (1.0.0/1.0.0c/1.0.1) are real FP of `ASW_fix_diff` (not of `ASW_fix` withP), CVE-2016-2178 is NOT a FP (FN of `ASW_fix` withP, TP of `ASW_fix_diff`). A6 (`demo.sh`) done on 2026-12-22.
- **Tell C / owner (B6):** the 3 CVE-2015-0205 pairs (label 0 by hand) are 3 of the 4 FP of `ASW_fix_diff` withP; the advisory lists them as affected. Do not change labels, but the report should state it.
- A2 condition (every present pair has CFG + func): OK (139 pairs, 0 missing); mark A2 fully done when the owner agrees. Open decision of the owner: which of eps = 0 / 0.01 is the main diff config (CLAUDE.md: eps = 0 main).
- Known limits for the report: P is compiled with the flags of its own tree; 22-23% of the root lines are comment lines outside the CFG (whole-graph WFG); 6 case-only function-name twins in OpenSSL (none in the dataset); `keywords.txt` matching is case-sensitive.
- **Open (Exp2):** the owner reads the NARROW hit table (analysis 3) for "same bug type"; decide whether Exp2 goes into the report as a pilot only (limits in `setup_log.md`); not run with `keywords.txt` (answer-key overlap with the B5 corpus); `README.md` (1-line typo fix) and `team/scripts/check_readme.py` are still uncommitted from the README session.

## Running in tmux
- None (`tmux ls`: no server; the `exp2_full` session ended after `full/run.end`, 2026-12-26 00:04; checked 2026-12-26 at the end of the Experiment 2 session).

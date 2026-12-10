# Progress (updated 2026-12-11)

## Done
- A0 (code): bug confirmed; `VD_FIX_SLICING` added in `WFGParse/code2graph.py` `get_cfg()`.
  Criterion (owner-adjusted): root weight 1, every node with code lines in (0,1], empty nodes 0 by design. Checks: fix ON gives root weight 1.0; fix OFF leaves `git status data/wfgs` clean. 

- A1 (code): env vars added (VD_USE_WEIGHT, VD_WFG_DIR, VD_KEYWORDS, VD_PRED/SUCC_DEPTH/RATIO); no-env run byte-identical, cfgcmp 0.876. Final checks a/b/c pass (setup_log.md).

- A2 (1.0.2 only): `team/scripts/extract_version.sh` + `extract_cfg_desc.py` (team copy). cfg 5988, func 6204, check PASS, build -j1 470.5 s, extract_func 1352.1 s. Collision list: `team/results/logs/1.0.2_cfg_collisions.txt` (4 names, 17 CFGs lost; B2 must exclude those functions and function-pointer-returning ones).

## Open
- A2: run the other 6 versions (1.0.0 1.0.0c 1.0.1 1.0.1a 1.0.1i 1.0.1s), one at a time with `make -j1`, then check collision lists.
- A3-A6: not started.
- Owner commits the A2 files (list at end of session).

## Running in tmux
- None.

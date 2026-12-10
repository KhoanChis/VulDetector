# Progress (updated 2026-12-10)

## Done
- A0 (code): bug confirmed; `VD_FIX_SLICING` added in `WFGParse/code2graph.py` `get_cfg()`.
  Checks: fix ON gives root weight 1.0; fix OFF leaves `git status data/wfgs` clean. 

## Open
- A0 wording: nodes with no source lines (entry/exit/empty blocks) keep weight 0, so "other nodes in (0,1]"
  holds only for nodes that contain lines. Needs the owner's decision.
- A0: the `cfgcmp` 0.876 check was not re-run (planned under A1).
- A1 (env-var parametrisation), A2 (CFG extraction for 7 versions), A3-A6: not started.
- Commit of the A0 change is up to the owner.

## Running in tmux
- None.

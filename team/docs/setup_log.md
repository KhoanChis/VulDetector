# Setup log

## 2026-12-10 – A0: verify and fix the line-number bug in slicing

### Done
- Read CLAUDE.md; `git status` clean, no tmux session, `/tmp/weight` absent.
- Diagnostic (cwd `~/VulDetector/WFGParse`, `PYTHONDONTWRITEBYTECODE=1`):
  `slicing('../data/func_code/cms_smime.c#small#do_free_upto#126.c', 132)` -> all weights 0;
  `slicing(..., 7)` -> line 132 = 1, 131/133/135/137 = 0.85, 128/129 = 0.7225.
  Hypothesis in CLAUDE.md section 3.11 confirmed.
- Line-number flow: `code2graph()` code2graph.py:476 turns relative 7 into absolute 132
  -> `code2wfg()` :421 -> `get_cfg()` :230 -> `slicing()` slicing.py:248/251 uses the number as a key
  of the relative token-dump dictionaries; slicing.py:309-320 adds `start_line` on return.
- Fix in `get_cfg()` (code2graph.py, +3 lines), only when `VD_FIX_SLICING=1`:
  `root_line = root_line - get_start_line(src_file) + 1`.

### Evidence
- Fix ON (copy of repo in scratchpad, so sample `data/` is untouched): WFG `_132` root node 3
  (lines 131-133) weight 1.0; nodes 2, 5, 6 weights 0.784, 0.614, 0.522; nodes 0, 4, 7 have no
  lines (`blines=[]`) so weight 0.
- A0 criterion (owner-adjusted 2026-12-11): with `VD_FIX_SLICING=1` the root node has weight 1 and every node
  THAT HAS CODE LINES has weight in (0, 1]. Nodes without code lines (ENTRY/EXIT/empty blocks) have weight 0 by
  design of the original code (`set_line_weight` gives `line_weight=0.0` and `node_weight` is 0 too); not changed,
  so that `ASW_fix` differs from `ASW_orig` only by the line-number bug.
- Check on `do_free_upto_132` (7 nodes: 0,2,3,4,5,6,7; node 1 cut by `get_subcfg`): nodes 0/4/7 empty -> 0;
  node 3 [131,132,133] -> 1.0; node 2 [135] -> 0.7837; node 5 [129] -> 0.6141; node 6 [128] -> 0.522.
  No node has lines with slicing weight > 0 yet weight 0. Only this one WFG was checked.
- Fix OFF: both sample `code2graph.py` commands rc=0; `git status data/wfgs` -> "working tree clean".

### Problems and how they were handled
- I edited code2graph.py before being asked to; user said "not yet". I reverted with
  `git checkout -- WFGParse/code2graph.py WFGParse/slicing.pyc config.pyc` and re-applied later on request.
- python2 rewrote tracked `.pyc` files (`WFGParse/slicing.pyc`, `config.pyc`). Fix: export
  `PYTHONDONTWRITEBYTECODE=1` for every python2 run; `.pyc` restored via git checkout.
- `code2graph.py` writes to fixed `../data/wfgs/`, so a run with the fix ON in the repo would overwrite
  the author's sample. Workaround: run in a copy under the scratchpad. Proper fix is A1 (`VD_WFG_DIR`).
- WFG files are one-line `repr(dict)`, not `NODE:` lines (those are stdout). Read with `ast.literal_eval`.

### Not done
- No commit made. (The `cfgcmp` = 0.876 check was done under A1.)

## A1: env-var parametrisation (2026-12-10)
Files: `config.py`, `WFGParse/code2graph.py`, `SenLocate/sensitive_parse.py`.
- `config.py`: `VD_USE_WEIGHT` -> `USE_WEIGHT`; `VD_WFG_DIR` -> new `WFG_DIR` (default `../data/wfgs/`);
  `VD_PRED_DEPTH/VD_SUCC_DEPTH/VD_PRED_RATIO/VD_SUCC_RATIO` read in `load_weight()`.
  If ANY of those four is set, `/tmp/weight` is not read; unset ones keep the defaults (5, 5, 0.85, 0.85).
  If none is set, old behaviour (read `/tmp/weight` if it exists). `update_weight()` untouched (still writes /tmp/weight, only used by stat_graphs.py).
- `code2graph.py`: the two hard-coded `'../data/wfgs/'` use `config.WFG_DIR`; dir is created if missing.
- `sensitive_parse.py`: `VD_KEYWORDS` file (one per line, blank and `#` lines skipped); unset -> original 5 words;
  missing file -> IOError (no silent fallback). Matching is still `str.find` (trap 5 unchanged).
- `VD_FIX_SLICING` already existed (A0).
### Evidence (scratch copy of repo, no env vars, no /tmp/weight)
- 3 sample `code2graph.py` commands (README i, ii, iii): rc=0, rc=0, rc=0; `diff -r data/wfgs ~/VulDetector/data/wfgs` -> identical.
- `cfgcmp.py` do_free_upto_-1 vs _131 -> `Similarity of two WFGs:  0.876`.
- `VD_WFG_DIR` to a non-existent dir under team/: created, files written there. Real `git status data/wfgs`: clean.
- `VD_USE_WEIGHT=0`: WFG dict has no `weight` key (1264 bytes) vs 1666 bytes with weight.
- `VD_KEYWORDS` file with `OPENSSL`: no sensitive line -> only `_-1` full graph; nonexistent path -> IOError.
- `/tmp/weight`=[0.5,0.5,9,9], no env, FIX_SLICING=1: weights 0.354/0.125/0.063 (file used, as before);
  without file: 0.784/0.614/0.522 (defaults). `VD_PRED_DEPTH=1 VD_SUCC_DEPTH=1` with the same file present: single root node (file ignored on depth).
- Not tested: ratio-only env with /tmp/weight present (same code path as depth).

### A1 final verification in the real repo (2026-12-11, no VD_* in env, no /tmp/weight)
- (a) 2x `code2graph.py` rc=0; `cfgcmp.py` do_free_upto_-1 vs _131 -> 0.876; `git status data/wfgs` -> clean.
- (b) `VD_WFG_DIR=/tmp/wfgtest` -> `/tmp/wfgtest/cms_smime.c#do_free_upto_132` (1666 bytes); data/wfgs unchanged.
- (c) `VD_KEYWORDS` file containing only `free` -> `[[7, 'free'], [12, 'free']]` (same as grep -n free).
  Note: for this function the result equals the default 5 keywords, so (c) alone does not prove the file is read;
  the `OPENSSL` keyword test (no sensitive line) and the nonexistent-path IOError do.
### Issues hit during A1 (no code impact)
- My first check scripts read the WFG file wrongly (dict has keys nodes/edges/node_dicts, weights are in
  `node_dicts[id]['weight']`); fixed the check script, not the code.
- First keyword test used `free`/`memcpy`, which gave the same lines as the default; redone with `OPENSSL`.
- Temp files left outside repo: /tmp/wfgtest/, /tmp/kw_free.txt (owner to decide).

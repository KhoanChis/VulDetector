# Setup log
Từ 2026-12-20 các file được đổi tên; tên file trong tài liệu này là tên tại thời điểm ghi; tra tên hiện tại ở team/docs/file_renames.md.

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

## A2: team/scripts/extract_version.sh written (2026-12-11, not yet run)
- Usage: `extract_version.sh <ver> [jobs=2]`; work dir `~/vd_work/<ver>` (outside repo, override with `VD_WORK`).
- Steps timed into `team/results/timing.csv` (`version,step,seconds,note`; columns chosen by A, not part of the C contract):
  download, config, build, extract_cfg, extract_func. Finished steps leave `.done_<step>` markers; re-run skips them, `FORCE=1` redoes.
- Design choices to verify on the first real run (1.0.2):
  - OpenSSL's Makefile hard-codes `CC= gcc`, so the build runs `scan-build ... sh -c 'make -j2 CC="$CC"'` to force the analyzer wrapper.
    If `cfg_desc.log` has no `(ENTRY)]`, the script fails with the head of the log (trap 8).
  - `extract_func.py` runs with cwd=`$VD_WORK/<ver>` so its scratch `test.log` does not collide; output names use the file basename only (as in the author's samples), so same-named .c files in different dirs may collide.
  - `scan-build -o` sends reports to the work dir instead of /tmp.
- Checked so far: `bash -n` OK, usage message OK. No download or build executed.

### A2: 1.0.2 first run was invalid -> build changed from make -j2 to make -j1 (2026-12-11)
- Symptom: `extract_cfg_desc.py` produced only 642 CFG files while `cfg_desc.log` had 6646 `(ENTRY)]`; the script printed
  `>>>>>>>>>>> 1096090 1092615` and called `exit(0)`, so `extract_version.sh` reported success.
- Cause: `scan-build ... make -j2` runs two clang processes that write CFG dumps to the same stderr file; their lines interleave
  (e.g. near cfg_desc.log:1092616 a `seed.c` CFG is mixed with `tls1_P_hash` of `t1_enc.c`, and an extra `[B61 (ENTRY)]` appears inside it).
  The extractor assumes one CFG after another, so it aborts.
- Fix: build uses `make -j1` (CLAUDE.md said -j2; changed with owner's approval). Cost: -j2 build took 266.6 s, -j1 is slower but still minutes.
- Other fixes in the same change: `export LC_ALL=C` (vi_VN locale wrote `10,0` into timing.csv; old rows corrected by hand and the two
  invalid rows annotated); `extract_cfg` now compares CFG file count with the `(ENTRY)]` count and fails (exit 1) on mismatch;
  `FORCE` accepts a step list (`FORCE=build,extract_cfg`).
- The first run's log is kept as team/results/logs/1.0.2.j2.log. extract_func output (6204 files, 1352.1 s) was kept.

### A2: 1.0.2 extract_cfg check and name collisions (2026-12-11)
- Same source tree (OpenSSL_1_0_2), same scan-build: `make -j2` gave 6646 `(ENTRY)]` (interleaved, corrupted log), `make -j1` gave 6850.
  The -j1 number is the valid one; the -j2 log was interleaved so some CFGs were damaged or merged.
- `extract_cfg_desc.py` now has a team copy (`team/scripts/extract_cfg_desc.py`; original untouched). It counts
  `n_read`, `n_skip_h` (CFG of functions defined in .h files, original skips them), `n_overwrite` (same `<file>#<func>` written twice)
  and passes when `n_read == ENTRY` and `files == n_read - n_skip_h - n_overwrite`; otherwise exit 1.
  Result 1.0.2: `CHECK ENTRY=6850 n_read=6850 n_skip_h=845 n_overwrite=17 expected_files=5988 files=5988 -> PASS`.
- Naming is unchanged. Collisions are written to `team/results/logs/<ver>_cfg_collisions.txt`.
  1.0.2: 4 colliding names, all with EMPTY function name (`cryptlib.c#`, `ssl_lib.c#`, `ssl_sess.c#`, `ui_lib.c#`). They are
  functions that return a function pointer, e.g. `void (*CRYPTO_get_locking_callback())(int, int, const char *, int)`;
  the extractor's regex `\w*\(` matches the `(` of `(*name` and yields an empty name, so these CFGs overwrite each other
  (17 CFGs lost, only the last of each name stays). The file-level `candidate_src` column lists same-basename files under the source root.
- **Rule for B2:** exclude any CVE whose function is in the collision list of ANY version (`<ver>_cfg_collisions.txt`),
  and also any CVE whose function returns a function pointer (same extraction bug, even if the collision shows only in another version).
- Related, not collisions: 845 CFGs of header-defined functions are skipped by design (original code only handles `.c`).

### Session summary 2026-12-11 (A2, version 1.0.2)
Done: `team/scripts/extract_version.sh <ver>` (download, config, build, extract_cfg, extract_func; each step timed into `team/results/timing.csv`,
markers `~/vd_work/<ver>/.done_<step>`, `FORCE=<steps>` to redo); `team/scripts/extract_cfg_desc.py` (team copy with counts + collision report).
1.0.2 result: cfg 5988 files, func 6204 files, check PASS, build -j1 470.5 s, extract_func 1352.1 s.
Errors and fixes (details in the sections above):
1. `make -j2` interleaved stderr -> extractor aborted at 642/6646 CFGs yet reported success -> `make -j1` (6850 ENTRY), count check added.
2. vi_VN locale wrote decimal commas into timing.csv -> `export LC_ALL=C`, old rows fixed by hand.
3. Check "files == ENTRY" was wrong by design (845 header functions, 17 overwrites) -> counts n_read/n_skip_h/n_overwrite.
4. 17 overwrites = functions returning a function pointer (empty name from regex) -> collision list + B2 exclusion rule (also excludes such functions).
5. Stale `.done_extract_cfg` marker from the invalid run removed by hand.
Not done: the other 6 versions (1.0.0 1.0.0c 1.0.1 1.0.1a 1.0.1i 1.0.1s), A3-A6.

### A2: all 7 versions extracted (2026-12-11)
Run: `team/scripts/run_all_versions.sh 1.0.1a 1.0.0 1.0.0c 1.0.1 1.0.1i 1.0.1s` in tmux `cfg_all` (sequential, `make -j1`),
log `team/results/logs/a2_all.log`, table `team/results/logs/a2_summary.txt`. Counts below are re-measured from disk.

| version | check | ENTRY | cfg files | func files | collision names | wall time (s) |
|---|---|---|---|---|---|---|
| 1.0.1a | PASS | 6387 | 5584 | 5795 | 4 | 1390 |
| 1.0.0  | PASS | 6118 | 5299 | 5543 | 4 | 1295 |
| 1.0.0c | PASS | 6120 | 5301 | 5546 | 4 | 1306 |
| 1.0.1  | PASS | 6387 | 5584 | 5795 | 4 | 4541 (stall) |
| 1.0.1i | PASS | 6410 | 5607 | 5781 | 4 | 1382 |
| 1.0.1s | PASS | 6470 | 5583 | 5794 | 4 | 3965 (stall) |
| 1.0.2  | PASS | 6850 | 5988 | 6204 | 4 | (run separately, see timing.csv) |

Not an error: 1.0.1 and 1.0.1a have identical ENTRY/cfg/func counts but are different sources.
Different tarball sha256 (1.0.1: 99e94d27...c913b6, 1.0.1a: 1d1f9b90...e7efd), 30 `.c/.h` files differ (`diff -rq` on fresh untars),
and `asn1_d2i_read_bio` differs (CVE-2012-2110: `int` -> `size_t`, overflow checks; `CHANGES` of 1.0.1a confirms).
1.0.1a only changes function bodies, no function is added or removed, so the counts coincide. After normalizing `0x...` addresses,
323 of 5584 CFG files and 42 of 5795 func files (compared ignoring the `#<line>` suffix) differ between the two.

### A2: VM stall in two steps -> timings invalid (2026-12-11)
Two steps took far longer than the same step in sibling versions; the output is fine (check PASS), only the time is wrong.

| row in timing.csv | seconds | same step in 1.0.1a / 1.0.1i | excess |
|---|---|---|---|
| `1.0.1,build` | 3535.4 | 388.8 / 389.3 | ~3147 |
| `1.0.1s,extract_func` | 3567.2 | 995.5 / 986.7 | ~2572 |

Evidence (each step has exactly ONE stall, the rest runs at normal speed):
1. **mtime gaps.** 1.0.1 build: the only gap >60 s between consecutive `.o` mtimes is 3151 s, from `rsa_err.o` (03:39:51) to `rsa_pk1.o` (04:32:22);
   the rest of the build took ~5 min. `rsa_pk1.c` is not among the 30 files that differ from 1.0.1a, and 1.0.1a compiled it normally.
   1.0.1s extract_func: the only gap >60 s between output file mtimes is 2455 s, ending 06:13:43.
2. **Journal silence.** Gaps between consecutive journal entries: 03:36:11 -> 04:43:31 (4040 s) and 05:28:42 -> 06:13:42 (2700 s);
   idle gaps elsewhere are 400-900 s.
3. **Catch-up timer.** The second gap ends at 06:13:42 with `Starting Refresh fwupd metadata and update motd...` (a systemd timer that was due while
   the VM was not running and fires immediately on resume). For the first gap this is less clean: the stall ends 04:32:22 but the next journal entry is 04:43:31.
4. **No memory pressure.** `dmesg`/`journalctl`: no `oom`/`killed process`; the `make_stdout`, `extract_cfg`, `extract_func` logs of 1.0.1a, 1.0.1, 1.0.1s have
   0 lines matching `killed|cannot allocate|out of memory|segmentation|terminated`; swap used 4.5 MB of 2 GB.

Hypothesis (not proven): the host paused or froze the VM. Not rerun (owner decision); the two rows in `timing.csv` carry the note `VM stall (xem setup_log)`.

**Representative numbers for E4 (same size sources, 1.0.1 family):**
- build `-j1`: 388.8 s (1.0.1a), 389.3 s (1.0.1i)
- extract_func: 995.5 s (1.0.1a), 986.7 s (1.0.1i)

**Rule for A5:** report the **median** per step over `timing.csv` rows, **excluding every row whose note contains `stall`** and the rows
marked INVALID or FAILED (the `make -j2` run and the first `extract_cfg` of 1.0.2). Report the number of rows used. Compare only the ratio with
Tables VI-VII of the paper (different hardware).
Check of the rule on the current `timing.csv` (python3, `statistics.median`): build n=6 median 389.05 s; extract_cfg n=7 median 1.9 s; extract_func n=6 median 991.1 s.

### Session summary 2026-12-11 (A2, remaining 6 versions)
Done:
- `team/scripts/run_all_versions.sh <ver>...`: runs `extract_version.sh` per version sequentially (`make -j1`), keeps going after a FAILED version,
  prints a table re-measured from disk (`team/results/logs/a2_summary.txt`). Run in tmux `cfg_all` for 1.0.1a 1.0.0 1.0.0c 1.0.1 1.0.1i 1.0.1s: all PASS.
- Disk check before the run: `/dev/sda5` 30 GB free for about 2 GB needed.
- Verified that 1.0.1 and 1.0.1a (equal counts) are different sources (sha256, `diff -rq`, `asn1_d2i_read_bio`, CHANGES). Details above.
Errors and fixes:
1. Two timings invalid because of a VM stall (`1.0.1,build` 3535.4 s; `1.0.1s,extract_func` 3567.2 s). Output is correct (check PASS), so no rerun;
   rows noted `VM stall (xem setup_log)`; A5 reports the median without them (rule above).
2. Equal ENTRY/cfg/func counts for 1.0.1 and 1.0.1a looked like a duplicate download; it was a coincidence (1.0.1a changes bodies only). No fix needed.
Known small flaw (not fixed): in `run_all_versions.sh` the ENTRY count prints `0` followed by `NA` if a log exists but has no ENTRY (`grep -c` exits 1 and `|| echo NA` also runs); such a version is FAIL anyway.
Not done: A3-A6; A2 condition "every (CVE, version) pair has CFG + func" waits for B2 (`dataset.csv`).

### Session 2026-12-14 (B1, candidates.csv)
Commands and sources:
- `git clone https://github.com/openssl/openssl.git ~/openssl-git` (41974 commits; `origin/OpenSSL_1_0_1-stable` = 4675a56a3c, tags `OpenSSL_1_0_1a`..`u` present).
- CVE list: official page https://openssl-library.org/news/vulnerabilities-1.0.1/ (accessed 2026-12-14; `openssl.org/news/vulnerabilities.html` returns the same all-versions page). 78 entries parsed.
  Kept the 75 whose 1.0.1 range contains 1.0.1a. Dropped 3: CVE-2015-1793 (from 1.0.1n), CVE-2014-3569 (from 1.0.1j), CVE-2012-2110 (before 1.0.1a).
  The page gives "Severity: None" for old CVEs; written as `?`. The page carries no CWE; column `cwe` is `?` (to fill from NVD with a cited source).
- `python3 -I team/scripts/b1_candidates.py --html <saved page> --repo ~/openssl-git --out team/data/candidates.csv --out-funcs team/data/candidates_funcs.csv --access-date 2026-12-14`
  - `git log --all -i --grep=<CVE>`, keep commits reachable from `origin/OpenSSL_1_0_1-stable` (not `--contains`, which was too slow).
  - Changed functions: own brace-depth C parser on old and new file, mapped from `git diff -U0` hunks (no ctags on the VM). Handles `#if/#else/#endif` (both branches scanned, depth reset at `#else`).
    Test: parses all 891 `.c` files of 1.0.1a with balanced braces (24 unnamed functions, written `?`). Cross-checked CVE-2016-6306 and CVE-2016-0799 against git's own hunk headers.
  - "Test file" = under `test/` or a name containing `test` (e.g. `ssl/heartbeat_test.c`); such files go to `other_files`, not counted.
  - `fix_commit` is filled only when exactly one 1_0_1 commit changes C source; with several it is `?` and the list is in `commits_1_0_1`. Nothing guessed.
  - Self-check: rows = kept CVEs (75), every row has the same number of columns, else exit 1.
Errors and fixes:
1. First parser run: `ssl/s3_clnt.c` unbalanced (ifdef branches both opened a brace). Fix: reset depth at `#else`, take the end state of the first branch at `#endif`.
2. First run counted `ssl/heartbeat_test.c` as source (CVE-2014-0160 got 2 commits, 20 functions, `fixed_in_git` 1.0.1h). Fix: the test-file rule above.
3. `mkdir team/data/web` was refused by a deny rule; not worked around. The saved HTML stays in the session scratchpad only.

### Session 2026-12-14 (B1, filter by CLAUDE.md criteria)
- CWE: `team/scripts/b1_fetch_cwe.py` calls NVD API 2.0 (`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>`, accessed 2026-12-14, 7 s between requests)
  -> `team/data/cwe_nvd.csv` (75 rows, source URL and NVD lastModified per row). `cwe` in `candidates.csv` = NVD primary CWE (`b1_candidates.py --cwe`).
  NVD uses today's CWE ids (125, 787, 190...), not the old categories in the B1 list (119, 189, 399...); they are reported as NVD gives them.
- Filter: `team/scripts/b1_filter.py` -> `team/data/b1_filter.csv` (75 rows, 31 GIỮ). Rules: has a 1_0_1 commit; n_functions == 1, or one function holds >= 80% of the changed
  lines (80% is my operational reading of "chủ yếu một hàm", fixed before looking at results, shown per row); no asm file under `/asm/` changed; that function > 10 lines in 1.0.1a.
- Error fixed: first version flagged `util/mkdef.pl` as asm (CVE-2014-3513, already rejected for other reasons). Now only `*/asm/*.pl|.s|.S`.

### Session summary 2026-12-14 (B1)
Done:
- Clone `~/openssl-git`; CVE list from the official 1.0.1 page (78 entries -> 75 affect 1.0.1a); fix commits by `git log --all -i --grep` limited to `origin/OpenSSL_1_0_1-stable`;
  changed functions by a own C parser; CWE from NVD; filter by the B1 criteria -> 31 kept. Details in the two B1 sections above.
- Owner decisions: keep the 80% "one main function" threshold; do not search more for the 10 CVEs without a commit (reason text: "không tìm thấy bằng git log --grep", in `candidates.csv` note and `b1_filter.csv`).
Errors and fixes (all):
1. `ssl/s3_clnt.c` parsed as unbalanced braces (both `#if/#else` branches opened a brace) -> depth reset at `#else`; now 891/891 `.c` files of 1.0.1a balanced.
2. `ssl/heartbeat_test.c` counted as source (CVE-2014-0160 got 2 commits, wrong `fixed_in_git`) -> files with `test` in the name or under `test/` are excluded.
3. `util/mkdef.pl` flagged as asm -> only `*/asm/*.pl|.s|.S` count as asm.
4. `mkdir team/data/web` refused by a deny rule -> not worked around; HTML kept in the scratchpad only.
5. `git branch -r --contains` per commit too slow (> 2 min) -> use `git rev-list origin/OpenSSL_1_0_1-stable` once.
Limits to report: grep by CVE id misses commits that do not name the CVE; parser does not name functions returning function pointers (written `?`, none occurred in the 75); `fixed_in` differs between git and web for
CVE-2016-2108 and CVE-2014-0224 (flagged `MISMATCH`); NVD CWE ids are the current ones (125, 787, 190...), not the old categories of the B1 list.
Not done: B2-B6, A3-A6; the 31 kept CVEs have not been through the B2 exclusion rule.

### B2: select 25 CVE for dataset.csv (2026-12-14)
Script `team/scripts/b2_select.py` (py3; reads b1_filter.csv GIỮ rows, `~/openssl-git` tags, cfg/func dirs, collision lists; self-check exit 1 if row counts differ).
Output `team/data/b2_eval.csv` (31 rows, decision + reason + n_present + diff) and `team/data/dataset.csv` (25 rows).
- Exclusion rule (CLAUDE.md B2), applied to the 31 CVE kept by B1: missing CFG/func file in 1.0.1a: 1 (CVE-2016-2107, `aesni_cbc_hmac_sha1_cipher`: CFG exists,
  `extract_func` produced no file); name in any `<ver>_cfg_collisions.txt`: 0; function returns a function pointer: 0. Total excluded by the rule: 1.
  (Collision names are all empty, e.g. `ssl_lib.c#`; CVE-2016-0800 `SSL_CTX_new` lives in `ssl_lib.c` but has its own CFG, so it is kept.)
- (a) Duplicate function: CVE-2016-6302 and CVE-2014-3567 are both `ssl/t1_lib.c#tls_decrypt_ticket`; kept CVE-2014-3567, CVE-2016-6302 is the backup.
- 31 -> 29 eligible -> 25: two more dropped because the function has **no CFG in 1.0.1s** (CVE-2015-3197 `get_client_hello`, CVE-2015-0293 `get_client_master_key`, both in `ssl/s2_srvr.c`):
  1.0.1s `./config` defaults to `no-ssl2` (`-DOPENSSL_NO_SSL2`), so the function is compiled out: the source has it but scan-build emits no CFG. Two with the largest
  diff(V, parent) dropped: CVE-2015-1790 (243), CVE-2016-6304 (477). The selection rule was fixed before looking at any score.
- (b) diff(V, parent(fix_commit)) = removed + added lines inside the function, comments dropped, whitespace normalised. Caveat: part of it can be pure style, e.g.
  `do_free_upto` (CVE-2015-1792) diff 9 comes from the 2015 auto-reformat (brace style), not from logic.
- fix_commit by hand: CVE-2016-2178 -> 3681a4558c (later of 2 commits; the first is d168705e11) **(owner confirmed)**; CVE-2015-0293 -> cd56a08d4e (dropped anyway).
  Both commits are written in the `note` of CVE-2016-2178. **B3 must use the cumulative diff `d168705e11^..3681a4558c`** for this CVE (R/A lines of both commits), not the single commit.
  Also, its `diff_V_parent` (91) is measured against the parent of 3681a4558c, which already contains the first fix.
- First 5 (owner revision): the 5th is CVE-2014-0221 instead of CVE-2015-1789 (smallest diff(V, parent) outside the first 4; three CVEs have diff 0: 2014-3511, 2014-0221, 2014-3470;
  tie broken by the shortest function: len 125 / 401 / 709). CVE-2015-1789 stays in dataset.csv. First 5 now: 2015-1792, 2015-0205, 2014-3567, 2015-3194, 2014-0221.

#### Findings from B2 (for the report)
1. **OpenSSL 1.0.1s builds with `no-ssl2` by default** (`./config` adds `-DOPENSSL_NO_SSL2`; seen in the Makefile `OPTIONS=... no-ssl2 ...`). `ssl/s2_srvr.c` is compiled out:
   the function exists in the source and in `data/func/1.0.1s`, but scan-build emits no CFG (`data/cfg/1.0.1s` has 0 `s2_srvr.c#*` files, 1.0.1i has 11).
   Consequence: a function defined inside `#ifndef OPENSSL_NO_SSL2` has a function file but no CFG in 1.0.1s, so "present in the source" is not "present in the build".
   CVE-2015-3197 and CVE-2015-0293 were dropped from the 25 for this reason. A tool limitation (VulDetector works on CFGs of what the build compiles), not a data error.
2. **The 2015 auto-reformat inflates diff(V, parent).** 1.0.1a still has the old brace style (`{` on its own line, tabs); branches after the 2015 reformat use another style.
   `diff_V_parent` counts removed + added lines after whitespace normalisation only, so brace moves are counted as changes.
   Example: CVE-2015-1792 `do_free_upto` diff 9 comes mostly from brace style, not from logic. So `diff_V_parent` is an ordering heuristic for A3,
   not a measure of semantic distance between V and the parent. (Style change also changes AST/CFG node layout slightly, which may affect sim(T,V) in the experiments; mention as a threat to validity.)
- dataset.csv `cwe` holds ONE CWE (first one in the B1 target set, else the first listed); the full NVD list is in `note` as `cwe_nvd=...` when there were several.

### Session summary 2026-12-14 (B2)
Done: `team/scripts/b2_select.py` -> `team/data/b2_eval.csv` (31 rows) + `team/data/dataset.csv` (25 CVE, first 5 marked). Run: `python3 team/scripts/b2_select.py` (exit 0, ~4 s).
A2 condition checked on the 25: 145 (CVE, test version) pairs with the function present, 0 CVE with a missing CFG or function file (column `missing_in_test` empty); V in 1.0.1a has both files for all 25.
Problems met and how they were handled:
1. Collision lists only hold EMPTY names (`ssl_lib.c#`), so "function in the collision list" can never match by name. Rule applied as: name check anyway (0 hits) + CFG/func file must exist in 1.0.1a
   + signature regex `\(\s*\*\s*<func>\s*\(` for function-pointer return (0 hits; regex sanity-tested on `CRYPTO_get_locking_callback`).
2. Function present in the source but without a CFG in 1.0.1s (`no-ssl2`): treated as a tool limitation, the two CVE dropped (see B2 findings above).
3. `diff_V_parent` mixes style and logic changes (2015 reformat) -> used only as ordering heuristic.
4. CVE with several 1_0_1 commits (`fix_commit` = `?`): chosen by hand, recorded in `note`.
Not done: A3-A6, B3-B6. Nothing is running in tmux. `git status data/wfgs` is clean.

### A3: V and P for the 25 CVE (2026-12-14)
Scripts: `team/scripts/extract_vp.sh` (V copy + P per-file extraction), `team/scripts/check_vp.py` (diff check), `team/scripts/vdnorm.py` (normalisation shared with B3).
Output: `team/data/vuln/<CVE>/{V.cfg,V.c,P.cfg,P.c,meta.txt}` (25 dirs; `meta.txt` is an extra file: it keeps the func file names, which carry the start line that `slicing()` needs, trap 7),
`team/results/a3_vp_check.csv`, `team/results/logs/a3_vp_check_detail.txt`.
- V = copy from `data/cfg/1.0.1a`, `data/func/1.0.1a` (A2). P = same function at `fix_commit`: `git archive <fix_commit>` (not `git checkout`: `~/openssl-git` stays untouched) -> `./config` -> `make links`
  -> compile command taken from `make -n` of the object file, compiler replaced by `clang --analyze -Xclang -analyzer-checker=debug.DumpCFG` -> team `extract_cfg_desc.py` (CHECK PASS required) and the
  author's `extract_func.py` on that one file. ~5 s per CVE, 25 CVE in 2 m 22 s (no tmux needed).
- **Validation of the per-file mode:** `extract_vp.sh --validate-v` re-extracts V per-file from the 1.0.1a tag and compares with the A2 whole-project output: **25/25 identical** (func file byte-identical,
  CFG identical after normalising `0x` addresses). So per-file P is produced the same way as the whole-project V.
- Error 1: first version used only the sub-Makefile's `INCLUDES`; 3 CVE failed (`asn1_locl.h` / `openssl/crypto.h` not found: CVE-2015-3194, CVE-2016-0705, CVE-2016-6303).
  Cause: `crypto/<sub>/` is built by `crypto/Makefile`, which passes its own `INCLUDES` (`-I.. -I../.. -I../modes -I../asn1 -I../evp -I../../include`) to the sub-make with `-e`; the sub Makefile's line is
  overridden (`crypto/mdc2/Makefile` has an empty `INCLUDES=`). Fix: for `crypto/*/` read `INCLUDES` from `crypto/Makefile` and pass `TOP=../.. DIR=<sub> INCLUDES=...`; for `ssl/` use `TOP=.. DIR=ssl`.
  (The first 22 V/P pairs had been made with the incomplete flags; all 25 were regenerated after the fix.)
- Error 2: a top-level `make -n -w` cannot be used to read the flags: the recursive call is hidden inside `$(BUILD_CMD)`, so make only prints it.
- P is compiled with the flags of ITS tree (`./config` at that commit), e.g. 1.0.1n has no `-DTERMIO`; V keeps the flags of 1.0.1a. Not an issue for the CFG of these functions, but a threat to validity to mention.

#### A3 check: does diff(V.c, P.c) contain the +/- lines of the fix commit?
Rule (as B3): R/A lines of `git diff -U0 <first>^ <fix_commit>` inside the function; comments dropped, all whitespace removed, lines < 6 chars skipped; substring test on the whole normalised function.
R is "in the diff" if `count_V(R) > count_P(R)`; A if `count_P(A) > count_V(A)` (occurrence counts, so a line that occurs elsewhere in the function is not passed/failed by accident).
Lines both removed and added after normalisation (pure re-indent/brace move) cancel out. CVE-2016-2178 uses the cumulative diff `d168705e11^..3681a4558c`; its net change is a single added line
(`BN_set_flags(&kq, BN_FLG_CONSTTIME);`): the first commit's changes are undone by the second one except for that line.
Result: **strict 19/25 khop, 6 khong_khop.** For 5 of the 6 the failing line is a substring of a line of the opposite sign (`&& param->type==...` -> `&& param && param->type==...`; `else if (c)` -> `if (c)`;
`bn_data =` -> `bn_data = OPENSSL_malloc(...)`; `if (*str == 'Z')` -> `if (*str == 'Z') {`; `top = p->top;` -> `int top = p->top;`), which substring counting cannot separate.
Refinement **added after seeing these 5 failures** (disclosed in the script docstring): such a line is skipped and the longer line carries the check. With it: **24/25 khop**, both verdicts are in the CSV
(`verdict_strict`, `verdict`).
The remaining one is real: **CVE-2016-0705** `dsa_priv_decode`: removed line `ASN1_STRING_clear_free(privkey);` is not in V (V=0, P=2). 1.0.1a still has `ASN1_INTEGER_free(privkey)`; an earlier
commit (before the fix) renamed it, so P differs from V by more than this fix (diff_V_parent = 50). Left as `khong_khop`, not forced.
Sanity columns: `src_V`/`src_P` = V.c/P.c equal the function body parsed from git (25/25 after allowing extra macro lines before the function, e.g. `IMPLEMENT_STACK_OF(...)` that the B1 parser counts as part of
`ASN1_TYPE_cmp` and `SSL_CTX_new`; clang's range in V.c is the right one).
Manual check of 3 CVE (`diff -w -B V.c P.c` vs `git show -U0 <fix>`): CVE-2015-1792 differs exactly at `while (f && f != upto)` (+ brace style); CVE-2014-0221 exactly at `redo:` / `goto redo`;
CVE-2015-0205 at `if (peer != NULL)` **and** at `516 -> SSL3_RT_MAX_PLAIN_LENGTH`, the second change is not part of the fix commit (earlier commit between 1.0.1a and the fix parent).
Limits: the check works on text, not semantics; reformat can still hide a changed line when the changed text stays inside a longer unchanged line; and P = V + fix only when no other commit touched the function in between.

### A3 follow-up: CVE-2016-0705 removed, dataset = 24 CVE (2026-12-14, owner decision)
- **CVE-2016-0705 (`dsa_priv_decode`) removed from `dataset.csv`.** Reason (also in `b2_eval.csv`: `decision=LOẠI`, `reason` column): a removed line of the patch is not in V, because the line was renamed
  before the fix (1.0.1a has `ASN1_INTEGER_free(privkey)`, a commit before the fix changed it to `ASN1_STRING_clear_free(privkey)`). `check_vp.py` gave R 5/6; P differs from V by more than the fix
  (diff_V_parent = 50), so "P = V + patch" does not hold for this CVE. The other 24 CVE are unchanged (the same 24 of the previous 25; the selection of the 24 did not shift).
- Done in `team/scripts/b2_select.py` (constant `A3_EXCLUDE`, applied after the 25 were picked) and the script was re-run, so `b2_select.py` reproduces the 24-row `dataset.csv` and the `b2_eval.csv` row.
  Diff of the re-run against the files before: only the CVE-2016-0705 row (removed from dataset, `ĐỦ ĐIỀU KIỆN` -> `LOẠI` in b2_eval). CRLF line endings are the script's (csv module), as before.
- `team/data/vuln/CVE-2016-0705/` is still on disk (generated before the decision); it is not read by `check_vp.py` or by anything that iterates `dataset.csv`. Delete it if you want the tree to match.
- Re-run `python3 team/scripts/check_vp.py`: rows=24, verdict khop 24/24, strict 19/24 (the 5 strict failures are the substring cases above), **exit 0**.
- **Note for B6: CVE-2016-2178 (`dsa_sign_setup`).** The net change V -> P is ONE added line (`BN_set_flags(&kq, BN_FLG_CONSTTIME);`, see `a3_vp_check_detail.txt`; the 2 commits cancel each other otherwise).
  Hypothesis, written before any score exists: sim(T,V) ~ sim(T,P), so the case is a likely false positive/negative and a candidate for `error_analysis.md`. Also stored in the `note` column of `dataset.csv`.
  Not to be used to change any parameter; if the scores disagree with the hypothesis, report that as is.

### Session summary 2026-12-14 (A3)
Done: `extract_vp.sh` (+ `--validate-v`), `check_vp.py`, `vdnorm.py`; `team/data/vuln/` for 24 CVE; `team/results/a3_vp_check.csv`; CVE-2016-0705 removed (dataset 24 CVE, `b2_select.py` `A3_EXCLUDE`); note for B6 on CVE-2016-2178.
Errors and fixes (all):
1. 3 CVE (3194, 0705, 6303) failed in `clang --analyze` (header not found) -> sub-Makefile `INCLUDES` is overridden by `crypto/Makefile`; now read from `crypto/Makefile` (details in the A3 section above). All pairs regenerated.
2. `make -n -w` at the top level cannot give the flags (recursion hidden in `$(BUILD_CMD)`) -> per-directory `make -n` with `TOP/DIR/INCLUDES`.
3. First `check_vp.py`: 6/25 `khong_khop`; 5 were substring artefacts -> subsumption rule added (after seeing them, disclosed); 1 real (CVE-2016-0705) -> CVE removed by owner decision.
4. `src_V/src_P` sanity failed for ASN1_TYPE_cmp and SSL_CTX_new: B1 parser counts macro lines before the function (`IMPLEMENT_STACK_OF(...)`) -> V.c must be a suffix of the parsed body; clang's range in V.c is the correct one.
5. `check_vp.py` typo (`a` instead of `s` in the subsumption test) -> fixed on the next run.
6. **Blocked:** `rm -r team/data/vuln/CVE-2016-0705` refused by a deny rule -> not worked around; the stale directory is listed in `progress.md` for the owner to delete.
Not done: A4-A6, B3-B6. Nothing is running in tmux (`tmux ls`: no server). `git status data/wfgs`: clean.

## B3 – label.py, labels.csv (2026-12-14)
Commands (all from `~/VulDetector/team`, python3, no install needed):
- `python3 -I scripts/label.py` (v1 and v2 runs, while the rule was being fixed)
- final: `python3 -I scripts/label.py --old results/labels_v1_substring.csv --old-detail results/labels_detail_v1_substring.csv --expect CVE-2014-3567,CVE-2014-3470 --expect-changed 11 --v2 results/labels_v2_count.csv > results/logs/b3_run_v3.txt` -> exit 0.

What was built: `team/scripts/label.py` reuses `check_vp.py` (`fix_commits`, `changed_lines`: cumulative diff `<first_commit>^..<fix_commit>`), `vdnorm.py` (same normalisation as A3) and `b2_select.locate`
(presence by git, cross-checked against `team/data/func/<ver>/`; the func file is the text that gets labelled). Output: `team/data/labels.csv` (144 rows, columns unchanged), `results/labels_detail.csv`
(+ `tier`), `results/logs/b3_detail.txt`. Rule, history and limits: `docs/labeling_notes.md`.

Errors and fixes (all):
1. First run crashed: `CVE-2015-0286 1.0.0: present in git but no func file`. `extract_func` writes lower-case function names (`a_type.c#small#asn1_type_cmp#116.c` for `ASN1_TYPE_cmp`); the glob compared case-sensitively
   -> compare with `.lower()` (`b2_select.has_files` already did this).
2. **v1 rule (substring) failed the self-check for 2 CVE** (CVE-2014-3567, CVE-2014-3470; 12 rows NA, T=V and T=P both NA): their added lines (`EVP_CIPHER_CTX_cleanup(&ctx);`, `goto err;`...) already occur elsewhere in V,
   so "A is not a substring of V" dropped them all. Stopped and asked; owner chose to count occurrences (as `check_vp.py` does).
3. **v2 rule (count everywhere) moved 6 rows outside those 2 CVE to NA** (CVE-2014-3511 x2, CVE-2014-0195 x3, CVE-2014-3572 x1): boilerplate lines (`#endif` c_V=5/c_P=4, `goto err;` 6/7, `goto f_err;` 24/39)
   change count in T for reasons unrelated to the patch. The script refused to write `labels.csv` (exit 2, candidate saved), I stopped and reported. Owner chose the hybrid v3 and declared it final.
4. NA reason text "R partly present (0/1)" was wrong (no R line was present) -> reworded, rule unchanged.
5. The migration check header said "old(substring) vs new(count)" in the final run; cosmetic, fixed to "--old file vs new labels" before the last run.
Evidence kept: `results/labels_v1_substring.csv`, `results/labels_v2_count.csv` (+ `_detail_` copies, `logs/b3_detail_*`). Not deleted or overwritten: `data/labels.csv` stayed the v1 file until the v3 checks passed.

Result: 144 rows; 5 absent; 139 present pairs -> 1: 102, 0: 29, NA: 8. Self-check T=V -> 1, T=P -> 0: 24/24. v1 -> v3: exactly the 11 expected rows changed; the 6 v1/v2-oscillating rows are back to their v1 label.
Disclosure: v2 and v3 were chosen after seeing labels (never scores; `results/scores.csv` does not exist). Rule frozen 2026-12-14 before A4; later changes only through B4.
Interpretation of CLAUDE.md: "has A" = all A lines, "no A" = no A line, partial A = NA (decided 0 rows).
Not done: B3b (hand labels for 12 tier-2 rows and 8 NA rows), B4-B6, A4-A6. Nothing runs in tmux (`tmux ls`: no server). `git status data/wfgs`: clean.

## B3b – hand labels for the 8 NA rows, review of the tier-2 rows (2026-12-15)
Commands (from `~/VulDetector/team`, python3, no install): evidence with `git -C ~/openssl-git show <tag>:<file> | grep -n`, `git log -S`, `git show --stat`, `grep` in `~/openssl-OpenSSL_1_0_2/ssl/ssl_locl.h`;
final run `python3 -I scripts/label.py --old results/labels_v1_substring.csv --expect CVE-2014-3567,CVE-2014-3470 --expect-changed 11 --v2 results/labels_v2_count.csv` (twice; stdout in `results/logs/b3_run_manual.txt`).

What was built: `team/labels/manual_labels.csv` (8 rows: cve,version,label,checker,note_ref), `team/labels/reviewed.csv` (11 rows: cve,version,checker,note_ref), and `label.py` now applies them after the automatic labelling
(`read_override_file`, `apply_overrides`): manual rows -> label, `how=manual`, checker from the file; reviewed rows -> only `checker`. Self-checks (exit 1 on failure): the pair must exist, `t_present=1`, no duplicate, label 0/1,
automatic label before the override must be NA (list printed, empty), reviewed pair not in manual and not NA. Migration check still sees the pure automatic labels. Details and per-row reasons: `docs/labeling_notes.md` sections 8-10.

Errors and fixes:
1. `Edit` on `team/data/labels.csv` was refused by a permission rule on `team/data/`. Not worked around by hand. Owner chose to keep hand labels in separate files applied by `label.py` (re-running `label.py` would otherwise erase hand edits, because it rewrote every row).
2. The owner's URL for CVE-2015-0205 (`mta.openssl.org/.../000325.html`) returned HTTP 404 when fetched (a search engine still lists it). The advisory was read at `https://openssl-library.org/news/secadv/20150108.txt` instead; the 1788 page (`bugzilla.redhat.com ... id=1228600`) loaded.
   The owner's wording "found by web search, cross-checked" was not copied blindly: notes record what was actually read for each URL.
3. First proposal of the label totals in chat had an arithmetic slip; the final numbers come from the script output (below), not from the chat text.

Result: 8 NA rows -> 5 x label 0 (CVE-2015-0205 x4, CVE-2014-3572 1.0.2) and 3 x label 1 (CVE-2014-3567 1.0.1i, CVE-2015-1788 1.0.0 and 1.0.0c). 11 other tier-2 rows read by hand, all automatic labels correct (checker=Khoan, how=auto).
`labels.csv`: 139 present pairs -> 1: 105, 0: 34, NA: 0; 5 absent. Self-check T=V -> 1, T=P -> 0: 24/24. Two runs of `label.py`: stdout and the 3 output files byte-identical. `dataset.csv` 24 CVE = `labels.csv` 24 CVE.
Disclosure: CVE-2015-0205 1.0.0/1.0.0c/1.0.1 are labelled 0 by code semantics (`type | EVP_PKT_SIGN` makes the condition equal to P) although the advisory lists 1.0.0 and 1.0.1 as affected; CVE-2015-1788 1.0.0/1.0.0c are labelled 1 from code reading + advisory, no program was run.
No `scores.csv` exists yet, so no label was chosen after seeing a score. `git status data/wfgs`: clean. Nothing runs in tmux (`tmux ls`: no server).
Not done: B4 (blind cross-check export for C), B5, B6, A4-A6.

## A4 – run_vd.py, scores.csv, config ASW_fix_diff (2026-12-15)
Commands (from `~/VulDetector`, python2.7 for the pipeline, python3 for the analysis, no install): `python2.7 team/scripts/run_vd.py --cves <5 CVE> --jobs 3` in tmux `a4_six` (log `team/results/logs/a4_six_parent.log`), then `python3 -I team/scripts/a4_check_diff.py --backup team/results/scores.backup_before_diff.csv`, `a4_summary.py`, `a4_verify.py`.
What was built: `team/scripts/run_vd.py` (one worker process per config, own env incl. the 4 depth/ratio variables so `/tmp/weight` is ignored, WFG cache per config/keyword set/role in `results/wfg_cache/`, matrices in `results/matrix/<config>/<CVE>__<ver>.json`, self-check rows = pairs x configs else exit 1; `time_s` = time in `compare_wfg` only, WFG generation in `results/a4_wfg_gen_time.csv`); `a4_verify.py` (sim in scores.csv == max of the matrix, and `cfgcmp.py` on the command line reproduces every cell); `a4_summary.py`, `a4_show.py`, `a4_diag.py` + `a4_py2_helper.py` (read-only diagnostics), `a4_check_diff.py`.

**scores.csv contract change (owner approved 2026-12-15; tell C):** one new last column `blind` (0/1); `config` now has 6 values: `A, AS, ASW_orig, ASW_fix, ASW_fix_diff, ASW_fix_diff_e01`. Columns of the 4 old configs are unchanged, `blind=0`. Definition of the diff configs: CLAUDE.md, A4 (fixed 15/12 before any F1; changes only for bugs with evidence, logged here).
- copy = (V_i, P_j) with UNROUNDED sim >= 1 - eps (eps = 0 main, 0.01 sensitivity); V' / P' = WFGs without a copy on the other side; sim_v = max(T x V'), sim_p = max(T x P'); V' or P' empty -> full sets and `blind=1`.
- Unrounded sim: `round(` occurs once in `SimCompare/cfgcmp.py` (line 296, the final `return round(sim,3)` of `compare_wfg`); `grep -n "round("` in `WFGParse/code2graph.py, wfg_mngr.py, slicing.py, ast_feature.py, SenLocate/sensitive_parse.py, config.py` finds nothing. So `round` is shadowed in the `cfgcmp` module namespace only while the V x P matrix is computed (try/finally, original code untouched), and `round(raw,3) == compare_wfg` is checked for every cell (raise otherwise). Every value written to scores.csv (including T x V', T x P') comes from the unshadowed `compare_wfg`.
- `time_s` of the diff configs excludes the V x P copy detection (once per CVE; time kept in `a4_wfg_gen_time.csv`, role `VxP`).
- The weight check (`a4_weight_check.csv`) is not run for the diff configs (same WFGs as `ASW_fix`).

Result (5 first CVE, 28 present pairs x 6 configs = 168 rows, `a4_check_diff.py` RESULT: PASS, stdout in `results/logs/a4_check_diff.txt`): no empty value, no duplicate key; the 112 rows of the 4 old configs equal `results/scores.backup_before_diff.csv` in sim_v, sim_p, n_wfg_t (0 differences; time_s differs by design); CVE-2015-3194 (4 pairs): both diff configs equal `ASW_fix` in sim_v, sim_p; `blind=1` exactly on the 6 pairs of CVE-2014-3567 in each diff config (both of its V WFGs have a copy in P) and nowhere else. `a4_verify.py` PASS for the diff configs on CVE-2015-1792/1.0.1i, CVE-2015-0205/1.0.1, CVE-2014-3567/1.0.1i.
Errors and fixes during A4: (1) `SenLocate` has no `__init__.py`: `from sensitive_parse import ...` after `code2graph` put it on `sys.path`; (2) a cache hit overwrote the real WFG generation time with 0: only real generations are recorded now; (3) `a4_summary.py` compared int with str and reported "0 ties touch the patch": fixed (the CSV was right); (4) the first A0-new run counted 1232 zero-weight nodes instead of 2742 because the old count repeats V and P per test version: the script now reports both bases (2662 + 80 = 2742); (5) the tracked `.pyc` files were rewritten by the original code: `PYTHONDONTWRITEBYTECODE=1` in the worker env and `git checkout` of the 8 files.
Disclosure (completed 2026-12-15): before fixing ASW_fix_diff the owner and I looked, on the first 5 CVE, at the sim matrices, at the number of tied pairs (`sim_v == sim_p`) per config and at the `touches_patch` columns split by label 1/0 (`results/a4_ties.csv`, `logs/a4_summary_first5.txt`), and at the V x P matrices (`a4_diag.py vp`). The labels were therefore visible next to the tie counts. No accuracy, precision, recall or F1 was computed or seen at any point. Keywords: all runs use `str.find`.
Not done: full 24 CVE run (day 6), `keywords.txt` run (day 7), A5, A6. `git status data/wfgs`: clean. Nothing runs in tmux.

### Session summary 2026-12-15 (A4, first 5 CVE, 6 configs)
Done: `run_vd.py` and the A4 analysis scripts (see the A4 section above); 5 first CVE x all versions x 6 configs = 168 rows in `results/scores.csv`; `ASW_fix_diff` and `ASW_fix_diff_e01` added (contract change in the A4 section); new A0 criterion and the "root line not in CFG" indicator written into CLAUDE.md.
Finding on the WFG cache (the assumption was wrong): the diff configs do NOT reuse the cache of `ASW_fix`. Each config has its own directory `results/wfg_cache/<config>_kw5/`. In the last run (`a4_six`), unique WFG files per config and how many were generated vs read from cache: A 38 (0 generated / 38 cache), AS 157 (0 / 157), ASW_orig 157 (0 / 157), ASW_fix 157 (0 / 157), ASW_fix_diff 157 (157 / 0), ASW_fix_diff_e01 157 (157 / 0). Counted as `Store wfg into` lines in `logs/a4_<config>.log` against unique files in `results/matrix/<config>/*.json`. Byte comparison of the T/V/P WFG files: 157/157 identical to `ASW_fix_kw5` for both diff configs (0 differ), so the claim "same WFGs as ASW_fix" holds. Separate directories were kept on purpose (no race between workers writing the same files); the cost is about 15 s of generation per diff config on 5 CVE (`a4_wfg_gen_time.csv`), small.
Time (first 5 CVE, 28 pairs; sum of per-pair wall in the worker logs, `LC_ALL=C`): compare-only A 3.6 s, AS 28.6 s, ASW_orig 29.5 s, ASW_fix 30.4 s, ASW_fix_diff 26.3 s (40.8 s with generation and V x P), ASW_fix_diff_e01 3.7 s (18.4 s with generation). Generation 0.9 / 7.8 / 7.8 / 8.8 / 14.5 / 14.7 s. About 176 CPU-seconds in total; the whole tmux run took 71 s (18:12:27 to 18:13:38, `--jobs 3`, 6 cores).
Estimate for session 13 (full dataset, 139 present pairs, 6 configs, cold cache, `--jobs 3`): scale by 139/28 = 4.96, about 870 CPU-seconds, so roughly 5 to 10 minutes of wall time with `kw5` (`str.find`). Assumes the other 19 CVE have functions of similar size; uncertainty about a factor 2. For `keywords.txt` it is NOT measured: more keywords give more WFG per function and the comparison cost grows with (WFG of T) x (WFG of V or P), so it can be several times larger. Measure it on the first 5 CVE with `keywords.txt` as soon as B5 delivers, before the full run; run in tmux and watch `tail -f team/results/logs/a4_ASW_fix.log`.
Errors and fixes in this part: (1) `awk` summed the wall times wrongly (decimal comma in the VM locale: 23.0 s read as 23, 0.9 s as 0): rerun with `LC_ALL=C`; (2) the summary said "0 ties touch the patch" because of an int/str comparison in `a4_summary.py` (fixed, CSV was right); (3) first A0-new count 1232 vs 2742 (V and P repeated per version in the old count): both bases reported, 2662 + 80 = 2742; (4) assumption "diff configs reuse the ASW_fix cache": not true, see above.
Not done: full 24 CVE run (day 6), run with `keywords.txt` (day 7), A5, A6. B4, B5, B6 not started. Nothing runs in tmux. `git status data/wfgs`: clean.

## B5 – keywords_tfdf.py, keywords.txt, coverage (2026-12-15)
Commands (from `~/VulDetector/team`, python3, no install):
`python3 -I scripts/keywords_tfdf.py --merge data/b5/merge.txt --stop-a data/b5/stop_a.txt --stop-b data/b5/stop_b.txt --min-df 2 --union-top 10 --top 15 --csv data/b5/tokens_final_run.csv --out data/keywords.txt` (stdout: `results/logs/b5_run.txt`);
`python3 -I scripts/b5_coverage.py data/func/1.0.2 <keywords file>` (stdout: `results/logs/b5_cov_kw5.txt`, `b5_cov_keywords.txt`); reference run with the original `SenLocate/sensitive_parse.py` under python2.7: `scripts/b5_py2_count.py`.

**Corpus.** 75 candidates - 24 in `dataset.csv` = 51; 10 of them have no 1_0_1 commit (B1: not found by `git log --grep`, skipped, nothing guessed) -> **41 CVE**. The script asserts that the corpus does not intersect `dataset.csv`. Diff = `git show -U0` of every `commits_1_0_1` commit, `.c/.h` only, `test/` excluded; identifiers on `-`/`+` lines after removing comments and string literals; split on `_`, lower case, tokens < 3 chars, digits and C reserved words dropped. Nothing reads `scores.csv` or any test-set result.
**CWE families.** NVD CWE mapped to the 7 B1 families: 125->119, 190->189, 401->399, 326->310; a CVE with two CWE (e.g. 200;310) counts in both. CWE-362 and NVD-CWE-* form group OTHER. Group sizes: 119=6, 20=3, 399=5, 310=11, 200=5, 189=3, 476=0, OTHER=10.

Owner decisions (2026-12-15), all taken before any `scores.csv` row for `keywords.txt` exists:
1. `--min-df 2`: a token needs DF >= 2 inside its group to enter the union. Why: groups have 3-11 CVE, so DF = 1 tokens are single-CVE artefacts (`maxlen`, `doapr`, `srtp`, `pwd`, `dest`).
2. Group OTHER does not enter the union (not one of the 7 CWE of B1). CWE-476 stays empty: 0 corpus CVE, and using the CVE-476 diffs in `dataset.csv` would leak test data.
3. Stoplist A (library/module prefixes; `data/b5/stop_a.txt`): ssl ssl3 tls1 dtls1 openssl evp asn1. Why: they name the library, not a vulnerable operation. Stoplist B (boilerplate; `stop_b.txt`): null err ret get. Why: `goto err`, `ret = ...`; and `null` is lower case while code has `NULL` (matching is case-sensitive). Both applied AFTER merging and BEFORE top-10, so the top-10 is refilled by the next tokens.
4. Merge only when the canonical word is a substring of the variant (compatible with `str.find`): `data/b5/merge.txt`. `msg`/`message` and `hdr`/`header` are not merged. The script exits 1 if a merge line breaks the substring rule. `ssl3` and `sslerr` are merged into `ssl` so that the stoplist removes them too. v0 files (before the decisions): `data/b5/merge_proposal_v0.txt`, `keywords_proposal_v0.txt`, `tokens_nomerge_v0.csv`.
5. Kept: the step that drops lines occurring on BOTH sides (`-` and `+`) of the same file after whitespace normalisation. It is not in the B5 text of CLAUDE.md; why: the 2015 reformat makes re-wrapped lines look like changes (CVE-2014-0160: 16 lines dropped). Limit: a real edit that happens to keep an identical line elsewhere in the file is also dropped.

Result: `data/keywords.txt` = **27 words**: len buf rec max write num bytes free cipher ctx bad frag msg item hdr ids messages pqueue version method flags ccs new bignum server constant time. Per word: family and TF/DF after merge are in `results/logs/b5_run.txt` (section FINAL), removed words per stoplist in the same file. Families with few eligible tokens (DF >= 2) give fewer than 10: 20 has 4, 189 has 2, 200 has 4 -> the union is filled unevenly (119 contributes `bytes`, `free`; 399 contributes `ids`, `messages`, `pqueue`).
Observations (not acted on): `messages` is a plural variant that is not merged because `message` is not a keyword; `new` and `ids` are short and match many substrings (`renew`, `provides`); `max` matches `maximum`; matching is case-sensitive, so uppercase macros (`CTX`, `BUF_MEM`) do not match lower case keywords.

B5b coverage on `team/data/func/1.0.2` (6204 functions; lines 1-2 of each function file skipped like `sensitive_parse`, `str.find`):
| set | functions with >= 1 keyword | matched lines per function (all / matching) | share of body lines |
|---|---|---|---|
| kw5 (`memcpy strcpy read free buf`) | 2324 = 37.5% | 1.50 / 4.01 | 5.2% |
| keywords.txt (27) | 4478 = 72.2% | 5.62 / 7.78 | 19.4% |
Top-5 by lines containing the word: kw5 buf 4000, free 3980, read 1120, memcpy 636, strcpy 9; keywords.txt ctx 8881, len 8127, buf 4000, free 3980, num 3308. The paper reports 72%; 72.2% is a coincidence of this corpus, not a target (keywords were fixed before this number was computed).
Self-checks: python3 per-function counts are byte-identical to the original `sensitive_parse.extract_sensitive_keywords` under python2.7 for both sets (`cmp`, 6204 rows each); kw5 without `VD_KEYWORDS` equals `data/b5/kw5.txt` through `VD_KEYWORDS`. The script exits 1 if the number of functions read differs from the directory listing.
Not done: A4 run with `keywords.txt` (day 7). `keywords.txt` is frozen from now on (owner rule). `git status data/wfgs`: clean. Nothing runs in tmux.

## B5 closed, root-line counts, time estimate, Phase 13 launched (2026-12-15)
**B5 approved by owner; `data/keywords.txt` is frozen from now on** (27 words, sha1 in the cache tag of `run_vd.py`).
**72.2% vs 72% of the paper (Section III-A, Fig. 2b) is a coincidence.** The list was fixed (decisions 1-5 above) before the coverage was computed, and no rule was adjusted afterwards. In the paper the keywords are wildcards `*kw*`; `str.find(kw) >= 0` in `sensitive_parse.py` is the same test (substring anywhere in the line, case-sensitive). The paper's keywords come from a different corpus (Linux/NVD), so the match of the two numbers says nothing about equivalence of the lists.

**Root lines (`scripts/b5_roots.py` python2, `b5_roots_summary.py` python3; stdout `results/logs/b5_roots_summary.txt`).** No WFG generated: original `sensitive_parse` + `build_CFG` (full CFG) + `find_bid_by_fixedline`. "Dedup" = distinct root nodes; a root line that is in no CFG node (comment line) gives the whole graph and all such roots count as one key. Over the 139 T pairs, 24 V, 24 P (mean, max):
| set | role | root lines | WFG after dedup | functions with 0 root line | roots outside the CFG |
|---|---|---|---|---|---|
| kw5 | T | 9.9, 53 | 6.6, 28 | 21 (15.1%) | 315 / 1377 |
| kw5 | V+P | 9.7, 49 | 6.6, 26 | 8 (16.7%) | 102 / 467 |
| keywords.txt | T | 34.7, 158 | 17.9, 83 | 6 (4.3%) | 1067 / 4818 |
| keywords.txt | V+P | 35.4, 144 | 18.7, 76 | 2 (4.2%) | 358 / 1698 |
Paper (OpenSSL-1.0.2): 10.6 -> 6.1. Ours with kw5: 9.9 -> 6.6 (same order; not the same set of functions: our 24 CVE functions are > 10 lines and were chosen by B1). `run_vd.py` does NOT dedup: `n_wfg_t` = number of root lines (max(1, lines)), checked: 28/28 T pairs of the first-5 run equal `scores.csv`. Dedup by root node equals the number of distinct WFG files in 22/28 first-5 T pairs; in 6 the files are more numerous because two roots in one node give different slices/weights.
**Bug found and fixed in `run_vd.py` (our script, not the original code):** `find_t_files` compared the function name case-sensitively, but `extract_func` writes it lower case in the file name (`asn1_type_cmp#116.c` for `ASN1_TYPE_cmp`). 64 of the 139 pairs raised `0 candidates` (all CVE with a function name that has capitals; none of the first 5 CVE). One line changed (`func.lower() == function.lower()`); after it 139/139 pairs resolve, none to another file. Without this the full run would have stopped at the self-check.

**Time model (`scripts/b5_cost_model.py`, stdout `results/logs/b5_cost_model.txt`, per-pair `b5_cost_pairs_ASW_fix.csv`).** `compare_wfg` fills two cost matrices cell by cell in python, so one comparison costs about alpha * (n1*n2 + e1*e2) (n = nodes, e = edges) and returns 0 at once when max > 3*min nodes. alpha is calibrated per config on the first-5 run (~1.0e-5 s/cell; median error per pair 7-41%). A root line outside the CFG, or a function without a root line, gives the WHOLE CFG, so those WFGs dominate: the first 5 CVE (small functions) under-estimate the full dataset by about 27x for kw5 (earlier linear scaling said 5-10 min wall; the model says about 4000 s CPU for ASW_fix alone). CVE-2014-3470 (49 root lines in V, P) is 67% of the kw5 compare time.
Validation on 3 real pairs outside the first 5 (ASW_fix, kw5, version 1.0.0, scratch cache; the script's own outputs undone afterwards): predicted compare time 43.5 / 138.0 / 13.2 s, measured `time_s` 59.0 / 171.5 / 16.6 s (x1.36, x1.24, x1.25; total 194.7 -> 247.1 s, x1.27; 4 min 33 s wall including generation). Estimates below are multiplied by 1.27.
| run | CPU | wall --jobs 3 | wall --jobs 6 |
|---|---|---|---|
| (a) Phase 13: 139 pairs x 6 configs, kw5 | 6.2 h | **2.7 h** | ~1.5 h (longest config) |
| (b) Phase 15: same with `keywords.txt` | 55.7 h | **24 h** | ~13 h (longest config, cannot be split without code change) |
Reason for (b): compare cost is quadratic in the number of WFGs (n_T x (n_V + n_P)); 34.7 root lines on average instead of 9.9 gives about 9x more WFG pairs plus bigger whole-graph WFGs; the two diff configs add the V x P matrix (2 x n_V x n_P compares). Uncertainty: the model was calibrated on small functions and validated on 3 pairs; plausible range for (b) 15-35 h. **(b) is above the 12 h limit: reported to the owner, nothing changed.** Options (not done, owner decides): dedup WFGs by root node before comparing (kw27 mean 34.7 -> 17.9, about 0.27x cost) = a change of the method, to be decided before any kw27 score is seen; run fewer configs with keywords.txt; drop `ASW_fix_diff_e01`.
**Collisions found for Phase 15 (not yet fixed):** `run_vd.py` writes matrices to `results/matrix/<config>/<cve>__<version>.json` and logs to `results/logs/a4_<config>.log` without the keyword set in the name; `a4_wfg_gen_time.csv` and `a4_weight_check.csv` have no keyword column and are merged by key. A kw27 run would overwrite the kw5 matrices and logs and replace the kw5 generation-time rows. Needs a `--tag` (or the keyword tag in the path) before Phase 15.
**Backup before Phase 13:** `results/logs/first5_kw5_backup/` (the 6 logs, `matrix/`, `scores.csv`, gen-time and weight-check CSV of the first-5 run). Phase 13 rewrites the 6 logs and the first-5 matrix files; `scores.csv` is not touched (output is `results/scores_kw5.csv`).

**Phase 13 launched 2026-12-15 19:09** in tmux `a4_kw5_full`: `python2.7 team/scripts/run_vd.py --jobs 3 --out team/results/scores_kw5.csv` (`LC_ALL=C`; expected rows 139 x 6 = 834; the script exits 1 and does not write the file if the count is wrong). Parent log `results/logs/a4_kw5_full_parent.log` (buffered, appears at the end), live logs `results/logs/a4_<config>.log`, start/end time in `a4_kw5_full.start` / `.end`.

## O2 (dedup) and --tag in run_vd.py, collision check (2026-12-15, written while Phase 13 runs)
**Decision (owner, before any `keywords.txt` score or F1 exists; also in CLAUDE.md, section A4):** the pipeline lacked **O2 of the paper (Section IV-B)**: every root line produced a WFG, so `n_wfg_t` was the number of root lines (kw5 9.9, keywords.txt 34.7 on average; paper 10.6 -> 6.1). With `--dedup`: root lines of the same root node form a group, one line is kept; kept line = highest sum of TF x DF over ALL keywords that match the line (`str.find`); **tie -> smallest line number** (the paper picks at random; fixed for reproducibility); root lines outside the CFG form ONE group (one whole-graph WFG, generated from the representative root of the group by the normal path of the original code). T, V and P, all sliced configs; config `A` unchanged. **`n_wfg_t` with `--dedup` = number of WFGs after dedup.** Default off, so old runs stay reproducible. TF x DF of a keyword = global value over the 41-CVE B5 corpus after merging variants, `data/b5/kw_scores.csv` (generated by `keywords_tfdf.py --score-kw data/b5/kw5.txt data/keywords.txt --score-out ...`; `keywords.txt` sha1 checked unchanged before and after: 90dee3c7...); a keyword that is not a corpus token (`strcpy`) scores 0.
**`--tag`** (kw5, kw5_o2, kw27_o2): matrix path `results/matrix/<tag>/<config>/`, log `a4_<tag>_<config>.log`, parts dir `_parts_<tag>`, new last column `tag` in `a4_wfg_gen_time.csv` and `a4_weight_check.csv` (old rows: empty tag = kw5, no dedup; merge key now includes the tag). Without `--tag` the paths are the legacy ones. `--dedup` without `--tag` is refused. The WFG cache of a dedup run is separate (`<config>_<kw>_o2`). New options `--gen-csv/--wc-csv/--kw-scores`.
**How it was written without touching the running Phase 13:** `run_vd.py` is re-read by the parent every time it starts a worker, so it was NOT edited; the changes are in `scripts/run_vd_new.py` (copy). Phase 15 driver `scripts/run_phase15.sh` copies it over `run_vd.py` only after Phase 13 has ended (old version kept as `run_vd_pre_o2.py`).
**Tests (scratch cache and outputs; logs, matrices and score copies in `results/logs/o2_test/`):**
1. `--dedup` off, first 5 CVE, 6 configs, tag `test0`: 168 rows; `method, sim_v, sim_p, n_wfg_t, blind` identical to `results/scores.csv` in 168/168 rows (only `time_s` differs). 
2. `--dedup` on, tag `test_o2`: T WFG 116 -> 86 (mean 4.14 -> 3.07), V 118 -> 88, P 124 -> 94 (28 pairs; same for every sliced config). `n_wfg_t` of the 28 ASW_fix rows equals the number of distinct root nodes computed independently by `b5_roots.py` (28/28). Examples: CVE-2014-0221 9 -> 5 (4 roots outside the CFG merged), CVE-2015-0205 1.0.1 6 -> 5. `(sim_v, sim_p)` of the first 5 CVE (kw5) did not change in A, ASW_fix and ASW_fix_diff (0/28 rows each): ties 21 and 10, as before. This is a property of these 5 CVE, not a general result.
**Collision check (item 2), all 7 versions:** no function of `dataset.csv` has a lower-case twin (0) and none has more than one func file in its source file in any version. Case-only twins exist but are the same 6 pairs in every version: `bn_rand.c` BN_rand_range/bn_rand_range, `bss_bio.c` BIO_nread/bio_nread, BIO_nread0/bio_nread0, BIO_nwrite/bio_nwrite, BIO_nwrite0/bio_nwrite0, `err.c` ERR_load_strings/err_load_strings. Because `extract_func` lowercases function names in file names, each pair has two func files with the same lower-case name (different start lines) and only the CFG directory keeps the case; `find_t_files` would raise (2 candidates) if a dataset function were one of them. Other repeated names in the func dirs (13-17 per version, e.g. `main` in tests, `int_rsa_verify`, `rc4`) differ in start line within the same file (`#ifdef` variants), same spelling, not case-only. Limit for the report: a CVE on one of the 6 pairs (or on a function defined twice in a file) cannot be handled by name; none is in the dataset.
**Time estimate with O2** (`b5_cost_model.py` with `B5_DEDUP=1`, stdout `results/logs/b5_cost_model_o2.txt`; same calibration x1.27): kw5 + dedup about 0.15 h wall with `--jobs 3` (CPU 0.30 h x 1.27); `keywords.txt` + dedup about 0.8 h wall (CPU 1.46 h x 1.27 = 1.9 h) instead of 24 h without O2. The model is calibrated on small functions and has not been validated on dedup runs; the first-5 test (6 configs, cold cache, `--jobs 2`) took 53 s with dedup against 99 s without.
**Phase 15 driver** (tmux `a4_phase15`, started 19:22, log `results/logs/phase15_driver.log`): waits for `a4_kw5_full.end`, then checks `EXIT=0` in the Phase 13 parent log, `a4_rows_check.py scores_kw5.csv 834` (header, 834 rows, no empty value, no duplicate key, 6 configs on the same pairs), `keywords.txt` sha1 and `scores.csv == first5_kw5_backup/scores.csv`; merges `run_vd_new.py`; runs (1) kw5 + `--dedup --tag kw5_o2 --jobs 3` -> `scores_kw5_o2.csv`, (2) `--keywords team/data/keywords.txt --dedup --tag kw27_o2 --jobs 3` -> `scores.csv` (the 168 first-5 rows of kw5 are replaced by the 834 official rows; their copy is `results/logs/first5_kw5_backup/scores.csv`). It stops at the first failed check.
Not done: A5, A6, B4, B6. `git status data/wfgs`: clean.

## O2 limits: roots outside the CFG, ties, case-only twins (2026-12-15, count only; the O2 rule is NOT changed)
Script `scripts/b5_o2_limits.py` (python2, counts only: original `sensitive_parse` + `build_CFG` + `find_bid_by_fixedline`, no WFG, no clang; run with `nice` while Phase 13 runs). Output: `results/logs/b5_o2_limits_kw5.tsv`, `b5_o2_limits_kw27.tsv`. Self-checks: function counts (139 T, 48 V+P) and `out = comment + code` (exit 1 otherwise); the totals of roots outside the CFG equal those of `b5_roots_summary.txt` (kw5 315 + 102, keywords.txt 1067 + 358).

**1. Root lines outside the CFG, split.** A root line outside the CFG belongs to the single "FULL" group of the O2 rule, so the whole group becomes one whole-graph WFG whatever it contained. `comment` = after removing `/* */` and `//` comments no keyword matches the line any more (the keyword was only in a comment); `code` = a keyword still matches in the code part.
| set | role | root lines | outside CFG | comment | code | code share of the outside roots |
|---|---|---|---|---|---|---|
| kw5 | T | 1377 | 315 (22.9%) | 198 | 117 | 37.1% |
| kw5 | V+P | 467 | 102 (21.8%) | 64 | 38 | 37.3% |
| keywords.txt | T | 4818 | 1067 (22.1%) | 745 | 322 | 30.2% |
| keywords.txt | V+P | 1698 | 358 (21.1%) | 246 | 112 | 31.3% |
So about 1/3 of the roots outside the CFG are NOT comments (earlier A0 note "all comments" was for the first 5 CVE, kw5; it does not hold on the whole dataset). First 10 code examples (kw5; the full list of 155 / 434 code lines is not stored, only the first 10 per set, in the `.tsv`): `ssl23_get_client_hello` 1.0.1s (CVE-2014-3511) lines 557-583 (`ssl3_free(s);`, `memcpy(s->packet, buf, n);`, `s->s2->rbuf_left = n;` ...), `ssl3_send_client_key_exchange` 1.0.0 (CVE-2014-3470) line 2088 `unsigned char tmp_buf[...]`, 2148 `memcpy(p, enc_ticket->data, ...)`, 2156, 2160 `free(authp->data);`. First 10 for keywords.txt: `tls_decrypt_ticket` signature line `int sesslen, SSL_SESSION **psess)` (1.0.1s, 1.0.2), `ssl23_get_client_hello` lines `while (p <  s->packet+s->packet_length)`, `s->client_version=(v[0]<<8)|v[1];`, `if (FIPS_mode() && (s->version < TLS1_VERSION))` (T 1.0.0, V and P). Mechanism NOT checked here. Plausible but unverified: code under `#ifdef` that the build does not compile (1.0.1s is `no-ssl2`), continuation lines of a signature or of a multi-line statement that the CFG dump does not attribute to a node. **Limit of the O2 rule (reported, rule unchanged):** all roots outside the CFG, comment or code, are merged into ONE whole-graph WFG, and the original code gives that WFG a whole graph with weights from the representative root; a real code line that the CFG does not cover therefore does not get its own local WFG. The whole-graph WFGs are also the expensive ones in `compare_wfg`.

**2. Tie-breaking of O2 (decided by the smallest line number).** The score of a line is the sum of the global TF x DF (`data/b5/kw_scores.csv`) of all keywords that match it. **Correction of the premise:** not every kw5 word without a place in the B5 top lists scores 0. In the corpus: buf 1764, free 585, memcpy 10, read 9, **strcpy 0** (only `strcpy` is absent). Because `memcpy` and `read` score only 10 and 9, any line with `buf` or `free` beats them. Tie = a group with >= 2 root lines in which >= 2 lines share the highest score; then the smallest line number is kept. `all-zero` groups (every line scores 0): 0 in both sets.
| set | role | groups (root nodes + FULL) | groups with >= 2 root lines | decided by a tie | tie / groups with >= 2 lines | tie / all groups |
|---|---|---|---|---|---|---|
| kw5 | T | 891 | 192 | 136 | 70.8% | 15.3% |
| kw5 | V+P | 308 | 65 | 46 | 70.8% | 14.9% |
| keywords.txt | T | 2476 | 907 | 354 | 39.0% | 14.3% |
| keywords.txt | V+P | 897 | 318 | 122 | 38.4% | 13.6% |
Of the ties, 32 (T) and 12 (V+P) with kw5, 54 and 19 with keywords.txt are in the FULL group. Reading: only about 14-15% of all groups have a tie-decided representative (most groups have one root line), but where O2 actually chooses between lines (>= 2 roots) the choice is decided by the line number in 71% (kw5) and 39% (keywords.txt) of the groups. With kw5 the scores are nearly flat (two common words), so O2 there is close to "keep the first line of the node"; with keywords.txt the TF x DF weights matter more. The tie rule (smallest line) is therefore not a small detail for `scores_kw5_o2.csv`. Not changed; this is a limit to state in the report.

**3. Case-only function-name twins (limit of `extract_func`).** `extract_func` writes the function name in lower case in the func file name, so two functions that differ only in case in the same source file share one lower-case name. These 6 pairs exist in every one of the 7 versions: `crypto/bn/bn_rand.c` BN_rand_range / bn_rand_range; `crypto/bio/bss_bio.c` BIO_nread / bio_nread, BIO_nread0 / bio_nread0, BIO_nwrite / bio_nwrite, BIO_nwrite0 / bio_nwrite0; `crypto/err/err.c` ERR_load_strings / err_load_strings. The CFG dir keeps the case, the func dir does not, so `find_t_files` (case-insensitive since the fix) would raise "2 candidates" for them. None of the 24 dataset functions is among them (checked, item 2 of the previous section), so nothing in the results is affected; the report states it as a limit of the extractor.

Not done: no change to `run_vd_new.py`, `run_vd.py`, `keywords.txt` or the O2 rule. Phase 13 and the Phase 15 driver untouched (tmux `a4_kw5_full`, `a4_phase15`).

## B4: cross-check sample (2026-12-17)

Command: `python3 -I team/scripts/b4_sample.py` (python 3.8.10). `SAMPLE_SEED = 42` (random part), `SHUFFLE_SEED = 20261217` (row order of the sheet). `labels.csv` not modified (sha1 80f73c015723cb8ed714b535d1977d9834f55aa3 before and after).
- Population 139 pairs (`t_present=1`, sorted by (cve, version)); random part 28; purposive part 20 (8 manual + 11 reviewed = all 12 tier-2 rows, + CVE-2014-3572 1.0.1i); 3 pairs in both -> **45 rows** in the sheet (25 random only, 3 both, 17 purposive only).
- Outputs: `data/crosscheck_for_C.csv` (columns cve, version, src_file, function, t_file, v_file, p_file, diff_file, label, note), `data/crosscheck_key.csv` (cve, version, group, in_purposive; group=random for the 3 overlaps), `data/crosscheck_diffs/` (18 CVE, `git diff -U10 <first commit>^ <fix_commit> -- src_file`), `data/crosscheck_bundle.tar.gz` (101 files: sheet, `docs/crosscheck_guide.md`, T/V/P/diff files; `func/` is not in git, so C needs the bundle).
- Checks: a second run gives identical sheet and key; a sheet with labels is not overwritten; the bundle opens with no missing file and no label, key, results or script file. T func files: 127/139 equal the git body, 12 differ only by macro lines before the function; none moved to another file.
- Oscillating rows (`labeling_notes.md` section 3): all 6 are in the sheet: 5 by the random draw, CVE-2014-3572 1.0.1i added to the purposive part before sending (first version of the sheet had 44 rows and was not sent). Probability of 5 or more of 6 by chance 0.0013; details in `labeling_notes.md` section 11.
- Scoring later: `python3 -I team/scripts/b4_agree.py <file from C>` (agreement and Cohen's kappa, random and purposive separately, disagreements). Tested with synthetic data: kappa 0.583 and 0.286 as computed by hand; blank, bad value, missing, duplicate and extra rows exit 1.
- Blindness: `labels.csv`, `results/`, `labeling_notes.md` and this log are in git, which C can read; the guide asks C not to open them and to say if they saw `labels.csv` before. Do not commit `crosscheck_key.csv`, `b4_sample.py`, `labeling_notes.md` (section 11) or this log section until C has returned the labels.

### B4 follow-up: C's labels, correction, date screen, scope check (2026-12-20)

No `scores*.csv` file was opened in this part (owner instruction); only `labels.csv`, `labels_detail.csv`, `dataset.csv`, `crosscheck_*` and `~/openssl-git`.
- **C's file** `data/crosscheck_C_labels.csv` (not edited): 45 rows, same pairs and order as the sheet, columns other than `label`/`note` unchanged, no empty label, 45/45 notes, no NA, CRLF line ends (read by `csv`). `python3 -I team/scripts/b4_agree.py team/data/crosscheck_C_labels.csv --drop <5 oscillating random rows>` (stdout in `results/logs/b4_agree.txt`): random 27/28 = 96.4%, kappa 0.900; random without the 5 oscillating rows 22/23 = 95.7%, kappa 0.832; purposive 20/20 and purposive-only 17/17, kappa 1.000. One disagreement: CVE-2014-3509 1.0.2. `--drop` was added to `b4_agree.py` for the sensitivity run (tested: n=8, kappa 1.0, p_e 0.531 as by hand; a pair outside the random part exits 1).
- **Correction CVE-2014-3509 1.0.2: 1 -> 0** (owner approved). Cause: the fix is add-only (`if (!s->hit)` around the EC point format update); in 1.0.2 the update moved to the static helper `ssl_scan_serverhello_tlsext`, so rule v3 found no A line in T. New input `labels/corrections.csv` and rule 10 in `label.py` (applied after manual overrides; pair must match exactly one row, automatic label 0/1, not NA, not equal to the corrected one, not in manual or reviewed; otherwise exit 1). 10 synthetic cases pass. Re-run of the reproduce command: exactly one row of `labels.csv` and of `labels_detail.csv` changed; label 1: 105 -> 104, label 0: 34 -> 35; a second run gives identical files and stdout (`results/logs/b3_run_corrected.txt`). `labels.csv` sha1 is now b782142af0231e1683f6a3f12e7af533cf6faff9 (was 80f73c01...).
- **Date screen** `scripts/b4_date_screen.py` (`results/logs/b4_date_screen.txt/.csv`): label 1 with tag after the fix date: 0 rows (before the correction exactly 1: the 3509 row); label 0 with tag before the fix date: 3 (CVE-2015-0205 1.0.0, 1.0.0c, 1.0.1, hand labels, C agreed); same day: 3. All 104 label-1 rows have a tag before the fix date, so the screen says nothing about them.
- **Scope check of the add-only label-1 rows** (rule in `labeling_notes.md` section 11, written before reading any code): `scripts/b4_scope_check.py`. 41 rows rest on "add-only, A not applied" (per version 8 / 9 / 11 / 6 / 1 / 6 for 1.0.0 / 1.0.0c / 1.0.1 / 1.0.1i / 1.0.1s / 1.0.2). 5 at 1.0.2 and 23 at the older versions read with the rule: **all 28 keep label 1**, none NA, no "guarded code absent in this version" case; 13 more were in C's blind sheet and agree. 15 of the 23 older rows have a source file byte-identical to 1.0.1a (same git blob), which fixes the answer mechanically. Result: 41/41 add-only rows examined (28 by the rule, 13 by C); only 3509 / 1.0.2 was wrong. Proposal only; `corrections.csv` still has one row.
- **Not committed by me** (owner commits): `team/scripts/label.py`, `b4_agree.py`, `b4_sample.py`, `b4_date_screen.py`, `b4_scope_check.py`, `team/labels/corrections.csv`, `team/data/labels.csv`, `team/results/labels_detail.csv`, `team/data/crosscheck_*` (not `crosscheck_bundle.tar.gz`), `team/docs/labeling_notes.md`, `setup_log.md`, `progress.md`. Not: logs, `__pycache__`. Bundle and sheet: C has answered, so the key and the sampling script are no longer secret.

### Errors met in the B4 session (2026-12-17 to 2026-12-20) and how they were fixed

| What happened | Cause | Fix / evidence |
|---|---|---|
| First sheet for C had 44 rows and lacked CVE-2014-3572 1.0.1i (the sixth oscillating row of `labeling_notes.md` section 3) | The purposive part was fixed at 19 pairs in the instruction; section 7 had committed B4 to all 6 oscillating rows | Added before anything was sent: `EXTRA_PURPOSIVE` in `b4_sample.py`, sheet rebuilt (45 rows); random part checked unchanged (same 28 pairs, independent redraw) |
| Bundle check listed "forbidden files" that were only function files | My filter `_key` matched `..._key_exchange` in function names | Re-checked with exact file names: 0 forbidden files; the check script was a scratch tool, not a repo file |
| `label.py` correction report printed a placeholder `?->0` | Old label not stored when the report line was first written | Fixed before the real run (`done` list); real run prints `CVE-2014-3509 1.0.2 1->0` |
| Scratch test directory (synthetic data for `b4_agree.py`) was gone the next day | The scratchpad is cleaned between days | Recreated the data and re-ran the tests (kappa 0.583 / 0.286 / 1.0; error cases exit 1); nothing under `team/` was affected |
| Wrong word in the 3194 row of the notes table and an overstated line in `progress.md` ("`a4_rows_check.py` passed") | Typing slips while writing | Both corrected; the progress line now says the PASS is the driver log of 2026-12-15, not rerun |
| One label was wrong: CVE-2014-3509 1.0.2 (rule v3 looks only inside the body of T; the patch code moved to a helper) | Limit of rule v3, found by C's blind labels | Correction mechanism + scope-check of all 41 add-only label-1 rows (section above); `labeling_notes.md` section 11 |
| Blindness is not guaranteed | `labels.csv`, notes and logs are in git; `eval.py` of C reads `labels.csv` | The guide told C not to open them and to say if they had; the returned file does not say; reported as a limit |

State at the end of the session: no tmux session, no background job; `git status data/wfgs` clean (0 lines); `labels.csv` sha1 b782142af0231e1683f6a3f12e7af533cf6faff9; `keywords.txt` unchanged; no `scores*.csv` opened in this part; no `git add/commit/push/reset/clean` run.

## C — C1 trên Windows

- Giữ giao diện CLI và schema hiện có. Bổ sung kiểm tra tiêu đề CSV trùng,
  đọc CSV ở chế độ nghiêm ngặt và so sánh F1 bằng phân số khi chọn ngưỡng.
- Ghi đủ hai CSV vào thư mục tạm trước khi thay thế từng file đầu ra.
  Mỗi lần thay thế là nguyên tử ở mức file.
- Kiểm thử bằng Python 3.14.3 qua `py -B -m unittest discover -s team/scripts/tests -v`.
  Bộ kiểm thử có đáp án tính tay, 150 cặp tổng hợp, trường hợp CSV lỗi,
  và kiểm tra chạy lại với thứ tự dòng thay đổi.
- Lần chạy với CSV chính thức còn chờ đầu vào của A và B.

## C — C2 trên Windows

- Máy có Python, Java và Pygments. PMD CPD chưa có sẵn trên PATH. Bản hiện tại
  dùng phương án dự phòng Pygments và `SequenceMatcher(autojunk=False)`.
  Khi trình bày kết quả, gọi phương pháp này là token baseline.
- Script mặc định đọc `team/data/dataset.csv`, `team/data/labels.csv` và
  `team/data/vuln/<CVE>/{V.c,P.c}`. Mỗi hàm kiểm thử nằm trong
  `team/data/func/<version>/` theo tên `<basename>#<size>#<function>#<line>.c`,
  `<function>.c` hoặc `<src_file>/<function>.c`. Nếu thiếu tệp hoặc có nhiều
  ứng viên, script dừng và báo cặp xảy ra lỗi.
- Chạy C2 bằng `py team/scripts/baselines/token_sim.py` trên Windows hoặc
  `python3 team/scripts/baselines/token_sim.py` trên Linux. Hai hệ điều hành
  cần có Pygments trong môi trường Python đang dùng. Có thể chỉ định
  `--data-dir` và `--scores`.
- C2 tính điểm cho các cặp có `t_present=1`, kể cả cặp có nhãn `NA`.
  C1 loại nhãn `NA` khi chấm. Trường `n_wfg_t` để trống vì C2 không sinh WFG.
- Chạy C2 sau khi A ghi xong scores.csv để tránh hai tiến trình cùng sửa CSV.
  C2 giữ các dòng của phương pháp khác và thay nhóm `method=token` sau khi
  tính thành công toàn bộ điểm.
- Kiểm thử trên hàm C tự tạo đạt yêu cầu và C1 đọc được CSV đầu ra. Lệnh
  `py -B -m unittest discover -s team/scripts/tests -v` cho kết quả 10/10.

## C — C3 tích hợp kết quả VUDDY-style

- CSV điểm đầu vào cần các cột `cve,version,sim_v,sim_p,time_s`. Hai điểm
  nhận `0` hoặc `1`. `time_s` là thời gian chấm cặp do bước sinh điểm cung
  cấp, tính bằng giây. C3 yêu cầu đủ điểm cho các cặp có `t_present=1`,
  kể cả khi nhãn là `NA`.
- Trên Windows, chạy
  `py team/scripts/baselines/vuddy.py --input <duong-dan-CSV-diem>`.
  Trên Linux, dùng `python3` với cùng script và tham số. Có thể dùng
  `--labels` và `--scores` để chọn đường dẫn riêng.
- Chạy lệnh sau khi các tiến trình ghi điểm khác kết thúc. Script thay các
  dòng `method=vuddy`, ghi `config=default`, giữ các dòng của phương pháp
  khác rồi thay file đích sau khi ghi xong. Chạy C1 để tính metrics.
- Chế độ mặc định sinh fingerprint trên các cặp hàm do nhóm chọn.
  Dùng Tree-sitter C để bỏ comment và chuẩn hóa tham số, biến cục bộ, kiểu
  dữ liệu và tên lời gọi trực tiếp. Băm chuỗi token bằng MD5 để tính điểm
  nhị phân. Chế độ `--input` đọc điểm đã tính.
- Môi trường kiểm thử dùng `tree-sitter==0.27.0` và
  `tree-sitter-c==0.24.2`. Lệnh chạy trong `team/docs/experiments.md`.
- Lệnh kiểm thử `py -B -m unittest discover -s team/scripts/tests -v`
  đạt 13/13 với Tree-sitter C. C3 sinh đủ 139 dòng trên bộ dữ liệu từ
  commit `2036fdf`. Bộ phân tích phục hồi cú pháp trong 45 tệp hàm riêng biệt.

### C — nhãn dùng cho metrics và hình của C (ghi bởi A, 2026-12-20)

- `team/results/person_c/metrics.csv`, `acc_by_version.csv`, `b1_bootstrap.csv`, `b2_*.csv`
  và các hình trong `team/results/person_c/figs/` ở commit `22a886b` được tính trên
  `labels.csv` cũ (sha1 `80f73c01…`, commit `2036fdf`), chưa phải `labels.csv` hiện tại
  (`b782142a…`). Hai bản khác đúng 1 dòng: `CVE-2014-3509,1.0.2` từ `1,1,auto` thành
  `1,0,manual` (commit `5b595d2`).
- Kiểm chứng: chạy `eval.py` với labels cũ cho 16 dòng đều có trong `metrics.csv` của C;
  với labels mới cả 16 dòng đều khác.
- Các số này chưa dùng cho báo cáo. Chờ C chạy lại `eval.py`, `experiments.py`, `plots.py`
  trên `labels.csv` `b782142a…`.

## A5: timing table (E4) and A0-new summary on the official run (2026-12-20)

Script `team/scripts/a5_timing.py` (python3, read-only on inputs; does NOT rerun `run_vd.py`) -> `team/results/a5_timing.csv` (67 rows in the first run, 91 after the update below; columns `section,item,config,role,n,median_s,mean_s,min_s,max_s,total_s,note`) and the tables printed to stdout (copy: `team/results/logs/a5_timing.txt`).
Run: `python3 -I team/scripts/a5_timing.py` (about 3 min: the A0-new part calls the python2 helper `slice` for 3373 WFG files). Exit 0, `CHECKS PASS`. Checks inside the script: medians equal the rule's numbers (build n=6 389.05; extract_cfg n=7 1.9; extract_func n=6 991.1); `a4_wfg_gen_time.csv` tag `kw27_o2` has 139/24/24 rows per config for T/V/P and no cached row; `scores.csv` 834 rows and no empty `time_s`; `time_s` equals the matrix `time_s` for all 834 rows and every matrix has `tag=kw27_o2`; number of WFG slots in the matrix = rows of `a4_weight_check.csv` for tag `kw27_o2`, ASW_fix (7797); zero-weight code nodes recomputed from the WFG files = `n_code_w0` of `a4_weight_check.csv` (22138).

**1. CFG extraction per version** (`timing.csv`; rows with note `stall`, `INVALID`, `FAILED` excluded: 5 of 38 rows; 33 used). Seconds on this VM:

| version | cfg files | build -j1 | extract_cfg | extract_func |
|---|---|---|---|---|
| 1.0.1a | 5584 | 388.8 | 2.0 | 995.5 |
| 1.0.0 | 5299 | 360.2 | 1.8 | 928.0 |
| 1.0.0c | 5301 | 364.0 | 1.8 | 934.2 |
| 1.0.1 | 5584 | stall (excluded) | 1.9 | 997.8 |
| 1.0.1i | 5607 | 389.3 | 1.9 | 986.7 |
| 1.0.1s | 5583 | 391.4 | 1.9 | stall (excluded) |
| 1.0.2 | 5988 | 470.5 | 2.2 | 1352.1 |
| **median** (n) | | **389.05** (6) | **1.9** (7) | **991.1** (6) |

CFG extraction (`build` + `extract_cfg`) = median 390.9 s for a median of 5584 CFG files = **0.070 s per CFG**. `extract_func` is a separate, slower step (it is not part of the paper's pipeline as we run it).

**2. WFG generation, official run (`a4_wfg_gen_time.csv`, tag `kw27_o2`, O2 dedup, 139 pairs).** One row = all WFGs of one function. Mean seconds per function / per WFG:

| config | T (139 fn, 2482 WFG) | V (24 fn, 433 WFG) | P (24 fn, 466 WFG) |
|---|---|---|---|
| A (full graph) | 0.032 / 0.032 | 0.033 / 0.033 | 0.034 / 0.034 |
| AS | 2.246 / 0.126 | 2.220 / 0.123 | 2.569 / 0.132 |
| ASW_orig | 2.116 / 0.119 | 2.232 / 0.124 | 2.561 / 0.132 |
| ASW_fix | 2.380 / 0.133 | 2.360 / 0.131 | 2.732 / 0.141 |
| ASW_fix_diff | 2.592 / 0.145 | 2.562 / 0.142 | 2.930 / 0.151 |
| ASW_fix_diff_e01 | 2.603 / 0.146 | 2.590 / 0.144 | 2.986 / 0.154 |

Median per function (ASW_fix, T): 0.653 s (the mean is 3.6x larger: a few functions have many roots). Sliced WFG costs about 4x a full-graph WFG per graph (it calls `clang -cc1 -dump-tokens` per function and slices per root). The V x P copy test of the diff configs (`role=VxP`, 24 CVE, 14796 cells) took 286.6 s (eps 0) and 288.2 s (eps 0.01) in total, median 4.7 s per CVE. V and P are generated once per CVE (24), not once per pair (139), so the total generation time of the run is the sum of the rows, not rows x versions.

**3. Compare one pair** (`scores.csv` `time_s` = `sim_v` + `sim_p` for one (CVE, version) pair; WFG generation not included; 139 pairs per config):

| config | median s | mean s | max s | WFG pairs (sum) | s per WFG pair |
|---|---|---|---|---|---|
| A | 0.176 | 0.394 | 3.114 | 278 | 0.1968 |
| AS | 4.141 | 11.046 | 134.005 | 165883 | 0.00926 |
| ASW_orig | 4.267 | 11.418 | 139.356 | 165883 | 0.00957 |
| ASW_fix | 4.288 | 11.438 | 135.487 | 165883 | 0.00958 |
| ASW_fix_diff | 2.088 | 8.167 | 123.714 | 103233 | 0.01100 |
| ASW_fix_diff_e01 | 1.477 | 7.405 | 119.400 | 96439 | 0.01067 |

"WFG pairs" = cells of `M_V` + `M_P` in the matrix json. The full graph is one big pair (0.197 s) while a sliced pair is 0.0096 s, but one (T; V, P) pair has about 1190 sliced WFG pairs on average (165883 / 139), so the time per function pair is about 24x larger for sliced configs (median 4.29 s vs 0.18 s). Diff configs compare fewer cells (V', P' only), hence the lower time; the VxP copy test (item 2) is extra cost of those configs and is not in `time_s`.

**4. Ratios (ours; the only thing to compare with Tables VI-VII of the paper, since hardware differs: paper Xeon E5-2630, 64 GB RAM; here a Ubuntu 20.04 VM shared with the desktop).**
- WFG generation of one T function (ASW_fix, mean 2.38 s) / CFG extraction per function (0.070 s): 34.0.
- compare one pair (ASW_fix, mean 11.44 s) / WFG generation of one T function (2.38 s): 4.8.
- compare one pair (ASW_fix) / CFG extraction per function: 163.4.
- compare one pair, A / ASW_fix: 0.034. compare one pair, ASW_fix_diff / ASW_fix: 0.714.
- **(Superseded by "A5 update" below: the owner typed the paper numbers into `team/data/paper_timing.csv`, and "CFG extraction" on our side was redefined.)** Before that update: the numbers of the paper's Tables VI-VII were not in the repo or in the docs, and I did not reproduce them from memory. `a5_timing.py` reads them from the optional file `team/data/paper_timing.csv` (columns `item,value,unit,source`) if the owner creates it; without it the paper columns stay empty. The ratios above are computed from our side only. When the numbers are typed in, the owner has to decide which paper quantity matches which of our ratios (per project vs per function).

**5. A0-new and root outside CFG, official run (tag `kw27_o2`, ASW_fix; `a4_diag.py a0` is hard-wired to the old first-5 matrix, so the same logic is re-implemented in `a5_timing.py` on `matrix/kw27_o2/ASW_fix`).**
- WFG slots (T + V + P per pair): 7797 = rows of `a4_weight_check.csv` (tag `kw27_o2`, ASW_fix). Unique WFG files: 3381 (3373 with a root line, 8 whole-graph files with root -1).
- **A0-new:** nodes with at least one line in S (slicing weight > 0): 40075 checked, **0 violations** (weight not in (0, 1]; expected 0). Code nodes with weight 0 in `a4_weight_check.csv`: 22138 of 115435 code nodes (slots); this is by design (node has code but no line of S), not a violation.
- **Root line outside the CFG:** 122 of 3373 WFG files with a root line (3.6%), 278 of 7797 slots (3.6%); by role (files) T 90, V 15, P 17. **Comment line** (starts with `/*`, `*` or `//`): 96 files / 217 slots; **code line**: 26 files / 61 slots. Of the 22138 zero-weight code nodes, 17272 are in these whole-graph WFGs (all weights 0 since no line gets a slice weight) and 4866 elsewhere.
- Code lines outside the CFG (examples, from the printed list): `n2s(sdata, ...)`, `bn_correct_top(c);` (macro expansions with no CFG block), `if (num > (int)sizeof(ebcdic_buf))` (inside `#ifdef CHARSET_EBCDIC`, not compiled), `ret->s2->challenge=NULL;`. So the first-5 statement "all are comments" (34/151) does not hold on the full dataset: 26 of 122 files (21%; 61 of 278 slots, 22%) are code lines.
- Limit of the comment test: it only looks at the first characters of the line, so a line inside a multi-line comment that does not start with `*` would be counted as code; only the first 15 of the 26 code lines are printed (`logs/a5_timing.txt`); those are macro calls or `#ifdef`'d code, none looks like prose; the other 11 were not read.

**Findings while writing the script (no data changed).** (1) `a4_lib.staged_source` matches the function name case-sensitively, but `run_vd.py` finds T case-insensitively (case-only twins, e.g. CFG `BN_GF2m_mod_inv` -> function file `bn_gf2m_mod_inv`): `a5_timing.py` wraps it in-process, `a4_lib.py` is untouched. (2) `L.load_rec` reads `matrix/<config>` (old runs, no dedup), not `matrix/kw27_o2/<config>`; my first run used it and the check failed on `tag None` / `time_s` mismatch; fixed by reading `matrix/<tag>/<config>`. (3) My first "WFG pairs" column used the wrong matrix and gave 64056 for AS; the 165883 above is from the official matrix.
`git status data/wfgs`: clean (checked at the end of the session). `keywords.txt` sha1 90dee3c7... unchanged; `scores.csv` not modified.

### A5 update: paper numbers, new definition of "CFG extraction", implied WFG pairs (2026-12-20)

Changes (owner request): (1) `team/data/paper_timing.csv` (`item,value,unit,source`, 7 rows typed by the owner from the paper, OpenSSL-1.0.2: Table VI cfg_extraction 9000 s / 12668 functions, wfg_formalization 564 s / 3617 graphs (text Sec. V-E says 563 s), Table VII compare_two_functions VD 0.49 s and CPD 0.399 s, Sec. V-E compare_two_wfgs 0.088 s); Source of the paper numbers: đọc từ bài báo trang 2014 (Bảng VI, VII, Mục V-E), đối chiếu 20/12 (owner); `a5_timing.py` only reads them and fails if an item is missing. (2) "CFG extraction" on our side = **build + extract_cfg + extract_func** (the step that corresponds to the paper's `clang -ast-dump` pass); the old definition (build + extract_cfg) is kept in `a5_timing.csv` (`section=cfg_extraction_old`) for comparison. (3) New output: implied WFG pairs per function pair. Rerun: `python3 -I team/scripts/a5_timing.py` -> exit 0, `CHECKS PASS`, 91 rows; stdout copy `team/results/logs/a5_timing.txt` (overwritten, the first run is superseded). `run_vd.py` not rerun; `scores.csv` not modified.

**CFG extraction, new definition** (only versions with all three steps valid: 1.0.1 and 1.0.1s are out because of `stall`, so n = 5):

| version | build+extract_cfg+extract_func (s) | cfg files | s per CFG |
|---|---|---|---|
| 1.0.1a | 1386.3 | 5584 | 0.2483 |
| 1.0.0 | 1290.0 | 5299 | 0.2434 |
| 1.0.0c | 1300.0 | 5301 | 0.2452 |
| 1.0.1i | 1377.9 | 5607 | 0.2457 |
| 1.0.2 | 1824.8 | 5988 | 0.3047 |
| **median** | **1377.9** | 5584 | **0.2468** |

Old definition (kept): median 391.0 s over 6 versions (median of per-version sums; the first run's 390.9 s was the sum of per-step medians), 5583 CFGs, 0.0700 s per CFG. Per-version rows are in `a5_timing.csv` (`section=cfg_extraction_ver`).

**Ours vs paper** (paper = OpenSSL-1.0.2; ours = ASW_fix, tag `kw27_o2`, 139 pairs; hardware differs: paper Xeon E5-2630 64 GB, ours a VM, so only the dimensionless rows mean something):

| quantity | paper | ours (median of versions) | ours (1.0.2 only) |
|---|---|---|---|
| CFG extraction per CFG / function (s) | 0.7105 | 0.2468 | 0.3047 |
| WFG generation per WFG (s) | 0.1559 | 0.1333 | 0.1333 |
| compare two WFGs (s) | 0.0880 | 0.00958 | 0.00958 |
| **compare two functions, VD, mean (s) (main)** | 0.490 (average, Sec. V-E) | **5.719** | **5.719** |
| compare two functions, VD, median (s) (secondary) | (paper value is an average) | 2.144 | 2.144 |
| **implied WFG pairs per function pair** | **5.57** (CPD 4.53) | **596.7** | 596.7 |
| gen per WFG / CFG extraction per CFG | 0.219 | 0.540 | 0.437 |
| compare two WFGs / gen per WFG | 0.564 | 0.072 | 0.072 |
| **compare two functions (mean) / CFG extraction per CFG (main)** | 0.690 | **23.2** | **18.8** |
| compare two functions (median, secondary) / CFG extraction per CFG | 0.690 | 8.7 | 7.0 |

How ours is computed: WFG generation per WFG = sum of `gen_s` / sum of `n_wfg` of the T rows (2482 WFGs); compare two WFGs = sum of `time_s` / number of matrix cells (`M_V` + `M_P`, 165883); compare two functions = mean `time_s` / 2, because one `time_s` holds two function comparisons (T x V and T x P). **The main comparison uses the mean**: Sec. V-E of the paper states "average time of comparing any two functions" (owner, 20/12), so the paper's 0.49 s is an average. The median (2.144 s) is kept only as secondary information on the skew of our distribution (the mean is 2.7x larger: a few functions with hundreds of WFG pairs, max `time_s` 135 s); it is not compared with the paper; the paper's 12668 / 3617 are the paper's own counts.

**Implied WFG pairs per function pair** = (compare two functions) / (compare two WFGs). Paper: 0.49 / 0.088 = 5.57 (CPD: 0.399 / 0.088 = 4.53). Ours per config: A 1.0 (one full-graph pair), AS 596.7, ASW_orig 596.7, ASW_fix 596.7, ASW_fix_diff 371.3, ASW_fix_diff_e01 346.9. For ours this is the mean number of matrix cells per function pair (cells / 278), so it is the same number by construction, not an independent measurement; for the paper it is derived from two reported values (0.49 s is an average over function pairs, 0.088 s is the time of comparing two WFGs), so it assumes both come from the same kind of pair; ours uses the same kind of quantity (mean over function pairs / mean per WFG pair), so the two implied numbers are comparable.
Reading, as arithmetic only (not tested): ours has a mean of 17.9 WFGs per T function and 18.0 per V function (O2, `keywords.txt`), the paper reports 6.1 WFGs per function after O2 (recorded in `progress.md`). All-pairs would be 6.1 x 6.1 = 37 pairs for the paper and 17.9 x 18.0 = 322 for ours (our implied 597 is higher than 322 because the mean of the products is dominated by large functions, not the product of the means). The paper's implied 5.57 is far below 37, so either the paper's 0.088 s or 0.49 s refers to something other than an all-pairs comparison, or their functions have fewer WFGs than the 6.1 average; I cannot tell which from the numbers. What is solid: **our compare of one WFG pair is about 9x faster than the paper's (0.0096 vs 0.088 s, different hardware), but our function pair needs about 107x more WFG pairs (597 vs 5.57), so one function pair is about 11.7x slower (5.719 vs 0.49 s, mean vs average)**; relative to CFG extraction the compare step is 18.8-23.2x (ours) vs 0.69x (paper). The median-based figures (2.144 s, 7.0-8.7x) are secondary and do not enter this comparison. The number of WFGs per function (keywords.txt gives 17.9, kw5 would give fewer) is the main driver, not the cost of one comparison.

**Different denominators (note for the report).** The paper's 12668 "functions" and our 5584 CFG files (5988 for 1.0.2) are not the same set: our extractor drops 845 CFGs inside `.h` files, 17 overwritten CFGs (bug 13), assembly and macro-generated functions, and only functions compiled with the default `./config` have a CFG (`ENTRY` count for 1.0.2: 6850). So "per CFG" seconds are per-unit values over different sets and cannot be read as the same unit; they are close to each other only if both sets have similar mean function size, which was not checked. Also: the paper's CFG time is for the clang pass over the source; ours is a full `make -j1` under `scan-build` (CFG dump) plus `extract_cfg` plus `extract_func`. See the check below for why `extract_func` belongs to the equivalent step. Both definitions are in the CSV.

### A5 check: does `extract_func.py` call clang? (read-only, 2026-12-20)

Yes, indirectly. `DataPrepare/extract_func.py` has no `-ast-dump` itself; the call chain is `extract_funcs()` -> `extract_func_from_file()` (line 122) -> `get_ast()` (line 143; line 153 `ret = handle_one_file(input_file, temp_file, header_directory)`) -> `handle_one_file()` in `DataPrepare/search_include.py`, which builds and runs the command (`search_include.py:40`):

```
cmd1="clang -Xclang -ast-dump %s -I %s -I %s " % (src_file, top_dir, default_include_dir)
```

It runs once per source file, then loops (up to depth 20, re-running `commands.getstatusoutput(cmd1)`) while clang reports a missing header, adding include directories. The AST dump is then parsed to get each function's name, start line and end line, and the function body is cut out (`extract_func_from_line`) into `<file>#small#<func>#<start>.c`.
Other clang call in `extract_func.py`: line 293 `clang_old --analyze -Xanalyzer -analyzer-checker=debug.DumpCFG ...` inside `extract_ret_cfg()`, marked "Just for test", with a hard-coded `/home/cuilei/...` path; its call in `__main__` is commented out (`#extract_ret_cfg(sys.argv[1])`), so it never runs. `delete_funcs_from_file()` starts with `return`, so it does nothing.

**Conclusion for the report:** the new definition (build + extract_cfg + extract_func) is the equivalent of the paper's extraction step: `extract_func` runs `clang -Xclang -ast-dump` on every source file, which is the AST pass the paper's Table VI measures, while build + `extract_cfg` is the CFG dump (`scan-build` with `debug.DumpCFG`). The old definition (build + extract_cfg) leaves out the AST pass and is kept only for comparison. Limit: our AST pass is made by the original authors' script with its include-retry loop (the loop re-runs clang up to 20 times for a file with missing headers), so its time includes those retries; the paper does not say whether its time does.

### Session summary 2026-12-20 (A5)
Done: `team/scripts/a5_timing.py` -> `team/results/a5_timing.csv` (timing table E4, ours vs paper, A0-new on the official run); `team/data/paper_timing.csv`; check of `extract_func.py` (it runs `clang -Xclang -ast-dump` through `search_include.py`), so build + extract_cfg + extract_func is the equivalent of the paper's extraction step; "compare two functions": mean is the main comparison (paper Sec. V-E: average), median secondary. Details in the three A5 sections above. Not done: nothing of A5 is open except the owner's OK to close it.
Errors met and fixes (all in the script, no data changed): (1) `team/data/versions.txt` does not exist -> version list written in the script and checked against `team/data/cfg/` and `timing.csv`. (2) `a4_lib.staged_source` is case-sensitive but T lookup in `run_vd.py` is not (case-only twins such as `BN_GF2m_mod_inv`) -> wrapped in-process, `a4_lib.py` untouched. (3) `a4_lib.load_rec` reads the old `matrix/<config>`, not `matrix/kw27_o2/<config>` -> the script reads `matrix/<tag>/<config>`; the first run failed its own check (`tag None`, `time_s` mismatch) and gave a wrong WFG-pair count (64056 instead of 165883). (4) First draft of the log said `extract_func` was "our own splitting step, not an analysis" and later "the paper's numbers are not in the repo": both statements replaced after the check and after the owner typed the numbers. (5) `a4_diag.py a0` is hard-wired to the old first-5 matrix, so its logic was re-implemented for `kw27_o2` inside `a5_timing.py`.
`run_vd.py` not rerun; `scores*.csv` not modified; `keywords.txt` sha1 90dee3c7... unchanged; `git status data/wfgs` clean.


### Session summary 2026-12-20 (B6, error analysis, DRAFT)
Done: `team/docs/error_analysis.md` (draft, 7 sections) and the scripts and tables that feed it. Selection criteria were written in the docstring of `b6_select.py` before it ran (K0-K3, seed 20261220). Rules of `b6_extra.py` and `b6_extra2.py` were written in their docstrings before the first run.
Commands (all read-only on official data; `python3 -I` from `~/VulDetector`/`team`):
```
python3 -I scripts/b6_select.py | tee results/logs/b6_select.txt          # 10 cases -> results/b6_cases.csv; recomputed confusion matrices == metrics.csv: PASS
python3 -I scripts/b6_case.py <CVE> <version>                              # run for 13 pairs -> results/logs/b6_cases_detail.txt
python3 -I scripts/b6_ties.py | tee results/logs/b6_ties.txt               # ASW_fix 117/139 ties, ASW_fix_diff 14
python3 -I scripts/b6_tie_mech.py | tee results/logs/b6_tie_mech.txt
python3 -I scripts/b6_drift.py CVE:ver ... | tee results/logs/b6_drift.txt # T-V-P token distance
B6_SCRATCH=<scratch> python3 -I scripts/b6_extra.py | tee results/logs/b6_extra.txt    # 3 min 22 s: error groups, rounding sensitivity (13333 cells, 0 mismatches), label sensitivity
B6_SCRATCH=<scratch> python3 -I scripts/b6_extra2.py | tee results/logs/b6_extra2.txt  # noP without the 6 blind pairs; CVE-2016-2178 raw margin 0.000561
```
Checks: `person_c/scores.csv` vd rows == `results/scores.csv` (834 = 834); `eval.py` rerun into a scratch dir reproduces `metrics.csv` (CR only difference); the `eval.py` threshold rule reproduces `metrics.csv` for 16 rows before any relabelled run. `labels.csv` sha1 b782142a..., `keywords.txt` 90dee3c7..., `scores.csv` b6ea4d23... unchanged; `git status data/wfgs` clean; `tmux ls`: no server.
Errors met and fixes:
1. `a4_lib.staged_source` is case-sensitive (trap 14): `SSL_CTX_new` and `BN_GF2m_mod_inv` raised `cannot find staged source`. Fix: a case-insensitive replacement inside `b6_case.py` only (a4_lib untouched).
2. First `b6_case.py` printed "the first best cell", which is arbitrary when many cells tie. Fix: prefer the tied cell whose WFG contains a patch line; list all tied cells; mark `Z` for all-zero-weight WFGs.
3. `b6_drift.py` first counted changed LINES; the 2015 reformat inflated them (CVE-2016-2178 looked 43 lines away). Fix: count changed TOKENS after removing comments.
4. In `b6_extra.py` my own assertion on the G4 sub-split failed for the FP set (an FP has `sim_v > sim_p`). Fix after the first run: assertion only for FN; recorded as a post-run amendment in the docstring; no group or count changed.
5. First draft of `error_analysis.md` contained claims I had not checked; found by re-reading the data and corrected: `|=` called a `BinaryOperator` (not verified, removed); "7 tied cells" for CVE-2014-3572 was the `ASW_fix` number (the diff config has 1); fix location of CVE-2014-3572; "1.0.1s, 2015" date; "3/3 FP of K2" (it is 3 of 4).
6. I started `b6_extra.py` a second time by accident (command meant only to edit a docstring). It finished; stdout identical to `results/logs/b6_extra.txt` (`diff`), the `results/b6_*.csv` it rewrote have the same content.
Findings (details in `error_analysis.md`): CVE-2015-0205 (1.0.0, 1.0.0c, 1.0.1) are FP of `ASW_fix_diff` (vector cannot tell `|` from `&`; label 0 is semantic, advisory disagrees); CVE-2016-2178 is not a FP; ties of `ASW_fix` come from unchanged regions; `blind` 18 -> 6 is a keyword effect; rounding flips only 4 + 2 decisions.
Not done / open: FP1 (CVE-2014-3511) cause not found; unrounded T x X sims only for near-margin pairs; the draft is not reviewed by the owner or C.


## A6: demo.sh for CVE-2015-1792 (2026-12-22)
Done: `team/scripts/demo.sh` (769 lines, sha1 a43cd948..., untracked). Bash wrapper plus embedded python3 (`python3 -I -B -c`); the original `SimCompare/cfgcmp.py` is called through `python2.7`. Cached results only (tag `kw27_o2`), no `run_vd.py`, no file written in the repo. Options: `--no-pause` (no `read -p` between screens), `--brief` (<= ~30 lines and <= 110 columns per screen, relative paths, long `cfgcmp` command hidden but still run); env overrides `DEMO_CVE`, `DEMO_TAG`, `DEMO_VERSIONS` (used by the failure tests). Runs from any directory (TEAM/REPO come from the script path). Full mode 243 lines, `--brief` 115 lines; 0.62 s from the repo root and from `/tmp` (the A6 budget was 7 minutes).
Screens: preflight (every file referenced by the 6 matrix JSON exists; `scores.csv` == matrix JSON == `person_c/scores.csv` for vd rows; sha1 of keywords/labels/scores/metrics); 1 diff V.c/P.c with the `while` line marked; 2 T 1.0.1i root 141, node table with AST vector and weight in ASW_orig vs ASW_fix, why the four scores do not change; 3 ASW_fix T x V and T x P matrices, tie WFG, direct `cfgcmp.py` call, "TIE: cannot distinguish"; 4 ASW_fix_diff removed WFGs and the two withP conditions; 5 token and vuddy plus the metrics table (specificity, "always vulnerable" row, noP rows of the diff configs marked "V' is built using P, so this row is not patch-free"). All numbers are read from files (`scores.csv`, `person_c/scores.csv`, `metrics.csv`, `labels.csv`, matrix JSON); the T root lines come from the matrix JSON of each version.
Part 0 evidence (read-only, before writing the script; helper outside the repo): T(1.0.1i) == V.c and T(1.0.1s) == P.c byte for byte (`cmp`), also after removing comments and whitespace (133/133 and 136/136 chars). V141 has 7 nodes / 7 edges, P131 has 9 nodes / 10 edges: the `&&` short-circuit splits the one `while` condition node into 3 nodes (all line 134); every other node vector is equal; this gives `node_dis` 1.7778, `edge_dis` 0.9946, `size_dis` 0.125, `sim` 0.79429. V147 x P131 = 0.0 because V147 has 4 nodes and P131 has 9: `cfgcmp.py:58` returns 10000 (4/9 = 0.444 < 0.5) and `cfgcmp.py:97-98` returns 100 (`len(g)` is the NODE count), so `sim` = -884.5, cut to 0 at line 259; V147 x V141 is 4/7 = 0.571, goes through Hungarian and gives 0.676. The `max > 3*min` guard (line 271) is not involved (9 > 12 is false).
Checks: `demo.sh --no-pause --brief` twice (cwd repo root and `/tmp`): exit 0 both, output identical (115 lines), stderr empty; sha1 of `scores.csv` b6ea4d23, `labels.csv` b782142a, `metrics.csv` 7780ee54, `keywords.txt` 90dee3c7, `person_c/scores.csv` 3749ac58 and `git status --short` (103 lines) identical before and after; `git status data/wfgs` clean. Failure branches tested on minimal copies in `/tmp` (paths inside the JSON rewritten to the copy; the 6 copies were removed): control copy gives output identical to the real repo; a0 (matrix JSON edited, `scores.csv` not) blocked by preflight; a1 (ASW_fix synced everywhere, ASW_orig not) passes preflight and stops in screen 2; a2 (both configs synced everywhere, stored max cells and sim set to 0.999) reaches screen 3 and `cfgcmp.py` returns 1.0 against the stored 0.999 -> exit 1; b (`BIO_free_all(f);` -> `BIO_free_al1(f);` in P.c) passes preflight (it does not read P.c) and screen 1 reports "layout-only claim FAILED" -> exit 1.
Errors met and fixes:
1. First helper compared V141 and P131 node by node id: `KeyError: 8` (7 vs 9 nodes, ids not comparable). Fix: compare the multiset of AST vectors.
2. My step-1 file list reported 12 WFG files as MISSING; they were my over-guess (T of 1.0.1i has roots 141/147, T of 1.0.1s has 131/136). The only really missing file was `demo.sh`.
3. First `demo.sh`: the `cfgcmp` command was printed with paths relative to `team/` and a `VD_*=<...>` placeholder, so it could not be pasted and run. Fix: absolute paths and the real env from the matrix JSON.
4. First `demo.sh`: the check "V and P differ only in the while condition" looked at +-14 characters around each difference, so a change next to the `while` could pass. Fix: the difference must lie inside a balanced `while(...)`; case b above exercises it.
5. First `demo.sh` printed "same ... code line on every node: yes" for V147/P136 but compared only vector and weight. Comparing code text too gave "no" (`if (upto)` in V, `if (upto) {` in P: layout). Fix: two separate statements (vector and weight equal: yes; code text differs on 1 node, with the example).
6. A tie was printed "CORRECT" when the true label was 0, which reads as evidence. Fix: "counted CORRECT by convention, not by evidence" (rule withP predicts 0 on a tie).
7. Table column overflow by one character (`vd/ASW_fix_diff_e01 (*)`); `--brief` lines cut with "..." lost text. Fix: wider column; sentences rewritten to fit 110 columns (only two table cells, the code and AST-vector columns of screen 2, still truncate by design).
8. The first `--brief` test for the cfgcmp-mismatch branch (a1) never reached it because screen 2 stopped first; a2 (both configs synced) was needed.
Findings to carry into the report: all four scores of CVE-2015-1792 under ASW_orig and ASW_fix are 1.000 and come from pairs with identical node/edge structure, so the weight bug fix cannot change them (it does change 6 of 16 other cells, none a max cell); ASW_fix ties on both versions because V147 and P136 (the `BIO_free_all(f)` WFG) are identical; ASW_fix_diff removes that pair and decides by the `BIO_free(f)` WFG (0.794 vs 1.000), but 1.0.1s has `sim_v` 0.794 against theta 0.79, margin 0.004. theta in `metrics.csv` split=all is the F1-best threshold on the same 139 pairs (in-sample, `eval.py best_threshold`, grid 0.50-0.99); ASW_fix has theta 0.5 (grid floor). withP F1 of ASW_orig 0.092 and ASW_fix 0.222 is below "always vulnerable" (0.856); ASW_fix_diff withP 0.869. `b1_bootstrap.csv` has no ASW_fix_diff or vuddy row.
Not done / open: the proof files of this session (`mk_copy.sh`, `mutate.py`, outputs) were kept only in the session scratch directory, not in the repo; if the failure tests must be repeatable they have to be added under `team/scripts/`. `CLAUDE.md` section A6 is not updated (owner edits it). `git status data/wfgs` clean; nothing committed.

## README rewrite, demo_data, trial-run row (2026-12-22)

**`try_kw27_o2` row.** `team/results/a4_wfg_gen_time.csv` had one extra last row, `ASW_fix_diff,VxP,CVE-2015-1792,-,"V.cfg,P.cfg",4,0.021,0,try_kw27_o2`. It comes from a trial run of `run_vd.py` with `--tag try_kw27_o2` for CVE-2015-1792 on 2026-12-21 (matrix `results/matrix/try_kw27_o2/`, logs `results/logs/a4_try_kw27_o2_ASW_fix.log` and `..._ASW_fix_diff.log`, written 00:47:36 to 00:47:37). It was not part of any official run and is not described anywhere else. The row is **removed**: `git diff --quiet HEAD -- team/results/a4_wfg_gen_time.csv` is clean (3511 lines, no `try_kw27_o2`). **Cause:** `run_vd.py` appends to `results/a4_wfg_gen_time.csv` and `results/logs/a4_weight_check.csv` by default (`--gen-csv`, `--wc-csv`) even when it is only a trial run, so trial runs must pass both options (README, level 3). `a4_weight_check.csv` (not in git) still has 12 rows with tag `try_kw27_o2`; nothing was removed from it, and every reader filters by tag.

**`run_vd.py` re-check (empty cache, official parameters, 2 CVE).** There is no copy of the deleted `run_vd_new.py` (not in git, not on disk); the evidence that `run_vd.py` is the merged file is `run_phase15.sh` line 23 (`cp ... && cmp ... || die`), `phase15_driver.log` ("merged", 2026-12-15T22:38:31, no `STOP`), the mtime of `run_vd.py` (22:38:31.124) and the unchanged git blob `093089f1`. Behavioural check in a work tree under `/tmp` (original code from `git archive HEAD`, `team/data` symlinked, empty cache) for CVE-2015-1792 and CVE-2015-0286: `python2.7 team/scripts/run_vd.py --cves CVE-2015-1792,CVE-2015-0286 --keywords team/data/keywords.txt --tag kw27_o2 --dedup --jobs 3`: 72 rows = 12 pairs x 6 configs, **576/576 cells equal to `scores.csv` except `time_s`** (`team/scripts/compare_scores.py`), 312/312 WFG files byte-identical to the cache, 72/72 matrix JSON equal after dropping `time_s` and the root prefix, 0 cache hits, wall time 2 to 3 s. The same with `--tag rerun_kw27_o2 --out/--cache/--gen-csv/--wc-csv` outside the repo: 576/576 again (this is the command written in the README). Output: `results/logs/rerun_2cve_check.txt`. **Not done:** the full 24 CVE rerun (the README has the placeholder `<điền kết quả chạy lại đủ 24 CVE>`).

**Demo on a clean clone.** `team/demo_data/` (42 files, 396 KB, copied verbatim; `MANIFEST.sha1` holds the sha1 of each original; `make_demo_data.py`). `demo.sh` re-prefixes the absolute paths of the matrix JSON when it reads them (`reroot()`); the JSON files are unchanged. On a fresh clone `--brief` output is identical to the in-repo run (115 lines); the full output differs only in 36 lines of printed absolute paths. `.gitignore` ignores `team/data/cfg/`, `team/results/matrix/`, `team/results/wfg_cache/`, `__pycache__/` and matches no tracked file (`git ls-files -ci --exclude-standard`: 0). `timing_summary.csv` regenerated from the committed and from the working `a4_wfg_gen_time.csv` are byte-identical to the committed `timing_summary.csv` (sha1 starts `dc7409c3`).

**README.md rewritten** (old text copied verbatim to `team/docs/README_original.md`). Checks: `python3 -I team/scripts/check_readme.py` (paths named in the README exist, which of them are not in git, 53 numbers recomputed from the result files, forbidden strings absent) PASS; quick-start and level 1 and 2 commands run on a fresh clone of HEAD `627ea90` with `README.md`, `README_original.md`, `compare_scores.py` and `check_readme.py` copied in (`results/logs/readme_quickstart_check.txt`): `demo.sh` 0.69 s, `a4_rows_check.py` 0.02 s, `eval.py` 0.04 s (16 `split=all` rows equal to `metrics.csv` after `tr -d '\r'`; with CR the files differ, the committed file has LF and `eval.py` writes CRLF), `test_eval` 9 tests OK 0.88 s, `keywords_tfdf.py` 0.21 s (`keywords.txt` sha1 `90dee3c7...`, `tokens_final_run.csv` identical), `check_vp.py` 1.5 s (`vp_check.csv` identical). `label.py` (about 2 min, overwrites `labels.csv`) and the level 3 steps were **not** rerun. `requirements-py2.txt` equals `python2.7 -m pip freeze`; the pip install itself was not rerun.

**Logs cited by documents but not in git:** `results/logs/docs_cited_logs_not_in_git.txt` (per document, with sizes; about 9.7 MB in 56 entries, 8.4 MB of it cited by this file). The owner decides what to add.

**`CLAUDE.md` rule corrected:** `team/data/func/` is tracked by git (40,458 files); `cfg/`, `matrix/` and `wfg_cache/` are not (`.gitignore`). Nothing committed by this session.


## Experiment 2 pilot, Section V-C of the paper (2026-12-25 to 2026-12-26)
Scope: a side experiment OUTSIDE the repo, in `~/vd_exp/exp2` (26 MB + 105 MB `wfg_cache/`). No tracked file was changed, no `git add/commit/push`, `data/` untouched, `git status data/wfgs` clean at the end. `RULES.md` there was written 22:24 before any score and only appended afterwards (each addition has a time stamp). The post-hoc analyses (see below) are marked "chosen after seeing the main result".

**What was done.** Question of Section V-C: given the 24 known V (version 1.0.1a), can the method find OTHER vulnerable functions in OpenSSL 1.0.2 (ranking by `sim(T,V)`, no P)? Steps and numbers:
1. Targets (`build_targets.py`): 6204 function files of `func/1.0.2` -> **3379 targets** (> 10 lines, CFG > 5 nodes, not in `.h`, not one of the 24 dataset functions). Excluded: 2255 <= 10 lines, 509 no CFG, 30 duplicate keys, 24 dataset functions, 7 CFG <= 5 nodes.
2. Answer key: the vulnerabilities-1.0.2 page of openssl-library.org (accessed 2026-12-25, `web/vuln102.html`, 112 CVE) + `git log --grep` on `origin/OpenSSL_1_0_2-stable` in `~/openssl-git`. Of 112: 43 premium-only (no public commit), 5 range not covering 1.0.2, 15 in `dataset.csv`, 5 without a CVE id in the commit message (CVE-2015-3196, 2016-0703, 2016-0704, 2017-3735, 2019-1563; not searched, owner decision), 7 commits without a `.c` function, 4 functions outside the targets, CVE-2015-3193 excluded by the owner (its commit only changes `bntest.c`). **32 measurable CVE.** Two definitions chosen by the owner before scoring: NARROW (main: per CVE only the function with most changed +/- lines, ties keep all) 28 CVE / 31 functions; WIDE (upper bound: every changed function) 32 CVE / 83 functions in the targets. 16/28 (NARROW) and 18/32 (WIDE) answer CVE are in the B5 corpus, so `kw5` (5 original keywords) was used, not `keywords.txt`.
3. Methods, all ranked by `sim(T,V)`: `token` (pygments `CLexer` + `SequenceMatcher`, as `token_sim.py`), `vd/A` (full graph), `vd/ASW_fix` (kw5, O2 as `run_vd.py --dedup`). `vd_job.py` (python2.7) reuses `run_vd.worker_env` + `Worker.ensure_wfgs` + `cfgcmp.compare_wfg` with its own cache `wfg_cache/<config>_kw5_o2`; `token_job.py`, `pool.py`, `rank.py`, `extra_analysis.py` are python3.
4. Gate checks before the long run: (a) token: vendored pygments 2.19.2 (sha256 of the wheel recorded in `vendor/VERSION.txt`, not installed in the system) reproduces `person_c/scores.csv` on 139/139 pairs with identical `repr(float)` (`check_token_vs_C.py`); (b) self-check: sim of each of the 24 V against its own 1.0.2 function equals `scores_kw5_o2.csv` (rows of 1.0.2) 24/24 for A and ASW_fix (including `n_wfg_t`) and equals C's 1.0.2 rows 24/24 for token; (c) pilot 200 targets x 24 V (3 processes, 4.5 min, 0 failed cells) -> extrapolated about 1.0-1.2 h wall, under the pre-stated 6 h limit.
5. Full run 2026-12-25 22:57:56 in tmux `exp2_full` (`full/driver.sh`): WFG generation 141 s, comparison 3867 s (51 jobs, 3 processes), total about 67 min. 24 V x 3379 = 81,096 rows per method, all `status=ok`, 0 failures (sim = -1) (checked by counting). `free -h` before the run: 5.0 GB available, nothing else running.
6. Main result (top 20 per V; ties at rank 20 reported as lower / by-name / upper bound; they gave the same CVE counts):

| definition | token | vd/A | vd/ASW_fix | random 20 per V |
|---|---|---|---|---|
| NARROW (28 CVE) | 10 | 10 | 8 | 4.07 [1-8] |
| WIDE (32 CVE) | 20 | 20 | 19 | 9.42 [5-14] |

Functions flagged (lower-upper): token 375-393, A 340-367, ASW_fix 286-308. CVE-2015-0290 (Table V of the paper says found on 1.0.2): in the answer key (`ssl3_write_bytes`, commit `77c77f0a1b`); found by A (best rank 4, V = CVE-2014-3509) and ASW_fix (rank 1, V = CVE-2016-2105), not by token (best rank 125). ASW_fix ties at rank 20 in 17 of 24 V (max 6 functions), A in 10, token in 1.
7. Post-hoc analyses, chosen AFTER seeing the main result (`extra_analysis.py`, only reads the score files, `full/extra_output.txt`): (1) same-budget random (K = distinct functions flagged: 392 / 360 / 301): NARROW 3.57 [1-7] / 3.25 [0-7] / 2.72 [0-6], WIDE 8.45 [4-13] / 7.80 [3-12] / 6.72 [3-11]; (2) size control, the K longest functions: NARROW 14/28, WIDE 25/32 for every K (more than all three methods); median lines of the NARROW answer functions 103 vs 27 for all 3379 targets; median lines of flagged functions 58 (token) / 69.5 (A) / 80 (ASW_fix); (3) table of NARROW hits with CWE (no conclusion on bug type; CWE of 7 answer CVE from NVD API v2, 2026-12-26, only CVE ids sent; the others from `candidates.csv`).

**Errors met and fixes.**
1. First call used a lower-case tool name (`bash`). Fix: `Bash`.
2. `answer_key.py` named functions with return type `STACK_OF(X509) *name` as `STACK_OF`. Fix: regex replacing `STACK_OF/LHASH_OF(...)` by `TYPE` before reading the name.
3. `vd_job.py self` crashed writing the CSV: `Worker.__init__` does `os.chdir('WFGParse')` so a relative `--out` broke (trap 1). Fix: `os.path.abspath` for `--out` and `--targets` before the worker is created.
4. RULES.md addition stamped "23:0x" while the real time was 22:32. Not edited (append-only rule); a correction line was appended.
5. `pygments` absent in the VM (CLAUDE.md: no new packages). Fix with owner approval: vendored copy inside `~/vd_exp/exp2/vendor/`, version 2.19.2 (2.21.1 needs Python >= 3.9); the 139/139 check above was mandatory.
6. Pilot estimate had a risk of an under-sampled tail (slowest pilot function `b64_write`, 37.5 s for 24 V); recorded, and the real run (67 min) stayed far below even a 3x tail.

**Limits to put in the report.** (a) `sim` of ASW_fix saturates near 1 and gives many ties, so its top 20 is crowded; (b) NARROW/WIDE are our own definitions, WIDE is easy to hit (any helper function counts); (c) 43 of 112 listed CVE have no public commit and 5 were not searched; (d) only 24 V, one test version; (e) the size control reaches more CVE than every method, so "found" is not yet evidence of similarity to the V; (f) CWE labels are NVD's, many are `NVD-CWE-Other`/`CWE-17`; (g) `keywords.txt` was NOT used because of overlap with the answer key. Not done: reading the hits one by one for "same bug type" (owner reads), no run with `keywords.txt`, nothing committed.
Side note seen at the end of the session: `README.md` has a 1-line typo fix ("củ." -> ".") and `team/scripts/check_readme.py` is untracked; both are from the earlier README session, not from this experiment.

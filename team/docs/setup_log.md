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

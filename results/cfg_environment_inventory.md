# CFG inventory and extraction environment

## Inputs present

`team/data/cfg/` has 38,946 tracked CFG files, about 2.1 GB, across these seven folders:

| CFG folder | CFG files | Labeled target pairs present | Target CFGs missing |
|---|---:|---:|---:|
| `1.0.0` | 5,299 | 21 | 0 |
| `1.0.0c` | 5,301 | 22 | 0 |
| `1.0.1` | 5,584 | 24 | 0 |
| `1.0.1i` | 5,607 | 24 | 0 |
| `1.0.1s` | 5,583 | 24 | 0 |
| `1.0.2` | 5,988 | 24 | 0 |
| `1.0.1a` | 5,584 | baseline V CFGs: 24/24 | 0 |

The six test versions in `labels.csv` account for 139 `t_present=1` pairs, all with the expected `<source basename>#<function>` CFG. The 5 rows with `t_present=0` are intentionally absent target-function cases: CVE-2015-3194 / 1.0.0 and 1.0.0c; CVE-2014-0195 / 1.0.0; CVE-2013-4353 / 1.0.0 and 1.0.0c. They are not missing CFGs for present functions.

All 24 CVE directories under `team/data/vuln/` contain `V.cfg`, `P.cfg`, `V.c`, `P.c`, and `meta.txt` (120 files total). The original sample CFG directory `data/func_cfg/` has 4 entries, including `cms_smime.c#do_free_upto`.

## Environment checks

- Host: Python 2.7 is not on PATH. Host `clang` is Ubuntu Clang 21.1.8. `scan-build` is not on PATH; `/usr/lib/llvm-21/bin/scan-build` exists. No Clang 6.0.1 installation or patched Clang build was found.
- The requested `MoiTruong.md` does not exist anywhere under `/home/master`; setup instructions available here are `README.md` sections 4–5 and `llvm_clang/README`.
- Docker `python:2.7` provides Python 2.7.18. Verified in a temporary container: numpy 1.16.6, networkx 1.11, hungarian 0.2.3, decorator 4.4.2. NetworkX 2.x was not installed.
- The temporary container used for WFG pilot/video had Debian Clang 6.0.1-10, unpatched. That is sufficient for source token dumps in `WFGParse/slicing.py`; it was not used to extract CFGs. Container and `/tmp` were temporary.

## Extraction behavior and cost

`team/scripts/extract_version.sh <version>` builds one complete OpenSSL version and writes CFGs to `team/data/cfg/<version>/`, function sources to `team/data/func/<version>/`, and scratch/logs under `${VD_WORK:-$HOME/vd_work}/<version>`. Its `do_build` explicitly runs `scan-build ... sh -c "make -j1 CC=\"$CC\""`; the optional second argument is informational and never increases build parallelism. Its extraction steps remove and recreate the matching CFG/func output folder when forced or when markers are absent.

Historical measured time from `team/results/timing.csv`:

- 1.0.1a: build 388.8 s + CFG parse 2.0 s + function extraction 995.5 s, about 23.1 minutes, plus download/config.
- 1.0.2: build 470.5 s + CFG parse 2.2 s + function extraction 1,352.1 s, about 30.4 minutes, plus download/config.
- Current checked-in CFG footprint is already about 2.1 GB. Re-running a version would overwrite that version's `team/data/cfg/<version>/` and `team/data/func/<version>/` when the relevant step runs. No full version extraction was launched.

`extract_cfg_desc.py` reads a `scan-build` stderr log, writes `<file>#<function>` records, counts ENTRY/read/header-skip/overwrite cases, and exits nonzero if counts do not reconcile. `extract_vp.sh` uses the 1.0.1a whole-project CFG/source as V and per-file `git archive` + clang analysis at each fix commit as P; it needs `~/openssl-git`, Python 2.7, and a usable analyzer. All V/P outputs for the 24 CVEs already exist, so no extraction was run.

When full extraction is eventually needed, use the script (from repo root) and capture its log:

```bash
tmux new -s cfg_demo
team/scripts/extract_version.sh 1.0.2 1 2>&1 | tee -a team/results/logs/extract_1.0.2.out
```

Do not launch this now just for a video: the six target-version CFG sets are already complete. If rebuilding LLVM, README says to obtain LLVM 6.0.1 and matching cfe 6.0.1, rename cfe to `clang`, apply `llvm_clang/clang.patch`, place it under `llvm-6.0.1/tools/`, build LLVM, then put its `bin/` on PATH. The patch is not installed on this host.

## Short WFG video demo

[`results/video_wfg_demo.sh`](video_wfg_demo.sh) was run successfully in the temporary Python 2.7 container. It uses the existing CFG/source pair from 1.0.1a and 1.0.1s, stores WFGs only under `/tmp/vd_demo_wfg/{V,P}`, and compares V root 141 to P root 131. It does not run Clang CFG extraction or `extract_cfg_desc.py`. Working directory is `/tmp/vd_demo_work`, so the original `rm *.plist` calls cannot touch repo files. It refuses to overwrite existing scratch paths.

Full terminal output: [`logs/video_wfg_demo.log`](../logs/video_wfg_demo.log).

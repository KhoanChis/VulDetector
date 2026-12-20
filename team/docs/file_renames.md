# Đổi tên file: mã công việc → tên theo nội dung

Ngày 2026-12-20. Chỉ đổi tên (và tham chiếu tới tên đó); nội dung CSV, logic script không đổi. Bảng này dùng để tra tên cũ khi đọc `setup_log.md`, `hieu_biet.md` và các log (ba nơi này giữ tên cũ).

## Đã đổi tên (42 file)

| Tên cũ | Tên mới | Mã công việc |
|---|---|---|
| `scripts/a4_check_diff.py` | `scripts/check_fix_diff_configs.py` | A4 |
| `scripts/a4_diag.py` | `scripts/diag_scores.py` | A4 |
| `scripts/a4_lib.py` | `scripts/matrix_lib.py` | A4 |
| `scripts/a4_py2_helper.py` | `scripts/diag_py2_helper.py` | A4 |
| `scripts/a4_show.py` | `scripts/show_sim_matrix.py` | A4 |
| `scripts/a4_summary.py` | `scripts/summarize_scores.py` | A4 |
| `scripts/a4_verify.py` | `scripts/verify_scores_vs_cfgcmp.py` | A4 |
| `scripts/a5_timing.py` | `scripts/timing_summary.py` | A5 |
| `scripts/b1_candidates.py` | `scripts/build_candidates.py` | B1 |
| `scripts/b1_fetch_cwe.py` | `scripts/fetch_cwe_nvd.py` | B1 |
| `scripts/b1_filter.py` | `scripts/filter_candidates.py` | B1 |
| `scripts/b2_select.py` | `scripts/select_dataset_cves.py` | B2 |
| `scripts/b4_agree.py` | `scripts/crosscheck_agreement.py` | B4 |
| `scripts/b4_date_screen.py` | `scripts/label_date_screen.py` | B4 |
| `scripts/b4_sample.py` | `scripts/crosscheck_sample.py` | B4 |
| `scripts/b4_scope_check.py` | `scripts/label_scope_check.py` | B4 |
| `scripts/b5_cost_model.py` | `scripts/cost_model.py` | B5 |
| `scripts/b5_coverage.py` | `scripts/keyword_coverage.py` | B5 |
| `scripts/b5_o2_limits.py` | `scripts/o2_limits.py` | B5 |
| `scripts/b5_py2_count.py` | `scripts/keyword_coverage_py2.py` | B5 |
| `scripts/b5_roots.py` | `scripts/count_root_lines.py` | B5 |
| `scripts/b5_roots_summary.py` | `scripts/count_root_lines_summary.py` | B5 |
| `scripts/b6_case.py` | `scripts/error_case_evidence.py` | B6 |
| `scripts/b6_drift.py` | `scripts/token_drift.py` | B6 |
| `scripts/b6_extra.py` | `scripts/error_groups_sensitivity.py` | B6 |
| `scripts/b6_extra2.py` | `scripts/noP_without_blind.py` | B6 |
| `scripts/b6_py2_raw.py` | `scripts/raw_similarity_py2.py` | B6 |
| `scripts/b6_select.py` | `scripts/select_error_cases.py` | B6 |
| `scripts/b6_tie_mech.py` | `scripts/tie_mechanism.py` | B6 |
| `scripts/b6_ties.py` | `scripts/tie_counts.py` | B6 |
| `data/b1_filter.csv` | `data/candidates_filter.csv` | B1 |
| `data/b2_eval.csv` | `data/dataset_selection.csv` | B2 |
| `results/a3_vp_check.csv` | `results/vp_check.csv` | A3 |
| `results/a4_ties.csv` | `results/ties.csv` | A4 |
| `results/a4_ties_class.csv` | `results/ties_class.csv` | A4 |
| `results/a4_vp_class.csv` | `results/vp_wfg_class.csv` | A4 |
| `results/a5_timing.csv` | `results/timing_summary.csv` | A5 |
| `results/b6_cases.csv` | `results/error_cases.csv` | B6 |
| `results/b6_error_groups.csv` | `results/error_groups.csv` | B6 |
| `results/b6_label_sensitivity.csv` | `results/label_sensitivity.csv` | B6 |
| `results/b6_noP_without_blind.csv` | `results/noP_without_blind.csv` | B6 |
| `results/b6_rounding_sensitivity.csv` | `results/rounding_sensitivity.csv` | B6 |

Tham chiếu đã sửa trong: `progress.md`, `labeling_notes.md`, `error_analysis.md`, `crosscheck_guide.md`, `CLAUDE.md` và các script (import/`load()`/đường dẫn CSV). Script ghi CSV đổi tên đã được sửa để ghi tên mới.

## Giữ tên cũ, kèm lý do

| Tên | Lý do |
|---|---|
| `scripts/run_vd.py`, `scripts/run_vd_pre_o2.py`, `scripts/run_phase15.sh` | đã sinh scores.csv chính thức; sửa sẽ thêm vào danh sách sửa đổi so với 4daea71 phải giải thích trong báo cáo (Phiên 18) |
| `scripts/a4_rows_check.py` | `run_phase15.sh` gọi theo tên (dòng 17, 32, 39) và file đó không được sửa |
| `results/a4_wfg_gen_time.csv` | `run_vd.py` ghi (dòng 42) |
| `results/logs/a4_weight_check.csv` | `run_vd.py` ghi (dòng 43) |
| `data/b5/` | `run_vd.py` đọc `kw_scores.csv` ở đó (dòng 202, 447) |
| mọi file trong `results/logs/` (kể cả `first5_kw5_backup/`, `o2_test/`) | log là đầu ra nguyên văn của lần chạy; không đổi tên, không sửa nội dung. Tên cũ còn nằm trong nội dung 15 log (ví dụ `started worker A … log=…/a4_A.log`, `wrote …/b6_cases.csv`) |
| `docs/setup_log.md`, `docs/hieu_biet.md` | nhật ký, giữ nguyên văn tên cũ; tra tên mới ở bảng trên |
| `results/person_c/b1_bootstrap.csv`, `b2_folds.csv`, `b2_summary.csv`, thư mục `person_c/` | file của C (`experiments.py` ghi), không đổi |
| Tên phiên tmux (`a4_kw5_full`, `a4_phase15`), `/tmp/b5_*_unused`, `b6_raw_in_%s.json`, `$VD_WORK/a3/` | không phải tên file dữ liệu/script của dự án |

Các script của người A/B vẫn ghi vào `results/logs/` bằng tên cũ: `label.py` → `b3_detail.txt`, `diag_scores.py` → `a4_diag_vp.txt`, `cost_model.py` → `b5_cost_pairs_*`, `count_root_lines_summary.py` đọc `b5_roots_*.tsv`, `timing_summary.py` có stdout lưu ở `a5_timing.txt`.

## Tên module trong import/load (không có đuôi file)

| Cũ | Mới |
|---|---|
| `import a4_lib` | `import matrix_lib` |
| `import a4_diag` | `import diag_scores` |
| `import b6_extra` | `import error_groups_sensitivity` |
| `load("b2_select")` | `load("select_dataset_cves")` |
| `load("b1_candidates")` | `load("build_candidates")` |

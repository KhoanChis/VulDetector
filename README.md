# VulDetector

Đây là bản tái hiện học thuật củ.
README của repo gốc được giữ nguyên ở [team/docs/README_original.md](team/docs/README_original.md).

## 1. Đề tài

Đồ án tái hiện bài báo L. Cui et al., "VulDetector: Detecting Vulnerabilities Using Weighted Feature Graph Comparison",
IEEE TIFS 16 (2021) ([IEEE Xplore](https://ieeexplore.ieee.org/document/9309254)). Với một hàm lỗi đã biết (V) và bản vá của nó (P),
VulDetector cắt CFG của hàm cần kiểm tra (T) quanh các dòng chứa từ khóa nhạy cảm (slicing), gắn cho mỗi nút một vector đếm
loại nút AST và một trọng số giảm dần theo khoảng cách tới dòng gốc. Kết quả là các WFG (Weighted Feature Graph), được so bằng
ghép cặp Hungarian. T bị báo lỗi khi `sim(T,V) >= θ` và `sim(T,V) > sim(T,P)`.
Mã gốc: <https://github.com/leontsui1987/VulDetector>, commit `4daea71` (26/02/2021). Repo gốc chỉ có phần lõi (trích CFG,
slicing, WFG, so sánh); thu thập CVE, bước so với P, đánh giá và baseline do nhóm viết (mục 7).

## 2. Kết quả chính

Đơn vị đánh giá là một cặp (CVE, phiên bản) mà hàm có mặt. Dữ liệu: OpenSSL, V lấy từ 1.0.1a, T lấy từ 6 phiên bản 1.x.
`noP` báo lỗi khi `sim_v >= θ`; `withP` yêu cầu thêm `sim_v > sim_p`. Specificity = tn/(tn+fp) tính từ `metrics.csv`.
Mỗi `F1` và `accuracy` lấy ở θ ghi trong cột θ (θ chọn trong lưới 0,50 đến 0,99, bước 0,01).

| Phương pháp | F1 noP | F1 withP | accuracy (withP) | specificity (withP) | θ noP / withP | dòng `metrics.csv` (noP / withP) |
|---|---|---|---|---|---|---|
| token (baseline) | 0,866 | 0,960 | 0,942 | 0,971 | 0,85 / 0,83 | 2 / 3 |
| vuddy (baseline) | 0,805 | 0,805 | 0,755 | 1,000 | 0,50 / 0,50 | 16 / 17 |
| vd / A (đồ thị đầy đủ) | 0,871 | 0,906 | 0,871 | 0,971 | 0,77 / 0,50 | 4 / 5 |
| vd / ASW_fix | 0,863 | 0,222 | 0,345 | 1,000 | 0,98 / 0,50 | 8 / 9 |
| vd / ASW_fix_diff | 0,874 | 0,869 | 0,820 | 0,886 | 0,99 / 0,79 | 10 / 11 |
| luôn báo "còn lỗi" | 0,856 | 0,856 | 0,748 | 0,000 | không có | tính từ `labels.csv` |

- 24 CVE, 139 cặp có hàm (5 cặp vắng hàm bị loại), **104 nhãn 1 (còn lỗi) / 35 nhãn 0 (đã vá)**.
- θ được chọn trên chính tập 139 cặp này để F1 lớn nhất (in-sample), nên F1 có thể lạc quan. Kết quả chia theo CVE (cross-validation 2 phần, 10 seed) và bootstrap nằm ở `team/results/person_c/b2_summary.csv`, `b1_bootstrap.csv`.
- Quy tắc noP của `ASW_fix_diff` **không phải patch-free**: V' (các WFG của V không có bản sao trong P) được tạo bằng P.
- Với `ASW_fix`, 117/139 cặp có `sim_v = sim_p`; với `ASW_fix_diff` là 14 cặp (`scores.csv`). Quy tắc `withP` dự đoán 0 khi hai giá trị bằng nhau.
- Các config còn lại (`AS`, `ASW_orig`, `ASW_fix_diff_e01`) và các hàng cross-validation nằm trong `metrics.csv`.

Nguồn các con số ngoài bảng (số | file | dòng):

| Số | File nguồn | Dòng |
|---|---|---|
| 24 CVE | `team/data/dataset.csv` | 2 đến 25 |
| 144 dòng, 139 cặp có hàm, 5 cặp vắng | `team/data/labels.csv` | 2 đến 145 (cột `t_present`) |
| 104 nhãn 1, 35 nhãn 0 | `team/data/labels.csv` | cột `label` của các dòng `t_present=1` |
| 27 từ khóa; 5 từ khóa gốc | `team/data/keywords.txt`; `team/data/b5/kw5.txt` | 1 đến 27; 1 đến 5 |
| 834 dòng, 9 cột | `team/results/scores.csv` | 1 đến 835 |
| 117 cặp hòa (`ASW_fix`), 14 cặp hòa (`ASW_fix_diff`) | `team/results/scores.csv` | lọc `sim_v == sim_p` theo config |
| 6 cặp `blind=1` | `team/results/scores.csv` | 655 đến 660 |
| `n_wfg_t` trung bình 10,06 (không O2), 6,56 (có O2), config `ASW_fix`, từ khóa gốc | `team/results/scores_kw5.csv`, `scores_kw5_o2.csv` | lọc `config=ASW_fix` |
| 211 nút, 0 nút có `weight` khác 0 (9 file WFG cắt lát mẫu) | `data/wfgs/*` | các file không đuôi `_-1` |

## 3. Chạy nhanh

Demo cho CVE-2015-1792 (hàm `do_free_upto`) chạy ngay sau khi clone, không cần clang, không ghi file nào:

```bash
git clone https://github.com/KhoanChis/VulDetector.git && cd VulDetector
python2.7 -m pip install --user -r requirements-py2.txt     # xem mục 4
bash team/scripts/demo.sh --no-pause --brief                # bỏ --no-pause để dừng từng màn, bỏ --brief để xem đầy đủ
```

Cần có trước: `python3` (3.8 trở lên), `python2.7` cùng các gói trong `requirements-py2.txt` (demo gọi `SimCompare/cfgcmp.py` gốc bằng `python2.7`).
Demo đọc `team/demo_data/` (bản sao nguyên văn các file WFG và matrix JSON của CVE này; đường dẫn tuyệt đối trong JSON được đổi tiền tố lúc đọc)
và các CSV kết quả đã commit; chạy dưới 1 giây, 115 dòng ở chế độ `--brief`. Năm màn: diff V/P, một WFG với trọng số trước và sau khi sửa lỗi,
ma trận T×V và T×P của `ASW_fix` (có cặp hòa), `ASW_fix_diff`, rồi bảng baseline và `metrics.csv`.

## 4. Cài đặt

- Ubuntu 20.04, Python 2.7.18, Python 3.8.10. Gói python2 (đúng phiên bản trong `requirements-py2.txt`): `numpy==1.16.6`, `networkx==1.11`, `hungarian==0.2.3`, `decorator==4.4.2`.
  `hungarian` là extension C nên pip biên dịch khi cài (cần gcc và header Python 2.7). Cần pip cho Python 2.7 (bản 20.3.4 là bản cuối hỗ trợ 2.7).
- **Không nâng networkx lên 2.x.** Mã gốc dùng `graph.node[...]` và `repr(graph.nodes())`, sẽ lỗi `NodeView`.
- Script python3 của nhóm chỉ dùng thư viện chuẩn, trừ phần đánh giá: `plots.py` cần matplotlib, `baselines/token_sim.py` cần pygments, `baselines/vuddy.py` cần tree-sitter (`requirements-py3.txt`, phiên bản chỉ ghi khi tài liệu có ghi). Hai test `test_token_sim`, `test_vuddy` chưa chạy được trên máy không có các gói này.
- Clang 6.0.1 có vá của tác giả (chỉ cần cho trích CFG và chạy lại `run_vd.py`): tải `llvm-6.0.1.src` và `cfe-6.0.1.src`, đổi tên cfe thành `clang`, chạy
  `patch -p0 < llvm_clang/clang.patch` (README gốc ghi nhầm `clang.path`), chép vào `llvm-6.0.1/tools/` rồi build theo hướng dẫn của LLVM. Thời gian build: chưa đo.
  Đưa `bin/` của bản cài (có `clang` và `scan-build`) vào `PATH`.
- Dự án OpenSSL nên chạy trong `tmux`; VS Code, giao diện đồ họa và tác vụ nặng dùng chung RAM, hãy xem `free -h` trước khi chạy song song.

## 5. Tái hiện từng bước

**Hai điều bắt buộc.** (1) `scan-build make` luôn dùng `-j1`. README gốc không ghi điều này; với `-j2` các tiến trình clang trộn dòng ở stderr: trên 1.0.2 log chỉ còn 6646 ENTRY và bản `extract_cfg_desc.py` gốc dừng sau 642 CFG mà vẫn thoát mã 0 (`team/results/timing.csv`, dòng 4 và 5). (2) Khi tự gọi `code2graph.py`, đặt `VD_WFG_DIR` trỏ ra ngoài `data/wfgs/`, nếu không file WFG mẫu của tác giả bị ghi đè (mã gốc ghi cố định vào `../data/wfgs/`). `run_vd.py` tự đặt biến này cho từng config.
Các script gốc phải chạy từ đúng thư mục của chúng (`cd WFGParse`, `cd SimCompare`...). Thời gian "chưa đo" nghĩa là không có trong log của nhóm.

### Mức 1. Chạy ngay sau khi clone (đã chạy trên bản clone mới; nhật ký ở `team/results/logs/readme_quickstart_check.txt`)

```bash
bash team/scripts/demo.sh --no-pause --brief
python3 -I team/scripts/a4_rows_check.py team/results/scores.csv 834
mkdir -p /tmp/vd_eval && python3 -B team/scripts/eval.py --scores team/results/person_c/scores.csv --out-dir /tmp/vd_eval
diff <(tr -d '\r' < /tmp/vd_eval/metrics.csv) <(head -17 team/results/person_c/metrics.csv)    # không in gì
python3 -B -m unittest discover -s team/scripts/tests -p test_eval.py
```

`eval.py` ghi CRLF còn `metrics.csv` đã commit dùng LF, nên **phải bỏ CR (`tr -d '\r'`) trước khi so**. `eval.py` chỉ sinh 17 dòng đầu (header và 16 dòng `split=all`); các dòng `cv2_seed*` do `experiments.py` sinh. Lệnh trên ghi ra `/tmp/vd_eval`; nếu đặt `--out-dir team/results/person_c` thì file kết quả đã commit bị ghi đè.

| Lệnh | Thời gian | Python | Kết quả đã kiểm |
|---|---|---|---|
| `demo.sh --no-pause --brief` | dưới 1 giây | bash, python3, python2.7 | thoát 0, 115 dòng |
| `a4_rows_check.py` | dưới 1 giây | 3 | 834 dòng, 6 config, mỗi config 139 cặp: PASS |
| `eval.py` | dưới 1 giây | 3 | 16 dòng `split=all` giống `metrics.csv` sau khi bỏ CR |
| `test_eval` | khoảng 1 giây | 3 | 9 test OK |

### Mức 2. Cần thêm `~/openssl-git` (bản clone của <https://github.com/openssl/openssl>, có đủ tag và nhánh `OpenSSL_1_0_1-stable`)

```bash
cd team && python3 -I scripts/keywords_tfdf.py --merge data/b5/merge.txt --stop-a data/b5/stop_a.txt --stop-b data/b5/stop_b.txt \
    --min-df 2 --union-top 10 --top 15 --csv /tmp/tokens.csv --out /tmp/keywords.txt          # dưới 1 giây; sha1 /tmp/keywords.txt = data/keywords.txt
python3 -I scripts/check_vp.py                                                                # khoảng 2 giây; ghi results/vp_check.csv (cùng nội dung)
python3 -I scripts/label.py --old results/labels_v1_substring.csv --expect CVE-2014-3567,CVE-2014-3470 --expect-changed 11 --v2 results/labels_v2_count.csv
```

`keywords_tfdf.py` và `check_vp.py` đã chạy lại trên bản clone mới (xem mục kiểm ở cuối). `label.py` **chưa chạy lại**: khoảng 2 phút theo `team/docs/labeling_notes.md`, mục 10, và nó ghi đè `team/data/labels.csv`; chỉ chạy trong bản sao tạm. Nhãn tay nằm trong `team/labels/` (xem mục 6).

### Mức 3. Cần clang có vá và chạy lâu (chưa chạy lại trong lần viết README này)

```bash
tmux new -s cfg_102        # mỗi phiên bản một lần; ghi log ra file
team/scripts/extract_version.sh 1.0.2 2>&1 | tee -a team/results/logs/extract_1.0.2.out   # lần lượt 1.0.1a 1.0.0 1.0.0c 1.0.1 1.0.1i 1.0.1s 1.0.2
team/scripts/extract_vp.sh                      # V, P của 24 CVE vào team/data/vuln/<CVE>/
# chạy lại điểm VulDetector (cấu hình chính thức); tag mới và đường ra khác để không đè scores.csv, matrix/ và cache cũ:
mkdir -p /tmp/vd_rerun
python2.7 team/scripts/run_vd.py --keywords team/data/keywords.txt --tag rerun_kw27_o2 --dedup --jobs 3 \
    --out /tmp/vd_rerun/scores.csv --cache /tmp/vd_rerun/wfg_cache --gen-csv /tmp/vd_rerun/gen.csv --wc-csv /tmp/vd_rerun/wc.csv
python3 -I team/scripts/compare_scores.py team/results/scores.csv /tmp/vd_rerun/scores.csv
```

| Bước | Thời gian | Python | Ghi chú |
|---|---|---|---|
| `extract_version.sh` | 1.0.1a: build `-j1` 388,8 s, `extract_cfg` 2,0 s, `extract_func` 995,5 s; 1.0.2: 470,5 / 2,2 / 1352,1 s (`timing.csv` dòng 12 đến 14 và 7, 9, 6) | bash, python2.7 | Cần mạng (tải tarball GitHub); chọn `VD_WORK` (mặc định `~/vd_work`) |
| `extract_vp.sh` | chưa đo | bash, python2.7 | Cần `~/openssl-git` và clang |
| `run_vd.py`, từ khóa `keywords.txt`, `--dedup` | 65 phút 13 giây (`logs/phase15_run2.start` và `.end`) | python2.7 | Lần chạy chính thức (`scores.csv`) |
| `run_vd.py`, 5 từ khóa gốc, `--dedup` | 15 phút 52 giây (`logs/phase15_run1.*`) | python2.7 | `scores_kw5_o2.csv` |
| `run_vd.py`, 5 từ khóa gốc, không O2 | 3 giờ 28 phút (`logs/a4_kw5_full.start` và `.end`) | python2.7 | `scores_kw5.csv` |

- **Đã kiểm `run_vd.py`:** sinh lại từ cache WFG rỗng cho 2 CVE (CVE-2015-1792, CVE-2015-0286), cùng tham số bản chính thức (thêm `--cves`): 576/576 ô khớp `scores.csv` (trừ `time_s`), 312/312 file WFG giống từng byte, chạy 2 giây (`team/results/logs/rerun_2cve_check.txt`). Đủ 24 CVE: <điền kết quả chạy lại đủ 24 CVE>.
- `team/scripts/run_phase15.sh` chỉ là lịch sử: script điều phối lần chạy chính thức, đường dẫn cứng, và còn gọi file `run_vd_new.py` đã bị xóa. Không dùng để tái hiện; dùng lệnh `run_vd.py` ở trên.
- `run_vd.py` ghi thêm vào `team/results/a4_wfg_gen_time.csv` và `team/results/logs/a4_weight_check.csv` nếu không có `--gen-csv`, `--wc-csv`; vì thế lệnh trên đặt hai cờ này. Matrix JSON và log vẫn ghi vào `team/results/matrix/rerun_kw27_o2/` và `team/results/logs/a4_rerun_kw27_o2_*.log` (tên mới, không đè bản cũ).
- Đánh giá lại sau khi có `scores.csv` mới: `eval.py`, `experiments.py`, `plots.py` (xem `team/docs/experiments.md`). Thứ tự và lệnh ở đó dùng `py` của Windows; trên Linux thay bằng `python3`.

## 6. Cấu trúc thư mục và định dạng

```
config.py DataPrepare/ SenLocate/ WFGParse/ SimCompare/ llvm_clang/ data/   mã gốc của tác giả (có sửa đổi nhỏ, mục 7); data/ là file mẫu của tác giả, không sửa
team/data/      dataset.csv labels.csv keywords.txt candidates*.csv b5/ (tính từ khóa) vuln/<CVE>/{V.c,V.cfg,P.c,P.cfg,meta.txt}
                func/<ver>/ (mã hàm, có trong git)   cfg/<ver>/ (CFG, không có trong git, sinh bởi extract_version.sh)
team/labels/    manual_labels.csv reviewed.csv corrections.csv   đầu vào của label.py (nhãn tay, đánh dấu đã xem, sửa nhãn)
team/scripts/   mọi script (mục 5); tests/ baselines/
team/results/   scores.csv (chính thức) scores_kw5.csv scores_kw5_o2.csv timing*.csv person_c/ (metrics.csv, hình, kết quả cross-validation)
                matrix/ wfg_cache/ (không có trong git, do run_vd.py sinh)   logs/ (phần lớn không có trong git)
team/demo_data/ bản sao nguyên văn dữ liệu demo, `MANIFEST.sha1` ghi sha1 của file gốc
team/docs/      setup_log.md labeling_notes.md error_analysis.md progress.md ...
```

- `labels.csv`: `cve, version, t_present, label, how, checker`. `t_present` 0 hoặc 1 (hàm có mặt trong phiên bản đó); `label` 1 = còn lỗi, 0 = lành, NA không còn; `how` = `auto` hoặc `manual`.
- `scores.csv` (9 cột): `method, config, cve, version, sim_v, sim_p, n_wfg_t, time_s, blind`. `method` là `vd`; `config` là `A`, `AS`, `ASW_orig`, `ASW_fix`, `ASW_fix_diff`, `ASW_fix_diff_e01`; `n_wfg_t` là số WFG của T (sau `--dedup`); `time_s` chỉ tính thời gian so sánh; `blind` = 1 khi V' hoặc P' rỗng (mục 7).
  Điểm của hai baseline cùng định dạng, ở `team/results/person_c/scores.csv`.
- `metrics.csv` (13 cột): `method, config, rule, split, threshold, tp, fp, tn, fn, precision, recall, f1, accuracy`. `rule` là `noP` hoặc `withP`; `split=all` là 16 dòng đầu, còn lại là `cv2_seed0` đến `cv2_seed9`.

## 7. Sửa đổi so với mã gốc

Mã gốc đổi ở bốn file: `config.py`, `SenLocate/sensitive_parse.py`, `WFGParse/code2graph.py`, `README.md` (`git diff 4daea71 --stat`; không kể các file `.pyc`). Không đặt biến môi trường nào thì hành vi mặc định như bản gốc (WFG mẫu sinh lại giống từng byte, `cfgcmp.py` cho 0,876).

**Sửa lỗi**
- Lỗi trọng số: `code2graph()` đổi dòng nhạy cảm sang số dòng tuyệt đối rồi truyền cho `slicing()`, nhưng hàm này làm việc với số dòng tương đối của file hàm, nên không dòng nào nhận trọng số. Trong 9 file WFG cắt lát mẫu của tác giả, toàn bộ 211 nút có `weight = 0` (bảng ở mục 2). Đặt `VD_FIX_SLICING=1` để sửa (config `ASW_fix`); `ASW_orig` là mã gốc.
- Mã gốc ghi WFG vào `../data/wfgs/` cố định nên các phiên bản ghi đè nhau, và đọc `/tmp/weight` nên file sót lại âm thầm đổi tham số. Đã thêm `VD_WFG_DIR`, `VD_PRED_DEPTH`, `VD_SUCC_DEPTH`, `VD_PRED_RATIO`, `VD_SUCC_RATIO`, `VD_USE_WEIGHT`; đặt một trong bốn biến độ sâu/tỉ lệ thì `/tmp/weight` bị bỏ qua.
- `team/scripts/extract_cfg_desc.py` là bản sao có kiểm tra số lượng của `DataPrepare/extract_cfg_desc.py` (bản gốc thoát mã 0 khi log sai thứ tự). Bản gốc không bị sửa.

**Bổ sung phần repo gốc thiếu so với bài báo**
- Từ khóa: `VD_KEYWORDS` đọc từ khóa từ file (gốc: 5 từ cố định `memcpy strcpy read free buf`, so khớp bằng `str.find`). `keywords.txt` có 27 từ, chọn bằng TF×DF trên các CVE ngoài `dataset.csv` (`keywords_tfdf.py`).
- O2 (Subgraph De-Duplication, mục IV-B của bài báo): cờ `--dedup` của `run_vd.py`. Các root line cùng root node của CFG thành một nhóm, giữ một dòng có tổng TF×DF cao nhất, hòa thì lấy số dòng nhỏ nhất (bài báo chọn ngẫu nhiên; nhóm cố định để tái lập). Với từ khóa gốc, `n_wfg_t` trung bình từ 10,06 xuống 6,56 (bảng mục 2).
- Bước so với bản vá: repo gốc chỉ so T với V. Nhóm tính cả `sim_p` và áp dụng quy tắc `withP` trong `eval.py`.
- Thu thập dữ liệu và đánh giá: chọn 24 CVE, trích V/P, gán nhãn (`label.py` cộng nhãn tay), `eval.py`.

**Mở rộng của nhóm**
- Config `ASW_fix_diff` (và `_e01`, ε = 0,01): so với bản vá ở mức WFG. Cặp WFG (V_i, P_j) là bản sao khi `sim` chưa làm tròn ≥ 1 − ε; V' là các WFG của V không có bản sao trong P, P' tương tự; `sim_v = max(T×V')`, `sim_p = max(T×P')`. Nếu V' hoặc P' rỗng thì dùng V và P đầy đủ và `blind = 1`.
- Các config ablation `A` (đồ thị đầy đủ), `AS` (cắt lát, không trọng số), `ASW_orig`, `ASW_fix`.
- Baseline `token` (so token) và `vuddy` (VUDDY-style: fingerprint cú pháp, so MD5); cross-validation theo CVE và bootstrap.
- Demo (`demo.sh`, `demo_data/`) và các script chẩn đoán ở `team/scripts/`.

**Khác biệt với bài báo, đã ghi lại và không sửa:** mã dùng trung bình cộng `(Wi+Wj)/2` còn bài báo dùng tích `Wi*Wj`; bài báo lấy top-10 từ khóa mỗi CWE còn mã gốc hard-code 5 từ.

## 8. Hạn chế

- Dữ liệu nhỏ: 24 CVE, 139 cặp, một dự án (OpenSSL 1.0.x). Nhãn mất cân bằng (104/35): báo "còn lỗi" cho mọi cặp đã cho accuracy 0,748 (bảng mục 2).
- Chỉ so cùng một hàm qua các phiên bản (T là hàm cùng tên trong phiên bản khác), không đo khả năng tìm lỗ hổng chưa biết hay mã lỗi sao chép sang dự án khác.
- θ chọn in-sample; số liệu cross-validation và bootstrap cho thấy mức dao động (mục 2).
- Nhãn sinh bằng luật dựa trên diff của bản vá cộng 8 nhãn gán tay và 1 nhãn sửa sau kiểm chéo mù một phần mẫu (`team/docs/labeling_notes.md`). Ba cặp CVE-2015-0205 được gán 0 trái với advisory của OpenSSL; phân tích độ nhạy ở `team/results/label_sensitivity.csv`.
- Giới hạn của công cụ: hàm viết bằng assembly, sinh từ macro, nằm trong `.h` hoặc trả về con trỏ hàm không có CFG đúng; root line nằm ngoài CFG (chủ yếu là comment) cho WFG đồ thị đầy đủ; `str.find` làm `read` khớp cả `thread`; `extract_func` ghi tên file hàm viết thường (6 cặp tên chỉ khác hoa thường, không cặp nào thuộc dataset).
- Mới kiểm lại `run_vd.py` trên 2 CVE (mục 5); các số trong mục 2 là số của lần chạy chính thức đã lưu.
- Phân tích từng ca lỗi: `team/docs/error_analysis.md`. Nhật ký cài đặt và các bẫy: `team/docs/setup_log.md`.

## 9. Giấy phép và trích dẫn

Mã gốc và phần `team/` theo GNU GPL-3.0 ([LICENSE](LICENSE)). `team/data/func/`, `team/data/vuln/` và `team/demo_data/` chứa mã trích từ OpenSSL 1.0.x và theo giấy phép của OpenSSL.
Nếu dùng lại, hãy trích bài báo ở mục 1 và ghi rõ đây là bản tái hiện của nhóm, không phải sản phẩm của tác giả gốc.

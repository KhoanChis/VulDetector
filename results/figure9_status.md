# Hình 9 — pilot khảo sát tham số V–P

Pilot đã chạy tuần tự trong container `python:2.7` (Python 2.7.18), với `numpy==1.16.6`, `networkx==1.11`, `hungarian==0.2.3`, `decorator==4.4.2`. `/tmp` là tmpfs riêng của container; mỗi setting có working directory và `VD_WFG_DIR` riêng. Đã kiểm tra `SimCompare/` không có `.plist` trước demo. Các lời gọi có `rm *.plist` chỉ chạy ở thư mục scratch của từng setting (pilot) hoặc `SimCompare/` không có plist (demo).

Script [`team/scripts/parameter_sweep.py`](../team/scripts/parameter_sweep.py) chạy 7 cấu hình một-factor-at-a-time: depth 1/3/5/7 và ratio 0.50/0.70/0.85/0.95, trên CVE-2015-1792, so 2 WFG V với 2 WFG P (4 similarity/config). Kết quả:

| Setting | Mean sim(V,P) | Min | Max |
|---|---:|---:|---:|
| default (depth 5, ratio .85) | .687 | .000 | 1.000 |
| depth 1 | 1.000 | 1.000 | 1.000 |
| depth 3 | .912 | .825 | 1.000 |
| depth 7 | .687 | .000 | 1.000 |
| ratio .50 | .687 | .000 | 1.000 |
| ratio .70 | .687 | .000 | 1.000 |
| ratio .95 | .687 | .000 | 1.000 |

Mean similarity là chỉ số hiển thị trong SVG; CSV giữ cả mean/min/max. Max luôn bằng 1 ở sample này do còn cặp WFG trùng nhau. Các số này là **pilot V–P của một CVE**, không phải precision/recall/F1 hoặc kết luận độ nhạy trên tập detection. Repo thiếu CFG dump của T nên chưa thể tái sinh toàn bộ T và đánh giá 139 cặp theo tham số.

- CSV: [`results/figure9_parameter_sweep.csv`](figure9_parameter_sweep.csv)
- SVG: [`results/figure9_parameter_sweep.svg`](figure9_parameter_sweep.svg)
- Log đầy đủ của lượt pilot cuối: [`logs/figure9_parameter_sweep.log`](../logs/figure9_parameter_sweep.log)
- Các lượt pilot đầu bị dừng vì sửa import path: `logs/figure9_parameter_sweep_attempt*.log` và `figure9_parameter_sweep_max_only.log`.

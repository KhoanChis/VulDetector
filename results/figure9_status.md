# Hình 9 — pilot khảo sát tham số V–P

Đã chạy tuần tự trong container `python:2.7` với Python 2.7.18, Clang 6.0.1 (Debian package, **không phải bản đã vá của repo**) và dependency khóa: numpy 1.16.6, networkx 1.11, hungarian 0.2.3, decorator 4.4.2. Clang ở đây chỉ tạo token dump cho slicing từ CFG đã có; không trích CFG. `/tmp` nằm trên tmpfs riêng, mỗi setting có working directory và `VD_WFG_DIR` riêng. `rm *.plist` chỉ chạy trong thư mục scratch.

Pilot CVE-2015-1792 so 2 WFG của V với 2 WFG của P, 4 similarity mỗi cấu hình:

| Setting | Mean sim(V,P) | Min | Max |
|---|---:|---:|---:|
| default (depth 5, ratio .85) | .618 | .000 | 1.000 |
| depth 1 | .961 | .922 | 1.000 |
| depth 3 | .766 | .585 | 1.000 |
| depth 7 | .618 | .000 | 1.000 |
| ratio .50 | .648 | .000 | 1.000 |
| ratio .70 | .632 | .000 | 1.000 |
| ratio .95 | .607 | .000 | 1.000 |

Đây là **pilot V–P trên một CVE**, không phải P/R/F1 hoặc kết luận sensitivity cho toàn bộ detection set. Max vẫn bằng 1 do còn cặp WFG trùng nhau. `team/data/cfg/` không thiếu CFG của các cặp `t_present=1`, nhưng việc chạy full sweep vẫn cần sinh lại WFG của T cho từng tham số.

- CSV: [`results/figure9_parameter_sweep.csv`](figure9_parameter_sweep.csv)
- SVG: [`results/figure9_parameter_sweep.svg`](figure9_parameter_sweep.svg)
- Log đầy đủ: [`logs/figure9_parameter_sweep.log`](../logs/figure9_parameter_sweep.log)
- Lượt thử trước khi phát hiện image thiếu clang: `logs/figure9_parameter_sweep_without_clang.log`; không dùng làm kết quả.

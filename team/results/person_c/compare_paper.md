# Đối chiếu E1 với bài báo

24 CVEs, 139 eligible pairs, 5 absent and 0 unknown excluded.

Bài báo dùng 72 CVE và 16 phiên bản. Nhóm dùng tập nhỏ hơn, và phương pháp đối chứng có thể khác hiện thực của bài báo.
Dấu ≈ chỉ giá trị đọc gần đúng từ Hình 7.

| Phương pháp | Nguồn | Precision | Recall | F1 | Accuracy |
|---|---|---:|---:|---:|---:|
| VulDetector | Bài báo | 0.72 | 0.91 | 0.80 | 0.82 |
| VulDetector | Nhóm | 1.000 | 0.124 | 0.220 | 0.338 |
| vGenius | Bài báo | ≈0.63 | ≈0.84 | 0.72 | ≈0.76 |
| Full graph | Nhóm | 0.789 | 0.962 | 0.867 | 0.777 |
| CPD | Bài báo | 0.52 | ≈0.56 | ≈0.54 | ≈0.68 |
| Token | Nhóm | 0.787 | 0.952 | 0.862 | 0.770 |
| VUDDY | Bài báo | 1.00 | 0.62 | ≈0.77 | ≈0.77 |
| VUDDY-style | Nhóm | 1.000 | 0.667 | 0.800 | 0.748 |

Nguồn số liệu nhóm là metrics.csv, split=all.

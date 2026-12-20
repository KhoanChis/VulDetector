# Đối chiếu E1 với bài báo

24 CVEs, 139 eligible pairs, 5 absent and 0 unknown excluded. Post-B4 labels

Bài báo dùng 72 CVE và 16 phiên bản. Nhóm dùng tập nhỏ hơn, và phương pháp đối chứng có thể khác hiện thực của bài báo.
Dấu ≈ chỉ giá trị đọc gần đúng từ Hình 7.

| Phương pháp | Nguồn | Precision | Recall | F1 | Accuracy |
|---|---|---:|---:|---:|---:|
| VulDetector | Bài báo | 0.72 | 0.91 | 0.80 | 0.82 |
| VulDetector | Nhóm | 1.000 | 0.125 | 0.222 | 0.345 |
| vGenius | Bài báo | ≈0.63 | ≈0.84 | 0.72 | ≈0.76 |
| Full graph | Nhóm | 0.789 | 0.971 | 0.871 | 0.784 |
| CPD | Bài báo | 0.52 | ≈0.56 | ≈0.54 | ≈0.68 |
| Token | Nhóm | 0.787 | 0.962 | 0.866 | 0.777 |
| VUDDY | Bài báo | 1.00 | 0.62 | ≈0.77 | ≈0.77 |
| VUDDY-style | Nhóm | 1.000 | 0.673 | 0.805 | 0.755 |

Nguồn số liệu nhóm là metrics.csv, split=all.

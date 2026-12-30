# Hình 9 OFAT — ASW_fix_diff

Đánh giá trên 139 cặp có nhãn trong `team/data/labels.csv`; mỗi cấu hình có 139/139 score rows. `eval.py` chọn threshold in-sample trên cùng 139 cặp. Specificity được tính là TN/(TN+FP).

Nhánh OFAT: (1) ratio 0.70/0.85/0.95 tại depth=3; (2) depth 3/5/7 tại ratio=0.85. Không chạy các ô depth 5/7 với ratio .70/.95.

| Setting | Rule | θ | P | R | F1 | Accuracy | Specificity | TP | FP | TN | FN |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| d3_r70 | noP | 0.99 | 0.836 | 0.885 | 0.860 | 0.784 | 0.486 | 92 | 18 | 17 | 12 |
| d3_r70 | withP | 0.5 | 0.952 | 0.760 | 0.845 | 0.791 | 0.886 | 79 | 4 | 31 | 25 |
| d3_r85 | noP | 0.98 | 0.832 | 0.904 | 0.866 | 0.791 | 0.457 | 94 | 19 | 16 | 10 |
| d3_r85 | withP | 0.5 | 0.963 | 0.760 | 0.849 | 0.799 | 0.914 | 79 | 3 | 32 | 25 |
| d3_r95 | noP | 0.98 | 0.832 | 0.904 | 0.866 | 0.791 | 0.457 | 94 | 19 | 16 | 10 |
| d3_r95 | withP | 0.5 | 0.963 | 0.760 | 0.849 | 0.799 | 0.914 | 79 | 3 | 32 | 25 |
| d5_r85 | noP | 0.99 | 0.847 | 0.904 | 0.874 | 0.806 | 0.514 | 94 | 17 | 18 | 10 |
| d5_r85 | withP | 0.79 | 0.954 | 0.798 | 0.869 | 0.820 | 0.886 | 83 | 4 | 31 | 21 |
| d7_r85 | noP | 0.99 | 0.861 | 0.894 | 0.877 | 0.813 | 0.571 | 93 | 15 | 20 | 11 |
| d7_r85 | withP | 0.5 | 0.954 | 0.798 | 0.869 | 0.820 | 0.886 | 83 | 4 | 31 | 21 |

d3_r70/d3_r85/d3_r95/d7_r85 scores được sinh với `ASW_fix_diff`, `team/data/keywords.txt`, `--dedup`, mỗi setting có cache/tag/worker cwd riêng. d5_r85 tái sử dụng 139 dòng chính thức sau khi kiểm tra tag `kw27_o2`, keyword SHA1 prefix `90dee3c7`, và default depth 5 / ratio .85 trong repo. `d7_r85` chạy một worker config; `--jobs 2` không tạo worker thứ hai vì chỉ có một config.

CSV metrics gốc của từng setting và per-version accuracy nằm trong thư mục con tương ứng. Không chạy lại setting đã có.

# Chạy E1, E2, B1 và B2

Chạy trong thư mục gốc dự án. Ví dụ dùng Python Launcher trên Windows.
Trên Linux thay `py` bằng `python3`. C4 cần Matplotlib trong môi trường Python.

```powershell
py -m pip install matplotlib
py team/scripts/baselines/token_sim.py
py team/scripts/eval.py
py team/scripts/experiments.py
py team/scripts/plots.py
```

C2 cần Pygments, `team/data/dataset.csv`, `team/data/labels.csv`, các tệp
`V.c` và `P.c` trong `team/data/vuln/` cùng các hàm kiểm thử trong
`team/data/func/<version>/`. Chạy sau khi A bàn giao điểm VulDetector.
Nếu dùng C3, chạy bước sau khi có mã hàm và trước khi chạy C1.

```powershell
py -m pip install tree-sitter==0.27.0 tree-sitter-c==0.24.2
py team/scripts/baselines/vuddy.py
```

C3 chuẩn hóa fingerprint bằng cú pháp C rồi đối sánh MD5. Đây là baseline
VUDDY-style của nhóm. Tree-sitter phân tích từng đoạn hàm và phục hồi cú pháp
khi gặp phần không phân tích trọn vẹn. Script in số tệp gặp trường hợp đó.
Lệnh `vuddy.py --input <csv>` vẫn hỗ trợ nhập điểm nhị phân có sẵn.

- E1 dùng `vd/ASW_fix` với `withP` và các baseline với `noP`. E2 hiển thị
  `A`, `AS`, `ASW_orig`, `ASW_fix` theo hai quy tắc. Các cấu hình diff
  bổ sung vẫn có trong bảng metrics.
- B1 lấy mẫu lại 1.000 lần theo CVE với seed 0. Mỗi lần lấy mẫu dùng chung
  danh sách CVE cho mọi đối sánh và giữ nguyên ngưỡng chọn từ `split=all`.
  KTC 95% là khoảng percentile trên các lần có ΔF1 xác định.
  `n_defined` cho biết bao nhiêu lần trong 1.000 lần góp vào khoảng.
- B2 chia theo CVE thành hai nửa, chọn ngưỡng trên một nửa và chấm nửa kia,
  rồi đổi vai. Mỗi seed gộp hai ma trận nhầm lẫn để tính F1 trên toàn bộ
  dự đoán giữ riêng. Hai ngưỡng lưu trong `b2_folds.csv`, nên cột ngưỡng
  ở dòng tổng hợp `cv2_seed<k>` ghi `NaN`.
  `b2_summary.csv` ghi trung bình và độ lệch chuẩn mẫu trên 10 seed,
  cùng số seed có F1 xác định.

Kết quả đã chạy nằm trong `team/results/person_c/`. File `source_commit.txt`
ghi commit đầu vào, bao gồm nhãn sau B4 và bộ điểm lưu sẵn của nhóm.
Để tái tạo kết quả từ các điểm này, chạy lệnh kiểm tra trước khi đánh giá.
Lệnh kiểm tra đối chiếu từng dòng VD với `team/results/scores.csv`, in số
cặp `blind=1` theo cấu hình và accuracy của dự đoán luôn báo lỗi.

```powershell
py team/scripts/audit_person_c.py
py team/scripts/eval.py --scores team/results/person_c/scores.csv --out-dir team/results/person_c
py team/scripts/experiments.py --scores team/results/person_c/scores.csv --out-dir team/results/person_c
py team/scripts/plots.py --results team/results/person_c --scope "Post-B4 labels"
```

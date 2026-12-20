# Chạy bộ đánh giá C1

Đặt `labels.csv` của B vào `team/data/` và `scores.csv` của A vào `team/results/`.
Script chỉ dùng thư viện chuẩn Python 3. Chạy từ thư mục gốc của đồ án.

**Windows**

```powershell
py team/scripts/eval.py
py -B -m unittest discover -s team/scripts/tests -v
```

**Linux**

```bash
python3 team/scripts/eval.py
python3 -B -m unittest discover -s team/scripts/tests -v
```

Dùng `--threshold 0.85` để chấm tại ngưỡng cố định. Dùng `--labels`, `--scores`
và `--out-dir` để chọn đường dẫn riêng. Các đường dẫn mặc định tính từ vị trí script.

## CSV đầu vào

- `labels.csv` gồm `cve,version,t_present,label,how,checker`.
- `scores.csv` gồm `method,config,cve,version,sim_v,sim_p,n_wfg_t,time_s`.

Đơn vị đánh giá là một cặp `cve,version`. Mỗi nhóm `method,config` phải có điểm
cho mọi cặp đủ điều kiện. Script đếm số cặp thiếu hàm trước, sau đó đếm số cặp
có hàm nhưng nhãn là `NA`. Điểm của cặp đã loại có thể vắng mặt trong CSV.

## Quy tắc và đầu ra

- `noP` dự đoán dương tính khi `sim_v >= threshold`.
- `withP` yêu cầu thêm `sim_v > sim_p`.
- Chế độ mặc định quét ngưỡng từ 0,50 đến 0,99 theo bước 0,01. Điểm F1 cao
  nhất quyết định ngưỡng cho từng nhóm và quy tắc. Khi hòa hoặc toàn bộ
  F1 không xác định, chọn ngưỡng nhỏ nhất trong các lựa chọn đó.
- Precision = TP/(TP+FP), Recall = TP/(TP+FN), F1 = 2PR/(P+R), Accuracy = (TP+TN)/tổng.
  Chỉ số tổng hợp không xác định ghi `NaN` kèm cảnh báo.
- `metrics.csv` lưu ma trận nhầm lẫn và các chỉ số tổng hợp với `split=all`.
  `acc_by_version.csv` lưu cỡ mẫu và accuracy từng phiên bản tại cùng ngưỡng.

F1 từ chế độ mặc định sử dụng cùng một tập để chọn ngưỡng và tính kết quả.
Cách chọn này có thể cho kết quả lạc quan. B2 sẽ đo trên các CVE được giữ riêng.

Bộ dữ liệu trong `team/scripts/tests/fake/` là dữ liệu kiểm thử. Tại ngưỡng
0,85, đáp án tính tay theo thứ tự TP, FP, TN, FN là `2,1,1,0` cho `noP` và
`1,0,2,1` cho `withP`.

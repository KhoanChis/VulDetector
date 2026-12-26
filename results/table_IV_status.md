# Bảng IV — trạng thái dữ liệu khả dụng

Không thể lập Bảng IV về dò lỗ hổng trên **chương trình khác** từ dữ liệu đang có trong repo.

- `team/data/dataset.csv` gồm 24 CVE của OpenSSL; `team/data/func/` chỉ chứa các hàm theo phiên bản OpenSSL 1.0.x.
- `team/demo_data/` chỉ có WFG/matrix demo của CVE-2015-1792 (`do_free_upto`) giữa hai phiên bản OpenSSL 1.0.1i và 1.0.1s. `demo.sh` không chạy dò mới; nó phát lại kết quả đã lưu.
- Không có project thứ hai, CFG tương ứng, nhãn và score cho project khác. Vì thế không có phép đo cross-project nào để đưa thành số liệu Bảng IV.
- Lệnh kiểm tra demo `bash team/scripts/demo.sh --no-pause --brief` đã dừng ở preflight do thiếu `python2.7`; log đầy đủ: [`logs/demo_table_IV_preflight.log`](../logs/demo_table_IV_preflight.log).

Không thay Bảng IV bằng số đo OpenSSL cùng dự án, vì cách đó sẽ gán sai ý nghĩa “chương trình khác”. Muốn hoàn thiện bảng cần bổ sung chương trình đích cùng CFG/WFG đầu vào, nhãn ground truth và score đã chạy qua công cụ.

# Hướng dẫn gán nhãn kiểm chéo (B4), dành cho C

Bạn gán nhãn lại một số cặp (CVE, phiên bản OpenSSL) một cách **độc lập**, để nhóm đo mức đồng thuận giữa hai người gán nhãn.
Mỗi dòng trong `crosscheck_for_C.csv` là một cặp: hỏi **hàm T (hàm ở phiên bản đó) có còn lỗi của CVE đó không**.

## 1. Giữ cho việc gán nhãn "mù"

Trước khi nộp file, **không mở**:
- `team/data/labels.csv`, `team/data/crosscheck_key.csv`;
- thư mục `team/labels/`, `team/results/`;
- `team/docs/labeling_notes.md`, `team/docs/setup_log.md`, `team/docs/progress.md`;
- `team/scripts/label.py`, `team/scripts/crosscheck_sample.py`.

Không trao đổi về đáp án với thành viên khác. Nếu trước đây bạn đã xem `labels.csv` (ví dụ khi viết `eval.py`), hãy nói rõ khi nộp; việc này sẽ được ghi vào báo cáo, không phải lỗi của bạn.

## 2. Bạn nhận được gì

Giải nén `crosscheck_bundle.tar.gz` vào một thư mục mới. Mọi đường dẫn trong CSV tính từ thư mục đó.

| Cột | Nội dung |
|---|---|
| `cve`, `version` | cặp cần gán |
| `src_file`, `function` | file nguồn và tên hàm trong cây OpenSSL (tên file hàm viết thường là bình thường) |
| `t_file` | hàm T: hàm ở phiên bản `version` |
| `v_file` | hàm V: bản **còn lỗi**, lấy từ OpenSSL 1.0.1a |
| `p_file` | hàm P: bản **đã vá**, lấy tại commit vá |
| `diff_file` | diff của bản vá trên `src_file` |
| `label` | bạn điền: `1`, `0` hoặc `NA` |
| `note` | lý do (bắt buộc khi `NA`, nên ghi khi bạn thấy khó) |

## 3. Định nghĩa nhãn

| Nhãn | Nghĩa |
|---|---|
| `1` | T **còn lỗi** mà bản vá này sửa |
| `0` | T **đã vá**, hoặc **chưa bị ảnh hưởng** (đoạn code gây lỗi không tồn tại, hoặc đã đúng sẵn) |
| `NA` | Bạn không quyết được. Ghi lý do vào `note` |

## 4. Cách làm một dòng

1. Đọc diff để hiểu lỗi: điều kiện nào gây lỗi, bản vá chặn nó bằng cách nào. Diff có thể sửa cả chỗ ngoài hàm này; chỉ xét hàm ở cột `function`.
2. So V với P để thấy chỗ sửa nằm ở đâu trong hàm. V và P có thể khác nhau cả ở chỗ không thuộc bản vá.
3. Đọc T và trả lời: **tình huống gây lỗi có còn xảy ra trong T không?**

Lưu ý:
- Đánh giá theo **hành vi**, không theo việc dòng code có giống hệt hay không. T có thể được viết khác, dùng tên khác, hoặc được sửa theo cách khác bản vá.
- Cần xem định nghĩa macro hay hàm được gọi thì tải source đúng phiên bản (tag `OpenSSL_1_0_1s` cho `1.0.1s`, v.v.).
- **Không dựa vào danh sách phiên bản bị ảnh hưởng** trên NVD hay advisory của OpenSSL, cũng không dựa vào file `CHANGES`/`NEWS`, `git log` hay `git tag --contains`. Phiên bản mới hơn chưa chắc đã vá. Căn cứ duy nhất là code của T so với V, P và diff.

## 5. Nộp bài

- Lưu thành `crosscheck_from_C.csv` (CSV, UTF-8), giữ đủ mọi dòng và tên cột.
- Cột `label` không được để trống; chỉ dùng `1`, `0`, `NA`.

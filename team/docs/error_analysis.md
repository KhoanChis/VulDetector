# B6: Phân tích lỗi (NHÁP, 2026-12-20)

Không đổi nhãn, tham số hay file dữ liệu nào. Mọi số liệu lấy từ `team/data/labels.csv` (sha1 `b782142a…`),
`team/results/scores.csv` (chính thức, `keywords.txt` + O2, `kw27_o2`) và ngưỡng trong
`team/results/person_c/metrics.csv` (`split=all`, ngưỡng do `eval.py` chọn theo F1 cao nhất; không chọn lại).
Đã kiểm: `person_c/scores.csv` có đúng 834 dòng `vd` bằng `results/scores.csv`; ma trận nhầm lẫn tính lại từ điểm
trùng `metrics.csv` ở mọi (config, rule) (`select_error_cases.py` in `PASS`); chạy lại `eval.py` vào thư mục tạm cho ra
`metrics.csv` giống hệt (chỉ khác ký tự CR).

Điểm vận hành dùng trong tài liệu (từ `metrics.csv`):

| config | rule | ngưỡng θ | TP | FP | TN | FN |
|---|---|---:|---:|---:|---:|---:|
| ASW_fix | noP (`sim_v ≥ θ`) | 0,98 | 101 | 29 | 6 | 3 |
| ASW_fix | withP (`sim_v ≥ θ` và `sim_v > sim_p`) | 0,50 | 13 | **0** | 35 | 91 |
| ASW_fix_diff | noP | 0,99 | 94 | 17 | 18 | 10 |
| ASW_fix_diff | withP | 0,79 | 83 | 4 | 31 | 21 |

Thuật ngữ: **tie** = `sim_v == sim_p`. **V′/P′** = các WFG của V (của P) không có bản sao trong P (trong V), định nghĩa ở A4
(`ASW_fix_diff`, ε = 0). **Zero-weight WFG** = WFG có mọi nút `weight = 0` (root line nằm ngoài CFG, thường là comment, nên
mã gốc dùng cả đồ thị với mọi trọng số bằng 0; xem A5, 122/3373 WFG file). **Dòng vá** = dòng V (P) mà `difflib` thấy bị
đổi/thêm/xóa giữa V và P, dùng để biết WFG có chứa chỗ sửa hay không.

## 1. Tiêu chí chọn ca (viết trước khi chạy `select_error_cases.py`; script giữ nguyên văn bản này trong docstring)

- **K0.** Ngưỡng lấy từ `metrics.csv` như bảng trên. Không tính lại, không thử ngưỡng khác.
- **K1 (5 FN).** Pool = cặp có nhãn 1 mà `ASW_fix_diff` + withP (θ = 0,79) **không** báo. Lấy 5 CVE khác nhau bằng
  `random.Random(20261220).sample` trên danh sách CVE đã sắp của pool; mỗi CVE lấy cặp đầu theo thứ tự `(cve, version)`.
- **K2 (5 FP).** `ASW_fix` + withP có **0 FP** (θ = 0,5), nên `ASW_fix` chỉ có FP khi không dùng P. Vì vậy:
  (i) lấy **tất cả** FP của `ASW_fix_diff` + withP (đúng luật quyết định của bài báo);
  (ii) bù cho đủ 5 từ FP của `ASW_fix` + noP (θ = 0,98), loại các CVE đã chọn, rút bằng cùng seed.
  Ca loại (ii) được ghi rõ là FP của luật "chỉ `sim_v ≥ θ`".
- **K3.** Mỗi ca in cả hai config (`ASW_fix`, `ASW_fix_diff`) và cả hai luật (noP, withP).
- Một lần rút, không rút lại. Pool: FN 21 cặp (8 CVE); FP loại (i) 4 cặp; FP loại (ii) 21 cặp (CVE khác).

Hệ quả cần nói thẳng: loại (i) chỉ có 4 cặp, trong đó **3 cặp cùng CVE-2015-0205**, nên 5 ca FP chỉ phủ 3 CVE. Tiêu chí được chốt
trước khi biết điều này nên giữ nguyên. Ca FN phủ 5 CVE.

**Làm rõ (bổ sung 20/12):** 4 FP của `ASW_fix_diff` + withP là **toàn bộ** FP của config đó (không chọn lọc trong 4). Ca FP thứ 5 (FP5, CVE-2015-3194 / 1.0.1s)
lấy từ FP của `ASW_fix` + **noP**, nên nó **không** phải FP của luật quyết định đầy đủ (có P); với withP cặp này là TN ở cả hai config.

**Về "0 FP của `ASW_fix` withP":** đây là hệ quả của quy tắc hòa, không phải bằng chứng về độ chính xác. Luật withP đòi `sim_v > sim_p` (so sánh chặt), mà 117/139 cặp
của `ASW_fix` hòa (`sim_v == sim_p`), nên bị dự đoán "không lỗi" bất kể nhãn. Trong 117 cặp hòa có 28 cặp nhãn 0 (thành TN) và 89 cặp nhãn 1 (thành FN); chỉ 13 cặp có
`sim_v > sim_p` và cả 13 đều nhãn 1. Vì vậy `ASW_fix` withP có TP 13, FP 0, TN 35, FN 91 (recall 0,125): "không FP" đi cùng "gần như không phát hiện gì".

Kết quả chọn (`team/results/error_cases.csv`, `results/logs/b6_select.txt`):

| # | Loại | Nguồn | CVE | T | nhãn | `ASW_fix` (v / p) | `ASW_fix_diff` (v / p) |
|---|---|---|---|---|---|---|---|
| FN1 | FN | diff withP | CVE-2014-3567 | 1.0.1i | 1 (tay) | 1,000 / 1,000 | 1,000 / 1,000 |
| FN2 | FN | diff withP | CVE-2016-0800 | 1.0.1i | 1 | 1,000 / 1,000 | 0,999 / 1,000 |
| FN3 | FN | diff withP | CVE-2014-0195 | 1.0.0c | 1 | 1,000 / 1,000 | 1,000 / 1,000 |
| FN4 | FN | diff withP | CVE-2014-3572 | 1.0.1 | 1 | 1,000 / 1,000 | 1,000 / 1,000 |
| FN5 | FN | diff withP | CVE-2015-1788 | 1.0.0 | 1 (tay) | 0,903 / 0,931 | 0,903 / 0,931 |
| FP1 | FP | diff withP | CVE-2014-3511 | 1.0.1s | 0 | 1,000 / 1,000 | 1,000 / 0,982 |
| FP2 | FP | diff withP | CVE-2015-0205 | 1.0.0 | 0 (tay) | 1,000 / 1,000 | 0,993 / 0,988 |
| FP3 | FP | diff withP | CVE-2015-0205 | 1.0.0c | 0 (tay) | 1,000 / 1,000 | 0,993 / 0,988 |
| FP4 | FP | diff withP | CVE-2015-0205 | 1.0.1 | 0 (tay) | 1,000 / 1,000 | 1,000 / 0,999 |
| FP5 | FP | fix noP | CVE-2015-3194 | 1.0.1s | 0 | 1,000 / 1,000 | 0,963 / 1,000 |

Bằng chứng từng ca (WFG con khớp nhất của T/V/P, root line, nút trọng số cao, ô hòa): `team/results/logs/b6_cases_detail.txt`
(sinh bởi `scripts/error_case_evidence.py`; ký hiệu `*` = WFG chứa dòng vá, `Z` = có WFG toàn trọng số 0). Khoảng cách văn bản T–V–P
(đếm token đổi sau khi bỏ comment): `results/logs/b6_drift.txt` (`scripts/token_drift.py`).

## 2. Từng ca

Mỗi ca nêu 2 giả thuyết theo cơ chế. Gắn nhãn: **[đã kiểm]** = có số liệu trong log ở trên; **[chưa kiểm]** = suy luận, chưa có phép đo.
Chẩn đoán "bỏ các ô zero-weight" chỉ là phép đọc, không phải điểm mới.

### FN1. CVE-2014-3567 / 1.0.1i (`tls_decrypt_ticket`, nhãn 1 do sửa tay ở B3b)
Thiếu chỗ sửa: nhánh `if (CRYPTO_memcmp(tick_hmac, …)) return 2;` chưa có `EVP_CIPHER_CTX_cleanup(&ctx);`.
`ASW_fix_diff`: V′ 7/17, P′ 9/19; `sim_v = sim_p = 1,000`.
- **H1 [đã kiểm]: T nằm giữa V và P (vá một phần).** T–V 14 token, T–P 8 token, nên T gần P hơn V. T đã có `CRYPTO_memcmp`
  và một `cleanup` ở nhánh decrypt-fail (xem `labeling_notes.md` mục 8: T có 4 `cleanup`, V 3, P 5). Phần còn thiếu là `EVP_CIPHER_CTX_cleanup(&ctx);` trong nhánh HMAC-mismatch.
- **H2 [đã kiểm một phần]: chỗ khác biệt quá nhỏ so với vector của nút.** Thêm `cleanup` chỉ thêm 1 `CallExpr` + 1 `UnaryOperator`
  trong nút có trọng số < 1 (nút chứa dòng vá có `weight = 0,784`). Ô `T×P′ = 1,000` (3/162 ô) đều là WFG có chứa dòng vá, nên cực đại không đến từ vùng không vá.
  Chưa đo `sim` chưa làm tròn của ô này: chỉ biết giá trị ≥ 0,9995.

### FN2. CVE-2016-0800 / 1.0.1i (`SSL_CTX_new`, nhãn 1)
Bản vá thực chất là **một dòng** `ret->options |= SSL_OP_NO_SSLv2;` (P dòng 1904); `diff_V_parent = 155`, tức P còn mang nhiều thay đổi không liên quan.
- **H1 [đã kiểm]: P′ chứa phần lớn WFG của P do trôi (drift), nên bộ lọc bản sao không loại được vùng không vá.** V′ 14/17, P′ 16/19.
  `T×P′ = 1,000` đạt ở 10 ô, gồm P′ gốc 1787, 1790, 1794, 1798, 1803, 1820, 1823, 1828, 1867 (không chứa dòng 1904) và gốc 1758 (chứa
  dòng 1904 nhưng root line `ret->s2->challenge=NULL;` nằm trong khối comment; WFG đồ thị đầy đủ, mọi trọng số bằng 0, đã kiểm). Các WFG thật sự chứa dòng 1904 (gốc 1830–1870) có sim với T chỉ 0,995–0,999
  (nút chứa dòng 1904 có 7 dòng, tổng vector 26: một dòng thêm vào so với 26 đếm).
- **H2 [đã kiểm]: T xa V hơn ta tưởng.** T–V 10 token, T–P 8 token (T gần P hơn V dù T chưa có bản vá), vì T (1.0.1i) đã mang một phần thay đổi
  khác của P. Nên `sim_p ≥ sim_v` không cần chỗ sửa nào xuất hiện.
- Sensitivity có sẵn: `ASW_fix_diff_e01` cho `0,987 / 1,000`, vẫn FN.

### FN3. CVE-2014-0195 / 1.0.0c (`dtls1_reassemble_fragment`, nhãn 1)
T giống V từng token (T–V = 0), P hơn V 36 token.
- **H1 [đã kiểm]: root line nằm trong comment, WFG toàn trọng số 0.** `T×P′ = 1,000` chỉ đạt đúng **1/456 ô**: T gốc 610 × P gốc 604,
  cả hai root line đều là `* maximum certificate length, but 16k is minimum.` (comment), đồ thị đầy đủ 62 nút, `nodes with weight>0: 0`.
  Chi phí ghép nhân `(Wi+Wj)/2 = 0` nên hai đồ thị cùng số nút luôn cho sim 1,000. Bỏ các ô zero-weight thì `max T×P′ = 0,993`, nhỏ hơn
  `sim_v = 1,000`, nên nếu không có ô đó thì ca này sẽ được báo đúng (chẩn đoán, không tính vào điểm).
- **H2 [đã kiểm một phần]: bộ lọc bản sao ε = 0 không loại WFG zero-weight, còn ε = 0,01 thì có.** `ASW_fix_diff_e01` cho `1,000 / 0,990` (TP), phù hợp với ghi chú A4
  (ε = 0,01 loại cả WFG gốc comment có weight toàn 0). Chưa tách riêng tác dụng này khỏi tác dụng "loại WFG gần giống thật".

### FN4. CVE-2014-3572 / 1.0.1 (`ssl3_get_key_exchange`, nhãn 1)
T giống V từng token; V→P đổi 643 token (`diff_V_parent = 176`), nên "bản vá" của P chứa cả loạt thay đổi khác.
- **H1 [đã kiểm]: vùng không vá giống hệt nhưng không bị coi là bản sao.** Ở `ASW_fix_diff`, `T×P′ = 1,000` đạt đúng **1/4464 ô**: T gốc 1797 × P gốc 1936, WFG ở đuôi hàm
  (xác minh chữ ký, `EVP_VerifyUpdate(&md_ctx,param,param_len)`), không chứa dòng vá (ở `ASW_fix` có 7 ô, cùng vùng đuôi). WFG gốc 1936 có độ giống **0,99952** với WFG gần nhất của V,
  chưa đủ `≥ 1` nên không phải bản sao ở ε = 0 và nằm trong P′ (72/76). `e01` cho `1,000 / 0,990` (gỡ được ca này).
- **H2 [đã kiểm một phần]: chỗ sửa xa root line.** Chỗ sửa thật (`if (alg_k & (SSL_kEDH|SSL_kEECDH))` reject, P dòng 46, trong khối `message_type != SSL3_MT_SERVER_KEY_EXCHANGE` ở đầu hàm) không nằm trong WFG nào
  mà T khớp 1,000 với P′. Hàm có 62 WFG T × 72 WFG P′ ô, và cực đại là một phép max trên toàn bộ.

### FN5. CVE-2015-1788 / 1.0.0 (`BN_GF2m_mod_inv`, nhãn 1 do sửa tay)
- **H1 [đã kiểm]: hàm bị viết lại.** T (1.0.0) chỉ 323 token, V 970, P 989; T–V 702, T–P 721, còn V–P chỉ 24. T là cài đặt cũ (không có `ubits/vbits`),
  chỉ có **3** WFG và không có WFG nào tương ứng với chỗ sửa. Hai điểm `0,903` và `0,931` là độ giống cấu trúc chung chung, hiệu 0,028 không có nghĩa.
- **H2 [đã kiểm]: cực đại của P đến từ WFG đuôi hàm, nơi nút vá có trọng số nhỏ.** `sim_p = 0,931` do T gốc 574 (`BN_CTX_end(ctx); return ret;`) ghép P gốc 795,
  mà các nút chứa dòng vá có trọng số 0,11–0,52. Nghĩa là P được chọn nhờ vùng mà bản vá ít tác động.
- Cả `ASW_fix` và `ASW_fix_diff` giống hệt (V′ 6/9, P′ 6/9, cực đại không nằm trong vùng bị lọc).

### FP1. CVE-2014-3511 / 1.0.1s (`ssl23_get_client_hello`, nhãn 0: tag sau commit vá)
`ASW_fix_diff`: `sim_v = 1,000`, `sim_p = 0,982`.
- **H1 [đã kiểm]: `sim_v = 1,000` đến từ vùng đầu hàm, xa chỗ sửa.** Ô cực đại là T 265/268 × V 266/268 (`if (!ssl3_setup_buffers(s))`, `n = ssl23_read_bytes(…)`),
  không chứa dòng vá (dòng vá V quanh 351–367 và 446–455). Hai WFG này vẫn ở trong V′ vì độ giống tốt nhất của chúng với P chỉ 0,917 và 0,910.
  **Chưa giải thích được** vì sao hai WFG ở đầu hàm lại khác P đến vậy; chưa kiểm.
- **H2 [đã kiểm]: T xa P hơn mong đợi nên `sim_p` bị chặn dưới 1.** T (1.0.1s) so với P (commit vá trên nhánh 1.0.1-stable) khác 121 token (T–V 154, V–P 33):
  T là bản phát hành sau commit vá và còn các sửa đổi khác của 1.0.1-stable. Nên ngay cả vùng đã vá của T cũng chỉ giống P 0,982 (nguyên nhân cụ thể chưa kiểm).
- Ngưỡng: `e01` cho `1,000 / 0,976`, vẫn FP.

### FP2–FP4. CVE-2015-0205 / 1.0.0, 1.0.0c, 1.0.1 (`ssl3_get_cert_verify`, nhãn 0 do sửa tay)
Một nhóm cơ chế, kèm kiểm ở mục 4(b).
- **H1 [đã kiểm]: vector AST không phân biệt toán tử.** T ở cả ba phiên bản có `if ((peer != NULL) && (type | EVP_PKT_SIGN))`; V có `type & EVP_PKT_SIGN`;
  P chỉ còn `peer != NULL`. `|` và `&` đều là `BinaryOperator`, nên với 1.0.1 (T–V chỉ 1 token) T giống V gần như tuyệt đối (`sim_v = 1,000`, tức ≥ 0,9995),
  còn P bỏ cả mệnh đề `&&` nên (giả thuyết, chưa đếm riêng) có ít `BinaryOperator` hơn (`sim_p = 0,999`). Về mặt cú pháp công cụ không sai: T giống V nhất.
- **H2 [đã kiểm]: nhãn là nhãn ngữ nghĩa, công cụ là cú pháp.** Nhãn 0 vì `type | EVP_PKT_SIGN` luôn khác 0 nên điều kiện tương đương `peer != NULL`
  (hành vi của P), trái với danh sách phiên bản của advisory (`labeling_notes.md` mục 8; C gán mù cũng cho 0 ở cả ba cặp).
  Với 1.0.0 và 1.0.0c hàm còn ngắn hơn nhiều (861 token so với 1237; T–V 378, T–P 386), nên `0,993/0,988` là độ giống cấu trúc chung chung,
  hiệu 0,005 có thể đến từ mệnh đề `&&` trên (chưa kiểm).

### FP5. CVE-2015-3194 / 1.0.1s (`rsa_pss_decode`, nhãn 0; FP của luật noP với `ASW_fix`, không phải FP của withP)
- **H1 [đã kiểm]: bản vá nhỏ đến mức vector không đổi.** Vá chỉ thêm `param &&` (3 token; T–P = 0, T–V = 3). Nút chứa dòng vá có 4 đếm vector, trọng số 0,444; `ASW_fix`
  cho `sim_v = 1,000` vì WFG V gốc 272 và T gốc 265 giống nhau sau làm tròn 3 chữ số.
- **H2 [đã kiểm]: luật noP không có cách nào tách được.** `sim_p` cũng 1,000. Với withP, `ASW_fix` đúng (TN) chỉ nhờ tie. `ASW_fix_diff` đúng (TN, `0,963 / 1,000`)
  vì WFG V 272 có bản sao đúng ε = 0 trong P (`V′ = {280, 293}` không chứa 272), tức bản vá không làm đổi vector ở vùng đó.

### Tóm tắt cơ chế
| Cơ chế | Ca |
|---|---|
| Max qua mọi cặp WFG bị chi phối bởi vùng không vá (kể cả vùng bị trôi, không phải bản sao ở ε = 0) | FN2, FN4, FP1 |
| WFG toàn trọng số 0 (root line trong comment) cho sim 1,000 tầm thường | FN3, (một phần FN2) |
| Vector AST không phân biệt toán tử / chênh lệch rất nhỏ so với tổng vector | FN1, FN2, FP2–FP4, FP5 |
| T là hàm đã bị viết lại, `sim` chỉ là độ giống chung | FN5, FP2–FP3 |
| T nằm giữa V và P (vá một phần / trôi không liên quan) hoặc T trôi khỏi P sau commit vá | FN1, FN2, FP1 |
| Nhãn ngữ nghĩa khác phán đoán cú pháp | FP2–FP4 |

Cơ chế "không có từ khóa" **không** thấy trong 10 ca này (mỗi T có ít nhất 3 WFG; FN5 và FP5 chỉ 3). Kết quả (1) của mục 7.1 kiểm trên **toàn bộ** lỗi: trong 25 lỗi của
`ASW_fix_diff` withP và 91 FN của `ASW_fix` withP, **không cặp nào** có `n_wfg_t ≤ 1` (T chỉ có một WFG đồ thị đầy đủ, dấu hiệu của hàm không có root line). Trên cả 139 cặp chỉ có
6 cặp `n_wfg_t ≤ 1` (đều CVE-2015-0286) và không cặp nào là lỗi. Kết luận chặt hơn câu cũ: với `keywords.txt`, *thiếu root line toàn hàm* không giải thích lỗi nào ở hai tập lỗi này.
Chưa loại được trường hợp T có root line nhưng không có root line gần chỗ sửa (phép đo n_wfg_t không thấy); và `keywords.txt` chỉ phủ 72,2% hàm của 1.0.2.

## 3. Phần (a): vì sao `keywords.txt` hòa 84% cặp ở `ASW_fix`, và `ASW_fix_diff` gỡ được bao nhiêu

Số liệu: `results/logs/b6_ties.txt` (`tie_counts.py`) và `results/logs/b6_tie_mech.txt` (`tie_mechanism.py`).

| config | tie | tie ở 1,000 | tie < 1,000 | tie nhãn 1 / nhãn 0 | `blind=1` | `sim_v > sim_p` |
|---|---:|---:|---:|---:|---:|---:|
| A | 13 | 10 | 3 | 12 / 1 | 0 | 88 |
| AS | 117 | 110 | 7 | 89 / 28 | 0 | 15 |
| ASW_orig | 133 | 129 | 4 | 99 / 34 | 0 | 5 |
| **ASW_fix** | **117 (84,2%)** | 110 | 7 | 89 / 28 | 0 | 13 |
| **ASW_fix_diff** | **14 (10,1%)** | 12 | 2 | 11 / 3 | 6 | 88 |
| ASW_fix_diff_e01 | 15 | 14 | 1 | 13 / 2 | 12 | 87 |

Số cặp có mặt là 139, nên 117/139 = 84,2% (khớp con số 84% trong CLAUDE.md).

**Cơ chế của tie.** `sim(T,X)` là max qua mọi cặp WFG. Với `keywords.txt` mỗi hàm có trung bình 17,9 WFG, nên rất dễ có ít nhất một WFG của T
giống hệt một WFG ở vùng bản vá không đụng tới. WFG đó có bản sao trong cả V và P nên cho 1,000 với cả hai, và max của cả hai bị kéo lên 1,000.
Kiểm bằng ma trận: 40,4% WFG của V (175/433, cộng trên 24 CVE) có bản sao đúng (ε = 0) trong P. Trong 117 cặp hòa của `ASW_fix`:

| Cực đại sim(T,V) | Cực đại sim(T,P) | số cặp | nhãn 1 / nhãn 0 |
|---|---|---:|---|
| đạt cả ở WFG thuộc V′ | chỉ đạt ở WFG là bản sao | 67 | 65 / 2 |
| chỉ ở bản sao | cũng đạt ở WFG thuộc P′ | 23 | 5 / 18 |
| chỉ ở bản sao | chỉ ở bản sao | 15 | 8 / 7 |
| cũng ở V′ | cũng ở P′ | 12 | 11 / 1 |

Tức 105/117 (90%) hòa vì ít nhất một phía có cực đại **chỉ** nhờ vùng không vá; chỉ 12/117 là hòa "thật" (cả hai phía có cực đại ở vùng khác biệt).
Chú ý hướng ngược của hai nhóm đầu: nhóm đầu (67) là ca T còn lỗi, vùng V′ khớp T, còn cực đại P chỉ nhờ bản sao; nhóm hai (23) phần lớn nhãn 0 (T đã vá),
cực đại V chỉ nhờ bản sao còn P′ khớp T.

**`ASW_fix_diff` gỡ được bao nhiêu.** Bỏ bản sao khỏi tập so sánh làm tie giảm từ 117 xuống 14. Chuyển dịch (đếm cặp, tách theo nhãn):

| `ASW_fix` → `ASW_fix_diff` | nhãn 1 | nhãn 0 |
|---|---:|---:|
| tie → `sim_v > sim_p` | 70 | 5 |
| tie → `sim_v < sim_p` | 8 | 20 |
| tie → vẫn tie | 11 | 3 |

103 trong 117 cặp hòa được gỡ; 90 (70 + 20) rơi đúng phía (nhãn 1 sang `v > p`, nhãn 0 sang `v < p`), 13 (8 + 5) rơi sai phía. Trong 14 cặp còn hòa có 6 cặp
`blind = 1`. Hệ quả vào chỉ số, lấy từ `metrics.csv` (mỗi config tại ngưỡng riêng): F1 của withP tăng từ 0,222 (`ASW_fix`, θ = 0,5, recall 0,125)
lên 0,869 (`ASW_fix_diff`, θ = 0,79, recall 0,798, precision 0,954). Chưa tách được bao nhiêu phần cải thiện đến từ việc gỡ tie so với việc đổi ngưỡng.

**Hai hiệu ứng tách riêng (không gộp trong báo cáo):**

| Hiệu ứng | Thay đổi | Cái gì đổi | Số liệu |
|---|---|---|---|
| Config: `ASW_fix` → `ASW_fix_diff` | cùng `keywords.txt`, cùng 139 cặp | số cặp hòa | **117 → 14** (84,2% → 10,1%) |
| Từ khóa: kw5 → `keywords.txt` | cùng config `ASW_fix_diff` | số cặp `blind=1` | **18 → 6** (3 CVE → 1 CVE) |

Số 117 → 14 là tác dụng của việc bỏ bản sao khỏi tập so sánh. Số 18 → 6 là tác dụng của bộ từ khóa; `ASW_fix_diff` không "gỡ blind" (config này là nơi `blind` được định nghĩa).
Cũng vì vậy 6 cặp blind còn lại vẫn nằm trong 14 cặp hòa của `ASW_fix_diff`.

**Kiểm lại `blind = 1` giảm 18 → 6.** Đếm trực tiếp từ ba file điểm (cột `blind`, `ASW_fix_diff`, ε = 0):

| file | `blind=1` | CVE |
|---|---:|---|
| `scores_kw5.csv` (kw5, không O2) | 18 | CVE-2014-3567, CVE-2016-2105, CVE-2016-2106 (3 CVE × 6 phiên bản) |
| `scores_kw5_o2.csv` (kw5 + O2) | 18 | cùng 3 CVE |
| `scores.csv` (`keywords.txt` + O2, chính thức) | **6** | chỉ CVE-2016-2105 |

Con số đúng, nhưng **không phải do `ASW_fix_diff` gỡ blind**; đây là thay đổi do bộ từ khóa (kw5 → `keywords.txt`), vì cùng một hàm, nhiều root line hơn
thì V và P có nhiều WFG hơn nên dễ có WFG không còn bản sao (giả thuyết cho CVE-2014-3567 và CVE-2016-2106, chưa kiểm từng ca). Đừng diễn đạt trong báo cáo là "diff giảm blind từ 18 xuống 6". Với bộ chính thức,
`ASW_fix_diff_e01` có 12 blind (thêm CVE-2016-2178).
CVE-2016-2105 (`EVP_EncodeUpdate`): bản vá đổi `if (inl == 0)` thành `if (inl <= 0)` và đảo vế phép so sánh độ dài (bù tràn số), nên vector AST của mọi WFG
trong V và P bằng nhau, `V′` rỗng, công cụ dùng lại V và P đầy đủ (`blind = 1`). Đó là giới hạn của biểu diễn (bản vá không làm đổi đếm loại nút), không phải lỗi chạy.

## 4. Phần (b): hai ứng viên đã biết có thật sự là FP trong kết quả không

Bảng dưới là kết quả của từng cặp tại các ngưỡng ở đầu tài liệu (`FP/TP/TN/FN` theo nhãn hiện tại, `labels.csv` không đổi):

| CVE / T | nhãn | `ASW_fix` noP | `ASW_fix` withP | `ASW_fix_diff` noP | `ASW_fix_diff` withP |
|---|---|---|---|---|---|
| CVE-2015-0205 / 1.0.0 | 0 (tay) | FP | TN | FP | **FP** |
| CVE-2015-0205 / 1.0.0c | 0 (tay) | FP | TN | FP | **FP** |
| CVE-2015-0205 / 1.0.1 | 0 (tay) | FP | TN | FP | **FP** |
| CVE-2015-0205 / 1.0.1i | 1 | TP | FN | TP | TP |
| CVE-2015-0205 / 1.0.1s | 0 (tay) | FP | TN | TN | TN |
| CVE-2015-0205 / 1.0.2 | 0 | FP | TN | FP | TN |
| CVE-2016-2178 / 6 phiên bản | 1 | TP | **FN** | TP | **TP** |

**CVE-2015-0205 (1.0.0, 1.0.0c, 1.0.1): có, là FP thật theo nhãn hiện tại, nhưng chỉ ở `ASW_fix_diff`.**
- Ở `ASW_fix` + withP là TN (nhờ tie `1,000 = 1,000`, mục 3), nên không phải FP của `ASW_fix`; chúng chỉ trở thành FP khi `ASW_fix_diff` gỡ tie và
  `sim_v` hơn `sim_p` từ 0,005 đến 0,001. Ba cặp này chiếm 3 trong 4 FP của `ASW_fix_diff` withP.
- Cơ chế như FP2–FP4: vector AST không phân biệt `|` và `&`; T giống V theo cú pháp. Điều này **không** chứng tỏ công cụ sai: nhãn 0 là nhãn ngữ nghĩa
  (`type | EVP_PKT_SIGN` luôn khác 0), trái với advisory (liệt kê 1.0.0 và 1.0.1 là bị ảnh hưởng). Nhãn đã được C gán mù đồng ý và `labeling_notes.md` mục 8 ghi lý do.
- **Độ nhạy theo nhãn (chỉ là số học, không đổi gì):** nếu theo advisory mà gán 3 cặp này nhãn 1 thì `ASW_fix_diff` withP có TP 86, FP 1, FN 21, tức
  precision 0,989 (thay vì 0,954) và recall 0,804 (thay vì 0,798). Báo cáo nên nói rõ 3 trong 4 FP của `ASW_fix_diff` đến từ một quyết định gán nhãn. Bảng đầy đủ cho mọi config và baseline: mục 7.3.
- 1.0.1i (nhãn 1, T có `type & EVP_PKT_SIGN`) và 1.0.1s, 1.0.2 (nhãn 0) không nằm trong nhóm FP withP của `ASW_fix_diff`.

**CVE-2016-2178: không phải FP ở bất kỳ ô nào.**
- Nhãn 1 ở cả 6 phiên bản (tự động) nên đúng ra là TP hoặc FN. Về văn bản: T–V = 0 token (kiểm cho 1.0.1i, 1.0.1s, 1.0.2; ba phiên bản còn lại chưa đo token nhưng điểm giống hệt), P hơn V đúng 8 token: dòng `BN_set_flags(&kq, BN_FLG_CONSTTIME);` (kiểm bằng `diff` sau khi bỏ khoảng trắng, phần còn lại chỉ là reformat),
  tức giả thuyết viết ngày 14/12 ("net change V→P là một dòng thêm") đúng.
- `ASW_fix` + withP: **FN ở cả 6 cặp** (tie 1,000 = 1,000, bản vá một dòng bị vùng không vá che). `ASW_fix_diff` + withP: **TP ở cả 6 cặp** với `sim_v = 1,000 > sim_p = 0,999`.
  Biên đã làm tròn là 0,001, nhưng **làm tròn không đảo được bất đẳng thức chặt** (làm tròn đơn điệu: `sim_v` làm tròn > `sim_p` làm tròn thì `sim_v` thật > `sim_p` thật), và giá trị chưa làm tròn
  cho biên thật **0,000561 < 0,001** (mục 7.6). Nên kết quả TP không phải sản phẩm của làm tròn; nó chỉ là biên rất nhỏ. Ở `ASW_fix_diff_e01` ca này thuộc nhóm `blind = 1`.
- Vì vậy CVE-2016-2178 **không** đưa vào danh sách FP. Nó là ví dụ tốt cho "bản vá một dòng": `ASW_fix` bỏ sót cả 6, `ASW_fix_diff` bắt được cả 6 nhưng với biên 0,001.

## 5. Giới hạn của phân tích này

- Chỉ phủ 8 CVE (5 ở nhóm FN, 3 ở nhóm FP). 3 trong 5 ca FP là một CVE; kết luận về FP không nên suy rộng.
- Các nhận định dạng "[đã kiểm]" ở mục 2 dựa trên ma trận `sim` đã làm tròn 3 chữ số. Mục 7.2 đã tính `sim` chưa làm tròn cho mọi cặp có biên ≤ 0,001 hoặc sát ngưỡng
  (không chạy lại `run_vd.py`); các ca FN3 và FN4 nằm trong số 4 quyết định bị lật ở `ASW_fix_diff`.
- FP1: chưa giải thích được vì sao WFG gốc 266/268 của V chỉ giống P 0,917/0,910 dù không chứa dòng vá.
- "Khoảng cách token" là phép đo thô (`difflib` trên token sau khi bỏ comment); không phải khoảng cách AST.
- Nhóm FP loại (ii) (FP5) là FP của luật noP; luật này không phải luật quyết định cuối của công cụ (có P).

## 6. Lệnh tái lập

```bash
cd ~/VulDetector
python3 -I team/scripts/select_error_cases.py        # chọn 10 ca; ghi team/results/error_cases.csv, in PASS tính lại ma trận nhầm lẫn
python3 -I team/scripts/error_case_evidence.py CVE-2014-3572 1.0.1       # bằng chứng một ca (đã chạy cho 13 cặp -> logs/b6_cases_detail.txt)
python3 -I team/scripts/tie_counts.py          # mục 3, bảng tie / blind
python3 -I team/scripts/tie_mechanism.py      # mục 3, cơ chế tie
python3 -I team/scripts/token_drift.py CVE-2014-3572:1.0.1 ...  # khoảng cách token T-V-P
B6_SCRATCH=<thư mục tạm> python3 -I team/scripts/error_groups_sensitivity.py   # mục 7 (cần python2.7 cho raw_similarity_py2.py; ~3,5 phút)
```


## 7. Phân tích bổ sung (20/12; `scripts/error_groups_sensitivity.py`)

Quy tắc được ghi trong docstring của `error_groups_sensitivity.py` **trước** khi chạy lần đầu; không chỉnh sau khi xem kết quả (chỉ sửa một lỗi mã **sau lần chạy đầu**, không phải trước: nhóm con của G4 chỉ định nghĩa cho FN. Lý do: lần chạy đầu dừng ở assertion do chính tôi viết (tổng nhóm con (a)+(b) phải bằng số cặp G4),
assertion này sai với tập FP vì một FP luôn có `sim_v > sim_p` nên không thuộc (a) hay (b). Sửa chỉ ở mã (assertion chỉ áp dụng cho FN, bảng FP in "không định nghĩa"), không đổi nhóm G1..G4, thứ tự ưu tiên hay số đếm nào.
Ghi chú tương ứng đã thêm vào docstring của `error_groups_sensitivity.py`, ghi rõ là thêm sau lần chạy đầu). Không đổi nhãn, tham số, `scores.csv` hay `metrics.csv` (sha1 `labels.csv` vẫn `b782142a…`, `scores.csv` `b6ea4d23…`). Đầu ra nguyên văn ở mục 7.7 và `results/logs/b6_extra.txt`;
bảng chi tiết: `results/error_groups.csv`, `rounding_sensitivity.csv`, `label_sensitivity.csv`.

### 7.1 Phân loại toàn bộ lỗi (mỗi cặp vào đúng một nhóm, ưu tiên blind → hòa → biên ≤ 0,001 → còn lại)

| Tập lỗi | số cặp | blind | hòa | biên 0 < ≤ 0,001 | còn lại | `n_wfg_t ≤ 1` |
|---|---:|---:|---:|---:|---:|---:|
| `ASW_fix_diff` withP, FP | 4 | 0 (0%) | 0 (0%) | 1 (25%) | 3 (75%) | 0 |
| `ASW_fix_diff` withP, FN | 21 | 6 (28,6%) | 5 (23,8%) | 2 (9,5%) | 8 (38,1%) | 0 |
| **`ASW_fix_diff` withP, tất cả lỗi** | **25** | **6 (24%)** | **5 (20%)** | **3 (12%)** | **11 (44%)** | 0 |
| **`ASW_fix` withP, FN (= tất cả lỗi)** | **91** | 0 | **89 (97,8%)** | 0 | 2 (2,2%) | 0 |

- **Nhóm "còn lại" của FN `ASW_fix_diff` (8 cặp)** đều ở dạng `sim_v ≥ θ` nhưng `sim_v < sim_p` hơn 0,001: CVE-2015-1788 (1.0.0, 1.0.0c: 0,903 / 0,931; 1.0.1: 0,991 / 1,000),
  CVE-2016-2106 (1.0.1s, 1.0.2: 0,895 / 1,000), CVE-2016-2109 (1.0.0, 1.0.0c, 1.0.1: 0,947 / 0,951). Hai cặp "còn lại" của `ASW_fix` là CVE-2015-1788 ở 1.0.0 và 1.0.0c.
- **Nhóm "còn lại" của FP (3 cặp):** CVE-2014-3511/1.0.1s (1,000 / 0,982) và CVE-2015-0205 ở 1.0.0, 1.0.0c (0,993 / 0,988). Cặp CVE-2015-0205/1.0.1 (1,000 / 0,999) rơi vào nhóm biên.
- **Nhóm blind (6 cặp) là một CVE duy nhất**, CVE-2016-2105, nên "24%" là một CVE, không phải 6 hiện tượng độc lập. Cả 6 cặp: nhãn 1, `sim_v = sim_p = 1,000`;
  `ASW_fix_diff` withP: FN, `ASW_fix_diff` noP: TP, `ASW_fix` withP: FN, `ASW_fix` noP: TP. Tức bản vá không đổi vector của WFG nào, nên không luật so với P nào phân biệt được.
- **Sửa câu về "thiếu từ khóa":** không cặp nào trong 116 lỗi (25 + 91, có trùng 2 cặp CVE-2015-1788 ở hai tập) có `n_wfg_t ≤ 1`. Xem đoạn đã sửa ở mục 2. Đây là phép đo gián tiếp (T có đồ thị đầy đủ duy nhất),
  không phải phép kiểm "root line có nằm gần chỗ sửa không".
- **Hệ quả cho báo cáo:** với `ASW_fix`, 97,8% lỗi là hòa, tức một nguyên nhân duy nhất; với `ASW_fix_diff`, lỗi phân tán (blind một CVE, hòa 5, biên 3, `sim_v < sim_p` thật sự 8).

### 7.2 Độ nhạy làm tròn (mọi config vd; ngưỡng chính thức; kết quả chính thức giữ nguyên)

`sim_raw` = max trên các ô của `compare_wfg` không làm tròn (chỉ các ô có giá trị làm tròn ≥ max − 0,0011; kiểm `round(raw, 3)` bằng giá trị đã lưu: 0 sai lệch trên 13.333 ô).

| config | quyết định có \|sim_v − sim_p\| ≤ 0,001 (hòa chính xác + biên) | sát ngưỡng noP / withP | **quyết định withP bị lật** | quyết định noP bị lật | cặp vẫn hòa đúng khi chưa làm tròn |
|---|---:|---|---:|---:|---:|
| A | 14 (13 + 1) | 1 / 0 | 0 | 0 | 13 / 15 |
| AS | 117 (117 + 0) | 1 / 0 | 2 | 0 | 115 / 118 |
| ASW_orig | 133 (133 + 0) | 1 / 0 | 0 | 0 | 133 / 134 |
| ASW_fix | 117 (117 + 0) | 3 / 0 | 2 | 0 | 115 / 120 |
| **ASW_fix_diff** | 28 (14 + 14) | 3 / 0 | **4** | 0 | 8 / 31 |
| ASW_fix_diff_e01 | 15 (15 + 0) | 0 / 0 | 0 | 0 | 14 / 15 |

- Các quyết định bị lật đều là cặp nhãn 1 chuyển từ "hòa" sang `sim_v > sim_p` (FN → TP), vì `sim_p` chưa làm tròn nhỏ hơn 1 một chút:
  `ASW_fix_diff`: CVE-2014-0195 (1.0.0c, 1.0.1; `sim_p` thật 0,999597) và CVE-2014-3572 (1.0.1, 1.0.1i; 0,999521); `ASW_fix` và `AS`: CVE-2015-1789 (1.0.0, 1.0.0c; 0,999925 và 0,999844).
  Đây chính là FN3 và FN4 của mục 2, nên phép đo xác nhận chẩn đoán ở đó.
- **Phần lớn tie không phải do làm tròn:** `ASW_fix` còn 115/120 cặp hòa đúng (`sim_v` và `sim_p` cùng bằng 1,0 chưa làm tròn), tức hai bên có WFG giống hệt, đúng cơ chế của mục 3.
  Làm tròn chỉ giải thích tối đa 4 quyết định của `ASW_fix_diff` và 2 của `ASW_fix`. Luật noP không bị lật quyết định nào.
- 14 cặp "biên 0 < ≤ 0,001" của `ASW_fix_diff` (CVE-2016-2178 × 6, CVE-2016-0800, CVE-2015-0205/1.0.1, …) không cặp nào lật quyết định withP, kể cả CVE-2016-2178 (chi tiết mục 7.6).
- **Số học, không phải kết quả:** nếu 4 quyết định đó lật và θ giữ 0,79 thì `ASW_fix_diff` withP có TP 87, FP 4, FN 17 (precision 0,956, recall 0,837). Điểm chính thức vẫn là 83 / 4 / 21 (0,954 / 0,798).

### 7.3 Độ nhạy theo nhãn tranh chấp (CVE-2015-0205 ở 1.0.0, 1.0.0c, 1.0.1 mang nhãn 1; `labels.csv` không bị ghi)

A = giữ ngưỡng của `metrics.csv`; B = chọn lại ngưỡng đúng bằng quy tắc của `eval.py` trên nhãn mới (kiểm: B với nhãn chính thức tái lập `metrics.csv` cho cả 16 dòng). Đầy đủ 64 dòng ở
`results/label_sensitivity.csv`. Trích (P / R / F1):

| method | config | luật | chính thức (θ) | A: giữ θ, nhãn mới | B: chọn lại θ, nhãn mới |
|---|---|---|---|---|---|
| vd | A | noP | 0,789 / 0,971 / 0,871 (θ 0,77) | 0,797 / 0,953 / 0,868 | θ 0,50: 0,775 / 1,000 / 0,873 |
| vd | A | withP | 0,989 / 0,837 / 0,906 (θ 0,50) | 1,000 / 0,822 / 0,903 | giống A |
| vd | AS | noP | 0,783 / 0,971 / 0,867 (θ 0,98) | 0,806 / 0,972 / 0,881 | giống A |
| vd | AS | withP | 1,000 / 0,144 / 0,252 (θ 0,50) | 1,000 / 0,140 / 0,246 | giống A |
| vd | ASW_orig | noP | 0,754 / 1,000 / 0,860 (θ 0,98) | 0,775 / 1,000 / 0,873 | giống A |
| vd | ASW_orig | withP | 1,000 / 0,048 / 0,092 (θ 0,50) | 1,000 / 0,047 / 0,089 | giống A |
| vd | ASW_fix | noP | 0,777 / 0,971 / 0,863 (θ 0,98) | 0,800 / 0,972 / 0,878 | giống A |
| vd | ASW_fix | withP | 1,000 / 0,125 / 0,222 (θ 0,50) | 1,000 / 0,121 / 0,217 | giống A |
| vd | **ASW_fix_diff** | noP | 0,847 / 0,904 / 0,874 (θ 0,99) | 0,874 / 0,907 / 0,890 | giống A |
| vd | **ASW_fix_diff** | withP | 0,954 / 0,798 / 0,869 (θ 0,79) | 0,989 / 0,804 / 0,887 (TP 86, FP 1, TN 31, FN 21) | giống A |
| vd | ASW_fix_diff_e01 | noP | 0,968 / 0,875 / 0,919 (θ 0,99) | 0,979 / 0,860 / 0,915 | giống A |
| vd | ASW_fix_diff_e01 | withP | 0,964 / 0,769 / 0,856 (θ 0,86) | 0,976 / 0,757 / 0,853 | θ 0,79: 0,977 / 0,785 / 0,870 |
| token | default | noP | 0,787 / 0,962 / 0,866 (θ 0,85) | 0,795 / 0,944 / 0,863 | θ 0,50: 0,772 / 0,981 / 0,864 |
| token | default | withP | 0,990 / 0,933 / 0,960 (θ 0,83) | 1,000 / 0,916 / 0,956 | θ 0,50: 1,000 / 0,944 / 0,971 |
| vuddy | default | noP, withP | 1,000 / 0,673 / 0,805 (θ 0,50) | 1,000 / 0,654 / 0,791 | giống A |


- Đổi nhãn 3 cặp nâng F1 của `ASW_fix_diff` thêm 0,016 (noP) và 0,018 (withP), nâng precision withP từ 0,954 lên 0,989, và hạ F1 của baseline token (withP −0,004 ở A) và VUDDY (−0,014),
  vì các baseline đó không báo ba cặp này. **Thứ hạng không đổi:** token withP (0,956 ở A, 0,971 ở B) vẫn cao hơn mọi config `vd` (cao nhất `ASW_fix_diff` withP 0,887 và `ASW_fix_diff_e01` noP 0,915).
- Tranh chấp nhãn này **không** là nguyên nhân khiến `vd` thua baseline token; nó chỉ làm FP của `ASW_fix_diff` giảm từ 4 xuống 1.
- Config `ASW_fix` và `ASW_orig` (withP) gần như không đổi vì chúng đã dự đoán "không lỗi" cho ba cặp này (hòa).

### 7.5 Luật noP khi bỏ 6 cặp blind (CVE-2016-2105; `scripts/noP_without_blind.py`, quy tắc ghi trong docstring trước khi chạy)

6 cặp này nhãn 1 và **cùng là TP ở luật noP trong cả 6 config** (`sim_v = 1,000 ≥ θ`, kể cả `A`, `AS`, `ASW_orig` vốn không so với P). Đó là TP **không có cơ chế**: bản vá không đổi vector của WFG nào
(V′ và P′ rỗng, `sim_v = sim_p = 1,000`), nên 1,000 chỉ nói T chứa hàm giống V, không nói gì về chỗ sửa. Luật withP, ngược lại, cho cả 6 cặp là FN. Khi bỏ chúng, TP giảm 6 và các chỉ số noP giảm
(ngưỡng θ giữ nguyên; chọn lại θ bằng quy tắc `eval.py` trên 133 cặp cho cùng θ ở mọi config):

| config | θ | 139 cặp: TP FP TN FN | P / R / F1 | 133 cặp: TP FP TN FN | P / R / F1 | ΔF1 |
|---|---:|---|---|---|---|---:|
| A | 0,77 | 101 27 8 3 | 0,789 / 0,971 / 0,871 | 95 27 8 3 | 0,779 / 0,969 / 0,864 | −0,007 |
| AS | 0,98 | 101 28 7 3 | 0,783 / 0,971 / 0,867 | 95 28 7 3 | 0,772 / 0,969 / 0,860 | −0,007 |
| ASW_orig | 0,98 | 104 34 1 0 | 0,754 / 1,000 / 0,860 | 98 34 1 0 | 0,742 / 1,000 / 0,852 | −0,008 |
| ASW_fix | 0,98 | 101 29 6 3 | 0,777 / 0,971 / 0,863 | 95 29 6 3 | 0,766 / 0,969 / 0,856 | −0,007 |
| ASW_fix_diff | 0,99 | 94 17 18 10 | 0,847 / 0,904 / 0,874 | 88 17 18 10 | 0,838 / 0,898 / 0,867 | −0,007 |
| ASW_fix_diff_e01 | 0,99 | 91 3 32 13 | 0,968 / 0,875 / 0,919 | 85 3 32 13 | 0,966 / 0,867 / 0,914 | −0,005 |

Bỏ 6 cặp hạ F1 noP 0,005 đến 0,008 ở mọi config và không đổi thứ tự giữa các config. Báo cáo nên ghi rằng số noP bao gồm 6 TP không có cơ chế (một CVE).
Bảng đầy đủ: `results/noP_without_blind.csv`; đầu ra nguyên văn: `results/logs/b6_extra2.txt`.

### 7.6 CVE-2016-2178: làm tròn không đảo được bất đẳng thức, biên thật < 0,001

`ASW_fix_diff`, cả 6 phiên bản có mặt cho cùng một kết quả (72 ô tính lại, 0 sai lệch `round(raw, 3)` so với giá trị đã lưu):

| | đã làm tròn | chưa làm tròn |
|---|---|---|
| `sim_v` | 1,000 | 1,0000000000 |
| `sim_p` | 0,999 | 0,9994389725 |
| biên `sim_v − sim_p` | 0,001 | **0,000561** (< 0,001) |

- **Lập luận:** làm tròn là hàm không giảm, nên nếu `sim_v` làm tròn > `sim_p` làm tròn thì `sim_v` thật > `sim_p` thật; làm tròn chỉ có thể *tạo ra* hòa (như ở FN3, FN4 của mục 7.2), không đảo được một bất đẳng thức chặt.
  Kiểm bằng số: cả 6 cặp giữ `sim_v` thật > `sim_p` thật (`strict inequality kept by raw: True`).
- **Nhưng biên mỏng:** `sim_p` thật 0,99944 chỉ cách ngưỡng làm tròn 0,9995 một đoạn 0,00006; chỉ cần `sim_p` thật tăng thêm 0,00006 thì cặp thành hòa và quay lại FN. Kết luận cho báo cáo: TP của
  CVE-2016-2178 ở `ASW_fix_diff` là thật (không do làm tròn) nhưng dựa trên chênh lệch 0,00056 của một dòng thêm vào (`BN_set_flags(&kq, BN_FLG_CONSTTIME);`).

### 7.7 Lệnh và đầu ra nguyên văn

```
cd ~/VulDetector/team && export B6_SCRATCH=/tmp/claude-1000/s/843522149188/scratchpad && time python3 -I scripts/error_groups_sensitivity.py 2>&1 | tee results/logs/b6_extra.txt
```

```
====================================================================================================
(1) ERROR CLASSIFICATION (rule order: blind -> tie -> margin <= 0.001 -> rest)

ASW_fix_diff + withP (theta 0.79), FP: 4 pairs
   G1 blind             0    0.0%   (with n_wfg_t <= 1: 0)
   G2 tie               0    0.0%   (with n_wfg_t <= 1: 0)
   G3 margin<=0.001     1   25.0%   (with n_wfg_t <= 1: 0)
   G4 rest              3   75.0%   (with n_wfg_t <= 1: 0)
   G4 sub-split: not defined for FP (an FP has sim_v > sim_p by construction)

ASW_fix_diff + withP (theta 0.79), FN: 21 pairs
   G1 blind             6   28.6%   (with n_wfg_t <= 1: 0)
   G2 tie               5   23.8%   (with n_wfg_t <= 1: 0)
   G3 margin<=0.001     2    9.5%   (with n_wfg_t <= 1: 0)
   G4 rest              8   38.1%   (with n_wfg_t <= 1: 0)
   G4 sub-split: (a) sim_v < theta: 0 ; (b) sim_v >= theta and sim_v < sim_p: 8

ASW_fix + withP (theta 0.50), FN: 91 pairs
   G1 blind             0    0.0%   (with n_wfg_t <= 1: 0)
   G2 tie              89   97.8%   (with n_wfg_t <= 1: 0)
   G3 margin<=0.001     0    0.0%   (with n_wfg_t <= 1: 0)
   G4 rest              2    2.2%   (with n_wfg_t <= 1: 0)
   G4 sub-split: (a) sim_v < theta: 0 ; (b) sim_v >= theta and sim_v < sim_p: 2

ASW_fix_diff + withP, ALL errors in scope (FP+FN): 25 pairs
   G1 blind             6   24.0%   (with n_wfg_t <= 1: 0)
   G2 tie               5   20.0%   (with n_wfg_t <= 1: 0)
   G3 margin<=0.001     3   12.0%   (with n_wfg_t <= 1: 0)
   G4 rest             11   44.0%   (with n_wfg_t <= 1: 0)

ASW_fix + withP, ALL errors in scope (FN): 91 pairs
   G1 blind             0    0.0%   (with n_wfg_t <= 1: 0)
   G2 tie              89   97.8%   (with n_wfg_t <= 1: 0)
   G3 margin<=0.001     0    0.0%   (with n_wfg_t <= 1: 0)
   G4 rest              2    2.2%   (with n_wfg_t <= 1: 0)

wrote /home/khoan/VulDetector/team/results/error_groups.csv 116 rows

the pairs with blind = 1 in ASW_fix_diff (eps 0):
   CVE-2016-2105 1.0.0  label=1  diff sim_v=1.000 sim_p=1.000 | diff withP: FN  diff noP: TP | ASW_fix withP: FN  ASW_fix noP: TP
   CVE-2016-2105 1.0.0c label=1  diff sim_v=1.000 sim_p=1.000 | diff withP: FN  diff noP: TP | ASW_fix withP: FN  ASW_fix noP: TP
   CVE-2016-2105 1.0.1  label=1  diff sim_v=1.000 sim_p=1.000 | diff withP: FN  diff noP: TP | ASW_fix withP: FN  ASW_fix noP: TP
   CVE-2016-2105 1.0.1i label=1  diff sim_v=1.000 sim_p=1.000 | diff withP: FN  diff noP: TP | ASW_fix withP: FN  ASW_fix noP: TP
   CVE-2016-2105 1.0.1s label=1  diff sim_v=1.000 sim_p=1.000 | diff withP: FN  diff noP: TP | ASW_fix withP: FN  ASW_fix noP: TP
   CVE-2016-2105 1.0.2  label=1  diff sim_v=1.000 sim_p=1.000 | diff withP: FN  diff noP: TP | ASW_fix withP: FN  ASW_fix noP: TP

====================================================================================================
(2) ROUNDING SENSITIVITY (|sim_v - sim_p| <= 0.001 and threshold edge <= 0.001)
  A                  decisions with |sim_v-sim_p|<=0.001:  14 (exact ties  13, 0<margin<=0.001  1) | threshold edge: noP  1, withP  0 | pairs to recompute: 15
  AS                 decisions with |sim_v-sim_p|<=0.001: 117 (exact ties 117, 0<margin<=0.001  0) | threshold edge: noP  1, withP  0 | pairs to recompute: 118
  ASW_orig           decisions with |sim_v-sim_p|<=0.001: 133 (exact ties 133, 0<margin<=0.001  0) | threshold edge: noP  1, withP  0 | pairs to recompute: 134
  ASW_fix            decisions with |sim_v-sim_p|<=0.001: 117 (exact ties 117, 0<margin<=0.001  0) | threshold edge: noP  3, withP  0 | pairs to recompute: 120
  ASW_fix_diff       decisions with |sim_v-sim_p|<=0.001:  28 (exact ties  14, 0<margin<=0.001 14) | threshold edge: noP  3, withP  0 | pairs to recompute: 31
  ASW_fix_diff_e01   decisions with |sim_v-sim_p|<=0.001:  15 (exact ties  15, 0<margin<=0.001  0) | threshold edge: noP  0, withP  0 | pairs to recompute: 15
  unrounded cells to compute: 13333
  config A: 30 tasks, 30 cells, 0 mismatches
  config AS: 236 tasks, 2275 cells, 0 mismatches
  config ASW_orig: 268 tasks, 7860 cells, 0 mismatches
  config ASW_fix: 240 tasks, 2351 cells, 0 mismatches
  config ASW_fix_diff: 62 tasks, 446 cells, 0 mismatches
  config ASW_fix_diff_e01: 30 tasks, 371 cells, 0 mismatches

  flips of the official decision when sims are NOT rounded (official results unchanged):
  A                  withP flips:  0 | noP flips:  0 | raw still exactly tied:  13 (of 15 recomputed pairs)
  AS                 withP flips:  2 | noP flips:  0 | raw still exactly tied: 115 (of 118 recomputed pairs)
       flip withP CVE-2015-1789/1.0.0 label=1  rounded 1.000/1.000  raw 1.000000/0.999844
       flip withP CVE-2015-1789/1.0.0c label=1  rounded 1.000/1.000  raw 1.000000/0.999844
  ASW_orig           withP flips:  0 | noP flips:  0 | raw still exactly tied: 133 (of 134 recomputed pairs)
  ASW_fix            withP flips:  2 | noP flips:  0 | raw still exactly tied: 115 (of 120 recomputed pairs)
       flip withP CVE-2015-1789/1.0.0 label=1  rounded 1.000/1.000  raw 1.000000/0.999925
       flip withP CVE-2015-1789/1.0.0c label=1  rounded 1.000/1.000  raw 1.000000/0.999925
  ASW_fix_diff       withP flips:  4 | noP flips:  0 | raw still exactly tied:   8 (of 31 recomputed pairs)
       flip withP CVE-2014-0195/1.0.0c label=1  rounded 1.000/1.000  raw 1.000000/0.999597
       flip withP CVE-2014-0195/1.0.1 label=1  rounded 1.000/1.000  raw 1.000000/0.999597
       flip withP CVE-2014-3572/1.0.1 label=1  rounded 1.000/1.000  raw 1.000000/0.999521
       flip withP CVE-2014-3572/1.0.1i label=1  rounded 1.000/1.000  raw 1.000000/0.999521
  ASW_fix_diff_e01   withP flips:  0 | noP flips:  0 | raw still exactly tied:  14 (of 15 recomputed pairs)
  wrote /home/khoan/VulDetector/team/results/rounding_sensitivity.csv

====================================================================================================
(3) độ nhạy theo nhãn tranh chấp: CVE-2015-0205 at 1.0.0, 1.0.0c, 1.0.1 relabelled 1 (labels.csv untouched)
  sanity PASS: the eval.py threshold rule reproduces metrics.csv (split=all) for 16 (method, config, rule) rows
  method   config             rule  | official (theta, P, R, F1) | A: theta kept, relabelled (TP FP TN FN, P, R, F1) | B: theta re-selected (theta, P, R, F1)
  token    default            noP   | 0.85 0.787 0.962 0.866 | 101  26   6   6 0.795 0.944 0.863 | 0.50 0.772 0.981 0.864
  token    default            withP | 0.83 0.990 0.933 0.960 |  98   0  32   9 1.000 0.916 0.956 | 0.50 1.000 0.944 0.971
  vd       A                  noP   | 0.77 0.789 0.971 0.871 | 102  26   6   5 0.797 0.953 0.868 | 0.50 0.775 1.000 0.873
  vd       A                  withP | 0.50 0.989 0.837 0.906 |  88   0  32  19 1.000 0.822 0.903 | 0.50 1.000 0.822 0.903
  vd       AS                 noP   | 0.98 0.783 0.971 0.867 | 104  25   7   3 0.806 0.972 0.881 | 0.98 0.806 0.972 0.881
  vd       AS                 withP | 0.50 1.000 0.144 0.252 |  15   0  32  92 1.000 0.140 0.246 | 0.50 1.000 0.140 0.246
  vd       ASW_fix            noP   | 0.98 0.777 0.971 0.863 | 104  26   6   3 0.800 0.972 0.878 | 0.98 0.800 0.972 0.878
  vd       ASW_fix            withP | 0.50 1.000 0.125 0.222 |  13   0  32  94 1.000 0.121 0.217 | 0.50 1.000 0.121 0.217
  vd       ASW_fix_diff       noP   | 0.99 0.847 0.904 0.874 |  97  14  18  10 0.874 0.907 0.890 | 0.99 0.874 0.907 0.890
  vd       ASW_fix_diff       withP | 0.79 0.954 0.798 0.869 |  86   1  31  21 0.989 0.804 0.887 | 0.79 0.989 0.804 0.887
  vd       ASW_fix_diff_e01   noP   | 0.99 0.968 0.875 0.919 |  92   2  30  15 0.979 0.860 0.915 | 0.99 0.979 0.860 0.915
  vd       ASW_fix_diff_e01   withP | 0.86 0.964 0.769 0.856 |  81   2  30  26 0.976 0.757 0.853 | 0.79 0.977 0.785 0.870
  vd       ASW_orig           noP   | 0.98 0.754 1.000 0.860 | 107  31   1   0 0.775 1.000 0.873 | 0.98 0.775 1.000 0.873
  vd       ASW_orig           withP | 0.50 1.000 0.048 0.092 |   5   0  32 102 1.000 0.047 0.089 | 0.50 1.000 0.047 0.089
  vuddy    default            noP   | 0.50 1.000 0.673 0.805 |  70   0  32  37 1.000 0.654 0.791 | 0.50 1.000 0.654 0.791
  vuddy    default            withP | 0.50 1.000 0.673 0.805 |  70   0  32  37 1.000 0.654 0.791 | 0.50 1.000 0.654 0.791
  wrote /home/khoan/VulDetector/team/results/label_sensitivity.csv 64 rows
```

Lệnh và đầu ra nguyên văn của mục 7.5 và 7.6 (`results/logs/b6_extra2.txt`):

```
cd ~/VulDetector/team && export B6_SCRATCH=/tmp/claude-1000/s/843522149188/scratchpad && time python3 -I scripts/noP_without_blind.py 2>&1 | tee results/logs/b6_extra2.txt
```

```
====================================================================================================
(a) noP WITHOUT the 6 blind pairs (CVE-2016-2105 x 6, label 1)

A noP (theta 0.77): the 6 blind pairs: 1.0.0:1.000=TP 1.0.0c:1.000=TP 1.0.1:1.000=TP 1.0.1i:1.000=TP 1.0.1s:1.000=TP 1.0.2:1.000=TP
   139 pairs, theta kept        : TP 101 FP  27 TN   8 FN   3  P 0.789 R 0.971 F1 0.871
   133 pairs, theta kept        : TP  95 FP  27 TN   8 FN   3  P 0.779 R 0.969 F1 0.864
   133 pairs, theta re-selected : theta 0.77 TP  95 FP  27 TN   8 FN   3  P 0.779 R 0.969 F1 0.864

AS noP (theta 0.98): the 6 blind pairs: 1.0.0:1.000=TP 1.0.0c:1.000=TP 1.0.1:1.000=TP 1.0.1i:1.000=TP 1.0.1s:1.000=TP 1.0.2:1.000=TP
   139 pairs, theta kept        : TP 101 FP  28 TN   7 FN   3  P 0.783 R 0.971 F1 0.867
   133 pairs, theta kept        : TP  95 FP  28 TN   7 FN   3  P 0.772 R 0.969 F1 0.860
   133 pairs, theta re-selected : theta 0.98 TP  95 FP  28 TN   7 FN   3  P 0.772 R 0.969 F1 0.860

ASW_orig noP (theta 0.98): the 6 blind pairs: 1.0.0:1.000=TP 1.0.0c:1.000=TP 1.0.1:1.000=TP 1.0.1i:1.000=TP 1.0.1s:1.000=TP 1.0.2:1.000=TP
   139 pairs, theta kept        : TP 104 FP  34 TN   1 FN   0  P 0.754 R 1.000 F1 0.860
   133 pairs, theta kept        : TP  98 FP  34 TN   1 FN   0  P 0.742 R 1.000 F1 0.852
   133 pairs, theta re-selected : theta 0.98 TP  98 FP  34 TN   1 FN   0  P 0.742 R 1.000 F1 0.852

ASW_fix noP (theta 0.98): the 6 blind pairs: 1.0.0:1.000=TP 1.0.0c:1.000=TP 1.0.1:1.000=TP 1.0.1i:1.000=TP 1.0.1s:1.000=TP 1.0.2:1.000=TP
   139 pairs, theta kept        : TP 101 FP  29 TN   6 FN   3  P 0.777 R 0.971 F1 0.863
   133 pairs, theta kept        : TP  95 FP  29 TN   6 FN   3  P 0.766 R 0.969 F1 0.856
   133 pairs, theta re-selected : theta 0.98 TP  95 FP  29 TN   6 FN   3  P 0.766 R 0.969 F1 0.856

ASW_fix_diff noP (theta 0.99): the 6 blind pairs: 1.0.0:1.000=TP 1.0.0c:1.000=TP 1.0.1:1.000=TP 1.0.1i:1.000=TP 1.0.1s:1.000=TP 1.0.2:1.000=TP
   139 pairs, theta kept        : TP  94 FP  17 TN  18 FN  10  P 0.847 R 0.904 F1 0.874
   133 pairs, theta kept        : TP  88 FP  17 TN  18 FN  10  P 0.838 R 0.898 F1 0.867
   133 pairs, theta re-selected : theta 0.99 TP  88 FP  17 TN  18 FN  10  P 0.838 R 0.898 F1 0.867

ASW_fix_diff_e01 noP (theta 0.99): the 6 blind pairs: 1.0.0:1.000=TP 1.0.0c:1.000=TP 1.0.1:1.000=TP 1.0.1i:1.000=TP 1.0.1s:1.000=TP 1.0.2:1.000=TP
   139 pairs, theta kept        : TP  91 FP   3 TN  32 FN  13  P 0.968 R 0.875 F1 0.919
   133 pairs, theta kept        : TP  85 FP   3 TN  32 FN  13  P 0.966 R 0.867 F1 0.914
   133 pairs, theta re-selected : theta 0.99 TP  85 FP   3 TN  32 FN  13  P 0.966 R 0.867 F1 0.914

wrote /home/khoan/VulDetector/team/results/noP_without_blind.csv 18 rows

====================================================================================================
(c) CVE-2016-2178, ASW_fix_diff: rounded vs unrounded sim
config ASW_fix_diff: 12 tasks, 72 cells, 0 mismatches
   CVE-2016-2178 1.0.0  rounded 1.000 / 0.999 (margin 0.001) | raw 1.0000000000 / 0.9994389725 | raw margin 0.000561  (< 0.001: True)  strict inequality kept by raw: True
   CVE-2016-2178 1.0.0c rounded 1.000 / 0.999 (margin 0.001) | raw 1.0000000000 / 0.9994389725 | raw margin 0.000561  (< 0.001: True)  strict inequality kept by raw: True
   CVE-2016-2178 1.0.1  rounded 1.000 / 0.999 (margin 0.001) | raw 1.0000000000 / 0.9994389725 | raw margin 0.000561  (< 0.001: True)  strict inequality kept by raw: True
   CVE-2016-2178 1.0.1i rounded 1.000 / 0.999 (margin 0.001) | raw 1.0000000000 / 0.9994389725 | raw margin 0.000561  (< 0.001: True)  strict inequality kept by raw: True
   CVE-2016-2178 1.0.1s rounded 1.000 / 0.999 (margin 0.001) | raw 1.0000000000 / 0.9994389725 | raw margin 0.000561  (< 0.001: True)  strict inequality kept by raw: True
   CVE-2016-2178 1.0.2  rounded 1.000 / 0.999 (margin 0.001) | raw 1.0000000000 / 0.9994389725 | raw margin 0.000561  (< 0.001: True)  strict inequality kept by raw: True
```

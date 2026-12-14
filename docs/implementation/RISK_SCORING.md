# Chấm điểm rủi ro tổng hợp (Risk Scoring) — thiết kế và hiện thực

> Trạng thái: **đã hiện thực, có test trên Linux với dữ liệu synthetic** (2026-11-25). Trọng số và ngưỡng là **heuristic chưa hiệu chỉnh**. Cấu hình hiện tại **v7** (2026-12-12: cổng tin cậy ML ở v4, mục 3.1; gộp alert theo `rule_id` ở v5, mục 3.3; một alert Sigma mỗi chủ thể ở v6, mục 3.6; Sigma windefend gộp với rule Defender ở v7, mục 3.7). Chưa chạy trên Windows 10 VM, chưa có dữ liệu có nhãn của DACN, chưa được nhóm Cyber/Data duyệt. Điểm rủi ro **không bao giờ kích hoạt response**.

## 1. Mục tiêu và phạm vi

Đề cương yêu cầu "tổng hợp kết quả từ nhiều cơ chế để đưa ra mức độ rủi ro". Trước thay đổi này, mỗi alert chỉ có `severity` cố định do rule gán; không có điểm nào gộp nhiều cơ chế cùng chỉ về một chủ thể.

Module `src/risk/` gộp các tín hiệu sau thành một điểm 0–100 và một mức `NONE | low | medium | high | critical` cho từng **chủ thể**:

| Chủ thể | Khóa | Cửa sổ |
|---|---|---|
| Tiến trình | `(hostname, process_guid)` | toàn bộ vòng đời tiến trình có trong dữ liệu |
| Host | `hostname` | `host_window_seconds` (mặc định 3600 giây) tính lùi từ thời điểm dữ liệu mới nhất của host, hoặc từ `until` |

"Chuỗi sự kiện" của rule correlation (DET-010 drop → execute → delete) được tính qua alert correlation gắn với `process_guid` của sự kiện đầu chuỗi. Ở cấp host, mọi alert trong cửa sổ đều được tính, kể cả alert không có `process_guid`.

Ngoài phạm vi: tự tạo alert hay incident, tự response, chấm theo người dùng (UEBA đầy đủ), tương quan nhiều host.

## 2. Nguồn tín hiệu (thành phần)

| Cơ chế (`category`) | Lấy từ | Điểm gốc |
|---|---|---|
| `RULE` | `alerts` có rule `type: single` | `severity_points[severity]` |
| `CORRELATION` | `alerts` có rule `type: correlation` (DET-010) | `severity_points[severity]` |
| `IOC` | `alerts` có `detection_source = IOC` hoặc rule `type: ioc` (DET-101) | `severity_points[severity]` |
| `STATIC` | `alerts` của `DACN-STATIC-001` (static analysis issue #40) | `severity_points[severity]` |
| `EXTERNAL_AV` | `alerts` có `detection_source` bắt đầu bằng `EXTERNAL_` (Defender `DACN-DET-201`/`202`; từ cấu hình v2, 2026-11-28). Không có `process_guid` nên chỉ vào chủ thể host. Không phải ML: được tính vào thưởng đa dạng | `severity_points[severity]` |
| `SIGMA` | `alerts` có `detection_source = SIGMA` hoặc rule `type: sigma` (từ cấu hình v3, 2026-11-28; rule Sigma tắt mặc định). Trọng số 1.0, trần 40. Khi cộng thưởng đa dạng, SIGMA và RULE tính là một cơ chế (`DIVERSITY_GROUP`, `src/risk/config.py`) | `severity_points[severity]` |
| `ML_STATIC` | `_ml_signals` do `static_signal.py` (EMBER2024 nháp) ghi | `ml_points()` theo cổng tin cậy (mục 3.1): tối đa 12 ở vùng mơ hồ, 30 khi ≥ ngưỡng tin cậy |
| `ML_BEHAVIOR` | `_ml_signals` do `behavior.py` (độ hiếm hành vi) ghi | `ml_points()` theo cổng tin cậy (mục 3.1): tối đa 12 ở vùng mơ hồ, 20 khi ≥ ngưỡng tin cậy |

Các thông tin còn lại **không cộng điểm** nhưng được dùng để giải thích:

- `coverage_gaps` (kết quả `INSUFFICIENT_TELEMETRY` của rule) được liệt kê ở `data_gaps`. Thiếu dữ liệu không phải là bằng chứng đe dọa.
- Detector ML đang tắt, chưa chấm hoặc trả `INSUFFICIENT_TELEMETRY` được liệt kê ở `not_evaluated`, kèm `reason`, ví dụ `DISABLED`, `NOT_SCORED`, `DEPENDENCY_MISSING`, `HASH_MISMATCH_CURRENT_BYTES`.
- `completeness` có giá trị `FULL` hoặc `PARTIAL`. `PARTIAL` nghĩa là còn nguồn chưa đánh giá hoặc còn khoảng trống dữ liệu.

## 3. Công thức

```
điểm_thành_phần = điểm_gốc × trọng_số[cơ chế] × hệ_số_allowlist      (0 nếu thành phần bị loại có lý do)
                  (v5, rule_dedup) mỗi rule_id trong một chủ thể chỉ tính thành phần có điểm cao nhất; còn lại 0 điểm
điểm_cơ_chế     = min(Σ điểm_thành_phần cùng cơ chế, trần[cơ chế])
thưởng_đa_dạng  = min(max, per_extra_category × (số cơ chế độc lập có điểm > 0 − 1))
                  (ML chỉ được tính là cơ chế độc lập khi có tín hiệu ≥ confident_score; SIGMA và RULE tính là một)
                  (v5) × allowlist_factor nếu mọi thành phần được tính đều thuộc tiến trình trong allowlist
score           = min(100, Σ điểm_cơ_chế + thưởng_đa_dạng)
                  nếu không có cơ chế nào ngoài ML có điểm: score = min(score, ml_only_cap)
level           = mức cao nhất có ngưỡng ≤ score; score = 0 → NONE
```

Quy tắc loại hoặc giảm điểm (luôn ghi lý do vào `reason`):

- Alert ở trạng thái `FALSE_POSITIVE`: không tính ("analyst đã đánh dấu alert là FALSE_POSITIVE").
- Alert `DACN-STATIC-001` có candidate `ALLOWLISTED` hoặc `REJECTED`: không tính.
- `file_sha256` ở Event 1 của tiến trình nằm trong allowlist cục bộ (`<EDR_HOME>/ioc/ioc.yaml`, `allowlist_hashes`): mọi thành phần của tiến trình đó bị nhân `allowlist_factor`. Hệ số này giảm điểm chứ không xóa điểm, vì allowlist theo hash không loại trừ việc tiến trình hợp lệ bị lạm dụng (LOLBin).

### 3.1. Cổng tin cậy ML (từ v4, 2026-12-12, phương án M3, người dùng duyệt)

Đến v3, ML bị đặt trần thấp (12 + 12 = 24 < ngưỡng medium 30) và không được cộng thưởng, nên riêng ML không bao giờ lên medium. v4 tăng phần đóng góp của ML **chỉ khi mô hình tự tin**, để một tệp hoặc hành vi chưa có rule hay chữ ký (ví dụ mã độc mới) vẫn có thể lên đầu hàng điều tra:

| Điểm ML `s` | Điểm gốc (`ml_points`) | Vùng (`ml_band`) | Tính vào thưởng đa dạng |
|---|---|---|---|
| `s < min_score` (0,5) | 0 (vẫn liệt kê trong `components` kèm lý do) | `BELOW_MIN` | Không |
| `min_score ≤ s < confident_score` (0,9) | `ml_max_points × (s − 0,5) / 0,4`, tối đa 12 | `GRADED` | Không |
| `s ≥ confident_score` | `confident_points`: ML_STATIC 30, ML_BEHAVIOR 20 | `CONFIDENT` | Có (mỗi detector là một cơ chế) |

Giới hạn an toàn, được loader kiểm tra (`RISK-CFG`):
- `ml_only_cap` (59) phải nhỏ hơn ngưỡng `high` (60): **riêng ML không bao giờ đạt high**. Kết quả có trường `ml_only_cap_applied` và dashboard ghi chú khi trần này được áp.
- `confident_points ≥ ml_max_points`, `category_caps` của nhóm ML ≥ `confident_points`, `min_score < confident_score`.
- Allowlist vẫn nhân 0,3 với điểm ML; tín hiệu ML không tạo alert, không kích hoạt response.

Ví dụ synthetic (minh họa công thức, không phải số đo):

| Tình huống | v3 | v4 |
|---|---|---|
| Chỉ ML_STATIC 0,95 | 11,4 low | 30 medium |
| ML_STATIC 0,95 + ML_BEHAVIOR 0,9 | 22,2 low | 59 medium (đã áp `ml_only_cap`) |
| DET-004 low + ML_STATIC 0,9 | 20,8 low | 50 medium |
| DET-001 medium + ML_STATIC 0,95 | 36,4 medium | 65 high |
| Tệp lành bị chấm nhầm 0,7 | 8,4 low | 6 low |
| Tệp lành bị chấm nhầm 0,92 | 11 low | 30 medium |

**Rủi ro đã biết:** tệp lành bị mô hình chấm nhầm mà tự tin (≥ 0,9) sẽ lên medium. Ngưỡng 0,5/0,9 và điểm 30/20 là heuristic do người dùng chọn, **chưa đo trên VM**. Số đo gần nhất: trên 1.063 tệp coi là lành tính của một máy Windows (một lần, `ML_EMBER2024_MODELS.md` mục 3.1), Win64 có 0/549 tệp ≥ 0,9, Win32 (mô hình tác giả) có 1/508; Dot_Net chưa được đo. Đo lại trên VM bằng `scripts/ml/measure_ml_static_benign.py` (mục 3.2) trước khi tin cậy ngưỡng. `ML_BEHAVIOR` đo độ hiếm, không đo độc hại; chưa có baseline thật để đo báo nhầm.

### 3.2. Đo báo nhầm của ML_STATIC trên VM

`scripts/ml/measure_ml_static_benign.py` chấm các tệp PE trong thư mục coi là lành tính (chỉ đọc), rồi báo theo loại tệp: p50/p90/p99/max, số tệp ≥ `min_score` và ≥ `confident_score` (kèm khoảng tin cậy Wilson 95%), phân bố vùng và mức rủi ro nếu chỉ có tín hiệu ML. Báo cáo mặc định **không chứa đường dẫn** (chỉ sha256, loại tệp, điểm); `--show-paths` chỉ để xem tại chỗ. Cần `lightgbm` và `thrember`; thiếu thì thoát mã 2.

```powershell
# Windows VM, PowerShell, từ thư mục gốc repository
python scripts/ml/measure_ml_static_benign.py --dir C:\Windows\System32 --dir "C:\Program Files" `
    --max-files 3000 --out ml_static_benign_report.json
```

Kết quả chỉ đo báo nhầm trên tệp **được cho là** lành tính theo thư mục, không đo khả năng phát hiện, không phải chất lượng phát hiện của DACN.

Ví dụ trên fixture synthetic: tiến trình có DET-001 (medium) và DET-010 (high, correlation):
`25×1.0 + 45×1.2 + 10 (thưởng: 2 cơ chế độc lập) = 89` → `critical`. Đây là ví dụ minh họa công thức, không phải số đo chất lượng.

### 3.3. Gộp alert theo `rule_id` (từ v5, 2026-12-12, phương án A, người dùng duyệt)

Đến v4, mỗi alert được cộng riêng rồi mới chặn bằng trần nhóm, nên một rule lặp lại vài lần đã đủ đưa chủ thể lên `high` dù không có thêm bằng chứng mới. Trên VM (2026-11-28, `docs/architecture/w8/telemetry-defender-powershell-proposal.md` mục 12.11) đã thấy 5 alert DET-203 do `Import-Module` công cụ kiểm thử và 11 alert DET-202 do 5007 nhiễu.

v5 thay đổi hai điểm:
- **`rule_dedup: true`**: trong một chủ thể, mỗi `rule_id` chỉ tính alert **được tính** có điểm cao nhất (hòa thì giữ alert đến trước). Các alert còn lại vẫn nằm trong `components` với `points = 0`, `duplicate_of = <alert được giữ>` và lý do "trùng rule". Kết quả có thêm `dedup = {rule_id: {kept, occurrences}}` (chỉ liệt kê rule xuất hiện hơn một lần). Alert `FALSE_POSITIVE` không được chọn thay cho alert hợp lệ. Tín hiệu ML không bị gộp.
- **Allowlist giảm cả thưởng đa dạng**: nếu mọi thành phần được tính đều thuộc tiến trình có hash trong allowlist thì thưởng cũng nhân `allowlist_factor` (0,3).

Ví dụ synthetic (minh họa công thức, không phải số đo):

| Tình huống | v4 | v5 |
|---|---|---|
| 5× DET-203 medium (nhiễu) | 60 high | 25 low |
| 11× DET-202 low (nhiễu 5007) | 60 high | 10 low |
| Host: 5× DET-203 + 1 DET-201 | 95 critical | 60 high |
| DET-001 medium + DET-010 high, hash trong allowlist | 33,7 medium | 26,7 low |
| DET-001 medium + DET-003 medium (hai rule khác nhau) | 50 medium | 50 medium |

**Hệ quả đã biết:** ở chủ thể host, cùng một rule trên nhiều tiến trình khác nhau, hoặc nhiều phát hiện Defender **khác nhau** của DACN-DET-201 (mỗi `detection_id` một alert), cũng chỉ tính một lần; số lần xuất hiện vẫn thấy ở `dedup`. Đặt `rule_dedup: false` (tăng `version`) để quay lại cách cộng của v4.

### 3.4. So sánh điểm trên dữ liệu thật của VM (`scripts/risk/risk_report.py`)

Script mở `endpoint_silver.duckdb` ở chế độ **chỉ đọc** (dừng core trước, hoặc dùng bản sao tệp), chạy `RiskService` với nhiều cấu hình và in một báo cáo JSON:
- theo từng cấu hình: số chủ thể tiến trình/host theo mức, điểm cao nhất và trung vị, số chủ thể bị áp `ml_only_cap`, số chủ thể có gộp rule;
- ma trận chuyển mức giữa cấu hình đầu ("trước") và cấu hình cuối ("hiện tại");
- danh sách chủ thể điểm cao: điểm, mức, điểm theo cơ chế, thưởng, rule bị gộp và số lần, theo từng cấu hình;
- số alert theo `rule_id`.

Báo cáo **không chứa** hostname, `process_guid` hay đường dẫn; chủ thể được thay bằng 12 ký tự đầu của sha256, chỉ để đối chiếu trong cùng báo cáo. `--compare-no-dedup` thêm mốc "trước" là cấu hình hiện tại với `rule_dedup: false`; `--config <tệp>` thêm cấu hình khác (cùng định dạng v5). Không so được trực tiếp với tệp v3/v4 cũ vì loader hiện tại yêu cầu khóa `ml_gate` và `rule_dedup`.

```powershell
python scripts/risk/risk_report.py --db C:\dacn_edr\silver\endpoint_silver.duckdb --ioc C:\dacn_edr\ioc\ioc.yaml `
    --compare-no-dedup --out risk_report_vm.json
```

Đây là so sánh công thức trên dữ liệu **chưa có nhãn**: không phải hiệu chỉnh, không đo độ chính xác.

### 3.5. Lượt chạy đầu trên Windows 10 VM (người dùng chạy 2026-12-12, một lần, cấu hình v5)

Trình demo bước 1–5, 7, 8 (PASS cả 7 bước), Sigma bật, ML_STATIC bật nhưng mọi mô hình bị từ chối (xem dưới). `risk_report.py --compare-no-dedup` trên DB của VM: 40 alert; 29 chủ thể tiến trình (NONE 1, low 21, medium 6, high 1); 2 chủ thể host (low 1, critical 1). Quan sát chưa có nhãn, không phải hiệu chỉnh.

- **Gộp theo `rule_id` không đổi mức chủ thể nào** trên lượt này: chỉ ở host có DET-003 ×6 được gộp, nhưng nhóm RULE đã chạm trần 60 từ trước.
- **Sigma trùng rule DACN:** một thao tác `reg add …\Run` (bước 3) sinh DET-003 và 3 rule Sigma (`Potential Persistence Attempt Via Run Keys Using Reg.EXE`, `Direct Autorun Keys Modification`, `CurrentVersion Autorun Keys Modification`); tiến trình được 25 (RULE) + 40 (SIGMA, chạm trần) = **65 high**, trong khi rule DACN đơn lẻ cho 25 low. Phát hiện Defender (bước 7) cũng được tính hai lần: DET-201 (EXTERNAL_AV) và Sigma `Windows Defender Threat Detected` (SIGMA). Chưa sửa; chờ quyết định.
- **Host critical (100):** trong cửa sổ 1 giờ có RULE 60, SIGMA 40, CORRELATION 54, EXTERNAL_AV 25 và thưởng 20; tức nhiều kỹ thuật khác nhau trên cùng host, đúng tính chất của lượt demo.
- Sigma `File Deletion Via Del` (low) kích hoạt ở bước 5 là bước lành tính (5 alert trên DB): quan sát báo nhầm của rule Sigma, không phải của rule DACN.
- Có hai giá trị hostname khác nhau trong bảng `alerts` (một host chỉ có 3 alert DET-202); chưa rõ là hai máy hay cùng máy ghi tên khác nhau.

### 3.6. Một alert Sigma mỗi chủ thể (từ v6, 2026-12-12, phương án S-a, người dùng duyệt)

Căn cứ lượt VM ở mục 3.5: nhiều rule Sigma cộng đồng thường cùng bắt một hành vi, nên một thao tác bị tính nhiều lần. Từ v6 (`sigma_single_per_subject: true`), trong một chủ thể chỉ tính **một** alert Sigma có điểm cao nhất, bất kể rule Sigma nào; các alert Sigma khác vẫn có trong `components` với 0 điểm, `duplicate_of` và lý do "chỉ tính một alert Sigma mỗi chủ thể"; `dedup` có mục `SIGMA`.

| Tình huống | v5 | v6 |
|---|---|---|
| Bước 3 trên VM: DET-003 + 3 rule Sigma về khóa Run | 65 high | 50 medium |
| DET-001 + một rule Sigma | 50 medium | 50 medium |

Đặt `sigma_single_per_subject: false` (tăng `version`) để quay lại v5. Phát hiện Defender bị tính hai lần (DET-201 và Sigma windefend) được xử lý ở v7, mục 3.7.

**Hostname không phân biệt hoa thường (2026-12-12):** validator Sysmon lưu hostname viết HOA, validator kênh Defender/PowerShell giữ nguyên `Computer`. Chủ thể host của điểm rủi ro và phần nối tiến trình (`src/alerts/process_link.py`) giờ so khớp hostname không phân biệt hoa thường, nên máy có tên chữ thường không bị tách thành hai host. Dữ liệu đã lưu không đổi; quy tắc chuẩn hóa hostname (D-07) vẫn chờ duyệt. Tên dạng FQDN và tên ngắn vẫn được coi là hai host khác nhau.

### 3.7. Rule Sigma windefend gộp với rule Defender của DACN (từ v7, 2026-12-12, người dùng duyệt)

Rule Sigma có logsource `windefend` cũng chỉ phản ánh phát hiện của Microsoft Defender, giống DET-201/202. Đến v6 chúng nằm ở nhóm `SIGMA`, nên cùng một sự kiện bị tính hai lần (lượt VM: EICAR sinh DET-201 và Sigma `Windows Defender Threat Detected`). Từ v7 (`sigma_defender_as_external_av: true`):
- Alert của rule Sigma có `dacn_logsource.kind = defender` được xếp vào nhóm `EXTERNAL_AV`.
- `group_key` của alert đó là rule Defender của DACN có chung Event ID (giao Event ID trong `source_events`), suy ra lúc chạy, không ghi cứng rule_id. Với manifest hiện tại: `Windows Defender Threat Detected` (1116/1117) gộp với DACN-DET-201, `Windows Defender Real-time Protection Disabled` (5001) gộp với DACN-DET-202. Rule Sigma windefend không khớp rule DACN nào thì tự làm nhóm riêng trong `EXTERNAL_AV`.
- Gộp theo `rule_dedup` (v5): chỉ tính alert điểm cao nhất. Thành phần có `details.risk_group` giải thích việc gộp.

| Tình huống (host) | v6 | v7 |
|---|---|---|
| EICAR: DET-201 medium + Sigma Threat Detected high | 25 + 40 + thưởng 10 = 75 high | 45 medium |
| DET-202 high (5001) + Sigma RTP Disabled high | 45 + 40 + 10 = 95 critical | 45 medium |

**Lưu ý:** khi gộp vẫn giữ alert điểm cao nhất, nên level `high` của rule Sigma thay cho severity `medium` cố định của DET-201 (DET-201 chưa có bảng ánh xạ Severity Name của Defender, w8 D6). Phụ thuộc `rule_dedup: true`; nếu tắt `rule_dedup`, hai alert cùng ở `EXTERNAL_AV` và cộng dồn tới trần 60. Đặt `sigma_defender_as_external_av: false` (tăng `version`) để quay lại v6.

### 3.8. Lượt chạy VM thứ ba (người dùng chạy 2026-12-13, một lần, cấu hình v7)

- `pytest` trên Windows (Python 3.14, có `lightgbm`): 854 pass, 13 skipped, 0 fail.
- Demo bước 1–4, 7, 8, 9 PASS. Bước 5 FAIL **sai**: lỗi ở trình demo (alert DET-004 của bước 4 có sự kiện vài giây trước khi bước 5 bắt đầu, lọt cửa sổ 5 giây), đã sửa ngày 2026-12-13 bằng cách chụp danh sách alert trước mỗi bước (`scripts/demo/dacn_demo.py`, `baseline`/`is_new_since`).
- Bước 3 (khóa Run): 25 low; lượt này không có alert Sigma mới nên không kiểm được S-a trên VM. Bước 9: ML_STATIC `SCORED`, 0 điểm.
- `risk_report`: 50 alert; tiến trình NONE 2, low 28, medium 8, **không còn high** (lượt đầu có 1 high do Sigma trùng rule DACN); host critical 1, low 1. Host critical gồm RULE 60, CORRELATION 54 (DET-010 do bước 8, 9 chép, chạy rồi xóa tệp trong thư mục Temp), EXTERNAL_AV 25 và thưởng: nhiều hành vi khác nhau trong một giờ demo.
- Báo nhầm ML_STATIC: `ML_EMBER2024_MODELS.md` mục 3.3 (0/2.526 tệp ≥ 0,9).

### 3.9. Lượt chạy VM thứ tư: kiểm v6/v7 khi bật Sigma (người dùng chạy 2026-12-14, một lần)

- Demo bước 1–5, 7, 8 PASS (bước 5 hết FAIL sai sau bản sửa trình demo); bước 9 PASS khi ML bật (một lần chạy trước đó FAIL vì ML đang tắt, đúng như thông báo).
- **v6 xác nhận trên VM:** bước 3 (khóa Run) ra **50 medium** với RULE và SIGMA (lượt đầu 65 high). Ở host, 5 alert Sigma gộp còn một (`dedup.SIGMA.occurrences = 5`).
- **v7 xác nhận trên VM:** ở host, alert Sigma `Windows Defender Threat Detected` gộp với DET-201 (`dedup.DACN-DET-201.occurrences = 2`), nhóm EXTERNAL_AV 45 (giữ level high của Sigma).
- `risk_report`: 71 alert; tiến trình NONE 4, low 33, medium 12, không có high; host critical 1 (RULE 60, CORRELATION 54, EXTERNAL_AV 45, SIGMA 25, thưởng 20: nhiều hành vi trong một giờ demo), low 1.
- **Hai hostname đã rõ:** host thứ hai là một máy có tên khác hẳn, chỉ có một alert Defender từ ngày 2026-11-10 (dữ liệu cũ trước khi dùng VM hiện tại). Không phải lỗi chuẩn hóa hostname; không cần sửa.

## 4. Cấu hình có phiên bản

Tệp `config/risk-scoring.yaml`:

- Có `version`, `changelog` và `status: heuristic_uncalibrated`. Loader **từ chối** mọi giá trị `status` khác, để không ai đổi nhãn thành "đã hiệu chỉnh" khi chưa có số đo.
- Kiểm tra chặt: từ chối khóa thừa hoặc thiếu, trọng số âm, ngưỡng không tăng dần (mã `RISK-CFG`).
- Mọi kết quả kèm `config.version` và `config.sha256` (sha256 của tệp), nên truy được kết quả nào tính bằng cấu hình nào.
- v2 (2026-11-28): thêm `EXTERNAL_AV` với trọng số 1.0 và trần 60 (bằng `RULE`), theo D7 của `docs/architecture/w8/telemetry-defender-powershell-proposal.md`; giá trị 1.0/60 được người dùng duyệt thay Cyber ngày 2026-11-28 (mục 12.16), vẫn chưa hiệu chỉnh. Tệp cấu hình thiếu khóa `EXTERNAL_AV` bị loader từ chối.
- v3 (2026-11-28): thêm `SIGMA` với trọng số 1.0 và trần 40 (thấp hơn RULE vì chưa hiệu chỉnh cho DACN); không cộng thưởng đa dạng cùng RULE; người dùng duyệt (`docs/implementation/SIGMA_RULES.md`). Dòng này bổ sung ngày 2026-12-04 cho khớp `config/risk-scoring.yaml`.
- v4 (2026-12-12): thêm khóa `ml_gate` (cổng tin cậy ML, mục 3.1), trần nhóm ML 12 → 30/20; người dùng duyệt phương án M3 với `ml_only_cap` 59. Tệp thiếu `ml_gate` bị loader từ chối.
- v5 (2026-12-12): thêm khóa `rule_dedup` (mục 3.3) và giảm thưởng theo allowlist; người dùng duyệt phương án A. Tệp thiếu `rule_dedup` bị loader từ chối.
- v6 (2026-12-12): thêm khóa `sigma_single_per_subject` (mục 3.6); người dùng duyệt phương án S-a. Tệp thiếu khóa này bị loader từ chối.
- v7 (2026-12-12): thêm khóa `sigma_defender_as_external_av` (mục 3.7); người dùng duyệt. Tệp thiếu khóa này bị loader từ chối.
- Đổi giá trị: sửa tệp, tăng `version`, thêm dòng `changelog` (ngày, lý do), chạy `python -m pytest -q tests/risk` rồi khởi động lại core/API. Đây là quy trình kiểm soát thay đổi theo NIST SP 800-128 (xem [NIST_MAPPING.md](NIST_MAPPING.md)).

## 5. Lưu trữ và luồng

- **Không lưu điểm.** `RiskService` tính lại mỗi lần truy vấn, nên điểm luôn phản ánh trạng thái alert, allowlist và candidate hiện tại. Cách này không thêm bảng mới và không đổi DDL v1.1/v1.2.
- Tín hiệu ML lưu ở bảng nội bộ `_ml_signals`, do `src/detection/ml/signals.py` tạo (giống `_detection_results` của engine), **không thuộc DDL**. Bảng này chỉ có dữ liệu khi người dùng bật ML.
- Chi phí tăng theo số alert. Như vậy là đủ cho MVP một endpoint; **hiệu năng chưa đo trên VM 2 GB**.

## 6. API và Dashboard

- Các endpoint chỉ đọc (quyền `read`): `GET /risk/config`, `GET /risk/subjects?kind=process|host&min_level=`, `GET /risk/process?hostname=&process_guid=`, `GET /risk/host?hostname=&until=`, `GET /alerts/{id}/risk`. Không có POST; mọi kết quả có `triggers_response: false`.
- Dashboard:
  - Tab **Rủi ro**: liệt kê chủ thể theo tiến trình và theo host; bấm vào một dòng để xem chi tiết.
  - Cột **Rủi ro** trong bảng alert (Tổng quan, Alerts).
  - Mục **Rủi ro tổng hợp** trong chi tiết alert: bảng thành phần (cơ chế, nguồn, điểm gốc, trọng số, điểm, lý do), các nguồn chưa đánh giá, các khoảng trống dữ liệu. Trang ghi rõ "heuristic chưa hiệu chỉnh" và "không kích hoạt response". Nếu endpoint rủi ro lỗi, các phần còn lại của trang vẫn hiển thị.

## 7. Bảo đảm "không kích hoạt response"

- `src/risk` và `src/detection/ml` không import `response`. `src/response` và `experimental/` không import `risk` và không đọc `_ml_signals` hay `risk_score`. Có kiểm tra tĩnh bằng AST trong `tests/risk/test_risk_service.py::test_risk_and_ml_never_reach_response`.
- Test API xác nhận gọi `/alerts/{id}/risk` không làm thay đổi số dòng `response_actions`.

## 8. Kiểm thử (Linux, Python 3.13; tạo 2026-11-25, bổ sung đến 2026-12-12)

| Tệp test | Nội dung |
|---|---|
| `tests/risk/test_risk_scoring.py` | Cấu hình có phiên bản và từ chối giá trị sai; công thức, trần, thưởng đa dạng, ML dưới ngưỡng tin cậy không vượt low, riêng ML không đạt high, loại có lý do, allowlist, `NONE` |
| `tests/risk/test_ml_gate.py` (2026-12-12) | Cổng tin cậy ML: ba vùng điểm, lý do, thưởng khi ML tự tin, trần chỉ-ML 59, allowlist, kiểm tra cấu hình `ml_gate` |
| `tests/detection/test_measure_ml_static_benign.py` (2026-12-12) | Script đo báo nhầm: đếm, gộp theo sha256, không lộ đường dẫn, mã thoát khi thiếu phụ thuộc (PE synthetic, predictor giả) |
| `tests/risk/test_rule_dedup.py` (2026-12-12) | Gộp theo `rule_id`: giữ alert điểm cao nhất, không chọn alert FALSE_POSITIVE, rule khác nhau vẫn cộng, trường hợp nhiễu VM, thưởng nhân allowlist, tắt được bằng cấu hình |
| `tests/risk/test_sigma_single.py` (2026-12-12) | Một alert Sigma mỗi chủ thể: trường hợp VM bước 3 ra 50 medium, giữ alert Sigma điểm cao nhất, Sigma vẫn cộng với rule DACN, tắt được bằng cấu hình |
| `tests/risk/test_sigma_defender.py` (2026-12-12) | Sigma windefend vào `EXTERNAL_AV`, EICAR chỉ tính một lần, RTP disabled gộp với DET-202, Sigma khác vẫn ở `SIGMA`, tắt được bằng cấu hình |
| `tests/risk/test_risk_report.py` (2026-12-12) | Báo cáo trên DB thật: so sánh cấu hình, ma trận chuyển mức, không lộ hostname/GUID, mở DB chỉ đọc, lỗi rõ khi thiếu DB |
| `tests/risk/test_risk_service.py` | Gom từ alerts, `_ml_signals`, coverage_gaps, candidate, allowlist; cửa sổ host theo thời gian dữ liệu; sắp xếp; kiểm tra tĩnh "không response" |
| `tests/api/test_risk_api.py` | Cần token, chỉ đọc, 404, 422, không tạo `response_actions` |
| `tests/dashboard/test_dashboard_ui.py` | Playwright: cột rủi ro, trang Rủi ro, mục giải thích, trang vẫn hiển thị khi endpoint rủi ro lỗi |

## 9. Hạn chế và ảnh hưởng liên nhóm

- **Chưa hiệu chỉnh.** Trọng số do Software đặt để thử nghiệm; cần Cyber đề xuất lại dựa trên kịch bản lab (SC01–SC07) và tệp lành tính trên VM. Chưa có TP/FP/FN.
- **Cyber:** severity của rule là đầu vào trực tiếp, nên đổi severity sẽ đổi điểm. Cần Cyber duyệt cách gộp severity, trọng số và việc tách `CORRELATION` khỏi `RULE`.
- **Data:** dùng `alerts` và `coverage_gaps` (DDL v1.2 **đề xuất**) và bảng nội bộ `_ml_signals`. Nếu v1.2 đổi tên cột, `src/risk/service.py` phải sửa theo. Chưa đề xuất đưa điểm vào Gold.
- Chủ thể host dùng thời gian dữ liệu, nên phụ thuộc đồng hồ của endpoint (không chuẩn hóa lệch giờ).
- Allowlist chỉ dùng `file_sha256` của Event 1. Nếu Sysmon không cấu hình băm SHA256 thì không áp dụng được, và trường hợp đó chưa được ghi vào `not_evaluated`.

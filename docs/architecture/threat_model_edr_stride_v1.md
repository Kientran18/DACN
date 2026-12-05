# Mô hình đe dọa STRIDE nhắm vào chính DACN EDR (bản nháp v1)

> **Trạng thái: BẢN NHÁP (2026-12-04)**, chưa được nhóm Cyber review. Bổ sung cho `docs/architecture/threat_model_v1.md`. Tài liệu đó mô hình hóa **tấn công vào endpoint mà EDR phải phát hiện**; tài liệu này mô hình hóa **tấn công vào chính EDR** (theo ghi nhận trong `docs/implementation/EDR_AUDIT_REPORT.md`: "chưa có STRIDE cho chính EDR").
> Cột "Biện pháp hiện có" chỉ ghi cơ chế **có trong code** tại commit `d113579`, kèm vị trí. "Có test" chỉ ghi khi có tệp test cụ thể; mọi test chạy trên Linux. Chưa có biện pháp nào được kiểm thử tấn công trên Windows.
> Chỉ phục vụ phòng thủ.

## 1. Phạm vi và giả định

- Một Windows 10/11 endpoint, agent chạy user-space, không có kernel driver, không có máy chủ quản trị (`docs/scope/phase-1-scope.md`).
- **Giả định quan trọng:** kẻ tấn công đã có quyền **Administrator hoặc SYSTEM** trên máy có thể vô hiệu hóa mọi thành phần user-space (dừng Sysmon, dừng agent, sửa tệp dữ liệu). DACN không tuyên bố chống được kẻ tấn công này (`docs/implementation/handover/LIMITATIONS_AND_RISKS.md`, L4). Mục tiêu thực tế là **làm cho can thiệp để lại dấu vết** và **không để EDR tự gây hại**.
- Kẻ tấn công trong phạm vi: mã độc hoặc người dùng chạy với quyền người dùng thường; nội dung độc hại đi vào qua dữ liệu (command line, script 4104, tên tệp, rule hoặc mô hình tải từ ngoài).

## 2. Tài sản

| Tài sản | Vị trí | Vì sao quan trọng |
|---|---|---|
| Telemetry gốc | Event Log (Sysmon, Defender, PowerShell) | Nguồn sự thật cho phát hiện và điều tra |
| Bronze sealed | `<EDR_HOME>\data\bronze\*.jsonl` + `.manifest.json` | Bằng chứng thô, giữ `raw_xml` (ADR 0003) |
| Silver, alert, audit | DuckDB `<EDR_HOME>\silver\...duckdb` | Kết quả phát hiện, trạng thái điều tra, nhật ký kiểm toán |
| Rule, cấu hình, IOC, allowlist | `src/detection/rules/`, `config/*.yaml`, `<EDR_HOME>\ioc\ioc.yaml` | Quyết định cái gì bị phát hiện hoặc bị bỏ qua |
| Token API | Tệp `tokens_file` (lưu sha256 của token) | Quyền đọc dữ liệu, duyệt và thực thi response |
| Hàng đợi response | Bảng `response_actions`, tiến trình responder | Có thể kết thúc tiến trình hoặc di chuyển tệp |
| Script PowerShell 4104 | Silver v1.3 | Có thể chứa mật khẩu, token |
| Mô hình ML, rule Sigma tải từ ngoài | `models/ember2024/`, `src/detection/sigma/` | Nội dung bên thứ ba đi vào hệ thống |

## 3. Ranh giới tin cậy

| # | Ranh giới | Dữ liệu đi qua |
|---|---|---|
| TB1 | Windows/Sysmon → agent | XML sự kiện (nội dung do tiến trình bất kỳ tạo ra: command line, tên tệp, script) |
| TB2 | Agent → core qua hệ tệp | Segment Bronze và manifest |
| TB3 | Người dùng/trình duyệt ↔ API (loopback) | Truy vấn, chuyển trạng thái alert, yêu cầu và duyệt response |
| TB4 | Core ↔ responder (HTTP loopback, responder kéo việc) | Hành động đã duyệt, kết quả, audit |
| TB5 | Tệp cấu hình, rule, IOC, mô hình trên đĩa → core | Nội dung điều khiển hành vi phát hiện và phản ứng |
| TB6 | Nội dung bên thứ ba (SigmaHQ, EMBER2024) → repo | Rule và mô hình chưa do nhóm viết |

## 4. Phân tích STRIDE

### S — Giả mạo (Spoofing)

| Mối đe dọa | Biện pháp hiện có | Khoảng trống |
|---|---|---|
| Gọi API mà không có quyền, hoặc giả làm vai trò cao hơn | Bearer token, lưu sha256, so sánh bằng `hmac.compare_digest` (`src/api/auth.py`); bốn vai trò `viewer`, `analyst`, `approver`, `responder` (`src/api/auth.py:12`); responder chỉ có quyền `responder`, không đọc dữ liệu | Quyền truy cập tệp token và tệp DuckDB phụ thuộc ACL của Windows; trình cài đặt **chưa đặt ACL**, chưa kiểm chứng |
| Tự yêu cầu rồi tự duyệt response | `require_distinct_approver: true` mặc định (`config/response-policy.yaml`) | Demo một người phải tắt cờ này; khi tắt, quy tắc hai người không còn |
| Responder giả mạo kết quả hoặc nhận việc chưa duyệt | Responder chỉ `claim` hành động đã duyệt; có test `tests/api/test_api.py::test_responder_cannot_claim_unapproved_or_forge_audit` | — |
| Đưa segment Bronze giả vào thư mục Bronze | Manifest có sha256 và số bản ghi; segment sai bị từ chối (mã V-007, `src/pipeline/segment_reader.py`) | Manifest chỉ bảo đảm **toàn vẹn**, không bảo đảm **nguồn gốc** (không có chữ ký). Tiến trình có quyền ghi thư mục Bronze có thể tạo segment kèm manifest hợp lệ |
| Tiến trình ghi sự kiện giả vào Event Log | Agent đọc theo kênh cố định; kênh lạ bị từ chối (`C-007`) | Không xác thực được tiến trình nào đã ghi; dựa vào quyền ghi kênh của Windows |

### T — Sửa đổi trái phép (Tampering)

| Mối đe dọa | Biện pháp hiện có | Khoảng trống |
|---|---|---|
| Sửa bản ghi Bronze sau khi niêm phong | sha256 trong manifest (V-007); adapter tính lại `event_id`, `host_id` và đối chiếu `raw_xml` với `event_data`, sai thì `BRONZE_IDENTITY_MISMATCH` / `BRONZE_RAW_MISMATCH` (fail closed) | Kẻ có quyền ghi có thể sửa cả segment lẫn manifest |
| Sửa nhật ký audit để xóa dấu vết | Audit hash-chain (`prev_hash`, `row_hash`), `verify_audit()` (`src/alerts/store.py:87`), `/health` báo kết quả kiểm chuỗi; có test `tests/response/test_response.py::test_every_execution_is_audited_before_and_after_with_intact_chain` | Chuỗi chỉ **phát hiện** sửa đổi. Không có mốc neo bên ngoài, nên kẻ có quyền ghi DB có thể tính lại toàn bộ chuỗi |
| Sửa rule, cấu hình để tắt phát hiện | Loader kiểm schema và từ chối khóa thừa (rule, `config/*.yaml`, mã `CFG-*`, `RISK-CFG`, `ML-CFG`); dấu vân tay rule + IOC đổi thì quét lại lịch sử (`src/detection/engine.py`, `_sig`); `risk-scoring.yaml` khóa `status: heuristic_uncalibrated` | Rule và cấu hình **không có chữ ký số**; không cảnh báo khi cấu hình thay đổi (hướng phát triển: NIST SP 800-128) |
| Thêm hash vào allowlist để né phát hiện | Allowlist chỉ theo hash chính xác, không wildcard (`src/detection/ioc.py`); trong điểm rủi ro, allowlist chỉ nhân 0,3, không xóa điểm | Tệp `ioc.yaml` sửa được nếu có quyền ghi |
| Rule Sigma hoặc mô hình ML bị tráo | Rule Sigma ghim commit và sha256 trong `manifest.yaml`; mô hình ML ghim sha256 trong `model_card.json`, loader từ chối khi lệch; không dùng pickle | Tin vào nội dung tại thời điểm ghim; chưa review độc lập nội dung 28 rule |
| Sửa cấu hình Sysmon để bớt telemetry | — | DET-007 (can thiệp công cụ giám sát) **bị chặn** vì thiếu nguồn; chưa có cảnh báo Sysmon Event 16 |

### R — Chối bỏ (Repudiation)

| Mối đe dọa | Biện pháp hiện có | Khoảng trống |
|---|---|---|
| Analyst phủ nhận đã đổi trạng thái alert hoặc duyệt response | Mỗi chuyển trạng thái ghi `alert_status_history` và audit kèm `actor` lấy từ token; response ghi audit trước và sau khi thực thi | Audit nằm cùng DB với dữ liệu; `actor` là tên khai khi tạo token, không gắn với tài khoản Windows |
| Xem script gốc chứa bí mật mà không để lại dấu vết | Cần quyền `raw`, ghi audit `SCRIPT_RAW_VIEW` (`src/api/app.py:415-424`); test `tests/api/test_script_redaction.py::test_reveal_requires_raw_permission_and_is_audited` | — |
| Xem evidence thô (`raw_xml`) | Cần quyền `raw`; có test `tests/api/test_api.py::test_evidence_raw_only_for_allowed_roles_and_audited` | — |

### I — Lộ thông tin (Information disclosure)

| Mối đe dọa | Biện pháp hiện có | Khoảng trống |
|---|---|---|
| API bị truy cập từ máy khác | Cấu hình ép bind loopback, từ chối host khác (`src/common/config.py:83-85`) | Không có TLS (chấp nhận vì chỉ loopback, L5) |
| Lộ bí mật trong script 4104 | API trả bản **đã che** (`src/common/redact.py`); alert không chứa văn bản script; retention dry-run có `--powershell-raw-days` | Che bí mật là heuristic, không bảo đảm che hết; bản gốc vẫn nằm trong Silver |
| Lộ EventData thô qua truy vấn sự kiện | `/events` bỏ `raw_data`; dữ liệu thô chỉ qua endpoint evidence có quyền `raw` | — |
| Lộ định danh qua mô hình hoặc baseline | `baseline.json` của ML_BEHAVIOR chỉ lưu sha256 của giá trị; model card không chứa hostname | Baseline vẫn là dữ liệu dẫn xuất từ telemetry nội bộ, không được commit |
| Lộ dữ liệu qua tệp DuckDB | — | Tệp DuckDB không mã hóa; phụ thuộc ACL hệ điều hành |
| Lộ định danh qua mẫu và ảnh chụp | Checklist che định danh | `references/samples/` chưa khử định danh hoàn toàn |

### D — Từ chối dịch vụ (Denial of service)

| Mối đe dọa | Biện pháp hiện có | Khoảng trống |
|---|---|---|
| Dừng agent hoặc Sysmon để mất telemetry | Heartbeat trong `health.json`; API đánh dấu `STALE` khi heartbeat cũ (`src/agent/runner.py:57-66`); trạng thái `degraded` theo từng kênh | Không có Windows service hay watchdog (Future); quyền admin dừng được tất cả |
| Bão sự kiện làm core không kịp phát hiện | Nạp theo lô, ngân sách 20 s mỗi vòng, `pending_segments` trong `/health` (`src/core/service.py:20`) | Đã thấy trên VM nạp chậm (sau bản sửa: 500 bản ghi 209 s → 7,2 s, một lần); chưa đo dưới tải cao |
| Đầy đĩa vì Bronze tăng không giới hạn | Segment giới hạn 5000 bản ghi / 8 MiB / 300 s (`src/agent/bronze_writer.py`) | Retention chỉ có dry-run (L8); không có quota đĩa |
| Regex độc hại (ReDoS) trong rule Sigma | `regex_max_length: 1000`, `max_rules: 50` (`config/sigma-rules.yaml`) | Python `re` không có timeout; giới hạn độ dài chỉ giảm rủi ro |
| Tệp lớn hoặc dị dạng làm treo chấm điểm ML | `max_bytes` 64 MiB (tạm), chỉ đọc trong `allowed_dirs`, lỗi ML không làm hỏng vòng phát hiện (`src/detection/ml/runner.py`) | Chưa đo trên VM 2 GB |
| Truy vấn API quá nặng | `limit` tối đa 200, giới hạn độ dài tham số (`src/api/app.py`) | Không có rate limit (chấp nhận vì chỉ loopback) |

### E — Leo thang đặc quyền (Elevation of privilege)

| Mối đe dọa | Biện pháp hiện có | Khoảng trống |
|---|---|---|
| Lợi dụng response để kết thúc tiến trình hệ thống hoặc xóa tệp hệ thống | Mặc định `dry_run`, hai khóa `mode: execute` + `execute_unlocked: true`; chỉ thao tác trong `lab_dirs`; danh sách `protected_process_names`, `protected_dirs`; `allowed_actions` (`config/response-policy.yaml`, `src/response/policy.py`) | **Response thật chưa từng chạy**; `WinProcessApi` chưa kiểm chứng trên Windows; responder cần quyền đủ để thực thi |
| Điểm rủi ro, ML hoặc Sigma tự kích hoạt response | `src/risk`, `src/detection/ml` không import `response`, có kiểm tra tĩnh bằng AST (`tests/risk/test_risk_service.py::test_risk_and_ml_never_reach_response`); rule Sigma `alert_only` | Khóa `auto_response` trong policy được đọc nhưng không có code nào dùng (mã nằm ở `experimental/`); dễ gây hiểu nhầm khi đọc cấu hình |
| Dữ liệu độc hại trong telemetry (command line, tên tệp) gây chèn mã vào dashboard | Dashboard dựng DOM bằng hàm tạo phần tử và gán `text`, không dùng chuỗi HTML; link ngoài chỉ mở khi là `https://` (`src/dashboard/static/app.js`) | Chưa có kiểm thử bảo mật chuyên biệt (fuzz) cho dashboard |
| Tệp mô hình độc hại chạy mã khi nạp | Không dùng pickle; LightGBM dạng text; kiểm sha256 trước khi nạp (`src/detection/ml/loader.py`) | — |
| Agent cần quyền cao để đọc Event Log | Tách agent và core; core chạy quyền người dùng thường (`docs/implementation/EDR_TARGET_ARCHITECTURE.md` mục 3) | Agent chạy Administrator trong cách cài hiện tại; chưa thử nhóm Event Log Readers |

## 5. Tóm tắt rủi ro còn lại

1. **Kẻ có quyền admin vô hiệu hóa được EDR.** Đây là giới hạn của thiết kế user-space, không sửa được trong Giai đoạn 1. Cách nói trong báo cáo: "phát hiện can thiệp ở mức có thể, không chống can thiệp".
2. **Toàn vẹn không đi kèm nguồn gốc.** sha256 phát hiện sửa ngẫu nhiên hoặc sửa một phần, nhưng không có chữ ký số cho Bronze, rule, cấu hình và audit.
3. **Response chưa từng chạy thật.** Các hàng rào an toàn mới được test với backend giả trên Linux.
4. **Quyền truy cập tệp trên Windows chưa được đặt và kiểm chứng** (tệp token, DuckDB, thư mục Bronze, `ioc.yaml`).
5. **Dữ liệu nhạy cảm trong script 4104** chỉ được che bằng heuristic.

## 6. Việc cần làm (đề xuất cho Giai đoạn 2)

- Đặt và kiểm chứng ACL cho `<EDR_HOME>` trên Windows; chạy agent bằng nhóm Event Log Readers thay vì Administrator nếu đủ.
- Neo chuỗi audit ra ngoài DB (ví dụ ghi định kỳ hash đầu chuỗi vào Event Log của Windows); ký số rule, IOC và policy.
- Cảnh báo khi cấu hình Sysmon thay đổi (Event 16) và khi agent ngừng heartbeat; xem lại DET-007 khi có nguồn phù hợp.
- Windows service và watchdog; quota đĩa và retention xóa thật.
- Kiểm thử bảo mật cho API và dashboard với dữ liệu telemetry độc hại (chuỗi dài, ký tự đặc biệt, HTML).
- Cho loader policy từ chối hoặc cảnh báo khi `auto_response.enabled: true` mà chưa có mã thực thi.

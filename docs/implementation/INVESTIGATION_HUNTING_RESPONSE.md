# Điều tra, Threat Hunting và Response trong DACN (bản nháp)

> **Trạng thái: BẢN NHÁP (2026-12-04)**. Tài liệu này là sản phẩm tuần 9–10 theo kế hoạch 12 tuần trong `README.md` ("Thiết kế EDR Investigation, Threat Hunting, Response"), viết **sau khi** các chức năng đã được hiện thực. Nó gom lại nội dung đang rải ở `docs/api/README.md`, `docs/implementation/handover/USER_GUIDE.md`, `docs/implementation/acceptance/PROCESS_TREE_WINDOWS_GUIDE.md`, `docs/implementation/NIST_MAPPING.md`, `docs/research/cyber/w4/03-detection-hunting-response-va-ke-hoach-test.md`.
> Mô tả theo code tại commit `d113579`. Mức bằng chứng ghi rõ ở từng mục: **L** = test tự động trên Linux với dữ liệu synthetic; **W** = quan sát trên một Windows 10 VM (mỗi lần một lần chạy). Chưa được Cyber review.

## 1. Luồng làm việc của analyst

Luồng theo các pha của NIST SP 800-61 (chi tiết ánh xạ: `docs/implementation/NIST_MAPPING.md`):

```
Phát hiện (rule → alert)
  → Phân loại: NEW → TRIAGED
  → Điều tra: evidence, timeline, cây tiến trình, process-link (suy luận), điểm rủi ro
  → Kết luận: INVESTIGATING → CONFIRMED | FALSE_POSITIVE | CLOSED
  → Ngăn chặn: yêu cầu response → người khác duyệt → responder thực thi (mặc định dry_run)
  → Khôi phục: RESTORE_FILE, REMOVE_WHITELIST (có metadata rollback)
  → Ghi chép: incident, ghi chú, audit hash-chain
```

Máy trạng thái alert (`src/alerts/store.py:12-19`): `NEW → TRIAGED → INVESTIGATING → CONFIRMED → CLOSED`; từ `TRIAGED` hoặc `INVESTIGATING` có thể sang `FALSE_POSITIVE` hoặc `CLOSED`. Chuyển trạng thái không hợp lệ bị từ chối; mỗi lần chuyển ghi `alert_status_history` và audit. Mức bằng chứng: L.

## 2. Công cụ điều tra

| Chức năng | API (quyền) | Dashboard | Ghi chú | Bằng chứng |
|---|---|---|---|---|
| Danh sách alert | `GET /alerts?status=&source=` (`read`) | Tổng quan, Alerts | Lọc theo trạng thái và nguồn (`DACN`, `DEFENDER`, `SIGMA`) | L; W (2026-11-28) |
| Chi tiết alert, lý do severity, trường đã khớp | `GET /alerts/{id}` | Chi tiết alert | Ghi rõ "Do rule đưa ra (không phải bằng chứng)" | L; W |
| Bằng chứng gốc | `GET /alerts/{id}/evidence` (`raw` mới thấy `raw_xml`, có audit) | Khung bằng chứng | Truy ngược alert → Silver → Bronze → `raw_xml` | L; W (EICAR → DET-201, evidence `FULL`) |
| Timeline | `GET /alerts/{id}/timeline` | Khung timeline | Sự kiện quanh alert theo thời gian | L |
| Cây tiến trình theo alert | `GET /alerts/{id}/process-tree` | Khung cây | Dựng theo `process_guid` | L |
| Cây tiến trình theo host + `process_guid` | `GET /investigation/process-tree`, `/investigation/process-events` | Màn hình `#/tree` | Nút `NO_DATA` khi thiếu Event 1 của tiến trình cha; giới hạn số nút và độ sâu | L; W (dùng để tìm `powershell.exe`, chưa có báo cáo đầy đủ phần B của `PROCESS_TREE_WINDOWS_GUIDE.md`) |
| Tìm tiến trình theo ảnh hoặc hash | `GET /investigation/process-search?image=&sha256=` | Ô tìm trong `#/tree` | `image` khớp chuỗi con, `sha256` khớp đúng; cần ít nhất một trong hai | L |
| Nối Defender/4104 với tiến trình Sysmon | `GET /alerts/{id}/process-links` | Khung "SUY LUẬN — Tiến trình liên quan" | **Suy luận** tính khi truy vấn, nhãn `UNIQUE`/`AMBIGUOUS`/`NONE`/`NOT_APPLICABLE`, không ghi vào alert | L; W: 548/554 script block `UNIQUE`; EICAR theo tên ảnh `AMBIGUOUS`, theo tệp `UNIQUE` |
| Script PowerShell | `GET /alerts/{id}/script` (bản gốc cần `raw`, audit `SCRIPT_RAW_VIEW`) | Khung script đã che | Che bí mật là heuristic | L; W (che đạt qua API; nút xem bản gốc trên dashboard chưa bấm thử) |
| Điểm rủi ro có giải thích | `GET /alerts/{id}/risk`, `/risk/process`, `/risk/host`, `/risk/subjects` | Tab Rủi ro, cột Rủi ro | Heuristic chưa hiệu chỉnh, không kích hoạt response | L |
| Khoảng trống dữ liệu | `GET /coverage-gaps` | — | Kết quả `INSUFFICIENT_TELEMETRY`, không coi là lành tính | L |
| Incident | `POST /incidents`, `/incidents/{id}/alerts`, `/incidents/{id}/notes` (`alert_write`) | — | Gom alert và ghi chú điều tra | L |

## 3. Threat hunting: đối chiếu yêu cầu với chức năng

Yêu cầu lấy từ `docs/scope/phase-1-scope.md` (mục "Threat Hunting cơ bản").

### 3.1. Truy vấn cơ bản

| Yêu cầu | Đáp ứng bằng | Mức đáp ứng |
|---|---|---|
| Search events | `GET /events?kind=process\|file\|registry\|network` kèm phân trang; dashboard mục Sự kiện | **Có** (L) |
| Filter by process | `/events?process_guid=`, `image_path=`; `/investigation/process-search` | **Có** (L) |
| Filter by hash | `/events?sha256=` (chỉ cho process và file); `/investigation/process-search?sha256=` | **Có** (L) |
| Filter by time | `/events?since=&until=` | **Có** (L) |
| Filter by severity | Alert có trường `severity`; `/risk/subjects?min_level=` lọc theo mức rủi ro | **Có** (2026-12-12): `GET /alerts?severity=low\|medium\|high\|critical`, kết hợp được với `status`, `source`; dashboard trang Alerts có ô lọc Severity |
| Filter by rule | `GET /detections?rule_id=&outcome=` (kết quả phát hiện) | **Một phần**: `GET /alerts` **chưa có** tham số lọc `rule_id` |

### 3.2. Các giả thuyết hunting định sẵn

| Giả thuyết | Cách DACN hỗ trợ hiện tại | Mức đáp ứng |
|---|---|---|
| Suspicious PowerShell | Rule DET-001 (command line), DET-203/204 (script 4104); Sigma (tắt mặc định) | **Có rule** (W: DET-001 A01 TP; DET-203, DET-204 MATCH với chuỗi thử) |
| Unknown executable from Temp | Rule DET-010 (tạo → chạy → xóa); `/events?kind=process&image_path=` để tìm thủ công | **Một phần**: chưa có rule riêng cho "chạy từ Temp" và chưa có bằng chứng VM cho DET-010 |
| Unusual process tree | Rule DET-002 (Office sinh shell); màn hình cây tiến trình; ML_BEHAVIOR chấm độ hiếm cặp cha–con (tắt mặc định, nháp) | **Một phần**: điều tra thủ công được; phát hiện tự động chỉ có DET-002 |
| Persistence behavior | Rule DET-003 v3 (khóa Run), DET-004 (`schtasks`); Sigma startup folder | **Có rule** (W: A04–A09) |
| Repeated malicious events | Alert gom theo `process_guid` trong khung 600 s, hoặc theo `group_by_field`; trường `occurrence_count`; điểm rủi ro cộng alert của các rule khác nhau (có trần); từ cấu hình rủi ro v5 cùng một `rule_id` chỉ tính một lần trong một chủ thể | **Một phần**: chưa có truy vấn "lặp lại theo thời gian" riêng |

### 3.3. Khoảng trống hunting

- `GET /alerts` thiếu lọc theo `severity`, `rule_id`, khoảng thời gian và host.
- Chưa có kho truy vấn hunting lưu sẵn (saved hunts) hay ngôn ngữ truy vấn; analyst dùng bộ lọc cố định.
- Chưa có rule cho "chạy từ Temp" như một giả thuyết riêng.

## 4. Response có kiểm soát

### 4.1. Hành động

| Hành động trong phạm vi Giai đoạn 1 | Trạng thái trong DACN |
|---|---|
| Terminate Process | `TERMINATE_PROCESS`: có code, test với backend giả; **chưa chạy thật** |
| Quarantine File | `QUARANTINE_FILE` và `RESTORE_FILE`: có code, test trên Linux; **chưa chạy thật trên Windows** |
| Block Hash | **Chưa có như hành động response.** Hash trong kho IOC chỉ dùng để **phát hiện** (DET-101); mã chặn nằm ở `experimental/blockhash.py`, chưa nối vào hệ thống |
| Add Whitelist | `ADD_WHITELIST`, `REMOVE_WHITELIST`: test với tệp `ioc.yaml` tạm |

### 4.2. Quy trình và hàng rào an toàn

Vòng đời hành động (`src/response/actions.py`): `REQUESTED → APPROVED | REJECTED → EXECUTING → DONE | FAILED`.

1. **Yêu cầu** (`POST /response/actions`, quyền `request_action`). Hệ thống kiểm tra trước (`precheck`) để người duyệt không phải duyệt một hành động chắc chắn bị chặn.
2. **Duyệt** (`/approve` hoặc `/reject`, quyền `approve`). Mặc định người duyệt phải khác người yêu cầu (`require_distinct_approver: true`).
3. **Thực thi**: tiến trình responder **kéo** việc đã duyệt (`/claim`), executor chạy theo thứ tự: phê duyệt → policy → audit BEGIN → backend → audit END (`src/response/executor.py`).
4. **Chế độ**: chỉ `execute` khi `mode: execute` **và** `execute_unlocked: true`; ngược lại luôn `dry_run`.
5. **Kiểm tra mục tiêu** (`src/response/policy.py`): PID hệ thống bảo vệ, chính tiến trình EDR, tên tiến trình bảo vệ (lsass, csrss, svchost, msmpeng, python…), thư mục bảo vệ (`%SystemRoot%`, `%ProgramFiles%`), và **phải nằm trong `lab_dirs`**. Lúc thực thi, backend kiểm lại danh tính: PID bị tái sử dụng hoặc ảnh khác thì trả `X-IDENTITY_MISMATCH`; hash tệp khác kỳ vọng thì `X-HASH_MISMATCH` (`src/response/backends/local.py`).
6. **Rollback**: quarantine lưu đường dẫn gốc và sha256 để khôi phục; whitelist có hành động đảo ngược.
7. **Không có đường tự động**: điểm rủi ro, ML và rule Sigma không gọi response (kiểm tra tĩnh bằng AST). Từ 2026-12-12 loader policy **từ chối** `auto_response.enabled: true` (mã tự phản ứng ở `experimental/`, chưa nối vào hệ thống).

Mức bằng chứng: L (backend giả, `tests/response/`). **Chưa từng thực thi hành động thật trên Windows.**

## 5. Dashboard

Dashboard là trang tĩnh (`src/dashboard/static/`), gọi API bằng token, dựng DOM bằng `textContent` (không dùng `innerHTML`). Các màn hình (`#/overview`, `#/alerts`, `#/events`, `#/tree`, `#/risk`, `#/rules`, `#/response`): Tổng quan, Alerts (lọc trạng thái và nguồn), chi tiết alert (bằng chứng, timeline, cây, process-link, script, rủi ro), Sự kiện, Cây tiến trình, Rủi ro, Rules, Response. Chưa có màn hình cho `/static/*`. Có kiểm thử Playwright trên Linux. Ảnh chụp cho báo cáo phải che hostname, tên người dùng và ghi rõ là dữ liệu synthetic hay dữ liệu VM.

## 6. Việc còn thiếu

- Thêm bộ lọc `severity`, `rule_id`, thời gian, host cho `GET /alerts`.
- Chạy response `execute` trên VM lab có snapshot (người dùng tự chạy).
- Quyết định có đưa Block Hash vào phạm vi hay ghi nhận là ngoài phạm vi Giai đoạn 1.
- Báo cáo đầy đủ phần B của `PROCESS_TREE_WINDOWS_GUIDE.md` trên VM.
- Kiểm chứng `AMBIGUOUS` của process-link có chủ đích (hai phiên PowerShell cùng lúc).

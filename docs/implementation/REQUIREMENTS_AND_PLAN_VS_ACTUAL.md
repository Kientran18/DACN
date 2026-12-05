# Yêu cầu hệ thống và đối chiếu kế hoạch với thực tế (bản nháp)

> **Trạng thái: BẢN NHÁP (2026-12-04)**, dùng cho báo cáo mục 1.4, 3.1 và 6.1 (`docs/report/bao_cao_tong_hop_khung.md`). Yêu cầu được **suy ra** từ tài liệu phạm vi và đề cương đã có trong repo; đây không phải bản đặc tả đã được giảng viên hay các nhóm duyệt.
> Cột "Bằng chứng" dùng nhãn: **L** = test tự động trên Linux với dữ liệu synthetic; **W** = quan sát trên một Windows 10 VM (một lần chạy, thủ công); **—** = chưa có. Số liệu kèm ngày đo lấy từ tài liệu nguồn, không đo mới trong tài liệu này.

Nguồn: `docs/scope/phase-1-scope.md`, `docs/scope/data_pipeline_phase_1_scope.md`, `docs/decisions/week-1-decisions.md`, `README.md` mục 5, `docs/report/bao_cao_tong_hop_khung.md` mục 1.2, `docs/architecture/local-edr-reference-architecture-v2.md` mục 11, `CLAUDE.md` mục 3.1.

## 1. Yêu cầu chức năng

| Mã | Yêu cầu | Nguồn | Thành phần | Trạng thái | Bằng chứng |
|---|---|---|---|---|---|
| FR-01 | Thu thập telemetry tiến trình, tệp, registry, mạng, DNS trên Windows | phase-1-scope "EDR flow"; đề cương "giám sát hành vi" | `src/agent/`, Sysmon | Có | L; W (2026-11-24: 9.099 sự kiện Sysmon, không lỗi) |
| FR-02 | Thu thêm telemetry Defender và PowerShell 4104 | w8 (người dùng duyệt D1–D10) | `src/agent/multichannel.py` | Có, **tắt mặc định** | L; W (2026-11-28, ba kênh, một lần) |
| FR-03 | Lưu trữ cục bộ, giữ dữ liệu thô, truy vết được | ADR 0003, 0005 | Bronze sealed, Silver DuckDB | Có | L; W (EICAR → alert → `raw_xml`) |
| FR-04 | Kiểm định dữ liệu, cách ly bản ghi lỗi, không bịa dữ liệu | data_pipeline_phase_1_scope; ADR 0003 | validator, quarantine/DLQ | Có | L; W (DLQ 6 dòng `ERR_UNSUPPORTED_EVENT_ID`, 2026-11-28) |
| FR-05 | Signature / Hash Detection | phase-1-scope "EPP" | DET-101 (IOC cục bộ) | Có | L |
| FR-06 | Whitelist | phase-1-scope "EPP" | allowlist hash, `ADD_WHITELIST` | Có | L |
| FR-07 | Rule-based Detection | phase-1-scope "Detection ưu tiên" | Detection Engine, DET-001..004, 201..204 | Có | L; W (Atomic 2026-11-26: 7 TP, 0 FN trên các test có rule) |
| FR-08 | Behavior-based Detection | phase-1-scope | DET-010 (correlation), ML_BEHAVIOR | Một phần | L. DET-010 chưa có bằng chứng W; ML_BEHAVIOR tắt mặc định |
| FR-09 | AI hỗ trợ phát hiện bất thường | đề cương | ML_STATIC (EMBER2024), ML_BEHAVIOR | Nháp, tắt mặc định | L (dữ liệu giả); không có số liệu chất lượng của DACN |
| FR-10 | Tổng hợp rủi ro từ nhiều cơ chế | đề cương | `src/risk/` | Có (heuristic chưa hiệu chỉnh) | L |
| FR-11 | Tạo, phân loại, quản lý alert kèm bằng chứng | phase-1-scope "Alert", "Investigation Information" | `src/alerts/` | Có | L; W |
| FR-12 | Điều tra: cây tiến trình, timeline | phase-1-scope | `process_view.py`, `/investigation/*` | Có | L; W (một phần) |
| FR-13 | Threat hunting cơ bản (tìm, lọc theo tiến trình, hash, thời gian, severity, rule) | phase-1-scope "Threat Hunting cơ bản" | `/events`, `/detections`, `/investigation/process-search` | Một phần (thiếu lọc severity, rule cho alert) | L. Chi tiết: `INVESTIGATION_HUNTING_RESPONSE.md` mục 3 |
| FR-14 | Terminate Process | phase-1-scope "Response" | `TERMINATE_PROCESS` | Có code, chưa chạy thật | L (backend giả) |
| FR-15 | Quarantine File (và khôi phục) | phase-1-scope "Response" | `QUARANTINE_FILE`, `RESTORE_FILE` | Có code, chưa chạy thật trên Windows | L |
| FR-16 | Block Hash | phase-1-scope "Response" | `experimental/blockhash.py` | **Chưa** (chỉ phát hiện qua IOC) | — |
| FR-17 | Add Whitelist | phase-1-scope "Response" | `ADD_WHITELIST`, `REMOVE_WHITELIST` | Có | L |
| FR-18 | Giao diện quản lý | đề cương "quản lý tập trung trên giao diện" | API FastAPI + dashboard tĩnh | Có, **cho một endpoint** (không có máy chủ quản trị nhiều máy) | L (Playwright); W (dashboard hiển thị, 2026-11-23) |
| FR-19 | Static analysis tệp (hash, entropy, header PE, pattern) | issue #40 | `src/static_analysis/` | Có, chỉ alert | L; chưa có màn hình dashboard |
| FR-20 | Hỗ trợ rule cộng đồng (Sigma) | mở rộng ngoài kế hoạch | `src/detection/sigma/` | Có, **tắt mặc định** | L; chưa chạy trên VM |

## 2. Yêu cầu phi chức năng

| Mã | Yêu cầu | Nguồn | Cách đáp ứng | Bằng chứng |
|---|---|---|---|---|
| NFR-01 | Local-first, một endpoint, không phụ thuộc cloud hay cụm máy chủ | phase-1-scope; kiến trúc v2 | Modular monolith, DuckDB nhúng, JSONL | Thiết kế |
| NFR-02 | Chạy trên Windows 10/11 VM tài nguyên thấp (2 GB RAM) | phase-1-scope; LIMITATIONS L7 | — | **Chưa đo** CPU, RAM, độ trễ |
| NFR-03 | Định danh sự kiện xác định, không trùng khi replay | ADR 0001 | UUIDv5, dedup ở Silver | L |
| NFR-04 | Giữ nguyên dữ liệu thô, không bịa field | ADR 0003; CLAUDE.md mục 7 | `raw_xml`, fail closed, quarantine | L |
| NFR-05 | Truy vết alert về sự kiện gốc | kiến trúc v2 TRC-01 | evidence resolver | L; W |
| NFR-06 | Bền khi crash, không mất hay nhân đôi alert | kiến trúc v2 OPS-01 | checkpoint, sealed segment, outbox cùng transaction | L (fixture); W (kill/khởi động lại agent, 2026-11-24). Không claim exactly-once |
| NFR-07 | An toàn khi phản ứng: không có hành động phá hủy tự động | kiến trúc v2 RSP-01 | `dry_run`, hai khóa, duyệt hai người, thư mục lab, danh sách bảo vệ | L |
| NFR-08 | Kiểm soát truy cập và kiểm toán | phase-1-scope "Assets" | Token, 4 vai trò, audit hash-chain | L |
| NFR-09 | Bảo vệ dữ liệu nhạy cảm | w8 mục 2.7 | Che bí mật script, quyền `raw`, loopback | L; W (che qua API) |
| NFR-10 | Giải thích được kết quả phát hiện và điểm số | đề cương; RISK_SCORING | Lý do severity, `matched_fields`, giải thích từng thành phần rủi ro | L |
| NFR-11 | Cấu hình có phiên bản, kiểm soát thay đổi | NIST SP 800-128 | `version`, `changelog`, loader từ chối khóa lạ | L |
| NFR-12 | Chất lượng phát hiện đo được (FP trên tải lành tính, độ trễ) | kiến trúc v2 W10–W12 | — | **Chưa đo** |

## 3. Đối chiếu kế hoạch 12 tuần với thực tế

Kế hoạch lấy từ `README.md` mục 5. Repo được clone nông nên lịch sử git không cho biết ngày bắt đầu của từng tuần; các mốc ngày dưới đây lấy từ chính tài liệu.

| Giai đoạn kế hoạch | Kết quả dự kiến | Thực tế | Đánh giá |
|---|---|---|---|
| Tuần 1–4: nghiên cứu EPP/EDR, MITRE, threat model, telemetry, công cụ | Nền tảng nghiên cứu, dữ liệu mẫu, collector PoC, báo cáo công cụ | Báo cáo tuần 1–4, `threat_model_v1.md`, 13 technique, mẫu Sysmon, collector PoC, đánh giá 5 công cụ | **Đạt** |
| Tuần 5–8: thiết kế pipeline, detection, static, whitelist, signature, AI | Kiến trúc dữ liệu, mô hình phát hiện, danh sách rule, thiết kế AI | Thiết kế W05–W07 (`docs/architecture/w5–w7`), issue #40; thiết kế AI (`docs/research/ai/`, `ML_SIGNALS.md`). **Vượt kế hoạch**: đã hiện thực pipeline, Detection Engine, rule, static analysis, mô hình EMBER2024 | **Đạt và vượt**. Các contract W05–W07 vẫn là đề xuất, chưa duyệt chéo |
| Tuần 9–10: thiết kế investigation, hunting, response, kịch bản test | Thiết kế điều tra và phản ứng, test scenarios, dashboard wireframe | Đã **hiện thực** điều tra, response dry-run, dashboard; kịch bản lab SC01–SC07, Atomic Red Team (2026-11-26). Tài liệu thiết kế thống nhất mới soạn bản nháp (`INVESTIGATION_HUNTING_RESPONSE.md`) | **Đạt về chức năng**, tài liệu viết sau |
| Tuần 11–12: tích hợp kiến trúc, rà soát, hoàn thiện tài liệu | Architecture Final Package, báo cáo, slide, backlog Giai đoạn 2 | Khung báo cáo, `DEFENSE_OUTLINE.md`, kịch bản demo; tích hợp chạy trên VM (2026-11-24 đến 2026-11-28) | **Đang làm**: chưa có kiến trúc bản cuối được duyệt, chưa có slide |

### Những điểm khác kế hoạch cần giải thích trong báo cáo

1. **Phạm vi hiện thực lớn hơn kế hoạch.** Kế hoạch xác định Giai đoạn 1 là nghiên cứu và thiết kế, PoC chỉ để kiểm chứng. Thực tế đã có một chuỗi chạy được từ thu thập tới dashboard. Cách trình bày trung thực: phần hiện thực là **PoC mở rộng để kiểm chứng thiết kế**, phần lớn mới có bằng chứng L, một phần có bằng chứng W một lần.
2. **Phát sinh ngoài kế hoạch:** telemetry Defender và PowerShell 4104 (w8), rule Sigma, điểm rủi ro tổng hợp, process-link suy luận. Đây là mở rộng do nhu cầu đánh giá, đều tắt mặc định hoặc gắn nhãn chưa hiệu chỉnh.
3. **Chưa đạt so với kế hoạch:** đo FP và độ phủ phát hiện trên tải lành tính, đo tài nguyên trên VM (kiến trúc v2, W10–W12); duyệt chéo contract giữa Data, Software và Cyber; Block Hash; DET-007, DET-008 bị chặn vì thiếu telemetry.
4. **Thay đổi cách duyệt:** nhiều quyết định thiết kế w8 và Sigma được **người dùng duyệt thay nhóm Cyber** (ghi trong w8 mục 12.15–12.16), chưa có review độc lập.

## 4. Đối chiếu mục tiêu đề cương (dùng cho báo cáo mục 6.1)

| Mục tiêu đề cương | Thành phần | Mức kiểm chứng cao nhất hiện có |
|---|---|---|
| Giám sát hành vi trên endpoint | Agent + Sysmon (+ Defender, 4104 tùy chọn) | W (một VM) |
| Phát hiện dựa trên quy tắc | Detection Engine, rule DACN, Sigma (tắt) | W cho DET-001/003/004/201/203/204; L cho phần còn lại |
| AI hỗ trợ phát hiện bất thường | ML_STATIC, ML_BEHAVIOR | L với dữ liệu giả; nháp, tắt mặc định |
| Tổng hợp rủi ro từ nhiều cơ chế | `src/risk/` | L |
| Phản ứng có kiểm soát | Response Engine | L (backend giả); chưa từng chạy thật |
| Quản lý trên giao diện | API + dashboard | L (Playwright); W (hiển thị) |

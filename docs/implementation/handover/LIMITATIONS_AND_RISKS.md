# EDR — Hạn chế và rủi ro (PH12-T04)

> Cập nhật 2026-12-04 (bản nháp): sửa L1, L3, L10 cho khớp hiện trạng; thêm L11–L16 cho phần làm từ 2026-11-25 đến 2026-11-28 (điểm rủi ro, tín hiệu ML, kênh Defender/PowerShell, process-link, Sigma). Nguồn: `CLAUDE.md` mục 3.1, `docs/architecture/w8/telemetry-defender-powershell-proposal.md` mục 12, `docs/architecture/threat_model_edr_stride_v1.md`.

## 1. Hạn chế đã biết

| # | Hạn chế | Tác động | Hướng xử lý |
|---|---|---|---|
| L1 | Kiểm chứng trên Windows mới ở mức một VM, mỗi việc một lần: pytest (2026-11-23), agent live Sysmon (2026-11-24), Atomic Red Team (2026-11-26), ba kênh Sysmon/Defender/PowerShell (2026-11-28). **Chưa chạy**: `WinProcessApi`, response `execute`, phần lớn script lab (SC03 chưa chạy, nên DET-010 chưa có bằng chứng VM), rule Sigma, điểm rủi ro, ML | Chỉ tuyên bố được "đã quan sát một lần trên một VM", không phải "chạy ổn định trên Windows" | Chạy lặp lại `WINDOWS_ACCEPTANCE_CHECKLIST.md`, `SIGMA_VM_GUIDE.md` |
| L2 | Rule đều `synthetic_only`; DET-010 cửa sổ 300 s chưa hiệu chỉnh; DET-101 do Claude đánh số, chờ Cyber xác nhận | Không có số liệu chất lượng phát hiện | Chạy kịch bản trên VM, hiệu chỉnh |
| L3 | Telemetry Sysmon không có file write/entropy và không có nguồn heartbeat độc lập; DET-007 và DET-008 bị chặn (DET-004 đã bật) | Không phát hiện mã hóa tệp hàng loạt và can thiệp công cụ giám sát | Ngoài phạm vi MVP |
| L4 | Agent user-space dựa Sysmon, không chống giả mạo; audit hash-chain chỉ *phát hiện* sửa đổi | Kẻ có quyền admin có thể vô hiệu hóa/sửa | Ghi nhận trong báo cáo; không tuyên bố tamper-resistant |
| L5 | API chỉ loopback, không TLS; một kết nối DuckDB dùng chung bằng khóa toàn cục | Không dùng từ xa; thông lượng bị giới hạn | Đủ cho local-first |
| L6 | Response thật chưa từng chạy; *Add/Remove whitelist* mới chỉ test với tệp ioc.yaml tạm; block hash chỉ là phát hiện (mã chuyển sang `experimental/`, chưa nối vào hệ thống) | Chưa đủ 4 hành động của mục tiêu ban đầu | Cần quyết định và VM |
| L7 | VM 2 GB RAM (dưới 4 GB khuyến nghị); chưa đo CPU/RAM/độ trễ | Rủi ro hiệu năng chưa lượng hóa | PH10-T05 và đo trên VM |
| L8 | Retention chỉ có chế độ dry-run (báo cáo, không xóa); chưa có xóa thật và ngưỡng do người dùng quyết định | Bronze tăng không giới hạn nếu không dọn tay | Quyết định ngưỡng, rồi mới viết bước xóa (ADR 0003) |
| L9 | Mốc dedup alert 600 s, severity, ngưỡng là giá trị tạm | Có thể gộp/tách alert chưa tối ưu | Hiệu chỉnh trên dữ liệu thật |
| L10 | ML: có ba mô hình EMBER2024 nháp (Dot_Net, Win64 tự train; Win32 là mô hình công bố của tác giả, nguồn gốc khác) và detector độ hiếm `ML_BEHAVIOR`; cả hai tắt mặc định; từ cấu hình rủi ro v4 (2026-12-12) ML dưới ngưỡng tin cậy 0,9 góp tối đa 12 + 12, ML ≥ 0,9 góp 30/20 và riêng ML tối đa 59/100 (không đạt high), ngưỡng là heuristic chưa đo trên VM; đường `thrember` thật chưa chạy; không có số liệu chất lượng trên dữ liệu DACN | Không được trích AUC EMBER2024 như chất lượng của DACN | Đo ngưỡng trên tệp lành tính của VM; train baseline thật (`ML_SIGNALS.md` mục 5) |
| L11 | Điểm rủi ro tổng hợp: trọng số và ngưỡng heuristic chưa hiệu chỉnh (`risk-scoring.yaml` v3) | Thứ tự ưu tiên có thể sai | Hiệu chỉnh trên kịch bản lab và tải lành tính; Cyber duyệt |
| L12 | Kênh Defender/PowerShell: tắt mặc định; che bí mật trong script 4104 là heuristic; nhiễu đã thấy trên VM (11 alert DET-202 từ 5007, 5 DET-203 do công cụ kiểm thử, 2026-11-28); DET-202 v3, DET-203 v2 (bỏ qua thư mục module tin cậy, có một mục chỉ cho lab là thư mục người dùng ghi được, 2026-12-14) và gom alert theo `group_by_field` chưa chạy lại trên VM | Có thể lộ bí mật trong Silver; alert nhiễu | Chạy lại hạng mục 11; xem xét retention `--powershell-raw-days` |
| L13 | Nối Defender/4104 với tiến trình Sysmon chỉ là suy luận (PID, tên ảnh, vòng đời); cửa sổ 24 giờ heuristic; danh sách ứng viên cắt ở 20 mà không báo | Có thể gắn sai hoặc mơ hồ (`AMBIGUOUS` đã thấy với EICAR theo tên ảnh) | Luôn hiển thị là suy luận; kiểm chứng thêm trên VM |
| L14 | Rule Sigma: tắt mặc định, bộ biên dịch tự viết chỉ hỗ trợ tập con, chưa chạy trên VM, level chưa hiệu chỉnh | Chưa có số liệu phát hiện; có thể trùng alert với rule DACN | Chạy `SIGMA_VM_GUIDE.md`; review độc lập |
| L15 | Nhiều quyết định w8 và Sigma do người dùng duyệt thay nhóm Cyber, chưa có review độc lập | Thiết kế chưa qua thẩm định liên nhóm | Mời Cyber/Data review |
| L17 | ML_STATIC: số đo báo nhầm trên VM trước bản sửa `classify_pe` và `signify==0.7.1` (2026-12-14) không còn tin cậy; Dot_Net chưa từng được đo; người dùng chốt Giai đoạn 1 không đo lại (máy yếu) | Không có số báo nhầm ML hợp lệ | Đo lại ở Giai đoạn 2 (`ML_EMBER2024_MODELS.md` mục 3.5) |
| L16 | **Đã xử lý 2026-12-12:** loader policy từ chối `auto_response.enabled: true` (mã ở `experimental/`, chưa nối vào hệ thống) và cấu hình ghi chú điều này | Không còn tình trạng tưởng bật được tự phản ứng | — |

## 2. Phụ thuộc quyết định liên nhóm (chưa được duyệt)

DDL v1.2 (hiện `SilverStore` phụ thuộc đề xuất này) · schema `DetectionResult` · chuẩn hóa hostname (D-07) · cắt µs · Event 4/16 và tên event type (Q-X3) · mã lỗi mới `R-*`/`A-*` và vị trí `bronze/errors/` · số hiệu DACN-DET-101 · hợp đồng Bronze 1.0 chưa phê duyệt chéo · ADR 0004/0007.

## 3. Rủi ro

| Rủi ro | Khả năng | Ảnh hưởng | Giảm thiểu hiện có |
|---|---|---|---|
| Lỗi chỉ lộ trên Windows (đường dẫn, quyền, ctypes) | Cao | Cao | Cách ly lớp `_Api`; checklist Windows; chưa đủ |
| Response nhầm mục tiêu hệ thống | Thấp | Rất cao | Hai khóa, allowlist bảo vệ, xác minh danh tính, thư mục lab, mặc định dry-run |
| Rò rỉ định danh trong mẫu/ảnh chụp | Trung bình | Trung bình | Log bỏ CommandLine/user; checklist che định danh; mẫu cũ trong `references/` chưa khử hoàn toàn |
| Kết luận quá mức từ kết quả synthetic | Trung bình | Cao | Nhãn mức bằng chứng L/W, PARTIAL, báo cáo nêu rõ phần không chứng minh |
| Bị tuyên bố "đã hoàn thành" khi chưa nghiệm thu W | Trung bình | Cao | Ma trận nghiệm thu nêu điều kiện sẵn sàng chưa đạt |

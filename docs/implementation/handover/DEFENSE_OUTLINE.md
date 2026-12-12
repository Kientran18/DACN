# EDR — Dàn ý báo cáo và bảo vệ (PH12-T05)

> Dàn ý để cả nhóm hoàn thiện; số liệu lấy từ báo cáo sinh tự động. Chỉ nêu những gì có bằng chứng.
> Cập nhật 2026-12-04 (bản nháp): bổ sung phần làm từ 2026-11-25 đến 2026-11-28, số test mới, kết quả VM và câu hỏi dự kiến. Số test cũ (233 test, 43 AT) đã thay.

1. **Vấn đề và mục tiêu:** EPP/EDR local-first cho Windows 10/11; chuỗi telemetry → pipeline → detection → alert → investigation → safe response → dashboard. Đối chiếu kế hoạch 12 tuần với thực tế: [REQUIREMENTS_AND_PLAN_VS_ACTUAL.md](../REQUIREMENTS_AND_PLAN_VS_ACTUAL.md).
2. **Kiến trúc:** modular monolith, Medallion (Bronze sealed JSONL → Silver DuckDB), lineage về raw_xml, ADR 0001–0007 ([EDR_TARGET_ARCHITECTURE.md](../EDR_TARGET_ARCHITECTURE.md)). Lõi không đổi; mở rộng ở đầu vào (kênh Defender, PowerShell 4104, tắt mặc định) và ở đầu ra (lớp chấm điểm rủi ro và tín hiệu ML, không tạo alert).
3. **Điểm nhấn thiết kế:**
   - at-least-once + dedup `event_id` UUIDv5; replay xác định.
   - Kết quả phát hiện 4 trạng thái, trong đó `INSUFFICIENT_TELEMETRY` tách khỏi alert đe dọa.
   - Outbox: kết quả phát hiện, alert và ack trong cùng transaction.
   - Điểm rủi ro có giải thích từng thành phần, cấu hình có phiên bản ([RISK_SCORING.md](../RISK_SCORING.md)); riêng ML tối đa 59/100 (cổng tin cậy, cấu hình v4), không bao giờ đạt high.
   - Nối Defender/4104 với tiến trình là **suy luận có nhãn**, không ghi vào alert.
   - Response an toàn: dry-run, hai khóa, phê duyệt, xác minh danh tính, thư mục lab. Không có đường tự động từ rủi ro, ML hay Sigma tới response.
   - Dashboard không dùng CDN, dữ liệu chỉ vào DOM qua `textContent`, CSP chặt.
   - Mô hình đe dọa nhắm vào chính EDR: [threat_model_edr_stride_v1.md](../../architecture/threat_model_edr_stride_v1.md).
4. **Demo** ([DEMO_RUNBOOK.md](../acceptance/DEMO_RUNBOOK.md), kịch bản tiến độ [DEMO_TIEN_DO_2026-11-30.md](../DEMO_TIEN_DO_2026-11-30.md)): ưu tiên các bước đã có bằng chứng VM (agent live, DET-001/003/004, EICAR → DET-201, DET-203/204). DET-010 (SC03) và Sigma chưa có bằng chứng VM: chỉ demo nếu diễn tập đạt. Nếu dùng dữ liệu lưu sẵn, nói rõ trên màn hình.
5. **Kiểm thử** ([TEST_REPORT.md](TEST_REPORT.md)):
   - Linux: 790 pass, 2 skipped, 0 fail (2026-12-04, không có `lightgbm`); nghiệm thu 52 AT mức L: 28 PASS, 6 PARTIAL, 0 FAIL, 18 NOT RUN (2026-11-28).
   - Windows 10 VM (một VM, mỗi việc một lần): pytest 401 pass, 14 skipped (2026-11-23); agent live 9.099 sự kiện (2026-11-24); Atomic Red Team 7 TP, 0 FN trên các test có rule, 2 đối chứng TN (2026-11-26; tập test chọn để khớp rule, **không phải tỷ lệ phát hiện chung**); ba kênh, EICAR → DET-201 truy vết tới `raw_xml`, 548/554 script block nối `UNIQUE` (2026-11-28).
   - Trình bày thẳng thắn PASS/PARTIAL/NOT RUN.
6. **Bài học:** lỗi chỉ lộ khi chạy tiến trình thật hoặc nhìn ảnh chụp; lỗi chỉ lộ trên VM (nạp Silver 0,42 s/bản ghi, alert Defender bị tách do khung 10 phút, 5007 gây nhiễu); giá trị của việc tách mức bằng chứng L và W.
7. **Hạn chế và hướng phát triển** ([LIMITATIONS_AND_RISKS.md](LIMITATIONS_AND_RISKS.md)): Windows, hiệu chỉnh rule và trọng số rủi ro, ML, retention, dịch vụ Windows, review liên nhóm.
8. **Câu hỏi dự kiến:**
   - "Có phát hiện được malware thật không?" → chỉ khẳng định trên tập kịch bản đã chạy, chưa có tỷ lệ.
   - "Có chống bị tắt không?" → không, user-space; chỉ phát hiện can thiệp ở mức có thể.
   - "Vì sao không có TLS?" → loopback.
   - "AUC 0,999 thì mô hình tốt rồi?" → đó là số trên tập test EMBER2024 cân bằng 50/50, không phải chất lượng của DACN; riêng ML tối đa 59/100 điểm rủi ro (không đạt high), ngưỡng tin cậy 0,9 là heuristic, đo báo nhầm bằng `scripts/ml/measure_ml_static_benign.py`.
   - "Trọng số rủi ro lấy từ đâu?" → giá trị khởi đầu, loader khóa nhãn `heuristic_uncalibrated`; bước tiếp là hiệu chỉnh trên VM.
   - "Defender không có PID thì nối tiến trình kiểu gì?" → suy luận theo PID/tên ảnh/tệp và vòng đời, gắn nhãn `UNIQUE`/`AMBIGUOUS`, không chọn đại.
   - "Sao nhiều thứ tắt mặc định?" → thành phần chưa hiệu chỉnh trên dữ liệu thật thì tắt; bật là quyết định của người vận hành.
   - "Phạm vi thực tế khác đề cương thế nào?" → xem [REQUIREMENTS_AND_PLAN_VS_ACTUAL.md](../REQUIREMENTS_AND_PLAN_VS_ACTUAL.md) mục 3.

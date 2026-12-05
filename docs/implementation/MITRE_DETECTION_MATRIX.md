# Ma trận phát hiện MITRE ATT&CK của DACN (bản nháp)

> **Trạng thái: BẢN NHÁP (2026-12-04)**, tổng hợp từ tài liệu và cấu hình có sẵn để dùng cho báo cáo (Phụ lục C). Chưa được nhóm Cyber review.
> Ánh xạ technique lấy nguyên từ khóa `mitre_technique_ids` trong YAML của rule và từ thẻ `tags` của rule Sigma đã ghim; tài liệu này **không gán thêm technique**.
> Mọi rule đều `validation_status: synthetic_only`. Cột "Bằng chứng trên VM" chỉ ghi các lần chạy đã có tài liệu: **một Windows 10 VM, mỗi kịch bản một lần**. Đây không phải tỷ lệ phát hiện chung.

Nguồn:
- 13 technique đã chọn: `docs/scope/selected_mitre_techniques_v1.md`.
- Trường dữ liệu cần cho từng rule: `docs/research/cyber/w5/01-detection-required-fields-and-mitre-to-data.md`.
- Rule DACN: `src/detection/rules/*.yaml` (commit `d113579`).
- Rule Sigma: `src/detection/sigma/manifest.yaml` (SigmaHQ commit `ddf1d4f87fd2`), cấu hình `config/sigma-rules.yaml` (**tắt mặc định**).
- Bằng chứng VM: `docs/implementation/acceptance/ATOMIC_RED_TEAM_RESULTS_2026-11-26.md`, `docs/architecture/w8/telemetry-defender-powershell-proposal.md` mục 12.11, `docs/implementation/acceptance/ACCEPTANCE_REPORT.md`.

## 1. Ma trận theo 13 technique đã chọn

Ký hiệu trạng thái: **Có rule** = có rule DACN bật; **Chỉ Sigma** = chỉ có rule Sigma (tắt mặc định); **Bị chặn** = rule tồn tại nhưng `status: blocked` vì thiếu telemetry; **Chưa có** = chưa có rule.

| # | Technique | Rule DACN (bật) | Rule Sigma (tắt mặc định) | Telemetry dùng | Trạng thái | Bằng chứng trên VM |
|---|---|---|---|---|---|---|
| 1 | T1204.002 Malicious File | DACN-DET-010 (correlation) | — | Sysmon 11 → 1 → 23/26 | Có rule | **Chưa có** (kịch bản SC03 chưa chạy) |
| 2 | T1059.001 PowerShell | DACN-DET-001 (command line); DACN-DET-203, DACN-DET-204 (script 4104) | 7 rule (process_creation ×5, ps_script ×2; xem mục 3) | Sysmon 1; PowerShell 4104 | Có rule | DET-001: Atomic A01 **TP** (2026-11-26). DET-203 và DET-204: mỗi rule MATCH ở hạng mục 11 V3 với chuỗi thử giả (2026-11-28). A02, A03 không đánh giá được vì Defender chặn khi tạo tiến trình |
| 3 | T1059.003 Windows Command Shell | DACN-DET-002 (shell do Office khởi chạy) | — | Sysmon 1 | Có rule | Chưa có test TP; đối chứng C02 (T1059.003 lành tính) cho **TN** |
| 4 | T1218 System Binary Proxy Execution | — | mshta (T1218.005), regsvr32 ×3 (T1218.010), rundll32 (T1218.011) | Sysmon 1, 3, 22 | Chỉ Sigma | Chưa có |
| 5 | T1547.001 Registry Run Keys / Startup Folder | DACN-DET-003 v3 | 6 rule (registry, process_creation, file_event) | Sysmon 13 (rule DACN); Sysmon 1, 11, 12, 13 (Sigma) | Có rule | A04, A05 **TP** (lần 1); A06 TP sau v2; A07 TP sau v3. A06/A07 là hồi quy cho bản sửa, không phải bằng chứng độc lập |
| 6 | T1053.005 Scheduled Task | DACN-DET-004 | 4 rule (process_creation, ps_script) | Sysmon 1; PowerShell 4104 (Sigma) | Có rule | A08, A09 **TP**; A10 FN dự kiến (không qua `schtasks`) |
| 7 | T1562.001 Disable or Modify Tools | DACN-DET-202 v3 (Defender 5001/5007/5013); DACN-DET-007 **bị chặn** | `win_defender_real_time_protection_disabled` (thẻ trong bản Sigma đã ghim là `T1685`) | Defender Operational | Có rule (một phần) | 5007 thật gây nhiễu: 11 alert DET-202 (2026-11-28) trước bản v2/v3; **v3 chưa chạy lại trên VM** |
| 8 | T1082 System Information Discovery | — | `hostname_execution`, `systeminfo_execution` | Sysmon 1 | Chỉ Sigma | Đối chứng C01 (T1082) cho TN với rule DACN; Sigma chưa chạy |
| 9 | T1083 File and Directory Discovery | — | — | — | Chưa có | — |
| 10 | T1105 Ingress Tool Transfer | — | `certutil_download` (T1027, T1105), `certutil_initiated_connection` | Sysmon 1, 3 | Chỉ Sigma | Chưa có |
| 11 | T1071.001 Web Protocols | — | — | Sysmon 3, 22 đã thu nhưng chưa có rule | Chưa có | — |
| 12 | T1070.004 File Deletion | DACN-DET-010 (bước xóa) | `cmd_del_execution` | Sysmon 23/26; Sysmon 1 | Có rule (trong chuỗi) | A11 FN dự kiến (không có rule xóa tệp đứng riêng) |
| 13 | T1486 Data Encrypted for Impact | DACN-DET-008 **bị chặn** | — | Thiếu nguồn ghi/đổi tên tệp và entropy | Bị chặn | — |

Tổng kết theo 13 technique: **7** có rule DACN bật (1, 2, 3, 5, 6, 7, 12); **3** chỉ có Sigma (4, 8, 10); **2** chưa có rule (9, 11); **1** bị chặn (13).

## 2. Danh sách rule DACN

| Rule | Mã cũ | Phiên bản | Loại | Trạng thái | Severity | Technique (theo YAML) | Nguồn sự kiện |
|---|---|---|---|---|---|---|---|
| DACN-DET-001 | DET-001 | 1 | single | enabled | medium | T1059.001 | Sysmon 1 |
| DACN-DET-002 | DET-002 | 1 | single | enabled | medium | T1059.003 | Sysmon 1 |
| DACN-DET-003 | DET-003 | 3 | single | enabled | medium | T1547.001 | Sysmon 13 |
| DACN-DET-004 | DET-004 | 1 | single | enabled | low | T1053.005 | Sysmon 1 |
| DACN-DET-007 | DET-007 | 1 | single | **blocked** | low | (chưa gán) | Sysmon 5. Lý do chặn: thiếu nguồn heartbeat/service audit độc lập |
| DACN-DET-008 | DET-008 | 1 | single | **blocked** | low | (chưa gán; tên rule nêu T1486) | Sysmon 11. Lý do chặn: thiếu nguồn ghi/đổi tên tệp, entropy |
| DACN-DET-010 | DET-010 | 1 | correlation | enabled | high | T1204.002, T1070.004 | Sysmon 11, 1, 23, 26 |
| DACN-DET-101 | — | 1 | ioc | enabled | medium | (không gán; khớp hash IOC cục bộ) | Sysmon 1, 11, 29 |
| DACN-DET-201 | — | 1 | single (`source_events`) | enabled | medium | (không gán; phát hiện của Defender) | Defender 1116, 1117 |
| DACN-DET-202 | — | 3 | single (`source_events`) | enabled | theo Event ID: 5001 high, 5013 medium, 5007 low (`severity_by`) | T1562.001 | Defender 5001, 5007, 5013 |
| DACN-DET-203 | — | 1 | scriptblock | enabled | medium | T1059.001 | PowerShell 4104 (đã ghép) |
| DACN-DET-204 | — | 1 | scriptblock | enabled | medium | T1059.001 | PowerShell 4104 (giải mã base64) |

Ghi chú:
- DET-201 không gán technique vì technique phụ thuộc vào mối đe dọa Defender phát hiện; alert giữ `threat_name` gốc.
- Severity là heuristic do rule gán, chưa hiệu chỉnh trên dữ liệu có nhãn.

## 3. Rule Sigma đã ghim (28 rule, tắt mặc định)

Level và thẻ technique lấy nguyên từ tệp Sigma. Bộ biên dịch của DACN chỉ hỗ trợ một tập con Sigma (`docs/implementation/SIGMA_RULES.md`).

| Nhóm logsource | Số rule | Technique (theo thẻ Sigma) |
|---|---|---|
| process_creation | 16 | T1059.001 ×5, T1053.005 ×3, T1547.001 ×2, T1218.005, T1218.010, T1218.011, T1082 ×2, T1070.004, T1105 (kèm T1027) |
| ps_script (4104 đã ghép) | 3 | T1059.001 ×2, T1053.005 |
| registry_event / registry_set | 2 | T1547.001 |
| file_event | 2 | T1547.001 |
| network_connection | 2 | T1105, T1218.010 (kèm T1559.001) |
| dns_query | 1 | T1218.010 (kèm T1559.001) |
| windefend | 2 | T1685 (tắt bảo vệ thời gian thực), T1059 (phát hiện mối đe dọa) |

Một rule có thể mang nhiều thẻ nên tổng số thẻ lớn hơn số rule. Danh sách đầy đủ (đường dẫn, `sigma_id`, sha256): `src/detection/sigma/manifest.yaml`. Lệnh liệt kê: `PYTHONPATH=src:poc/sysmon-collector python -m detection.sigma list`.

## 4. Khoảng trống và việc cần làm

- **Technique chưa có rule:** T1083, T1071.001. Telemetry (Sysmon 1, 3, 22) đã có, nên đây là việc viết rule, không phải thu thêm dữ liệu.
- **Technique chỉ có Sigma:** T1218, T1082, T1105. Sigma chưa chạy trên VM; cần chạy hướng dẫn `docs/implementation/acceptance/SIGMA_VM_GUIDE.md` trước khi nêu là "phát hiện được".
- **Bị chặn vì thiếu telemetry:** DET-007 (T1562.001, can thiệp công cụ giám sát), DET-008 (T1486).
- **Chưa có bằng chứng VM:** DET-010 (T1204.002, T1070.004), DET-002, DET-202 v3.
- **Phiên bản ATT&CK:** thẻ Sigma có thể theo phiên bản ATT&CK khác với tài liệu W1 (ví dụ `T1685`). Khi trình bày, ghi rõ ánh xạ lấy từ nguồn nào, không tự quy đổi.

# Kịch bản demo báo cáo tiến độ (2026-11-30)

> **Trạng thái: BẢN NHÁP (2026-11-29), chưa diễn tập.** Người dùng tự chạy mọi bước trên Windows 10 VM lab. Claude không chạy
> PowerShell trên VM, không chạy response thật, không chạy script lab hay Atomic Red Team. Chữ "Mong đợi" là dự kiến suy ra từ code và
> từ các lần chạy VM đã ghi trong tài liệu, **không phải kết quả của buổi demo**.

## 0. Ghim commit

- Soạn trên nhánh `claude_implement`, commit **`32b1089`** (`32b1089d6e02b0d152e883a3d553e53a42ade852`). Đường dẫn trong tài liệu này
  khớp commit đó.
- Một phiên khác có thể sắp xếp lại thư mục trên cùng nhánh. **Không `git pull` ngay trước buổi demo.** Tối nay đưa VM về đúng commit này,
  diễn tập, rồi chụp snapshot:

```powershell
cd C:\DACN
git fetch origin claude_implement
git checkout 32b1089          # trạng thái "detached HEAD" là bình thường
git log --oneline -1          # phải in 32b1089 docs(detection): hướng dẫn rule Sigma...
pip install -r requirements.txt
```

- Lần chạy VM gần nhất có ghi chép (hạng mục 11, 2026-11-28) dùng bản sửa `208a713`. Từ đó tới `32b1089` có thêm: gom alert theo
  `group_by_field`, DET-202 v2/v3, rule Sigma (tắt mặc định). Các thay đổi này **chưa chạy trên VM**, nên cần diễn tập tối nay.

## 1. Mục nào đã có bằng chứng trên VM

| Mục demo | Bằng chứng trên VM (một VM, một lần) | Rủi ro khi demo |
|---|---|---|
| Agent live đọc Sysmon, Bronze → Silver | 2026-11-24: 9.099 sự kiện, không lỗi; 2026-11-28: ba kênh, ledger cân bằng | Thấp |
| DET-001 (PowerShell mã hóa) | Atomic A01 TP (2026-11-26) | Thấp |
| DET-003 (khóa Run) | Atomic A04, A05 TP; A06/A07 sau v2/v3 | Thấp |
| DET-004 (schtasks /create) | Atomic A08, A09 TP | Thấp (bước 4b tạo rồi xóa task vô hại) |
| EICAR → Defender 1116/1117 → DET-201 | Hạng mục 11 V4 (2026-11-28): một alert, evidence `FULL`, `FILE_CREATE` UNIQUE | Thấp |
| DET-203/204 (PowerShell 4104) | Hạng mục 11 V3: MATCH; che bí mật đạt qua API | Thấp; nút "xem bản gốc" trên dashboard chưa từng bấm |
| Truy vết alert → `raw_xml` | V4: evidence `FULL`, có `raw_xml` và tham chiếu Bronze | Thấp |
| Cây tiến trình trên dữ liệu thật | Hạng mục 11: màn hình được dùng để tìm `powershell.exe`; phần B của `PROCESS_TREE_WINDOWS_GUIDE.md` chưa có báo cáo đầy đủ | Trung bình |
| DET-010 (drop → chạy → xóa, SC03) | **Chưa có.** Script lab lỗi BOM ngày 2026-11-24, đã sửa; sau đó chỉ SC05 được chạy (2026-11-28) | **Cao**: có thể ra `INSUFFICIENT_TELEMETRY` (đường dẫn 8.3) |
| Điểm rủi ro có giải thích | Chỉ test Linux (synthetic) | Trung bình |
| Response `dry_run` + duyệt | Chỉ test Linux (backend giả) | Trung bình |
| Rule Sigma | Chưa chạy trên VM | Cao: chỉ demo nếu diễn tập đạt (bước 9b) |
| ML_BEHAVIOR / ML_STATIC | Chưa chạy trên VM; chỉ test Linux (synthetic) | Cao: chỉ demo nếu tối nay chạy được (mục 3c) |

Gợi ý: phần chính chỉ dùng các dòng rủi ro thấp. DET-010, response và điểm rủi ro chỉ đưa vào nếu diễn tập tối nay chạy đúng.

## 2. Giả định mặc định (sửa nếu khác)

- Không giới hạn thời gian. Chỉ demo những gì đã chạy được: phần có bằng chứng trên VM, cộng phần diễn tập tối nay thấy đạt.
- VM đã ở commit mới nhất của `claude_implement` (`32b1089`, kiểm tra lại bằng `git log --oneline -1`).
- Thầy quan tâm: hệ thống chạy được tới đâu trên Windows thật, phát hiện được gì, bằng chứng và giới hạn.
- VM: Windows 10, Sysmon v15.22 với cấu hình của repo, Defender bật (real-time + tamper protection), Script Block Logging bật,
  `C:\DACN`, `C:\dacn_venv`, `C:\dacn_edr\edr.yaml` có khối `agent.channels` bật ba kênh (như hạng mục 11).
- Có snapshot `clean`. Tối nay tạo thêm snapshot `demo_ready` sau khi diễn tập xong (mục 3, bước 9).

## 3. Chuẩn bị tối nay (diễn tập)

1. Đưa VM về commit `32b1089` (mục 0).
2. Mở **cửa sổ A** (PowerShell **Administrator**):

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
C:\dacn_venv\Scripts\Activate.ps1
cd C:\DACN
$env:PYTHONPATH = "C:\DACN\src;C:\DACN\src\pipeline;C:\DACN\poc\sysmon-collector"
Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, IsTamperProtected     # True, True
Get-Service Sysmon64 | Select-Object Status                                           # Running
Select-String -Path C:\dacn_edr\edr.yaml -Pattern "Sysmon|Defender|PowerShell"        # ba kênh enabled: true
Select-String -Path C:\DACN\config\response-policy.yaml -Pattern "^mode|execute_unlocked"   # dry_run, false
```

3. Token: nếu chưa có, tạo theo `W8_DEFENDER_POWERSHELL_VM_GUIDE.md` mục 1.3 (viewer, analyst). Nếu muốn demo bước duyệt response,
   tạo thêm token `approver` với `--actor` **khác** analyst (quy tắc hai người đang bật). Lưu token vào một tệp trong VM, không chụp màn hình.
   **Không gõ `$tok = "..."` trong PowerShell**: Script Block Logging sẽ ghi dòng đó vào 4104 và vào Silver. Dùng hàm `Read-Token`
   ở mục 1.3 của hướng dẫn W8.
4. Khởi động và chờ đọc hết lịch sử log (lần đầu có thể lâu):

```powershell
python -m edr_ctl start --config C:\dacn_edr\edr.yaml --live
python -m edr_ctl status --config C:\dacn_edr\edr.yaml
```

   Đặt `$HV`, `$HA`, `$API` bằng hàm `Read-Token` (mục 1.3 của hướng dẫn W8), rồi chờ tới khi `pending_segments` gần 0:

```powershell
(Invoke-RestMethod "$API/health" -Headers $HV).core.last_ingest | Format-List
```

5. Chạy thử toàn bộ mục 4, bước 3 tới bước 9, đúng như khi demo. Ghi vào bảng ở mục 8: bước nào đạt, bước nào lỗi.
6. Chụp ảnh dự phòng cho từng bước đạt (danh sách "Chụp" ở mỗi bước). **Che hostname, tên người dùng, SID, đường dẫn
   `C:\Users\<tên>`, token** trước khi đưa vào slide.
7. Nếu SC03 (DET-010) không ra `MATCH`: bỏ bước 6 khỏi demo live, trình bày đó là giới hạn đã biết (mục 6). Gửi Claude kết quả nếu muốn
   xem lỗi.
8. Dừng: `python -m edr_ctl stop --config C:\dacn_edr\edr.yaml`.
9. Chụp snapshot **`demo_ready`** (đã ở commit `32b1089`, đã đọc hết lịch sử log, đã có token). Sáng mai khôi phục snapshot này để
   lần khởi động không phải đọc lại lịch sử dài. Alert từ buổi diễn tập vẫn còn trong DuckDB: khi demo, sắp xếp theo thời gian và chỉ
   vào alert mới (ghi giờ UTC bắt đầu demo).

## 3b. Chạy tự động bằng `scripts/demo/dacn_demo.py` (không phải gõ tay)

Script Python (chỉ thư viện chuẩn) có menu chọn bước 1–8. Mỗi bước: in lệnh sẽ chạy, hỏi xác nhận, chạy thao tác vô hại, dọn dẹp và
kiểm tra đã sạch, rồi hỏi API của DACN tới khi thấy alert mới của rule kỳ vọng (mặc định chờ tối đa 300 s) và in `PASS`/`FAIL`, kèm
trạng thái truy vết (`evidence_status`), điểm rủi ro, nhãn nguồn, `process-links` (bước 7), kiểm tra che script (bước 8), kiểm tra cây
tiến trình (bước 5). Báo cáo ghi ở `C:\dacn_results\demo_report_<run_id>.json` và `.md` (không có hostname, tên người dùng, command line).

Cửa sổ thường (không cần Administrator), DACN đang chạy `--live`:

```powershell
C:\dacn_venv\Scripts\Activate.ps1
cd C:\DACN
python scripts\demo\dacn_demo.py --dry-run --steps all     # xem trước mọi lệnh, không làm gì
python scripts\demo\dacn_demo.py                           # menu; nhập token viewer khi được hỏi (không hiện khi gõ)
```

- Menu: `1`..`9` (bước 9 là ML, cần mục 3c), nhiều bước một lúc (`2,3,4`), `A` = 1,2,3,4,5,7,8 (bước 6 chạy riêng vì chưa có bằng chứng VM), `R` in lại kết quả,
  `Q` thoát và ghi báo cáo.
- Không hỏi xác nhận: `--steps A --yes`. Thêm DNS/network cho bước 5: `--with-network`. Đổi thời gian chờ: `--timeout 600`.
- Đã chạy tay rồi, chỉ muốn kiểm tra: `--check-only --steps 2 --since 2026-11-30T02:00:00Z`.
- Token đọc bằng `getpass` của Python nên **không** vào PowerShell 4104. Có thể dùng `--token-file <tệp>`.
- `PASS` = thấy alert mới của rule kỳ vọng trong thời gian chờ (bước 1, 5: không có alert của rule DACN sau 60 s và khi core đã nạp
  hết). Đây là quan sát một lần. `marker_in_alert: False` nghĩa là có alert của rule nhưng không đối chiếu được marker (ví dụ DET-010).
- Kiểm tra trên Linux: `python -m pytest -q tests/test_demo_script.py` (27 test: lệnh của bước 2/3/4/8 được rule thật DET-001/003/004/203
  MATCH, bước khác không làm DET-001/004 MATCH, phạm vi registry/task, logic so sánh, dry-run không chạy lệnh). **Chưa chạy trên Windows.**

## 3c. Thử ML trên VM (bước 9 của `dacn_demo.py`)

> **Chưa từng chạy trên VM.** ML tắt mặc định; mô hình là NHÁP; không có số liệu chất lượng; điểm ML chỉ cộng tối đa 12 + 12 = 24/100
> vào điểm rủi ro, **không tạo alert, không response**. Chỉ đưa vào demo nếu tối nay chạy được.

Bước 9 chép `whoami.exe` (đã ký, PE32+) thành `%TEMP%\dacn_lab\DACN_DEMO_ML_<run_id>.exe`, chạy nó, chờ core chấm ML, đọc
`/risk/process` của tiến trình đó, rồi xóa tệp. Kỳ vọng:
- **ML_BEHAVIOR** `SCORED`, điểm gần **1.0**: tên tệp chứa `run_id` nên ảnh tiến trình, cặp cha–con (`python.exe>dacn_demo_ml_….exe`) và
  cặp ảnh–người dùng đều chưa có trong baseline. Thành phần rủi ro khoảng 12 điểm (mức `low`). Script chỉ in tên đặc trưng, số lần gặp
  trong baseline và độ hiếm, không in đường dẫn hay tên người dùng.
- **ML_STATIC** (chỉ khi bật và cài được `lightgbm` + `thrember`): `SCORED` với điểm của mô hình EMBER2024 Win64. **Không hứa trước điểm
  cao hay thấp** (chưa có ngưỡng cho DACN). Nếu thiếu thư viện: `INSUFFICIENT_TELEMETRY / DEPENDENCY_MISSING`, bước 9 ra `PARTIAL`.
- Có thể kèm alert **DACN-DET-010** vì chép-chạy-xóa trong Temp; script liệt kê ở `other_fresh_alerts`.

### Bước A — (tùy chọn) cài thư viện cho ML_STATIC
```powershell
pip install -r requirements-ml.txt
pip install git+https://github.com/FutureComputing4AI/EMBER2024.git     # thrember: không có trên PyPI, CHƯA thử trên Windows
python -c "import lightgbm, thrember; print('ok')"
```
Nếu một lệnh lỗi (chưa có wheel cho phiên bản Python, `oscrypto`/`signify`…), **bỏ ML_STATIC**, chỉ dùng ML_BEHAVIOR. Gửi lỗi cho Claude nếu muốn.

### Bước B — train baseline ML_BEHAVIOR (cần dừng core: DuckDB chỉ cho một tiến trình mở tệp)
Cửa sổ A (Administrator, đã activate venv, đặt `$env:PYTHONPATH`):
```powershell
python -m edr_ctl stop --config C:\dacn_edr\edr.yaml
$until = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss+00:00")
$since = (Get-Date).ToUniversalTime().AddDays(-30).ToString("yyyy-MM-ddTHH:mm:ss+00:00")
python -m detection.ml.behavior train --db C:\dacn_edr\silver\endpoint_silver.duckdb --since $since --until $until `
  --out C:\dacn_edr\models\behavior-demo --model-version behavior-demo-1
```
Mong đợi: một dòng JSON có `n_processes` (≥ 200, nếu ít hơn lệnh từ chối `BASELINE_TOO_SMALL`). Ghi lại con số này.

Nói trung thực: cửa sổ 30 ngày này có cả hoạt động thử nghiệm (Atomic, EICAR, kịch bản lab), không phải baseline "sạch" đã kiểm chứng.
Baseline chỉ lưu sha256 của giá trị; vẫn **không commit** thư mục `C:\dacn_edr\models\`.

### Bước C — bật ML trong cấu hình
```powershell
Copy-Item C:\DACN\config\ml-detectors.yaml C:\DACN\config\ml-detectors.yaml.bak
Join-Path $env:TEMP "dacn_lab"          # chép đường dẫn này cho allowed_dirs
notepad C:\DACN\config\ml-detectors.yaml
```
Sửa thành (giữ dòng `version: 1`; dùng nháy đơn để YAML không hiểu sai dấu `\`):
```yaml
version: 1
static_pe:
  enabled: false                       # true CHỈ khi bước A in 'ok'
  allowed_dirs: ['C:\Users\<tên>\AppData\Local\Temp\dacn_lab']
  models_root: 'C:\DACN\models\ember2024'
  max_bytes: 67108864
behavior:
  enabled: true
  model_dir: 'C:\dacn_edr\models\behavior-demo'
```

### Bước D — chạy
```powershell
python -m edr_ctl start --config C:\dacn_edr\edr.yaml --live            # cửa sổ A
```
Cửa sổ B: `python scripts\demo\dacn_demo.py --steps 9`. Dòng đầu phải in `ML: enabled={'ML_STATIC': ..., 'ML_BEHAVIOR': True}`.
Nếu `last_error` khác `None` hoặc bước 9 báo lỗi, xem `python -m edr_ctl logs --config C:\dacn_edr\edr.yaml --name core` và gửi Claude.

Trên dashboard: tab **Rủi ro** (`#/risk`) → *Theo tiến trình*: tiến trình `DACN_DEMO_ML_…` có thành phần `ML_BEHAVIOR` (điểm ML × 12, lý do
"mô hình nháp, chưa hiệu chỉnh"). Ở khung rủi ro của mọi alert, mục *Chưa đánh giá* không còn ghi `ML_BEHAVIOR: DISABLED`.

### Bước E — sau demo, trả về mặc định
```powershell
python -m edr_ctl stop --config C:\dacn_edr\edr.yaml
Copy-Item C:\DACN\config\ml-detectors.yaml.bak C:\DACN\config\ml-detectors.yaml -Force
git -C C:\DACN status --short config\      # không còn thay đổi
```
(Hoặc khôi phục snapshot.) Để cấu hình đã sửa sẽ làm `git pull` sau này báo xung đột.

Nói với thầy: "ML_BEHAVIOR học baseline từ dữ liệu Silver của chính VM, chấm độ hiếm của tiến trình mới và giải thích từng đặc trưng;
điểm chỉ cộng vào rủi ro để ưu tiên điều tra. Hiếm không có nghĩa là độc hại, và đây là mô hình nháp chưa có số đo."

## 4. Kịch bản demo (không giới hạn thời gian; chỉ demo phần đã chạy được)

Ba cửa sổ: **A** Administrator (đã activate venv, đặt `PYTHONPATH`, `$HV`/`$HA`/`$API`), **C** PowerShell thường (không venv,
không Administrator), trình duyệt mở `http://127.0.0.1:8765/ui/` với token analyst.

Trước khi thầy vào: khôi phục `demo_ready`, chạy bước 1 sẵn, kiểm tra `pending_segments` gần 0.

### Bước 1 — Khởi động (chạy trước khi thầy vào)

```powershell
python -m edr_ctl start --config C:\dacn_edr\edr.yaml --live
python -m edr_ctl status --config C:\dacn_edr\edr.yaml
(Get-Date).ToUniversalTime().ToString("o")       # ghi lại: mốc bắt đầu demo
```

- Mong đợi: agent, core, api đang chạy. Trên dashboard, trang Tổng quan: agent `REPORTED`, ba kênh, banner **DRY-RUN**.
- Nói: agent user-space đọc Event Log (Sysmon, Defender, PowerShell 4104), ghi Bronze JSONL niêm phong có manifest, core nạp vào Silver
  DuckDB, Detection Engine chạy rule, alert có bằng chứng.
- Chụp: trang Tổng quan.
- Dự phòng: `edr_ctl` lỗi → `python -m edr_ctl logs --config C:\dacn_edr\edr.yaml --name agent` (hoặc `core`), chụp lỗi; chuyển sang
  ảnh chụp từ buổi diễn tập, nói rõ "ảnh từ lần chạy tối 29/11".

### Bước 2 — Sự kiện thật vào Silver, hành vi lành tính không có alert

Cửa sổ C:

```powershell
whoami
notepad.exe          # mở rồi đóng ngay
```

- Mong đợi: sau khoảng 15–60 giây, trang **Sự kiện** (`#/events`) có `PROCESS_START` của `whoami.exe` và `notepad.exe`.
  Không có alert mới.
- Nói: Event ID UUIDv5 xác định, dedup, bản ghi lỗi vào quarantine/DLQ thay vì bị bỏ.
- Chụp: trang Sự kiện.
- Dự phòng: chưa thấy → chờ thêm, xem `pending_segments` trong `/health` (cửa sổ A).

### Bước 3 — DACN-DET-001: PowerShell `-EncodedCommand` vô hại

Cửa sổ C (lệnh chỉ in một chuỗi):

```powershell
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'DACN_DEMO_ENC'"))
powershell.exe -NoProfile -EncodedCommand $b64
```

- Mong đợi: in `DACN_DEMO_ENC`. Trong 1–2 phút, alert **DACN-DET-001** (medium, T1059.001), vì Event 1 có Image `powershell.exe` và
  CommandLine chứa ` -encodedcommand` (so khớp không phân biệt hoa thường, `src/detection/evaluator.py`).
- Không kỳ vọng DET-203/204: lệnh gõ không chứa mẫu nào của DET-203 (`tobase64string` khác `frombase64string`) và không có chuỗi base64
  viết thẳng trong script.
- Căn cứ VM: Atomic A01 cùng rule đã TP ngày 2026-11-26.
- Chụp: danh sách alert, chi tiết alert DET-001.

### Bước 4 — DACN-DET-003: ghi rồi xóa giá trị khóa Run dưới HKCU

Cửa sổ C:

```powershell
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v DACN_DEMO_RUN /t REG_SZ /d "cmd.exe /c echo DACN_DEMO" /f
Start-Sleep -Seconds 2
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v DACN_DEMO_RUN /f
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v DACN_DEMO_RUN    # phải báo không tìm thấy (đã dọn)
```

- Mong đợi: alert **DACN-DET-003** (medium, T1547.001) từ Sysmon Event 13 có TargetObject `...\CurrentVersion\Run\DACN_DEMO_RUN`.
  Không khởi động lại máy, giá trị đã xóa nên không có persistence thật.
- Căn cứ VM: Atomic A04, A05 TP.
- Chụp: chi tiết alert DET-003 (che SID trong TargetObject).
- Dọn dẹp nếu lệnh bị ngắt giữa chừng: chạy lại dòng `reg delete`.

### Bước 4b — DACN-DET-004: tạo rồi xóa scheduled task vô hại

Cửa sổ C (task chạy một lệnh `echo`, đặt giờ xa, xóa ngay):

```powershell
schtasks /create /tn DACN_DEMO_TASK /tr "cmd.exe /c echo DACN_DEMO" /sc once /st 23:59 /f
schtasks /delete /tn DACN_DEMO_TASK /f
schtasks /query /tn DACN_DEMO_TASK        # phải báo không tìm thấy (đã dọn)
```

- Mong đợi: alert **DACN-DET-004** (low, T1053.005) vì Event 1 có Image `schtasks.exe` và CommandLine chứa ` /create`.
- Nói: rule chỉ thấy **lệnh** tạo task, không xác nhận task được tạo (chưa thu Security 4698/4702), nên severity là low.
- Căn cứ VM: Atomic A08, A09 TP (2026-11-26; riêng A09 Defender cũng báo `Commandrob.A!ml`, lệnh ở đây không giống A09).
- Chụp: chi tiết alert DET-004.

### Bước 4c — Chuỗi tiến trình lành tính cho màn hình cây tiến trình

Cửa sổ C (lệnh của `PROCESS_TREE_WINDOWS_GUIDE.md` mục B2: tạo rồi xóa tệp trong `%TEMP%`, ghi rồi xóa giá trị trong khóa thử nghiệm
`HKCU\Software\EDR_PoC`, tải `example.com` một lần):

```powershell
cmd.exe /c "echo dacn_tree> %TEMP%\dacn_tree_test.txt & whoami & reg add HKCU\Software\EDR_PoC /v dacn_tree /d test /f & curl.exe -s -o NUL https://example.com & del %TEMP%\dacn_tree_test.txt & reg delete HKCU\Software\EDR_PoC /v dacn_tree /f"
```

- Mong đợi: không có alert (`EDR_PoC` không phải khóa Run). Trên `#/tree`, tìm **Image chứa** `whoami` → trọng tâm `whoami.exe`, cha
  `cmd.exe`; đặt `cmd.exe` làm trọng tâm thấy các con `whoami.exe`, `reg.exe`, `curl.exe`; nút `reg.exe` có sự kiện registry, nút
  `curl.exe` có DNS/network (nếu VM có mạng).
- Căn cứ: phần B của hướng dẫn cây tiến trình chưa có báo cáo đầy đủ trên VM, nên chỉ demo nếu diễn tập đạt.

### Bước 5 — Điều tra một alert: bằng chứng, cây tiến trình, rủi ro

Trên dashboard, mở alert DET-001 vừa tạo:

1. **Bằng chứng**: chuỗi alert → Silver → Bronze → `raw_xml`. Nói: DACN giữ nguyên XML gốc của Sysmon, có thể kiểm tra lại;
   xem `raw_xml` cần quyền và được ghi audit. **Không phóng to `raw_xml` lên màn chiếu** (chứa hostname, tên người dùng).
2. **Mở màn hình cây tiến trình** (`#/tree`): nút trọng tâm `powershell.exe` (con), cha là `powershell.exe` của cửa sổ C; tổ tiên thường
   dừng ở một nút nét đứt `NO_DATA` (tiến trình cha không có Event 1 trong Silver). Bấm từng nút xem command line, integrity, hash.
3. **Rủi ro**: khung giải thích điểm (thành phần, trọng số, `not_evaluated`, `data_gaps`). Nói rõ: trọng số **heuristic chưa hiệu chỉnh**,
   điểm không kích hoạt response.

- Chụp: khung bằng chứng (đã che), cây tiến trình, khung rủi ro.
- Dự phòng: cây không hiện hoặc chậm → dùng ảnh diễn tập; nói màn hình chưa đo hiệu năng.

### Bước 6 (chỉ khi diễn tập đạt) — DACN-DET-010 qua kịch bản lab SC03

Cửa sổ C (script chỉ ghi trong `%TEMP%\dacn_lab`, chép `whoami.exe` có chữ ký của Windows, chạy, xóa; kèm SC06 lành tính để đối chứng):

```powershell
cd C:\DACN\scripts\lab
powershell -ExecutionPolicy Bypass -File .\dacn_lab_scenarios.ps1 -Scenario SC03,SC06 -WhatIf
powershell -ExecutionPolicy Bypass -File .\dacn_lab_scenarios.ps1 -Scenario SC03,SC06
```

- Mong đợi (chưa từng quan sát trên VM): Event 11 → 1 → 26 cùng đường dẫn → **DACN-DET-010** `MATCH` (high). SC06 không có alert.
- Rủi ro đã ghi trong `scripts/lab/README.md`: đường dẫn 8.3 hoặc `\Device\HarddiskVolumeN` có thể làm kết quả thành
  `INSUFFICIENT_TELEMETRY`. Nếu vậy, trình bày đúng như thế: rule tương quan không báo khi không chắc, đó là thiết kế.
- Chụp: alert DET-010 hoặc màn hình cho thấy không có alert.

### Bước 7 — EICAR: Defender phát hiện, DACN hiển thị cùng chỗ

Cửa sổ C:

```powershell
cd C:\DACN\scripts\lab
powershell -ExecutionPolicy Bypass -File .\dacn_lab_scenarios.ps1 -Scenario SC05 -Eicar -WhatIf
powershell -ExecutionPolicy Bypass -File .\dacn_lab_scenarios.ps1 -Scenario SC05 -Eicar
```

- Mong đợi (đã thấy ngày 2026-11-28): Defender báo và cách ly tệp; script có thể báo lỗi khi xóa (bình thường). Sau 1–5 phút: alert
  **DACN-DET-201**, cột nguồn **Defender**, `detection_source = EXTERNAL_DEFENDER`. Khung nối tiến trình ghi rõ là **suy luận**:
  `FILE_CREATE` UNIQUE.
- Nói: đây là phát hiện **của Defender**, DACN không tự xác minh lại; giá trị là gom chung chỗ điều tra và nối với Sysmon. Dùng bộ lọc
  nguồn DACN/Defender trên trang Alert.
- Chụp: danh sách alert lọc nguồn Defender, chi tiết DET-201.
- Không chạy EICAR nhiều lần liên tiếp.

### Bước 8 (tùy chọn) — DACN-DET-203: PowerShell 4104

Cửa sổ C, một dòng (đã MATCH ở hạng mục 11 V3):

```powershell
Invoke-Expression 'Write-Output dacn-demo-4104'
```

- Mong đợi: alert **DACN-DET-203** (mẫu `invoke-expression`). Alert chỉ chứa tên mẫu và sha256, không chứa văn bản script. Khung script
  trên dashboard là bản **đã che**.
- Nói: kênh 4104 ghi mọi lệnh gõ, nên có cơ chế che chuỗi giống bí mật (heuristic) và audit khi xem bản gốc.

### Bước 9 (tùy chọn, chỉ khi diễn tập đạt) — Response ở `dry_run` có phê duyệt

Trang **Response** (`#/response`):

1. Chỉ vào badge **DRY-RUN**: chế độ do `config/response-policy.yaml` quyết định (`mode: dry_run`, `execute_unlocked: false`), không đổi
   được từ giao diện.
2. Bằng token analyst: Loại `QUARANTINE_FILE`, Chế độ `dry_run`, Alert = id của alert DET-010 hoặc DET-201, Mục tiêu:
   `{"path": "<đường dẫn đầy đủ tới %TEMP%\dacn_lab\DACN_DEMO_khong_ton_tai.exe>"}` → Gửi yêu cầu. Trạng thái `REQUESTED`.
3. Mở cửa sổ ẩn danh, đăng nhập token **approver** (actor khác) → Duyệt.
4. Nói: mục tiêu ngoài thư mục lab hoặc trong danh sách bảo vệ bị từ chối; hành động thật cần hai khóa và tiến trình responder (không
   khởi động trong demo); **chưa từng thực thi hành động thật trên VM**. Có audit hash-chain.

- Không đổi `mode` hay `execute_unlocked`. Không đặt `EDR_RESPONDER_TOKEN`.
- Dự phòng: lỗi → bỏ qua, trình bày bằng ảnh test Playwright trên Linux hoặc chỉ nói thiết kế.

### Bước 9b (chỉ khi diễn tập đạt) — Rule Sigma

Rule Sigma đã có trong code (28 rule SigmaHQ, bộ biên dịch tự viết, tắt mặc định) nhưng **chưa chạy trên VM**. Muốn demo thì tối nay
diễn tập theo `docs/implementation/acceptance/SIGMA_VM_GUIDE.md` mục 2–3:

```powershell
$env:PYTHONPATH = "C:\DACN\src;C:\DACN\src\pipeline;C:\DACN\poc\sysmon-collector"
python -m detection.sigma list          # phải in "rejected": [] ; mã thoát 0
Copy-Item C:\DACN\config\sigma-rules.yaml C:\DACN\config\sigma-rules.yaml.bak
notepad C:\DACN\config\sigma-rules.yaml   # đổi enabled: false thành enabled: true, giữ các khóa khác
python -m edr_ctl stop --config C:\dacn_edr\edr.yaml
python -m edr_ctl start --config C:\dacn_edr\edr.yaml --live
```

Sau đó lặp lại bước 3, 4, 4b: trên trang Alert lọc nguồn **Sigma** (`/alerts?source=SIGMA`) và so với alert DACN. Không hứa trước rule
Sigma nào sẽ khớp: chưa có số liệu trên VM. Nếu không có alert Sigma nào, nói đúng như vậy. Demo xong khôi phục
`sigma-rules.yaml.bak` (hoặc khôi phục snapshot).

### Bước 10 — Tổng kết

Đọc ghi chú ở mục 5 (ba câu "đã làm được", "số liệu thật", "giới hạn").

### Dọn dẹp sau demo

```powershell
python -m edr_ctl stop --config C:\dacn_edr\edr.yaml
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v DACN_DEMO_RUN    # phải không còn
schtasks /query /tn DACN_DEMO_TASK                                                  # phải không còn
```

Rồi khôi phục snapshot `clean` hoặc `demo_ready`.

## 5. Ghi chú thuyết trình

**DACN đã làm được (CURRENT STATE, căn cứ `CLAUDE.md` mục 3.1):**
- Chuỗi chạy thật trên Windows 10 VM: agent live đọc Sysmon + Defender + PowerShell 4104 → Bronze niêm phong → Silver DuckDB →
  Detection → Alert → Dashboard. Có checkpoint, khởi động lại chạy tiếp, ledger cân bằng (một VM, quan sát thủ công).
- Detection: rule single và correlation (DET-001/002/003/004/010/101, DET-201..204), IOC, allowlist; bốn kết quả đánh giá
  `MATCH`/`NO_MATCH`/`INSUFFICIENT_TELEMETRY`/`PENDING_LATE_EVENTS`.
- Điều tra: truy vết alert tới `raw_xml`, cây tiến trình, điểm rủi ro có giải thích.
- Response: mặc định `dry_run`, hai khóa execute, duyệt hai người, audit hash-chain.
- Kiểm thử: `python -m pytest -q` → 763 pass, 2 skipped, 0 fail (Linux, 2026-11-28); nghiệm thu 52 AT: 28 PASS, 6 PARTIAL, 0 FAIL,
  18 NOT RUN (2026-11-28, Linux).

**Số liệu thật (kèm giới hạn):**
- Atomic Red Team (2026-11-26, một VM, mỗi test một lần, Defender bật): 7 TP / 0 FN trên các test có rule; 2 đối chứng TN / 0 FP;
  2 test Defender chặn trước khi tạo tiến trình. A06/A07 thành TP sau khi sửa rule dựa trên chính các test đó (hồi quy, không độc lập).
  Tập test chọn để khớp rule hiện có: **không phải tỷ lệ phát hiện chung**.
- Kênh Defender/4104 (2026-11-28, một lần): 554 script block, 548 nối `UNIQUE` về `powershell.exe`; EICAR → DET-201 truy vết tới
  `raw_xml`; hiệu năng nạp segment 500 bản ghi 209 s → 7,2 s sau bản sửa.
- RAM (2026-11-24, VM 4 GB, một lần đo): core khoảng 113–161 MB, agent khoảng 24 MB.

**Giới hạn phải nói:**
- Mọi rule `synthetic_only`, chưa hiệu chỉnh; chưa đo FP trên tải lành tính, chưa đo độ trễ phát hiện.
- Trọng số rủi ro heuristic chưa hiệu chỉnh; ML tắt mặc định, không có số liệu chất lượng.
- Response chưa từng thực thi thật; Windows service chưa có; retention mới dry-run.
- Nhiều quyết định thiết kế (DET-202 v3, rule Sigma, các quyết định w8) do **người dùng duyệt thay nhóm Cyber/Data**, chưa review độc lập.
  DDL v1.2/v1.3, contract W06–W07, Bronze contract vẫn là đề xuất chưa phê duyệt chéo.
- Rule Sigma (28 rule SigmaHQ, bộ biên dịch tự viết) mới test Linux, chưa chạy trên VM.

## 6. Câu hỏi thầy có thể hỏi

| Câu hỏi | Trả lời trung thực |
|---|---|
| Phát hiện được bao nhiêu phần trăm mã độc? | Chưa đo và không đo được bằng dữ liệu hiện có. Chỉ có 7 TP trên tập Atomic nhỏ chọn sẵn; không suy rộng. |
| Tỷ lệ báo động giả? | Chưa đo trên tải lành tính thật. Đã thấy FP: DET-203 với `Import-Module` công cụ kiểm thử, 5007 nhiễu (đã lọc ở DET-202 v2/v3, chưa chạy lại trên VM). |
| Khác gì Defender? | DACN là EDR (phát hiện + điều tra + response có duyệt), không chặn trước (prevention). Defender chặn; DACN hiển thị phát hiện Defender cạnh telemetry Sysmon và nối với tiến trình (suy luận). |
| Kẻ tấn công tắt Sysmon/agent thì sao? | Chưa có cơ chế chống can thiệp; DET-202 bắt thay đổi cấu hình Defender (5001/5007/5013) nhưng chưa có rule cho Sysmon bị dừng. Là hướng tiếp theo. |
| Vì sao DuckDB/JSONL, không Elasticsearch? | Local-first một endpoint, VM 2–4 GB RAM; ADR 0005 (Accepted). |
| AI/ML ở đâu? | Có hai mô hình EMBER2024 nháp và detector độ hiếm hành vi, tắt mặc định, chỉ góp điểm rủi ro, không có số liệu chất lượng của DACN. AUC 0,998/0,999 chỉ đo trên EMBER2024. |
| Ai duyệt rule? | Hiện người dùng duyệt thay Cyber; cần review độc lập trước khi coi là chốt. |
| Hiệu năng? | Mới có một lần đo RAM và một lần đo thời gian nạp; chưa đo CPU, độ trễ phát hiện. |

## 7. Kế hoạch tiếp theo (đề xuất, chưa phải cam kết; không đổi kế hoạch 12 tuần)

1. Chạy lại trên VM các thay đổi sau `208a713` (gom alert, DET-202 v3) và chạy SC01–SC07 đầy đủ, có `compare_expected.py`.
2. Đo FP trên tải lành tính (một khoảng thời gian dùng máy bình thường) và độ trễ phát hiện; lặp lại Atomic nhiều lần.
3. Chạy rule Sigma trên VM, so số alert DACN và Sigma (`SIGMA_VM_GUIDE.md`).
4. Response `execute` trên VM lab với mục tiêu có marker (khi được quyết định), kiểm tra quarantine/restore và audit.
5. Xin review độc lập (Cyber/Data) cho các quyết định đang "người dùng duyệt thay".
6. Đo CPU/RAM/độ trễ trên VM 2 GB.

## 8. Bảng diễn tập (điền tối nay)

| Bước | Đạt / Lỗi | Thời gian thực tế | Ghi chú (không ghi hostname, tên người dùng) |
|---|---|---|---|
| 1 Khởi động | | | |
| 2 Sự kiện lành tính | | | |
| 3 DET-001 | | | |
| 4 DET-003 | | | |
| 4b DET-004 | | | |
| 4c Chuỗi lành tính / cây | | | |
| 5 Bằng chứng / cây / rủi ro | | | |
| 6 DET-010 (SC03) | | | |
| 7 EICAR / DET-201 | | | |
| 8 DET-203 | | | |
| 9 Response dry_run | | | |
| 9b Sigma | | | |
| ML (bước 9 của script) | | | |

## 9. Quyền riêng tư trong slide và ảnh chụp

Che: hostname, tên người dùng, SID (`S-1-5-21-...`), đường dẫn `C:\Users\<tên>`, token, `raw_xml`, khung script bản gốc. Không đưa
Bronze/Silver, `health.json` đầy đủ hay `references/samples/` lên slide.

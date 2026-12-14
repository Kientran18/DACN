# EDR — Hướng dẫn cài đặt và chạy toàn hệ thống (VM Windows 10 lab)

> **Trạng thái: CHƯA ĐƯỢC KIỂM CHỨNG TRÊN WINDOWS.** Các lệnh dưới đây chạy được trên Linux (nguồn giả/tệp XML). Mọi bước đánh dấu **[W]** là giả định chưa được thử trên Windows thật; PH10-T04 sẽ xác nhận. Nếu một bước lỗi, ghi lại đầu ra và gửi cho Claude.
> Chỉ dùng VM lab có snapshot sạch. Không chạy trên máy cá nhân.

## 0. Tiền điều kiện
- Windows 10 64-bit, **RAM khuyến nghị 4 GB** (VM hiện 2 GB, dưới mức khuyến nghị), 2 CPU, ≥ 20 GB trống.
- Quyền Administrator cho bước cài Sysmon và đọc Event Log; **chụp snapshot "clean" trước khi bắt đầu**.
- Python 3.11+ (bản kiểm thử trên Linux: 3.13.18; **Windows: chưa xác định**).

## 1. Lấy mã nguồn
```powershell
git clone https://github.com/Kientran18/DACN.git C:\DACN
cd C:\DACN
git checkout claude_implement
```

## 2. Cài thư viện
```powershell
python -m venv C:\dacn_venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass     # chỉ cho cửa sổ PowerShell này, để chạy được Activate.ps1
C:\dacn_venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip freeze > C:\dacn_pip_freeze.txt     # gửi lại để ghim phiên bản đã chạy được trên Windows
```
Phiên bản đã kiểm thử trên **Linux** (không đảm bảo cho Windows): duckdb 2.0.0, fastapi 0.162.2, uvicorn 0.54.0, httpx 0.28.1, pydantic 2.13.5, starlette 1.7.0, PyYAML 6.0.3, jsonschema 4.26.0, pytz 2026.6, pytest 9.2.0. `pywin32` chỉ cài trên Windows (có trong `requirements.txt`) **[W]**.

Đặt đường dẫn module cho **mỗi cửa sổ PowerShell mới** (các lệnh `python -m api.auth`, `edr_ctl` ở các bước sau cần biến này):
```powershell
$env:PYTHONPATH = "C:\DACN\src;C:\DACN\src\pipeline;C:\DACN\poc\sysmon-collector"
```
(Nếu dùng `cmd.exe` thay cho PowerShell: `set PYTHONPATH=C:\DACN\src;C:\DACN\src\pipeline;C:\DACN\poc\sysmon-collector`.)

## 3. Sysmon (Administrator) **[W]**
Cài Sysmon do Microsoft Sysinternals phát hành (tải thủ công, kiểm tra chữ ký) rồi áp cấu hình của repo:
```powershell
Sysmon64.exe -accepteula -i C:\DACN\poc\sysmon-collector\configs\sysmon-config.xml
```
Cấu hình này chưa được xác thực trên máy thật (ghi trong chính tệp); chạy `Sysmon64.exe -s` để đối chiếu schema trước. Nếu Sysmon đã cài sẵn (báo `already registered`), `-i` **không** áp cấu hình của repo; dùng `Sysmon64.exe -c <tệp cấu hình>` (ghi nhận trên VM, Sysmon v15.22, schema 4.91; tệp cấu hình của repo dùng schema 4.90 và được chấp nhận).

## 4. Kiểm tra môi trường (chỉ đọc) **[W]**
```powershell
python scripts\windows\verify_windows_env.py --out verify_report.json     # một lần user thường, một lần Administrator
```
Gửi `verify_report.json` cho Claude: kết quả quyết định PH2-T06 (nguồn Event Log).

## 5. Cấu hình
```powershell
mkdir C:\dacn_edr
copy config\edr.example.yaml C:\dacn_edr\edr.yaml
python -m api.auth --config C:\dacn_edr\edr.yaml --role analyst --actor <tên>     # token hiện MỘT LẦN, lưu lại
python -m api.auth --config C:\dacn_edr\edr.yaml --role approver --actor <tên>
```
Quy tắc hai người đang **bật** (`require_distinct_approver: true`): `--actor` của analyst và approver phải **khác nhau**. Demo một người dùng thì đặt `false` trong `config\response-policy.yaml`.

Kênh Event Log của agent live nằm ở mục `agent.channels` trong `edr.yaml` (thiếu mục này = chỉ Sysmon). Tệp mẫu để
kênh Windows Defender và PowerShell **tắt**; bật bằng `enabled: true` chỉ để thử trên VM lab. **Đã chạy một lần trên một
Windows 10 VM** (2026-11-28, theo `docs/implementation/acceptance/W8_DEFENDER_POWERSHELL_VM_GUIDE.md`; kết quả ở mục 12.11 của tài liệu
đề xuất, các bản sửa sau đó chưa chạy lại trên VM): agent ghi bản ghi các kênh này vào Bronze
(`bronze-event/1.1`), pipeline nạp vào bảng Silver `silver_defender_events`, `silver_powershell_scriptblock_events` (DDL v1.3 đề xuất);
có rule Defender `DACN-DET-201`/`DACN-DET-202` (alert nguồn `EXTERNAL_DEFENDER`); rule PowerShell `DACN-DET-203`/`DACN-DET-204` (alert chỉ chứa tên mẫu và sha256, không chứa văn bản script). Xem script của alert PowerShell qua `GET /alerts/{id}/script`: mặc định **đã che** chuỗi giống bí mật (heuristic, không bảo đảm che hết); `?reveal=true` cần vai trò có quyền `raw` (analyst/approver) và được ghi audit `SCRIPT_RAW_VIEW`. Kênh PowerShell cần bật Script Block Logging (Windows PowerShell 5.1) và có thể chứa dữ liệu nhạy cảm, kể cả mọi lệnh gõ tay (đừng
dán token hay mật khẩu vào lệnh khi kênh này bật). Bật trên VM lab (Administrator), theo mục 2.4 của
`docs/architecture/w8/telemetry-defender-powershell-proposal.md`:
```powershell
New-Item -Path "HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1
Get-ItemProperty "HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"     # EnableScriptBlockLogging : 1
```
Quyền đọc: trên VM đã thử, nhóm Event Log Readers đọc được cả hai kênh (SDDL, mục 12.2 của tài liệu đề xuất). Lần đầu bật kênh, agent
đọc toàn bộ lịch sử log (không có checkpoint), nên sẽ có alert từ sự kiện cũ. Chi tiết dữ liệu nhạy cảm, kích thước log: mục 2.3–2.8. Mỗi kênh có checkpoint riêng
`C:\dacn_edr\agent\checkpoint_live_<kênh>.json`; Sysmon kế thừa `checkpoint_live.json` cũ (tệp cũ được giữ).

`config\response-policy.yaml` mặc định **dry_run**; **không đổi** trừ khi bạn chủ động chạy PH7-T10. Policy dùng biến `%TEMP%`, `%PUBLIC%`, `%SystemRoot%`, `%ProgramFiles%`, `%ProgramFiles(x86)%` (có sẵn trên Windows).

## 6. Chạy
```powershell
# yêu cầu đã đặt $env:PYTHONPATH ở mục 2
python -m edr_ctl start --config C:\dacn_edr\edr.yaml --live       # [W] agent đọc Event Log thật
python -m edr_ctl status --config C:\dacn_edr\edr.yaml
```
Mở trình duyệt tại `http://127.0.0.1:8765/ui/`, dán token. Không bind địa chỉ khác.
Thử không cần Sysmon (file mode): `--agent-input C:\path\events.xml` thay cho `--live`; thêm cờ `--sample-data` cho `python -m core` nếu dữ liệu là mẫu để dashboard hiện biểu ngữ.
Responder (tùy chọn, cần cho AT-25/26/37): tạo token vai trò `responder` bằng `python -m api.auth --config C:\dacn_edr\edr.yaml --role responder --actor <tên>`, đặt `$env:EDR_RESPONDER_TOKEN = "<token>"` **trước** `edr_ctl start`. Thiếu biến này `edr_ctl` không khởi động responder và hành động đã duyệt không bao giờ được thực thi; mặc định vẫn chỉ dry-run.
Xem nhật ký: `python -m edr_ctl logs --config C:\dacn_edr\edr.yaml --name agent` (hoặc `core`, `responder`).

### Dọn dữ liệu cũ (retention) - chỉ báo cáo, không xóa
```powershell
python -m pipeline.retention --config C:\dacn_edr\edr.yaml --raw-days 30 --out C:\dacn_edr\retention_report.json
```
Ngưỡng `--raw-days` do bạn quyết định. Lệnh này không xóa tệp nào; segment là bằng chứng của alert chưa đóng được giữ lại (`EVIDENCE_HOLD`).
Tùy chọn `--powershell-raw-days <n>`: ngưỡng riêng (ngắn hơn) cho segment kênh PowerShell 4104, vì script có thể chứa bí mật; bỏ trống thì dùng chung `--raw-days`. Dry-run không dọn Silver.

## 7. Chạy kịch bản mô phỏng
Xem `scripts\lab\README.md` (đọc script, chạy `-WhatIf`, rồi chạy thật) và đối chiếu bằng `tests\e2e\compare_expected.py`.

## 8. Dừng và gỡ
```powershell
python -m edr_ctl stop --config C:\dacn_edr\edr.yaml            # dừng sạch bằng tệp stop; chỉ ép kết thúc khi xác minh đúng tiến trình
Sysmon64.exe -u                                                 # gỡ Sysmon (Administrator)
Remove-Item -Recurse -Force C:\dacn_edr, C:\dacn_venv                # xóa dữ liệu và venv (tùy chọn); hoặc khôi phục snapshot clean
```

## 9. Kiểm thử trên Linux (không cần Windows)
```bash
pip install -r requirements.txt
python -m pytest -q            # số test mới nhất: CLAUDE.md mục 3.1; một số test cần node + playwright (tự bỏ qua nếu thiếu)
```
Chạy hệ thống trên Linux (chỉ để thử): `config/response-policy.yaml` dùng biến môi trường của Windows, nên phải đặt giá trị giả, nếu không core dừng với `biến môi trường không có: %SystemRoot%`:
```bash
export SystemRoot=/tmp/w ProgramFiles=/tmp/pf TEMP=/tmp/t PUBLIC=/tmp/p
env 'ProgramFiles(x86)=/tmp/pf86' PYTHONPATH=src:src/pipeline:poc/sysmon-collector python -m edr_ctl start --config <edr.yaml> --agent-input <tệp.xml>
```

## Giới hạn đã biết
- Không sửa tệp cấu hình YAML có tiếng Việt bằng `Get-Content ... | Set-Content` trên Windows PowerShell 5.1: lệnh đọc UTF-8 như ANSI và ghi lại làm hỏng chữ (đã gặp trên VM 2026-12-14 với `config\sigma-rules.yaml`, core không khởi động). Dùng Notepad; tệp đã hỏng thì `git checkout -- config\sigma-rules.yaml`.
- Windows PowerShell 5.1 đọc `.ps1` không BOM theo mã ANSI: script có tiếng Việt phải lưu UTF-8 **có BOM** (test `tests/test_lab_script_safety.py` khóa điều này). `type`/`Get-Content` hiển thị tệp UTF-8 không BOM sai dấu; dùng `Get-Content -Encoding UTF8`.
- Windows cần gói `tzdata` (đã thêm vào `requirements.txt`); thiếu nó, DuckDB báo 'Time zone ... is not available to Python\'s zoneinfo' ở mọi truy vấn có TIMESTAMPTZ. Người dùng đã cài từ phiên bản cũ của `requirements.txt` cần chạy lại `pip install -r requirements.txt`. Đo trên một VM Windows 10, Python 3.14.
- Trong venv trên Windows, `python.exe` có thể là launcher sinh một tiến trình `python.exe` con; PID trong `run\*.pid` là của launcher. Khi kill thủ công dùng `taskkill /F /T /PID <pid>` rồi kiểm tra `tasklist` không còn tiến trình mồ côi. Chưa kiểm chứng (AT-34, AT-05).
- `python -m edr_ctl start` không có `--live` và không có `--agent-input` thì chỉ chạy core (không có agent).
- `--live` (EventLogSource) chưa từng chạy trên Windows: có thể cần chỉnh sau khi có `verify_report.json`.
- Dừng tiến trình trên Windows: `edr_ctl` dùng tệp stop; ép kết thúc chỉ khi `--force` vì không xác minh được tên tiến trình trên Windows.
- `edr_ctl` không cài dịch vụ Windows; đóng cửa sổ/tắt máy sẽ dừng tiến trình. Khi khởi động lại, checkpoint cho phép tiếp tục (có thể trùng, Silver dedup).

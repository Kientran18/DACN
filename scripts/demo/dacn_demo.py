#!/usr/bin/env python3
"""Trình demo DACN có menu: chạy thao tác VÔ HẠI, dọn dẹp, rồi hỏi API của DACN để so với kết quả kỳ vọng.

CHỈ chạy trên Windows 10 VM lab có snapshot, với DACN đang chạy (`edr_ctl start --live`). Không tải mạng (trừ khi bật
--with-network ở bước cây tiến trình), không tắt Defender/Sysmon, không đổi chính sách, không gọi API response, không cần
quyền Administrator. Mọi tên giá trị/task/tệp mang marker DACN_DEMO_<run_id> và được dọn trong `finally`.

Kỳ vọng mỗi bước lấy từ rule thật trong src/detection/rules/ và các lần chạy VM đã ghi (xem STEPS[...]["evidence"]).
"PASS" ở đây nghĩa là: trong thời gian chờ, API trả về alert MỚI của rule kỳ vọng (hoặc không có alert khi kỳ vọng là
không có). Đây là quan sát một lần, không phải tỷ lệ phát hiện.

Ví dụ (PowerShell, đã activate venv, đứng ở C:\\DACN):
    python scripts\\demo\\dacn_demo.py                     # menu
    python scripts\\demo\\dacn_demo.py --steps 1,2,3 --yes  # chạy thẳng các bước 1, 2, 3
    python scripts\\demo\\dacn_demo.py --dry-run --steps all  # chỉ in lệnh sẽ chạy, không làm gì (chạy được cả trên Linux)
    python scripts\\demo\\dacn_demo.py --check-only --steps 2 --since 2026-11-30T02:00:00Z   # chỉ kiểm tra, không chạy thao tác

Token: nhập bằng getpass (không hiện trên màn hình, không bị ghi vào PowerShell 4104 vì đây là Python). Vai trò viewer là đủ.
Báo cáo: <out>/demo_report_<run_id>.json và .md, chỉ gồm rule_id, alert_id, severity, nguồn, thời điểm, kết quả kiểm tra;
không ghi hostname, tên người dùng, command line hay raw_xml.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO = Path(__file__).resolve().parents[2]
LAB_SCRIPT = REPO / "scripts" / "lab" / "dacn_lab_scenarios.ps1"

# Rule của DACN trên telemetry Sysmon và PowerShell: bước "lành tính" không được sinh alert của các rule này.
NO_ALERT_RULES = {"DACN-DET-001", "DACN-DET-002", "DACN-DET-003", "DACN-DET-004", "DACN-DET-010", "DACN-DET-101",
                  "DACN-DET-203", "DACN-DET-204"}
FRESH_SLACK = timedelta(seconds=5)       # sai lệch nhỏ giữa đồng hồ ghi DB và thời điểm bắt đầu bước


# ------------------------------------------------------------------------------------------------ tiện ích thời gian
def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_ts(v: Any) -> Optional[datetime]:
    if v in (None, ""):
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def baseline(alerts: List[Dict]) -> Dict[str, int]:
    """Ảnh chụp alert ngay trước khi chạy một bước: alert_id -> occurrence_count."""
    return {a["alert_id"]: int(a.get("occurrence_count") or 0) for a in alerts if a.get("alert_id")}


def is_new_since(alert: Dict, before: Dict[str, int]) -> bool:
    """Alert thuộc bước này nếu chưa có trong ảnh chụp, hoặc có thêm sự kiện (occurrence_count tăng) sau ảnh chụp.
    Chính xác hơn so thời gian: alert của bước trước có sự kiện vài giây trước khi bước này bắt đầu không bị tính nhầm
    (lỗi quan sát trên VM 2026-12-13, bước 5 báo FAIL vì alert DET-004 của bước 4)."""
    aid = alert.get("alert_id")
    return aid not in before or int(alert.get("occurrence_count") or 0) > before[aid]


def is_fresh(alert: Dict, t0: datetime) -> bool:
    """Alert sinh ra (hoặc được cập nhật bởi sự kiện) từ lúc bắt đầu bước trở đi."""
    for k in ("created_at_utc", "last_seen_utc", "first_seen_utc"):
        t = parse_ts(alert.get(k))
        if t is not None and t >= t0 - FRESH_SLACK:
            return True
    return False


# ------------------------------------------------------------------------------------------------ API
class ApiError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(f"HTTP {status}: {msg}")
        self.status = status


class Api:
    def __init__(self, base: str, token: str, timeout: float = 20.0):
        self.base, self.token, self.timeout = base.rstrip("/"), token, timeout

    def get(self, path: str, **params) -> Any:
        q = {k: v for k, v in params.items() if v is not None}
        url = self.base + path + ("?" + urllib.parse.urlencode(q) if q else "")
        req = urllib.request.Request(url, headers={"Authorization": "Bearer " + self.token})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:       # chỉ loopback, xem --api
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raise ApiError(e.code, e.reason) from None
        except urllib.error.URLError as e:
            raise ApiError(0, str(e.reason)) from None
        except (TimeoutError, OSError) as e:       # API chậm (core đang nạp tồn đọng) hoặc mất kết nối: lỗi tạm thời
            raise ApiError(0, f"{type(e).__name__}: {e}") from None


def transient(e: ApiError) -> bool:
    """status 0 = không nhận được phản hồi HTTP (timeout, mất kết nối): thử lại trong thời gian chờ thay vì dừng demo."""
    return e.status == 0


def note_retry(e: ApiError) -> None:
    print(f"   ... API chưa trả lời ({e}); thử lại", flush=True)


# ------------------------------------------------------------------------------------------------ ngữ cảnh và lệnh
class Ctx:
    def __init__(self, run_id: str, with_network: bool = False):
        self.run_id = run_id
        self.with_network = with_network
        root = os.environ.get("SystemRoot", r"C:\Windows")
        s32 = root + r"\System32"
        self.ps = s32 + r"\WindowsPowerShell\v1.0\powershell.exe"
        self.cmd, self.reg, self.schtasks = s32 + r"\cmd.exe", s32 + r"\reg.exe", s32 + r"\schtasks.exe"
        self.whoami, self.curl = s32 + r"\whoami.exe", s32 + r"\curl.exe"
        self.lab_dir = os.path.join(os.environ.get("TEMP", r"C:\Temp"), "dacn_lab")
        self.lab_script = str(LAB_SCRIPT)

    def m(self, name: str) -> str:
        return f"DACN_DEMO_{name}_{self.run_id}"


RUN_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
TEST_KEY = r"HKCU\Software\EDR_PoC"


def encoded_command(text: str) -> str:
    return base64.b64encode(text.encode("utf-16-le")).decode("ascii")


def script_4104_path(c: Ctx) -> str:
    return os.path.join(c.lab_dir, f"dacn_demo_4104_{c.run_id}.ps1")


def script_4104_text(c: Ctx) -> str:
    # Mẫu `invoke-expression` của DACN-DET-203 (đã MATCH trên VM ở hạng mục 11 V3). Chỉ in một chuỗi.
    return f"Invoke-Expression 'Write-Output {c.m('4104')}'\n"


def _prep_4104(c: Ctx) -> None:
    os.makedirs(c.lab_dir, exist_ok=True)
    Path(script_4104_path(c)).write_text(script_4104_text(c), encoding="utf-8")


def _clean_4104(c: Ctx) -> None:
    p = Path(script_4104_path(c))
    if p.exists():
        p.unlink()


def ml_exe_path(c: Ctx) -> str:
    return os.path.join(c.lab_dir, f"{c.m('ML')}.exe")


def _prep_ml(c: Ctx) -> None:
    # Bản sao whoami.exe (đã ký, PE32+) với tên mới: chưa từng có trong baseline nên ML_BEHAVIOR phải thấy "hiếm";
    # nằm trong thư mục lab để ML_STATIC (nếu bật, allowed_dirs gồm thư mục lab) chấm được byte hiện tại.
    os.makedirs(c.lab_dir, exist_ok=True)
    shutil.copyfile(c.whoami, ml_exe_path(c))


def _clean_ml(c: Ctx) -> None:
    p = Path(ml_exe_path(c))
    if p.exists():
        p.unlink()


def _tree_chain(c: Ctx) -> str:
    v = c.m("TREE")
    parts = [f"echo dacn_tree> %TEMP%\\{v}.txt", "whoami", f"reg add {TEST_KEY} /v {v} /d test /f"]
    if c.with_network:
        parts.append("curl.exe -s -o NUL https://example.com")
    parts += [f"del %TEMP%\\{v}.txt", f"reg delete {TEST_KEY} /v {v} /f"]
    return " & ".join(parts)


# Mỗi bước: actions/cleanup/verify_clean là danh sách lệnh (list, không shell). prep/post là hàm Python cục bộ.
STEPS: Dict[str, Dict[str, Any]] = {
    "1": {"title": "Lành tính: whoami, cmd /c ver, PowerShell Get-Date (không được có alert DACN)",
          "evidence": "Đối chứng Atomic C01/C02 TN trên VM (2026-11-26)",
          "expect_rules": [], "expect_none": True,
          "actions": lambda c: [[c.whoami], [c.cmd, "/c", "ver"], [c.ps, "-NoProfile", "-NonInteractive", "-Command", "Get-Date"]]},
    "2": {"title": "DACN-DET-001: powershell -EncodedCommand in một chuỗi",
          "evidence": "Atomic A01 TP trên VM (2026-11-26)",
          "expect_rules": ["DACN-DET-001"],
          "marker": lambda c: encoded_command(f"Write-Output '{c.m('ENC')}'"),
          "actions": lambda c: [[c.ps, "-NoProfile", "-NonInteractive", "-EncodedCommand",
                                 encoded_command(f"Write-Output '{c.m('ENC')}'")]]},
    "3": {"title": "DACN-DET-003: ghi rồi xóa giá trị Run dưới HKCU (không khởi động lại)",
          "evidence": "Atomic A04, A05 TP trên VM (2026-11-26)",
          "expect_rules": ["DACN-DET-003"], "marker": lambda c: c.m("RUN"),
          "actions": lambda c: [[c.reg, "add", RUN_KEY, "/v", c.m("RUN"), "/t", "REG_SZ", "/d", f"cmd.exe /c echo {c.m('RUN')}", "/f"],
                                ["SLEEP", "2"],
                                [c.reg, "delete", RUN_KEY, "/v", c.m("RUN"), "/f"]],
          "cleanup": lambda c: [[c.reg, "delete", RUN_KEY, "/v", c.m("RUN"), "/f"]],
          "verify_clean": lambda c: [[c.reg, "query", RUN_KEY, "/v", c.m("RUN")]]},
    "4": {"title": "DACN-DET-004: tạo rồi xóa scheduled task vô hại",
          "evidence": "Atomic A08, A09 TP trên VM (2026-11-26)",
          "expect_rules": ["DACN-DET-004"], "marker": lambda c: c.m("TASK"),
          "actions": lambda c: [[c.schtasks, "/create", "/tn", c.m("TASK"), "/tr", f"cmd.exe /c echo {c.m('TASK')}",
                                 "/sc", "once", "/st", "23:59", "/f"],
                                [c.schtasks, "/delete", "/tn", c.m("TASK"), "/f"]],
          "cleanup": lambda c: [[c.schtasks, "/delete", "/tn", c.m("TASK"), "/f"]],
          "verify_clean": lambda c: [[c.schtasks, "/query", "/tn", c.m("TASK")]]},
    "5": {"title": "Cây tiến trình: chuỗi cmd -> whoami/reg (lành tính, không được có alert DACN)",
          "evidence": "Phần B của PROCESS_TREE_WINDOWS_GUIDE.md chưa có báo cáo đầy đủ trên VM",
          "expect_rules": [], "expect_none": True, "tree_check": True,
          "actions": lambda c: [[c.cmd, "/c", _tree_chain(c)]],
          "cleanup": lambda c: [[c.reg, "delete", TEST_KEY, "/v", c.m("TREE"), "/f"]],
          "verify_clean": lambda c: [[c.reg, "query", TEST_KEY, "/v", c.m("TREE")]]},
    "6": {"title": "DACN-DET-010: kịch bản lab SC03 (chép whoami.exe vào %TEMP%\\dacn_lab, chạy, xóa)",
          "evidence": "CHƯA từng MATCH trên VM; có thể ra INSUFFICIENT_TELEMETRY (đường dẫn 8.3)",
          "expect_rules": ["DACN-DET-010"], "marker": lambda c: f"DACN_LAB_{c.run_id}_SC03",
          "actions": lambda c: [[c.ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", c.lab_script,
                                 "-Scenario", "SC03", "-RunId", c.run_id]]},
    "7": {"title": "EICAR qua kịch bản lab SC05: Defender phát hiện, DACN hiển thị DACN-DET-201 nguồn Defender",
          "evidence": "Hạng mục 11 V4 trên VM (2026-11-28)",
          "expect_rules": ["DACN-DET-201"], "defender_check": True,
          "actions": lambda c: [[c.ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", c.lab_script,
                                 "-Scenario", "SC05", "-Eicar", "-RunId", c.run_id]]},
    "8": {"title": "DACN-DET-203: script PowerShell có Invoke-Expression vô hại (cần Script Block Logging)",
          "evidence": "Hạng mục 11 V3 trên VM (2026-11-28)",
          "expect_rules": ["DACN-DET-203"], "script_check": True,
          "prep": _prep_4104, "post": _clean_4104,
          "actions": lambda c: [[c.ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script_4104_path(c)]]},
    "9": {"title": "ML: chạy một tiến trình mới (bản sao whoami.exe trong %TEMP%\\dacn_lab), xem ML_BEHAVIOR/ML_STATIC trong điểm rủi ro",
          "evidence": "VM 2026-12-13/14: PASS (ML_STATIC SCORED; ML_BEHAVIOR SCORED sau khi train baseline); ML tắt mặc định, cần bật config/ml-detectors.yaml (xem DEMO_TIEN_DO mục 3c)",
          "expect_rules": [], "ml_check": True,
          "prep": _prep_ml, "post_after_check": _clean_ml,
          "actions": lambda c: [[ml_exe_path(c)]]},
}
SAFE_ALL = ["1", "2", "3", "4", "5", "7", "8"]     # "A" trong menu; bước 6 chạy riêng vì chưa có bằng chứng VM


# ------------------------------------------------------------------------------------------------ chạy lệnh
def show(cmd: List[str]) -> str:
    return "Start-Sleep " + cmd[1] if cmd[0] == "SLEEP" else subprocess.list2cmdline(cmd)


def run_cmd(cmd: List[str], verbose: bool = False) -> int:
    if cmd[0] == "SLEEP":
        time.sleep(float(cmd[1]))
        return 0
    # stdout không in mặc định: whoami và đường dẫn có thể chứa tên người dùng
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if verbose:
        print((p.stdout or "") + (p.stderr or ""))
    return p.returncode


# ------------------------------------------------------------------------------------------------ so với kỳ vọng
def summarize(a: Dict) -> Dict:
    return {k: a.get(k) for k in ("alert_id", "rule_id", "severity", "source_label", "detection_source",
                                   "first_seen_utc", "created_at_utc")}


def evaluate(step: Dict, alerts: List[Dict], t0: datetime, marker: Optional[str],
             before: Optional[Dict[str, int]] = None) -> Dict:
    """So danh sách alert hiện có với kỳ vọng của bước (không gọi mạng; dùng được trong test).
    before: ảnh chụp alert trước bước (baseline); không có (chế độ --check-only) thì so theo thời gian với t0."""
    fresh = [a for a in alerts if (is_new_since(a, before) if before is not None else is_fresh(a, t0))]
    if step.get("expect_none"):
        bad = [a for a in fresh if a.get("rule_id") in NO_ALERT_RULES]
        return {"verdict": "FAIL" if bad else "PASS",
                "found": [summarize(a) for a in bad],
                "other_fresh_alerts": sorted({a.get("rule_id") for a in fresh if a.get("rule_id") not in NO_ALERT_RULES})}
    hits = [a for a in fresh if a.get("rule_id") in step["expect_rules"]]
    missing = [r for r in step["expect_rules"] if not any(a.get("rule_id") == r for a in hits)]
    linked = None
    if marker and hits:
        with_marker = [a for a in hits if marker in json.dumps(a, ensure_ascii=False, default=str)]
        linked = bool(with_marker)
        if with_marker:
            hits = with_marker
    return {"verdict": "FAIL" if missing else "PASS", "found": [summarize(a) for a in hits], "missing": missing,
            "marker_in_alert": linked}


def evaluate_ml(enabled: Dict[str, bool], risk_out: Optional[Dict]) -> Dict:
    """So kết quả điểm rủi ro của tiến trình demo với kỳ vọng ML (hàm thuần, dùng trong test).
    ML_BEHAVIOR bật: phải có thành phần SCORED (tiến trình mới nên điểm hiếm kỳ vọng gần 1.0).
    ML_STATIC bật: SCORED là đạt; INSUFFICIENT_TELEMETRY (ví dụ DEPENDENCY_MISSING) ghi lý do, kết luận PARTIAL."""
    on = [d for d in ("ML_BEHAVIOR", "ML_STATIC") if enabled.get(d)]
    if not on:
        return {"verdict": "FAIL", "ml_note": "ML đang tắt (core.ml.enabled đều false): xem mục 3c, bật config/ml-detectors.yaml"}
    if risk_out is None:
        return {"verdict": "FAIL", "ml_note": "chưa thấy Event 1 của tiến trình demo trong Silver"}
    comps = {c["category"]: c for c in risk_out.get("components", []) if c.get("category") in ("ML_BEHAVIOR", "ML_STATIC")}
    insuff = {x["source"]: x.get("reason") for x in risk_out.get("not_evaluated", []) if x.get("source") in ("ML_BEHAVIOR", "ML_STATIC")}
    ml: Dict[str, Any] = {}
    for d in on:
        if d in comps:
            c = comps[d]
            feats = ((c.get("details") or {}).get("explanation") or {}).get("features") or {}
            ml[d] = {"status": "SCORED", "ml_score": c.get("ml_score"), "points": c.get("points"),
                     # chỉ tên đặc trưng, số lần gặp trong baseline và độ hiếm; KHÔNG in giá trị (đường dẫn, người dùng)
                     "features": {k: {"baseline_count": v.get("baseline_count"), "rarity": v.get("rarity")} for k, v in feats.items()}}
        elif d in insuff:
            ml[d] = {"status": "INSUFFICIENT_TELEMETRY", "reason": insuff[d]}
        else:
            ml[d] = {"status": "PENDING"}
    beh_ok = not enabled.get("ML_BEHAVIOR") or ml["ML_BEHAVIOR"]["status"] == "SCORED"
    sta_ok = not enabled.get("ML_STATIC") or ml["ML_STATIC"]["status"] == "SCORED"
    done = all(v["status"] != "PENDING" for v in ml.values())
    verdict = "PASS" if beh_ok and sta_ok else ("PARTIAL" if done and any(v["status"] == "SCORED" for v in ml.values()) else "FAIL")
    return {"verdict": verdict, "ml": ml, "ml_done": done, "risk_score": risk_out.get("score"), "risk_level": risk_out.get("level")}


def ml_wait(api: Api, c: Ctx, t0: datetime, timeout: int) -> Dict:
    deadline = time.monotonic() + timeout
    enabled = None
    while True:
        risk_out = None
        try:
            if enabled is None:
                enabled = (((api.get("/health").get("core") or {}).get("ml") or {}).get("enabled")) or {}
            items = api.get("/investigation/process-search", image=c.m("ML"), limit=50).get("items", [])
            if items:
                w = items[-1]
                risk_out = api.get("/risk/process", hostname=w["hostname"], process_guid=w["process_guid"])
        except ApiError as e:
            if not transient(e) or deadline - time.monotonic() <= 0:
                raise
            note_retry(e)
            time.sleep(5)
            continue
        res = evaluate_ml(enabled, risk_out)
        left = deadline - time.monotonic()
        if (res.get("ml_done") or not any(enabled.values())) or left <= 0:
            break
        print(f"   ... chờ tín hiệu ML ({int(left)} s còn lại; pending_segments={pending_segments(api)})", flush=True)
        time.sleep(min(10, max(1, left)))
    try:
        fresh = [a for a in fetch_alerts(api) if is_fresh(a, t0)]
        res["other_fresh_alerts"] = sorted({a.get("rule_id") for a in fresh})   # ví dụ DET-010 vì chép-chạy-xóa trong Temp
    except ApiError as e:
        if not transient(e):
            raise
        res["other_fresh_alerts"] = f"không lấy được ({e})"
    return res


def fetch_alerts(api: Api) -> List[Dict]:
    return api.get("/alerts", limit=200).get("items", [])


def pending_segments(api: Api) -> Optional[int]:
    try:
        core = api.get("/health").get("core") or {}
        return (core.get("last_ingest") or {}).get("pending_segments")
    except ApiError:
        return None


def wait_and_evaluate(api: Api, step: Dict, t0: datetime, marker: Optional[str], timeout: int, quiet_wait: int,
                      before: Optional[Dict[str, int]] = None) -> Dict:
    deadline = time.monotonic() + (quiet_wait if step.get("expect_none") else timeout)
    res: Dict = {"verdict": "FAIL", "found": [], "note": "API chưa trả lời trong thời gian chờ"}
    while True:
        try:
            res = evaluate(step, fetch_alerts(api), t0, marker, before)
        except ApiError as e:
            if not transient(e) or deadline - time.monotonic() <= 0:
                raise
            note_retry(e)
            time.sleep(5)
            continue
        done_ok = not step.get("expect_none") and res["verdict"] == "PASS"
        left = deadline - time.monotonic()
        if done_ok or left <= 0:
            break
        pend = pending_segments(api)
        print(f"   ... chờ alert ({int(left)} s còn lại; pending_segments={pend})", flush=True)
        time.sleep(min(10, max(1, left)))
    if step.get("expect_none"):
        # chờ core nạp hết trước khi kết luận "không có alert"
        for _ in range(12):
            if pending_segments(api) in (0, None):
                break
            print("   ... core còn segment chưa nạp, chờ thêm 10 s", flush=True)
            time.sleep(10)
        try:
            res = evaluate(step, fetch_alerts(api), t0, marker, before)
        except ApiError as e:
            if not transient(e):
                raise
            note_retry(e)                       # giữ kết quả lần đánh giá trước
    return res


def extra_checks(api: Api, step: Dict, res: Dict, c: Ctx, t0: datetime) -> Dict:
    out: Dict[str, Any] = {}
    aid = res["found"][0]["alert_id"] if res.get("found") and not step.get("expect_none") else None
    try:
        if aid:
            ev = api.get(f"/alerts/{aid}/evidence")
            out["evidence_status"] = ev.get("status")              # FULL = truy vết đủ tới Bronze/raw_xml
            r = api.get(f"/alerts/{aid}/risk")
            out["risk"] = {"score": r.get("score"), "level": r.get("level"),
                           "categories": sorted((r.get("categories") or {}).keys()) if isinstance(r.get("categories"), dict) else None}
        if aid and step.get("defender_check"):
            out["source_label"] = res["found"][0].get("source_label")
            links = api.get(f"/alerts/{aid}/process-links")
            out["process_links"] = sorted({f"{l.get('method')}:{l.get('confidence')}"
                                           for e in links.get("events", []) for l in e.get("links", [])})
        if aid and step.get("script_check"):
            s = api.get(f"/alerts/{aid}/script")
            alert_json = json.dumps(api.get(f"/alerts/{aid}"), ensure_ascii=False, default=str)
            out["script_redacted_view"] = s.get("redacted")
            out["script_has_marker"] = c.m("4104") in (s.get("text") or "")
            out["alert_contains_script_text"] = c.m("4104") in alert_json     # kỳ vọng False
        if step.get("tree_check"):
            out.update(tree_check(api, t0))
    except ApiError as e:
        out["error"] = str(e)
    return out


def tree_check(api: Api, t0: datetime) -> Dict:
    items = api.get("/investigation/process-search", image="whoami.exe", limit=200).get("items", [])
    new = [i for i in items if (parse_ts(i.get("start_utc")) or t0 - timedelta(days=1)) >= t0 - FRESH_SLACK]
    if not new:
        return {"tree": "FAIL", "tree_note": "không thấy Event 1 của whoami.exe sau mốc bắt đầu"}
    w = new[-1]
    parent = w.get("parent_guid")
    if not parent:
        return {"tree": "FAIL", "tree_note": "whoami.exe không có parent_guid"}
    t = api.get("/investigation/process-tree", hostname=w["hostname"], process_guid=parent)
    nodes = t.get("nodes", [])
    focus = [n for n in nodes if n.get("depth") == 0]
    kids = sorted({(n.get("image_path") or "").lower().rsplit("\\", 1)[-1] for n in nodes if n.get("depth") == 1})
    ok = bool(focus) and (focus[0].get("image_path") or "").lower().endswith("\\cmd.exe") and "whoami.exe" in kids and "reg.exe" in kids
    return {"tree": "PASS" if ok else "FAIL", "tree_children": kids,
            "tree_focus": (focus[0].get("image_path") or "").rsplit("\\", 1)[-1] if focus else None,
            "tree_coverage": t.get("coverage_status")}


# ------------------------------------------------------------------------------------------------ một bước
def run_step(key: str, c: Ctx, api: Optional[Api], args) -> Dict:
    st = STEPS[key]
    marker = st["marker"](c) if "marker" in st else None
    print(f"\n=== Bước {key}: {st['title']}\n    Căn cứ: {st['evidence']}")
    print("    Kỳ vọng: " + ("tín hiệu ML_BEHAVIOR (và ML_STATIC nếu bật) SCORED trong điểm rủi ro; ML không tạo alert" if st.get("ml_check")
                              else "không có alert của rule DACN" if st.get("expect_none") else ", ".join(st["expect_rules"]) + " (alert mới)"))
    acts = [] if args.check_only else st["actions"](c)
    for cmd in acts:
        print("    $ " + show(cmd))
    for cmd in (st.get("cleanup", lambda _: [])(c) if acts else []):
        print("    (dọn) $ " + show(cmd))
    if "prep" in st and acts:
        print("    (chuẩn bị) " + {"_prep_ml": f"chép {c.whoami} -> {ml_exe_path(c)}",
                                    "_prep_4104": f"ghi {script_4104_path(c)}"}.get(st["prep"].__name__, st["prep"].__name__))
    if "post_after_check" in st and acts:
        print("    (dọn sau khi kiểm tra) xóa " + ml_exe_path(c))
    if args.dry_run:
        return {"step": key, "title": st["title"], "verdict": "DRY_RUN"}
    if acts and not args.yes and input("    Chạy bước này? [Y/n] ").strip().lower() not in ("", "y", "yes", "c", "co", "có"):
        return {"step": key, "title": st["title"], "verdict": "SKIPPED"}
    t0 = parse_ts(args.since) if args.check_only and args.since else utcnow()
    # Ảnh chụp alert trước khi chạy bước (không dùng ở --check-only vì thao tác đã chạy từ trước)
    before = None if args.check_only or not api else baseline(fetch_alerts(api))
    rcs: List[int] = []
    cleanup_ok: Optional[bool] = None
    if acts:
        try:
            if "prep" in st:
                st["prep"](c)
            for cmd in acts:
                rcs.append(run_cmd(cmd, args.verbose))
        finally:
            for cmd in st.get("cleanup", lambda _: [])(c):
                run_cmd(cmd)                    # lỗi "không tìm thấy" là bình thường: đã xóa ở bước chính
            if "post" in st:
                st["post"](c)
            if "verify_clean" in st:
                cleanup_ok = all(run_cmd(cmd) != 0 for cmd in st["verify_clean"](c))   # query thất bại = đã sạch
        print(f"    Mã thoát: {rcs}" + ("" if cleanup_ok is None else f"; dọn sạch: {cleanup_ok}"))
    try:
        if st.get("ml_check"):
            res = ml_wait(api, c, t0, args.timeout)
        else:
            res = wait_and_evaluate(api, st, t0, marker, args.timeout, args.quiet_wait, before)
            res.update(extra_checks(api, st, res, c, t0))
    finally:
        if "post_after_check" in st and acts:
            st["post_after_check"](c)           # xóa tệp demo SAU khi ML đã chấm byte hiện tại
            if not Path(ml_exe_path(c)).exists():
                cleanup_ok = True
    if st.get("tree_check") and res.get("tree") == "FAIL" and res["verdict"] == "PASS":
        res["verdict"] = "PARTIAL"
    res.update(step=key, title=st["title"], started_utc=t0.isoformat(), exit_codes=rcs, cleanup_ok=cleanup_ok)
    print_result(res)
    return res


def print_result(r: Dict) -> None:
    print(f"    ==> {r['verdict']}")
    for a in r.get("found", []):
        print(f"        alert {a['rule_id']} {a['severity']} nguồn={a.get('source_label')} first_seen={a.get('first_seen_utc')}")
    for k in ("missing", "marker_in_alert", "other_fresh_alerts", "evidence_status", "risk", "source_label", "process_links",
              "script_redacted_view", "script_has_marker", "alert_contains_script_text", "tree", "tree_focus", "tree_children",
              "tree_note", "ml_note", "risk_score", "risk_level", "error"):
        if r.get(k) not in (None, [], ""):
            print(f"        {k}: {r[k]}")
    for d, v in (r.get("ml") or {}).items():
        print(f"        {d}: {v}")


# ------------------------------------------------------------------------------------------------ báo cáo
def write_report(results: List[Dict], c: Ctx, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    js = out_dir / f"demo_report_{c.run_id}.json"
    js.write_text(json.dumps({"tool": "dacn_demo", "run_id": c.run_id, "results": results}, ensure_ascii=False, indent=2,
                             default=str), encoding="utf-8")
    lines = [f"# Báo cáo demo DACN (run_id {c.run_id})", "",
             "Quan sát một lần trên một VM; PASS = thấy alert mới của rule kỳ vọng trong thời gian chờ. Không phải tỷ lệ phát hiện.",
             "", "| Bước | Kết quả | Alert tìm thấy | Thiếu | Truy vết | Ghi chú |", "|---|---|---|---|---|---|"]
    for r in results:
        found = ", ".join(f"{a['rule_id']} ({a.get('source_label')})" for a in r.get("found", [])) or "-"
        note = []
        for k in ("ml", "ml_note", "risk_score", "marker_in_alert", "other_fresh_alerts", "tree", "script_redacted_view", "alert_contains_script_text",
                  "process_links", "cleanup_ok", "error"):
            if r.get(k) not in (None, [], ""):
                note.append(f"{k}={r[k]}")
        lines.append(f"| {r['step']} {r['title']} | {r['verdict']} | {found} | {', '.join(r.get('missing', [])) or '-'} | "
                     f"{r.get('evidence_status') or '-'} | {'; '.join(note) or '-'} |")
    (out_dir / f"demo_report_{c.run_id}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return js


# ------------------------------------------------------------------------------------------------ main
MENU = """
DACN demo - chọn bước (có thể nhập nhiều, ví dụ 2,3,4):
  1  Lành tính (không được có alert)          5  Cây tiến trình (chuỗi cmd lành tính)
  2  DET-001 PowerShell -EncodedCommand       6  DET-010 qua SC03 (chưa có bằng chứng VM)
  3  DET-003 khóa Run HKCU                    7  EICAR -> Defender + DET-201
  4  DET-004 schtasks /create                 8  DET-203 PowerShell 4104
  9  ML: ML_BEHAVIOR / ML_STATIC (cần bật ML trước, mục 3c)
  A  Chạy 1,2,3,4,5,7,8                        R  In lại kết quả     Q  Thoát và ghi báo cáo
"""


def parse_steps(s: str) -> List[str]:
    s = s.strip().upper()
    if s in ("A", "ALL"):
        return list(SAFE_ALL) if s == "A" else list(STEPS)
    out = [x.strip() for x in s.split(",") if x.strip()]
    bad = [x for x in out if x not in STEPS]
    if bad:
        raise ValueError(f"bước không hợp lệ: {bad}")
    return out


def check_api(api: Api) -> None:
    h = api.get("/health")
    agent = (h.get("agent") or {}).get("status")
    mode = (h.get("response") or {}).get("mode")
    print(f"API OK. agent={agent}, response.mode={mode}, execute_unlocked={(h.get('response') or {}).get('execute_unlocked')}")
    ml = ((h.get("core") or {}).get("ml") or {})
    print(f"ML: enabled={ml.get('enabled')}, last_error={ml.get('last_error')}")
    if agent != "REPORTED":
        print("CẢNH BÁO: agent không ở trạng thái REPORTED; alert có thể không xuất hiện.")
    if mode != "dry_run":
        print("CẢNH BÁO: response không ở dry_run. Script này không gọi response, nhưng kiểm tra lại policy trước khi demo.")


def main(argv: Optional[List[str]] = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    ap = argparse.ArgumentParser(description="Trình demo DACN: chạy thao tác vô hại và so alert với kỳ vọng.")
    ap.add_argument("--api", default="http://127.0.0.1:8765")
    ap.add_argument("--steps", help="ví dụ 1,2,3 | A (1,2,3,4,5,7,8) | all; bỏ trống = menu")
    ap.add_argument("--yes", action="store_true", help="không hỏi xác nhận trước mỗi bước")
    ap.add_argument("--dry-run", action="store_true", help="chỉ in lệnh, không chạy, không gọi API")
    ap.add_argument("--check-only", action="store_true", help="không chạy thao tác, chỉ kiểm tra alert từ --since")
    ap.add_argument("--since", help="mốc UTC có múi giờ cho --check-only, ví dụ 2026-11-30T02:00:00Z")
    ap.add_argument("--timeout", type=int, default=300, help="giây chờ alert kỳ vọng (mặc định 300)")
    ap.add_argument("--quiet-wait", type=int, default=60, help="giây chờ trước khi kết luận 'không có alert' (mặc định 60)")
    ap.add_argument("--with-network", action="store_true", help="bước 5 thêm curl tới example.com (DNS/network)")
    ap.add_argument("--token-file", help="tệp chứa token (mặc định: nhập bằng getpass)")
    ap.add_argument("--run-id", default=utcnow().strftime("%Y%m%d%H%M%S"))
    ap.add_argument("--out", default=r"C:\dacn_results" if os.name == "nt" else "demo_results")
    ap.add_argument("--verbose", action="store_true", help="in stdout/stderr của lệnh (có thể chứa tên người dùng)")
    args = ap.parse_args(argv)

    if not args.api.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]")):
        print("Chỉ cho phép API loopback.")
        return 2
    if args.check_only and not args.since:
        print("--check-only cần --since.")
        return 2
    if os.name != "nt" and not args.dry_run and not args.check_only:
        print("Thao tác demo chỉ chạy trên Windows. Dùng --dry-run để xem lệnh, hoặc --check-only.")
        return 2
    c = Ctx(args.run_id, args.with_network)
    if not args.dry_run and any(k in (args.steps or "") for k in "67") and not LAB_SCRIPT.exists():
        print(f"Không thấy {LAB_SCRIPT}")
        return 2

    api = None
    if not args.dry_run:
        token = Path(args.token_file).read_text(encoding="utf-8").strip() if args.token_file else \
            getpass.getpass("Token API (viewer hoặc analyst, không hiện khi gõ): ").strip()
        api = Api(args.api, token)
        try:
            check_api(api)
        except ApiError as e:
            print(f"Không gọi được API: {e}. DACN đã chạy chưa (edr_ctl start --live)? Token đúng chưa?")
            return 2

    print(f"run_id: {c.run_id}  (marker DACN_DEMO_*_{c.run_id})")
    results: List[Dict] = []
    if args.steps:
        for k in parse_steps(args.steps):
            results.append(run_step(k, c, api, args))
    else:
        while True:
            print(MENU)
            choice = input("Chọn: ").strip().upper()
            if choice in ("Q", "QUIT", "EXIT"):
                break
            if choice == "R":
                for r in results:
                    print(f"- Bước {r['step']}: {r['verdict']}")
                continue
            try:
                keys = parse_steps(choice)
            except ValueError as e:
                print(e)
                continue
            for k in keys:
                results.append(run_step(k, c, api, args))
    if results and not args.dry_run:
        p = write_report(results, c, Path(args.out))
        print(f"\nBáo cáo: {p} và {p.with_suffix('.md')}")
    print("\nTóm tắt: " + ", ".join(f"{r['step']}={r['verdict']}" for r in results))
    return 0 if all(r["verdict"] in ("PASS", "DRY_RUN", "SKIPPED") for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())

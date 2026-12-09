"""Kiểm thử compare_expected trên dữ liệu SYNTHETIC mô phỏng một lần chạy lab (không phải telemetry thật)."""
import base64
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "detection"))
import compare_expected as ce  # noqa: E402
import harness  # noqa: E402
from pipeline.silver_store import SilverStore  # noqa: E402

RUN = "20260101120000"
P = f"DACN_LAB_{RUN}"
PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
TMP = "C:\\Users\\lab\\AppData\\Local\\Temp\\dacn_lab"
PUB = "C:\\Users\\Public\\dacn_lab"
IOC_SHA = "d" * 64


def rows(skip=()):
    b64 = base64.b64encode(f"Write-Output {P}_SC01".encode("utf-16-le")).decode()
    t = lambda s: f"2026-01-01T12:{s}+00:00"
    r = [
        {"id": "s1", "table": "process", "image_path": PS, "timestamp": t("00:01"),
         "command_line": f"powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand {b64}"},
        {"id": "s2", "table": "registry", "timestamp": t("01:00"),
         "target_object": f"HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\{P}_SC02"},
        {"id": "s3c", "table": "file", "sysmon_event_id": 11, "timestamp": t("02:00"), "file_path": f"{TMP}\\{P}_SC03_whoami.exe"},
        {"id": "s3e", "table": "process", "timestamp": t("02:05"), "image_path": f"{TMP}\\{P}_SC03_whoami.exe"},
        {"id": "s3d", "table": "file", "sysmon_event_id": 26, "timestamp": t("02:10"), "file_path": f"{TMP}\\{P}_SC03_whoami.exe"},
        {"id": "s4", "table": "process", "timestamp": t("03:00"), "image_path": f"{TMP}\\{P}_SC04.exe", "file_sha256": IOC_SHA},
        {"id": "s6", "table": "process", "timestamp": t("04:00"), "image_path": PS,
         "command_line": f"powershell.exe -NoProfile -Command Get-Date # {P}_SC06"},
        {"id": "s7c", "table": "file", "sysmon_event_id": 11, "timestamp": t("05:00"), "file_path": f"{PUB}\\{P}_SC07_whoami.exe"},
        {"id": "s7e", "table": "process", "timestamp": t("05:05"), "image_path": f"{PUB}\\{P}_SC07_whoami.exe"},
        {"id": "late", "table": "network", "timestamp": t("30:00")},
    ]
    return [x for x in r if x["id"] not in skip]


def manifest(skip=()):
    ids = ["SC01", "SC02", "SC03", "SC04", "SC06", "SC07"]
    return {"run_id": RUN, "scenarios": [{"id": i, "marker": f"{P}_{i}", "status": "ok"} for i in ids if i not in skip]}


def build(tmp_path, skip=()):
    st = SilverStore(tmp_path / "s.duckdb")
    for t, _, row in harness.build_rows({"name": "lab", "rows": rows(skip)}):
        st._insert(t, row)
    st.close()
    ioc = tmp_path / "ioc.yaml"
    ioc.write_text(yaml.safe_dump({"version": "t", "ioc_hashes": [{"sha256": IOC_SHA, "source": "lab-test"}]}), encoding="utf-8")
    return tmp_path / "s.duckdb", ioc


def by(rows_):
    return {r["scenario"]: r for r in rows_}


def test_synthetic_lab_run_all_pass_and_not_run_for_missing(tmp_path):
    db, ioc = build(tmp_path)
    res = by(ce.compare(manifest(), db, ioc=ioc))
    for sid in ("SC01", "SC02", "SC03", "SC04", "SC06", "SC07"):
        assert res[sid]["status"] == "PASS", res[sid]
    assert res["SC05"]["status"] == "NOT RUN"


def test_missing_delete_telemetry_makes_sc03_fail(tmp_path):
    db, ioc = build(tmp_path, skip=("s3d",))
    r = by(ce.compare(manifest(), db, ioc=ioc))["SC03"]
    assert r["status"] == "FAIL" and "thiếu telemetry Event 26" in r["note"]


def test_scenario_not_in_manifest_is_not_run_not_pass(tmp_path):
    db, ioc = build(tmp_path)
    assert by(ce.compare(manifest(skip=("SC02",)), db, ioc=ioc))["SC02"]["status"] == "NOT RUN"


def test_sc04_without_ioc_is_not_run(tmp_path):
    db, _ = build(tmp_path)
    assert by(ce.compare(manifest(), db))["SC04"]["status"] == "NOT RUN"


def test_sc07_invalid_if_delete_event_present(tmp_path):
    db, ioc = build(tmp_path)
    st = SilverStore(db)
    extra = {"name": "x", "rows": [{"id": "d", "table": "file", "sysmon_event_id": 26,
                                    "file_path": f"{PUB}\\{P}_SC07_whoami.exe", "timestamp": "2026-01-01T12:05:10+00:00"}]}
    for t, _, row in harness.build_rows(extra):
        row["record_id"] = 500; st._insert(t, row)
    st.close()
    assert by(ce.compare(manifest(), db, ioc=ioc))["SC07"]["status"] == "FAIL"


def test_markdown_report_has_totals(tmp_path):
    db, ioc = build(tmp_path)
    md = ce.to_markdown(ce.compare(manifest(), db, ioc=ioc), RUN)
    assert "**PASS**" in md and "không suy rộng" in md


def test_compare_does_not_mutate_a_live_silver_db_so_core_still_alerts(tmp_path):
    """E1 (audit): compare_expected mở thẳng file Silver được truyền vào và ghi _detection_results/_detection_cursor với IOC ứng viên.
    Trỏ vào DB đang dùng thì core KHÔNG BAO GIỜ tạo kết quả DET-101 cho hash đó nữa (dedup_key đã có). Phải chạy trên bản sao."""
    from detection.engine import DetectionEngine
    from detection.ioc import IocStore
    db, ioc = build(tmp_path)
    st = SilverStore(db)
    DetectionEngine(st.con).run()                                   # "core" vòng trước, chưa có IOC
    before = (st.con.execute("select count(*) from _detection_results").fetchone()[0],
              st.con.execute("select sig from _detection_cursor").fetchone()[0])
    st.close()
    assert by(ce.compare(manifest(), db, ioc=ioc))["SC04"]["status"] == "PASS"        # công cụ vẫn cho kết quả đúng
    st = SilverStore(db)
    after = (st.con.execute("select count(*) from _detection_results").fetchone()[0],
             st.con.execute("select sig from _detection_cursor").fetchone()[0])
    assert after == before, "compare_expected đã ghi vào DB gốc"
    emitted = DetectionEngine(st.con, ioc=IocStore(ioc)).run()                         # core vòng sau, người dùng đã nạp IOC
    assert any(r.rule_id == "DACN-DET-101" and r.outcome == "MATCH" for r in emitted), "core bị mất kết quả DET-101"


def test_compare_on_a_new_silver_path_still_creates_it(tmp_path):
    """Đường dẫn Silver chưa tồn tại: không ai đang dùng, giữ hành vi cũ (tạo mới và nạp --bronze vào đó)."""
    db = tmp_path / "fresh.duckdb"
    assert not db.exists()
    ce.compare({"run_id": RUN, "scenarios": []}, db)
    assert db.exists()


def test_compare_gives_clear_error_when_live_db_cannot_be_copied(tmp_path, monkeypatch):
    db, ioc = build(tmp_path)
    import shutil
    monkeypatch.setattr(shutil, "copy2", lambda *a, **k: (_ for _ in ()).throw(PermissionError("locked")))
    import pytest
    with pytest.raises(RuntimeError, match="sao chép"):
        ce.compare(manifest(), db, ioc=ioc)


def test_cli_prints_vietnamese_report_through_a_cp1252_pipe(tmp_path):
    """Windows: không có --out thì báo cáo tiếng Việt in ra stdout; qua ống dẫn (cp1252) không được UnicodeEncodeError."""
    import json
    import os
    import subprocess
    db, ioc = build(tmp_path)
    m = tmp_path / "m.json"
    m.write_text(json.dumps(manifest()), encoding="utf-8")
    root = HERE.parents[1]
    env = {**os.environ, "PYTHONIOENCODING": "cp1252",
           "PYTHONPATH": os.pathsep.join(str(root / p) for p in ("src", "src/pipeline", "poc/sysmon-collector"))}
    r = subprocess.run([sys.executable, str(HERE / "compare_expected.py"), "--manifest", str(m), "--silver", str(db),
                        "--ioc", str(ioc)], capture_output=True, env=env, cwd=root, timeout=120, check=False)
    assert r.returncode in (0, 1) and "suy rộng" in r.stdout.decode("utf-8"), r.stderr.decode("utf-8", "replace")[-400:]

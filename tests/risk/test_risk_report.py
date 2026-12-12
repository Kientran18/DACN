"""scripts/risk/risk_report.py: báo cáo điểm rủi ro trên DB Silver thật (chỉ đọc), so sánh nhiều cấu hình,
KHÔNG xuất hostname/process_guid. Dữ liệu SYNTHETIC."""
import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import duckdb
import pytest
import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "detection"))
import harness  # noqa: E402

from alerts.store import AlertStore  # noqa: E402
from pipeline.silver_store import SilverStore  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("risk_report", ROOT / "scripts/risk/risk_report.py")
rr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rr)

G1, G2 = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
HOST = "MAY-THAT-CUA-TOI"
T0 = datetime(2026, 1, 1, 10, tzinfo=timezone.utc)


def _alert(store, key, rule_id, sev, t, guid):
    store.insert_alert(detection_dedup_key=key, group_key=key, first_seen_utc=t, last_seen_utc=t,
                       detection_source="RULE", rule_id=rule_id, rule_version=1, rule_name=rule_id, severity=sev,
                       severity_reason="synthetic", hostname=HOST, process_guid=guid, contributing_event_ids=[],
                       matched_fields={})


@pytest.fixture
def db(tmp_path):
    p = tmp_path / "s.duckdb"
    st = SilverStore(p)
    for t, _, row in harness.build_rows({"name": "rr", "rows": [
            {"id": "p1", "table": "process", "process_guid": G1, "hostname": HOST, "image_path": "C:\\a.exe",
             "timestamp": "2026-01-01T10:00:00+00:00"}]}):
        st._insert(t, row)
    a = AlertStore(st.con)
    for i in range(5):                                          # nhiễu: cùng rule lặp lại
        _alert(a, f"n{i}", "DACN-DET-003", "medium", T0 + timedelta(minutes=11 * i), G1)
    _alert(a, "x", "DACN-DET-001", "medium", T0, G2)
    st.con.close()
    return p


def no_dedup_cfg(tmp_path):
    raw = yaml.safe_load((ROOT / "config/risk-scoring.yaml").read_text(encoding="utf-8"))
    raw["rule_dedup"] = False
    p = tmp_path / "nodedup.yaml"
    p.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    return p


def test_report_compares_configs_and_hides_identifiers(db, tmp_path):
    con = duckdb.connect(str(db), read_only=True)
    rep = rr.build_report(con, [("khong_gop_rule", no_dedup_cfg(tmp_path)), ("hien_tai", None)], top=10)  # trước -> sau
    con.close()
    names = [c["name"] for c in rep["configs"]]
    assert names == ["khong_gop_rule", "hien_tai"]
    lv = {c["name"]: c["process"]["levels"] for c in rep["configs"]}
    assert lv["hien_tai"] == {"low": 2}                         # G1: 25 (gộp), G2: 25
    assert lv["khong_gop_rule"] == {"high": 1, "low": 1}        # G1: 125 -> trần 60
    assert rep["process_transitions"] == {"high -> low": 1, "low -> low": 1}
    top = rep["top_process"]          # sắp theo điểm cao nhất giữa các cấu hình
    assert top[0]["scores"] == {"hien_tai": 25.0, "khong_gop_rule": 60.0}
    assert top[0]["dedup"]["hien_tai"] == {"DACN-DET-003": 5}
    assert len(top[0]["subject"]) == 12
    dump = json.dumps(rep, ensure_ascii=False)
    assert HOST not in dump and G1 not in dump and G2 not in dump
    assert rep["alerts_total"] == 6 and rep["triggers_response"] is False
    assert "không phải hiệu chỉnh" in rep["note"]


def test_report_host_subject(db):
    con = duckdb.connect(str(db), read_only=True)
    rep = rr.build_report(con, [("hien_tai", None)], top=5)
    con.close()
    assert rep["configs"][0]["host"]["count"] == 1
    assert rep["top_host"][0]["levels"]["hien_tai"] == "medium"     # 25 + 25 (hai rule khác nhau) = 50


def test_main_opens_read_only_and_writes_out(db, tmp_path):
    out = tmp_path / "rep.json"
    assert rr.main(["--db", str(db), "--compare-no-dedup", "--out", str(out)]) == 0
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert [c["name"] for c in rep["configs"]] == ["khong_gop_rule", "hien_tai"]
    # DB không bị sửa: mở ghi được ngay sau (không còn khóa), số alert giữ nguyên
    con = duckdb.connect(str(db))
    assert con.execute("select count(*) from alerts").fetchone()[0] == 6
    con.close()


def test_main_missing_db_is_clear_error(tmp_path, capsys):
    assert rr.main(["--db", str(tmp_path / "khong_co.duckdb")]) == 2
    assert "không mở được" in capsys.readouterr().err

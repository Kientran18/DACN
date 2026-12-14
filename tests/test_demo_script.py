"""Kiểm tra scripts/demo/dacn_demo.py trên Linux: kỳ vọng khớp rule thật, thao tác nằm trong phạm vi vô hại, logic so sánh đúng.
Không chạy thao tác Windows (chỉ --dry-run và hàm thuần)."""
import base64
import importlib.util
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from detection.evaluator import evaluate_single
from detection.scriptblock import decode_candidates, find_patterns

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("dacn_demo", ROOT / "scripts" / "demo" / "dacn_demo.py")
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)

RULES = {p.stem: yaml.safe_load(p.read_text(encoding="utf-8")) for p in (ROOT / "src" / "detection" / "rules").glob("*.yaml")}
CTX = demo.Ctx("20261130000000")
T0 = datetime(2026, 11, 30, 2, 0, tzinfo=timezone.utc)


def _row(**kw):
    return {"event_id": "e1", "process_guid": "{00000000-0000-0000-0000-000000000001}", **kw}


def _cmd_rows(step):
    for cmd in demo.STEPS[step]["actions"](CTX):
        if cmd[0] != "SLEEP":
            yield cmd[0], subprocess.list2cmdline(cmd)


def _outcome(rule, row):
    return evaluate_single(RULES[rule], row).outcome


# --------------------------------------------------------------------------------- kỳ vọng khớp rule thật
def test_step2_matches_det001_and_payload_is_harmless():
    (img, cl), = list(_cmd_rows("2"))
    assert _outcome("dacn-det-001", _row(image_path=img, command_line=cl)) == "MATCH"
    b64 = demo.STEPS["2"]["marker"](CTX)
    decoded = base64.b64decode(b64).decode("utf-16-le")
    assert decoded == f"Write-Output '{CTX.m('ENC')}'"
    # 4104 của tiến trình con chỉ chứa văn bản đã giải mã: không được có mẫu DET-203
    assert not find_patterns(decoded, RULES["dacn-det-203"]["patterns"])


def test_step3_matches_det003():
    v = CTX.m("RUN")
    target = rf"HKU\S-1-5-21-0-0-0-1001\Software\Microsoft\Windows\CurrentVersion\Run\{v}"
    assert _outcome("dacn-det-003", _row(target_object=target)) == "MATCH"


def test_step4_matches_det004():
    img, cl = list(_cmd_rows("4"))[0]
    assert _outcome("dacn-det-004", _row(image_path=img, command_line=cl)) == "MATCH"


def test_step8_matches_det203_only_through_4104():
    text = demo.script_4104_text(CTX)
    assert find_patterns(text, RULES["dacn-det-203"]["patterns"]) == ["invoke-expression"]
    (img, cl), = list(_cmd_rows("8"))
    # command line của tiến trình con không được làm DET-001 MATCH (chỉ muốn thấy DET-203)
    assert _outcome("dacn-det-001", _row(image_path=img, command_line=cl)) == "NO_MATCH"


@pytest.mark.parametrize("step", ["1", "5", "6", "7", "9"])
def test_other_steps_do_not_trigger_det001_or_det004(step):
    for img, cl in _cmd_rows(step):
        for rule in ("dacn-det-001", "dacn-det-004"):
            assert _outcome(rule, _row(image_path=img, command_line=cl)) == "NO_MATCH", (step, rule, cl)


def test_demo_source_has_no_base64_literal_that_det204_would_decode():
    src = (ROOT / "scripts" / "demo" / "dacn_demo.py").read_text(encoding="utf-8")
    pats = RULES["dacn-det-204"]["patterns"]
    for _, s in decode_candidates(src, RULES["dacn-det-204"]["base64"]["min_length"])[0]:
        assert not find_patterns(s, pats)


def test_expected_rules_exist_and_are_enabled():
    ids = {r["rule_id"]: r for r in RULES.values()}
    for st in demo.STEPS.values():
        for rid in st["expect_rules"]:
            assert ids[rid]["status"] == "enabled", rid
    assert demo.NO_ALERT_RULES <= set(ids)


# --------------------------------------------------------------------------------- phạm vi thao tác
ALLOWED_EXE = {CTX.ps, CTX.cmd, CTX.reg, CTX.schtasks, CTX.whoami, "SLEEP", demo.ml_exe_path(CTX)}


def test_actions_use_only_allowed_programs_and_scopes():
    for key, st in demo.STEPS.items():
        cmds = st["actions"](CTX) + st.get("cleanup", lambda _: [])(CTX) + st.get("verify_clean", lambda _: [])(CTX)
        for cmd in cmds:
            assert cmd[0] in ALLOWED_EXE, (key, cmd)
            line = " ".join(cmd)
            assert "HKLM" not in line.upper()
            if cmd[0] == CTX.reg:
                assert cmd[2] in (demo.RUN_KEY, demo.TEST_KEY) and "DACN_DEMO_" in cmd[4], cmd
            if cmd[0] == CTX.schtasks:
                assert cmd[1] in ("/create", "/delete", "/query") and cmd[cmd.index("/tn") + 1].startswith("DACN_DEMO_TASK_")
            for banned in ("Set-MpPreference", "Add-MpPreference", "Stop-Service", "Sysmon", "/response/", "shutdown", "-Recurse"):
                assert banned.lower() not in line.lower(), (key, banned)


def test_registry_and_task_steps_have_cleanup_and_verification():
    for key in ("3", "4", "5"):
        assert "cleanup" in demo.STEPS[key] and "verify_clean" in demo.STEPS[key]


def test_tree_chain_has_no_network_by_default():
    assert "curl" not in demo._tree_chain(CTX)
    assert "curl" in demo._tree_chain(demo.Ctx("x", with_network=True))


def test_lab_steps_call_existing_lab_script_with_single_scenario():
    for key, sc in (("6", "SC03"), ("7", "SC05")):
        cmd = demo.STEPS[key]["actions"](CTX)[0]
        assert Path(cmd[cmd.index("-File") + 1]) == demo.LAB_SCRIPT and demo.LAB_SCRIPT.exists()
        assert cmd[cmd.index("-Scenario") + 1] == sc and cmd[cmd.index("-RunId") + 1] == CTX.run_id


# --------------------------------------------------------------------------------- so sánh với kỳ vọng
def _alert(rule, created, **kw):
    return {"alert_id": "a-" + rule, "rule_id": rule, "severity": "medium", "source_label": "DACN", "hostname": "HOST-X",
            "created_at_utc": created.isoformat(), "first_seen_utc": created.isoformat(), "last_seen_utc": created.isoformat(), **kw}


def test_is_fresh_uses_start_time():
    assert demo.is_fresh(_alert("R", T0 + timedelta(seconds=30)), T0)
    assert not demo.is_fresh(_alert("R", T0 - timedelta(hours=1)), T0)
    assert demo.is_fresh({"created_at_utc": "2026-11-30T02:00:10Z"}, T0)


def test_evaluate_pass_fail_and_marker():
    st = demo.STEPS["3"]
    m = CTX.m("RUN")
    old = _alert("DACN-DET-003", T0 - timedelta(hours=2), matched_fields={"target_object": "...\\Run\\" + m})
    assert demo.evaluate(st, [old], T0, m)["verdict"] == "FAIL"
    new = _alert("DACN-DET-003", T0 + timedelta(seconds=20), matched_fields={"target_object": "...\\Run\\" + m})
    r = demo.evaluate(st, [old, new], T0, m)
    assert r["verdict"] == "PASS" and r["marker_in_alert"] is True and len(r["found"]) == 1
    other = _alert("DACN-DET-003", T0 + timedelta(seconds=20), matched_fields={"target_object": "...\\Run\\Other"})
    assert demo.evaluate(st, [other], T0, m)["marker_in_alert"] is False


def test_evaluate_expect_none():
    st = demo.STEPS["1"]
    assert demo.evaluate(st, [], T0, None)["verdict"] == "PASS"
    noisy = [_alert("DACN-DET-202", T0 + timedelta(seconds=5), source_label="Defender")]
    r = demo.evaluate(st, noisy, T0, None)
    assert r["verdict"] == "PASS" and r["other_fresh_alerts"] == ["DACN-DET-202"]
    assert demo.evaluate(st, [_alert("DACN-DET-001", T0 + timedelta(seconds=5))], T0, None)["verdict"] == "FAIL"


def test_alert_of_previous_step_is_not_counted_with_baseline():
    # Lỗi quan sát trên VM 2026-12-13: alert DET-004 của bước 4 có first_seen ~4 s trước khi bước 5 bắt đầu, lọt cửa sổ
    # FRESH_SLACK nên bước 5 (không được có alert) báo FAIL sai. Có ảnh chụp alert trước bước thì không còn tính nhầm.
    st = demo.STEPS["5"]
    prev = _alert("DACN-DET-004", T0 - timedelta(seconds=4), occurrence_count=1)
    assert demo.evaluate(st, [prev], T0, None)["verdict"] == "FAIL"                        # cách cũ (không có ảnh chụp)
    before = demo.baseline([prev])
    assert demo.evaluate(st, [prev], T0, None, before=before)["verdict"] == "PASS"
    bumped = {**prev, "occurrence_count": 2}                                                 # có thêm sự kiện trong bước này
    assert demo.evaluate(st, [bumped], T0, None, before=before)["verdict"] == "FAIL"
    new = _alert("DACN-DET-001", T0 + timedelta(seconds=3), alert_id="a-new")
    assert demo.evaluate(st, [prev, new], T0, None, before=before)["verdict"] == "FAIL"


def test_expected_alert_found_with_baseline():
    st = demo.STEPS["2"]
    old = _alert("DACN-DET-001", T0 - timedelta(seconds=2), occurrence_count=1)
    assert demo.evaluate(st, [old], T0, None, before=demo.baseline([old]))["verdict"] == "FAIL"   # alert cũ không tính
    new = _alert("DACN-DET-001", T0 + timedelta(seconds=2), alert_id="a-2", occurrence_count=1)
    assert demo.evaluate(st, [old, new], T0, None, before=demo.baseline([old]))["verdict"] == "PASS"


def test_report_has_no_hostname(tmp_path):
    r = demo.evaluate(demo.STEPS["2"], [_alert("DACN-DET-001", T0 + timedelta(seconds=5))], T0, None)
    r.update(step="2", title="t", exit_codes=[0], cleanup_ok=None)
    js = demo.write_report([r], CTX, tmp_path)
    text = js.read_text(encoding="utf-8") + js.with_suffix(".md").read_text(encoding="utf-8")
    assert "HOST-X" not in text and "hostname" not in json.loads(js.read_text(encoding="utf-8"))["results"][0]["found"][0]


def test_parse_steps():
    assert demo.parse_steps("a") == demo.SAFE_ALL and "6" not in demo.SAFE_ALL
    assert demo.parse_steps("2, 3") == ["2", "3"]
    assert demo.parse_steps("all") == list(demo.STEPS)
    with pytest.raises(ValueError):
        demo.parse_steps("99")


# --------------------------------------------------------------------------------- dry-run không chạy gì
def test_dry_run_executes_nothing(monkeypatch, capsys):
    def boom(*a, **k):
        raise AssertionError("không được chạy lệnh trong dry-run")
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(demo.urllib.request, "urlopen", boom)
    assert demo.main(["--dry-run", "--steps", "all", "--run-id", "t1"]) == 0
    out = capsys.readouterr().out
    assert "DACN_DEMO_RUN_t1" in out and "DRY_RUN" in out


def test_refuses_non_loopback_api():
    assert demo.main(["--dry-run", "--steps", "1", "--api", "http://10.0.0.5:8765"]) == 2


# --------------------------------------------------------------------------------- bước 9 (ML)
def test_ml_step_runs_only_a_copy_inside_lab_dir_and_cleans_up():
    st = demo.STEPS["9"]
    (cmd,) = st["actions"](CTX)
    assert cmd == [demo.ml_exe_path(CTX)]
    assert demo.ml_exe_path(CTX).startswith(CTX.lab_dir) and "DACN_DEMO_ML_" in cmd[0]
    assert st["prep"] is demo._prep_ml and st["post_after_check"] is demo._clean_ml
    assert "9" not in demo.SAFE_ALL


def test_ml_prep_and_clean_copy_whoami(tmp_path, monkeypatch):
    src = tmp_path / "whoami.exe"; src.write_bytes(b"MZ-test")
    c = demo.Ctx("t9"); c.whoami = str(src); c.lab_dir = str(tmp_path / "dacn_lab")
    demo._prep_ml(c)
    assert Path(demo.ml_exe_path(c)).read_bytes() == b"MZ-test"
    demo._clean_ml(c)
    assert not Path(demo.ml_exe_path(c)).exists()


def _risk(*comps, not_eval=()):
    return {"score": 12.0, "level": "low", "components": list(comps), "not_evaluated": list(not_eval)}


BEH = {"category": "ML_BEHAVIOR", "ml_score": 1.0, "points": 12.0,
       "details": {"explanation": {"features": {"image_path": {"value": "C:\\Users\\secret\\x.exe", "baseline_count": 0, "rarity": 1.0}}}}}


def test_evaluate_ml_disabled_and_missing_process():
    assert demo.evaluate_ml({"ML_BEHAVIOR": False, "ML_STATIC": False}, _risk())["verdict"] == "FAIL"
    assert demo.evaluate_ml({"ML_BEHAVIOR": True}, None)["verdict"] == "FAIL"


def test_evaluate_ml_behavior_scored_pass_without_leaking_values():
    r = demo.evaluate_ml({"ML_BEHAVIOR": True, "ML_STATIC": False}, _risk(BEH))
    assert r["verdict"] == "PASS" and r["ml"]["ML_BEHAVIOR"]["ml_score"] == 1.0
    assert "secret" not in json.dumps(r)
    assert r["ml"]["ML_BEHAVIOR"]["features"]["image_path"] == {"baseline_count": 0, "rarity": 1.0}


def test_evaluate_ml_static_insufficient_is_partial_and_pending_waits():
    ne = [{"source": "ML_STATIC", "reason": "DEPENDENCY_MISSING"}]
    r = demo.evaluate_ml({"ML_BEHAVIOR": True, "ML_STATIC": True}, _risk(BEH, not_eval=ne))
    assert r["verdict"] == "PARTIAL" and r["ml"]["ML_STATIC"] == {"status": "INSUFFICIENT_TELEMETRY", "reason": "DEPENDENCY_MISSING"}
    r2 = demo.evaluate_ml({"ML_BEHAVIOR": True}, _risk())
    assert r2["verdict"] == "FAIL" and r2["ml_done"] is False


# ------------------------------------------------------------------------- API chậm không làm dừng trình demo
# Lỗi quan sát trên Windows 10 VM 2026-12-14: ngay sau khi khởi động, core bận nạp hàng nghìn sự kiện tồn đọng, một lần gọi
# /investigation/process-search quá 20 s và TimeoutError làm cả trình demo dừng (traceback).
def test_api_get_turns_timeout_into_transient_api_error(monkeypatch):
    def slow(*a, **k):
        raise TimeoutError("timed out")
    monkeypatch.setattr(demo.urllib.request, "urlopen", slow)
    with pytest.raises(demo.ApiError) as e:
        demo.Api("http://127.0.0.1:1", "t").get("/health")
    assert e.value.status == 0 and "timed out" in str(e.value)


class _FlakyApi:
    """Lần gọi đầu tới mỗi đường dẫn trong `flaky` bị quá thời gian, các lần sau trả dữ liệu."""
    def __init__(self, routes, flaky):
        self.routes, self.flaky, self.calls = routes, set(flaky), []

    def get(self, path, **params):
        self.calls.append(path)
        if path in self.flaky:
            self.flaky.discard(path)
            raise demo.ApiError(0, "timed out")
        r = self.routes[path]
        return r() if callable(r) else r


def test_wait_and_evaluate_survives_transient_timeout(monkeypatch):
    monkeypatch.setattr(demo.time, "sleep", lambda s: None)
    alert = _alert("DACN-DET-001", T0 + timedelta(seconds=3), occurrence_count=1)
    api = _FlakyApi({"/alerts": {"items": [alert]}, "/health": {"core": {}}}, flaky={"/alerts"})
    r = demo.wait_and_evaluate(api, demo.STEPS["2"], T0, None, timeout=60, quiet_wait=5, before={})
    assert r["verdict"] == "PASS" and api.calls.count("/alerts") >= 2


def test_ml_wait_survives_transient_timeout(monkeypatch):
    monkeypatch.setattr(demo.time, "sleep", lambda s: None)
    proc = {"hostname": "HOST-X", "process_guid": "g1"}
    risk = {"components": [{"category": "ML_STATIC", "ml_score": 0.01, "points": 0.0, "details": {}}],
            "not_evaluated": [], "score": 0.0, "level": "NONE"}
    api = _FlakyApi({"/health": {"core": {"ml": {"enabled": {"ML_STATIC": True, "ML_BEHAVIOR": False}}}},
                     "/investigation/process-search": {"items": [proc]}, "/risk/process": risk,
                     "/alerts": {"items": []}}, flaky={"/investigation/process-search"})
    r = demo.ml_wait(api, CTX, T0, timeout=60)
    assert r["verdict"] == "PASS" and api.calls.count("/investigation/process-search") >= 2

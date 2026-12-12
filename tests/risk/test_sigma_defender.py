"""Rule Sigma logsource windefend được xếp vào nhóm EXTERNAL_AV và gộp với rule Defender của DACN bắt cùng Event ID
(config rủi ro v7, người dùng duyệt 2026-12-12). Căn cứ VM 2026-12-12: EICAR sinh DET-201 và Sigma
`Windows Defender Threat Detected`, cùng một sự kiện 1116 bị tính hai lần. Dữ liệu SYNTHETIC."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from alerts.store import AlertStore
from detection.loader import load_rules
from pipeline.silver_store import SilverStore
from risk.config import RiskConfigError, load_risk_config
from risk.service import RiskService

ROOT = Path(__file__).resolve().parents[2]
T0 = datetime(2026, 1, 1, 10, tzinfo=timezone.utc)
HOST = "LABHOST"


def sigma_rule(rid, event_ids, level="high", kind="defender"):
    return {"rule_id": rid, "type": "sigma", "detection_source": "SIGMA",
            "sigma": {"logsource": {"product": "windows", "service": "windefend"},
                      "dacn_logsource": {"kind": kind, "event_ids": event_ids}}}


@pytest.fixture
def env(tmp_path):
    st = SilverStore(tmp_path / "s.duckdb")
    rules = {**load_rules(), "DACN-SIG-57b649ef": sigma_rule("DACN-SIG-57b649ef", [1116, 1117]),
             "DACN-SIG-b28e58e4": sigma_rule("DACN-SIG-b28e58e4", [5001]),
             "DACN-SIG-92626ddd": {"rule_id": "DACN-SIG-92626ddd", "type": "sigma",
                                   "sigma": {"dacn_logsource": {"kind": "process_creation", "event_ids": [1]}}}}
    return st, AlertStore(st.con), rules


def add(store, key, rule_id, sev, source, t=T0):
    return store.insert_alert(detection_dedup_key=key, group_key=key, first_seen_utc=t, last_seen_utc=t,
                              detection_source=source, rule_id=rule_id, rule_version=1, rule_name=rule_id, severity=sev,
                              severity_reason="synthetic", hostname=HOST, process_guid=None, contributing_event_ids=[])


def svc(env, cfg=None):
    st, _, rules = env
    return RiskService(st.con, rules, cfg or load_risk_config())


def test_config_v7(env):
    cfg = load_risk_config()
    assert cfg.version == 7 and cfg.data["sigma_defender_as_external_av"] is True
    assert cfg.data["changelog"][-1]["version"] == 7


def test_eicar_counted_once(env):
    _, store, _ = env
    add(store, "d201", "DACN-DET-201", "medium", "EXTERNAL_DEFENDER")
    add(store, "s", "DACN-SIG-57b649ef", "high", "SIGMA", T0 + timedelta(seconds=5))
    r = svc(env).host(HOST)
    assert set(r["categories"]) == {"EXTERNAL_AV"}
    assert r["score"] == 45 and r["diversity_bonus"] == 0          # trước v7: EXTERNAL_AV 25 + SIGMA 40 = 65
    assert r["dedup"]["DACN-DET-201"]["occurrences"] == 2
    sig = next(c for c in r["components"] if c["label"].startswith("DACN-SIG-57b649ef"))
    assert sig["category"] == "EXTERNAL_AV" and sig["group_key"] == "DACN-DET-201"
    assert "windefend" in sig["details"]["risk_group"]


def test_rtp_disabled_grouped_with_det202(env):
    _, store, _ = env
    add(store, "d202", "DACN-DET-202", "high", "EXTERNAL_DEFENDER")
    add(store, "s", "DACN-SIG-b28e58e4", "high", "SIGMA", T0 + timedelta(seconds=5))
    r = svc(env).host(HOST)
    assert r["score"] == 45 and r["dedup"]["DACN-DET-202"]["occurrences"] == 2


def test_non_defender_sigma_stays_sigma(env):
    _, store, _ = env
    add(store, "s", "DACN-SIG-92626ddd", "low", "SIGMA")
    assert set(svc(env).host(HOST)["categories"]) == {"SIGMA"}


def test_can_be_disabled(env, tmp_path):
    raw = yaml.safe_load((ROOT / "config/risk-scoring.yaml").read_text(encoding="utf-8"))
    raw["sigma_defender_as_external_av"] = False
    p = tmp_path / "r.yaml"
    p.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    _, store, _ = env
    add(store, "d201", "DACN-DET-201", "medium", "EXTERNAL_DEFENDER")
    add(store, "s", "DACN-SIG-57b649ef", "high", "SIGMA", T0 + timedelta(seconds=5))
    r = svc(env, load_risk_config(p)).host(HOST)
    assert set(r["categories"]) == {"EXTERNAL_AV", "SIGMA"} and r["score"] == 25 + 40 + 10


def test_must_be_bool(tmp_path):
    raw = yaml.safe_load((ROOT / "config/risk-scoring.yaml").read_text(encoding="utf-8"))
    raw["sigma_defender_as_external_av"] = "yes"
    p = tmp_path / "r.yaml"
    p.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    with pytest.raises(RiskConfigError, match="sigma_defender_as_external_av"):
        load_risk_config(p)

"""Phương án A (config rủi ro v5, người dùng duyệt 2026-12-12): mỗi rule_id chỉ tính alert có điểm cao nhất trong
một chủ thể; thưởng đa dạng nhân hệ số allowlist khi mọi thành phần được tính đều thuộc tiến trình trong allowlist.
Dữ liệu SYNTHETIC; trọng số là heuristic chưa hiệu chỉnh."""
from pathlib import Path

import pytest
import yaml

from risk.config import RiskConfigError, load_risk_config
from risk.scoring import Component, score_components

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def cfg():
    return load_risk_config()


def a(cat, sev, rule, ref, **kw):
    return Component(category=cat, ref_type="alert", ref_id=ref, severity=sev, group_key=rule, **kw)


def test_config_v5_enables_rule_dedup(cfg):
    assert cfg.version >= 5 and cfg.status == "heuristic_uncalibrated"
    assert cfg.data["rule_dedup"] is True
    assert any(e["version"] == 5 for e in cfg.data["changelog"])


def test_repeated_rule_counts_once(cfg):
    # 5 alert DET-203 trên cùng chủ thể (nhiễu Import-Module quan sát trên VM 2026-11-28)
    r = score_components([a("RULE", "medium", "DACN-DET-203", f"x{i}") for i in range(5)], cfg)
    assert r["score"] == 25 and r["level"] == "low"
    counted = [c for c in r["components"] if c["points"] > 0]
    dups = [c for c in r["components"] if c["duplicate_of"]]
    assert len(counted) == 1 and len(dups) == 4
    assert all(c["duplicate_of"] == "x0" and "DACN-DET-203" in c["reason"] for c in dups)
    assert r["dedup"] == {"DACN-DET-203": {"kept": "x0", "occurrences": 5}}


def test_highest_points_alert_is_kept(cfg):
    # DET-202 severity_by: 5007 low, 5001 high -> giữ alert high
    r = score_components([a("EXTERNAL_AV", "low", "DACN-DET-202", "lo"),
                          a("EXTERNAL_AV", "high", "DACN-DET-202", "hi")], cfg)
    assert r["score"] == 45
    assert {c["ref_id"]: c["duplicate_of"] for c in r["components"]} == {"lo": "hi", "hi": None}


def test_different_rules_still_add_up(cfg):
    r = score_components([a("RULE", "medium", "DACN-DET-001", "1"), a("RULE", "medium", "DACN-DET-003", "2"),
                          a("RULE", "medium", "DACN-DET-003", "3")], cfg)
    assert r["score"] == 50


def test_excluded_alert_is_not_kept_over_included(cfg):
    r = score_components([a("RULE", "high", "DACN-DET-001", "fp", included=False, exclude_reason="FALSE_POSITIVE"),
                          a("RULE", "medium", "DACN-DET-001", "ok")], cfg)
    assert r["score"] == 25
    assert next(c for c in r["components"] if c["ref_id"] == "ok")["duplicate_of"] is None


def test_components_without_group_key_are_not_deduped(cfg):
    comps = [Component(category="RULE", ref_type="alert", ref_id=str(i), severity="medium") for i in range(3)]
    assert score_components(comps, cfg)["score"] == 60


def test_vm_noise_case_host_no_longer_critical(cfg):
    # host: 5× DET-203 + 1 DET-201: v4 = 60 + 25 + 10 = 95 critical; v5 = 25 + 25 + 10 = 60 high
    comps = [a("RULE", "medium", "DACN-DET-203", f"s{i}") for i in range(5)]
    comps.append(a("EXTERNAL_AV", "medium", "DACN-DET-201", "d1"))
    r = score_components(comps, cfg)
    assert r["score"] == 60 and r["level"] == "high" and r["diversity_bonus"] == 10


def test_bonus_scaled_when_everything_allowlisted(cfg):
    al = "hash trong allowlist cục bộ"
    r = score_components([a("RULE", "medium", "DACN-DET-001", "1", allowlist_reason=al),
                          a("CORRELATION", "high", "DACN-DET-010", "2", allowlist_reason=al)], cfg)
    # 7.5 + 16.2 + 10 × 0.3 = 26.7
    assert r["diversity_bonus"] == pytest.approx(3.0) and r["score"] == pytest.approx(26.7) and r["level"] == "low"


def test_bonus_not_scaled_when_some_component_not_allowlisted(cfg):
    r = score_components([a("RULE", "medium", "DACN-DET-001", "1", allowlist_reason="x"),
                          a("CORRELATION", "high", "DACN-DET-010", "2")], cfg)
    assert r["diversity_bonus"] == 10


def test_dedup_can_be_disabled_in_config(tmp_path):
    raw = yaml.safe_load((ROOT / "config/risk-scoring.yaml").read_text(encoding="utf-8"))
    raw["rule_dedup"] = False
    p = tmp_path / "r.yaml"
    p.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    c = load_risk_config(p)
    r = score_components([a("RULE", "medium", "DACN-DET-203", f"x{i}") for i in range(3)], c)
    assert r["score"] == 60 and r["dedup"] == {}


def test_rule_dedup_must_be_bool(tmp_path):
    raw = yaml.safe_load((ROOT / "config/risk-scoring.yaml").read_text(encoding="utf-8"))
    raw["rule_dedup"] = "yes"
    p = tmp_path / "r.yaml"
    p.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    with pytest.raises(RiskConfigError, match="rule_dedup"):
        load_risk_config(p)

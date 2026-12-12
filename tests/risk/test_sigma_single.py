"""Phương án S-a (config rủi ro v6, người dùng duyệt 2026-12-12): trong một chủ thể chỉ tính MỘT alert Sigma, alert có
điểm cao nhất. Căn cứ lượt chạy VM 2026-12-12: một `reg add ...\\Run` sinh DET-003 + 3 rule Sigma, tiến trình lên 65 high.
Dữ liệu SYNTHETIC; trọng số heuristic chưa hiệu chỉnh."""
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


def vm_step3():
    return [a("RULE", "medium", "DACN-DET-003", "det003"),
            a("SIGMA", "medium", "DACN-SIG-de587dce", "s1"),
            a("SIGMA", "medium", "DACN-SIG-24357373", "s2"),
            a("SIGMA", "medium", "DACN-SIG-20f0ee37", "s3")]


def test_config_v6_enables_sigma_single(cfg):
    assert cfg.version >= 6 and cfg.status == "heuristic_uncalibrated"
    assert cfg.data["sigma_single_per_subject"] is True
    assert any(e["version"] == 6 for e in cfg.data["changelog"])


def test_vm_case_reg_run_is_medium_not_high(cfg):
    r = score_components(vm_step3(), cfg)
    assert r["score"] == 50 and r["level"] == "medium"
    assert r["categories"]["SIGMA"]["raw"] == 25
    dups = [c for c in r["components"] if c["duplicate_of"]]
    assert {c["ref_id"] for c in dups} == {"s2", "s3"} and all(c["duplicate_of"] == "s1" for c in dups)
    assert all("một alert Sigma" in c["reason"] for c in dups)
    assert r["dedup"]["SIGMA"] == {"kept": "s1", "occurrences": 3}


def test_highest_sigma_is_kept(cfg):
    r = score_components([a("SIGMA", "low", "DACN-SIG-1", "lo"), a("SIGMA", "high", "DACN-SIG-2", "hi")], cfg)
    assert r["score"] == 40 and next(c for c in r["components"] if c["ref_id"] == "lo")["duplicate_of"] == "hi"  # trần SIGMA 40


def test_sigma_still_adds_to_dacn_rule(cfg):
    r = score_components([a("RULE", "medium", "DACN-DET-001", "r"), a("SIGMA", "medium", "DACN-SIG-1", "s")], cfg)
    assert r["score"] == 50 and r["diversity_bonus"] == 0


def test_other_categories_unaffected(cfg):
    r = score_components([a("RULE", "medium", "DACN-DET-001", "1"), a("RULE", "medium", "DACN-DET-003", "2")], cfg)
    assert r["score"] == 50


def test_can_be_disabled(tmp_path):
    raw = yaml.safe_load((ROOT / "config/risk-scoring.yaml").read_text(encoding="utf-8"))
    raw["sigma_single_per_subject"] = False
    p = tmp_path / "r.yaml"
    p.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    r = score_components(vm_step3(), load_risk_config(p))
    assert r["score"] == 65 and "SIGMA" not in r["dedup"]


def test_must_be_bool(tmp_path):
    raw = yaml.safe_load((ROOT / "config/risk-scoring.yaml").read_text(encoding="utf-8"))
    raw["sigma_single_per_subject"] = 1
    p = tmp_path / "r.yaml"
    p.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    with pytest.raises(RiskConfigError, match="sigma_single_per_subject"):
        load_risk_config(p)

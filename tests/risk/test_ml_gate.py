"""Cổng tin cậy ML (config rủi ro v4, phương án M3, người dùng duyệt 2026-12-12). Dữ liệu SYNTHETIC.
Ngưỡng và điểm là heuristic chưa hiệu chỉnh; test chỉ kiểm tra công thức, không đo chất lượng mô hình."""
from pathlib import Path

import pytest
import yaml

from risk.config import RiskConfigError, load_risk_config
from risk.scoring import Component, ml_points, score_components

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def cfg():
    return load_risk_config()


def ml(cat, s, **kw):
    return Component(category=cat, ref_type="ml_signal", ref_id=f"{cat}-{s}", ml_score=s, **kw)


def rule(sev, **kw):
    return Component(category="RULE", ref_type="alert", ref_id=f"R-{sev}", severity=sev, **kw)


def write(tmp_path, raw):
    p = tmp_path / "r.yaml"
    p.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    return p


def raw_cfg():
    return yaml.safe_load((ROOT / "config/risk-scoring.yaml").read_text(encoding="utf-8"))


def test_config_v4_has_ml_gate(cfg):
    assert cfg.version >= 4 and cfg.status == "heuristic_uncalibrated"  # v5 (2026-12-12) giữ nguyên ml_gate
    g = cfg.data["ml_gate"]
    assert g == {"min_score": 0.5, "confident_score": 0.9,
                 "confident_points": {"ML_STATIC": 30, "ML_BEHAVIOR": 20}, "ml_only_cap": 59}
    assert cfg.data["category_caps"]["ML_STATIC"] == 30 and cfg.data["category_caps"]["ML_BEHAVIOR"] == 20
    assert any(e["version"] == 4 for e in cfg.data["changelog"])


@pytest.mark.parametrize("s,band,pts", [(0.0, "BELOW_MIN", 0.0), (0.49, "BELOW_MIN", 0.0), (0.5, "GRADED", 0.0),
                                        (0.7, "GRADED", 6.0), (0.8, "GRADED", 9.0), (0.9, "CONFIDENT", 30.0),
                                        (1.0, "CONFIDENT", 30.0)])
def test_ml_points_bands_static(cfg, s, band, pts):
    p, b, why = ml_points("ML_STATIC", s, cfg)
    assert b == band and p == pytest.approx(pts) and why


def test_ml_points_behavior_confident_is_20(cfg):
    assert ml_points("ML_BEHAVIOR", 0.95, cfg)[0] == 20


def test_confident_static_alone_reaches_medium_with_reason(cfg):
    r = score_components([ml("ML_STATIC", 0.95)], cfg)
    assert r["score"] == 30 and r["level"] == "medium"
    c = r["components"][0]
    assert c["points"] == 30 and c["ml_band"] == "CONFIDENT" and "ngưỡng tin cậy" in c["reason"]
    assert r["diversity_bonus"] == 0 and r["ml_only_cap_applied"] is False


def test_below_min_ml_counts_zero_but_stays_explained(cfg):
    r = score_components([ml("ML_STATIC", 0.3)], cfg)
    assert r["score"] == 0 and r["level"] == "NONE"
    assert r["components"][0]["ml_band"] == "BELOW_MIN" and "dưới ngưỡng tối thiểu" in r["components"][0]["reason"]


def test_ml_only_never_reaches_high(cfg):
    r = score_components([ml("ML_STATIC", 0.99), ml("ML_BEHAVIOR", 0.99)], cfg)
    # 30 + 20 + thưởng 10 (hai cơ chế ML tin cậy) = 60 -> trần chỉ-ML 59
    assert r["diversity_bonus"] == 10 and r["score"] == 59 and r["level"] == "medium"
    assert r["ml_only_cap_applied"] is True


def test_confident_ml_counts_as_mechanism_with_rule(cfg):
    r = score_components([rule("medium"), ml("ML_STATIC", 0.95)], cfg)
    assert r["diversity_bonus"] == 10 and r["score"] == 25 + 30 + 10 and r["level"] == "high"
    assert r["ml_only_cap_applied"] is False


def test_graded_ml_adds_points_but_no_bonus(cfg):
    r = score_components([rule("low"), ml("ML_STATIC", 0.8)], cfg)
    assert r["diversity_bonus"] == 0 and r["score"] == pytest.approx(19.0)


def test_rules_without_ml_unchanged(cfg):
    r = score_components([rule("medium"), Component(category="RULE", ref_type="alert", ref_id="R2", severity="medium")], cfg)
    assert r["score"] == 50 and r["ml_only_cap_applied"] is False


def test_allowlist_applies_to_confident_ml(cfg):
    r = score_components([ml("ML_STATIC", 0.95, allowlist_reason="hash trong allowlist")], cfg)
    assert r["score"] == pytest.approx(9.0) and r["level"] == "low"


def test_excluded_confident_ml_gives_no_bonus(cfg):
    r = score_components([rule("medium"), ml("ML_STATIC", 0.95, included=False, exclude_reason="x")], cfg)
    assert r["diversity_bonus"] == 0 and r["score"] == 25


@pytest.mark.parametrize("patch,msg", [
    ({"min_score": 0.9, "confident_score": 0.5}, "min_score"),
    ({"ml_only_cap": 60}, "ml_only_cap"),
    ({"confident_points": {"ML_STATIC": 5, "ML_BEHAVIOR": 20}}, "confident_points"),
])
def test_gate_validation(tmp_path, patch, msg):
    raw = raw_cfg()
    raw["ml_gate"] = {**raw["ml_gate"], **patch}
    with pytest.raises(RiskConfigError, match=msg):
        load_risk_config(write(tmp_path, raw))


def test_category_cap_must_hold_confident_points(tmp_path):
    raw = raw_cfg()
    raw["category_caps"]["ML_STATIC"] = 12
    with pytest.raises(RiskConfigError, match="category_caps"):
        load_risk_config(write(tmp_path, raw))


def test_missing_gate_rejected(tmp_path):
    raw = raw_cfg()
    raw.pop("ml_gate")
    with pytest.raises(RiskConfigError):
        load_risk_config(write(tmp_path, raw))

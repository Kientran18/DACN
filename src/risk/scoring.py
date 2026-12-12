"""Công thức điểm rủi ro tổng hợp (thuần, không I/O). Mọi điểm đều truy được về thành phần, nguồn, trọng số, lý do.

score = min(100, Σ_nhóm min(Σ điểm_thành_phần, trần_nhóm) + thưởng_đa_dạng); nếu chỉ có ML: min(score, ml_only_cap)
điểm_thành_phần = điểm_gốc × trọng_số_nhóm × hệ_số_allowlist (0 nếu bị loại có lý do)
  điểm_gốc: alert → severity_points[severity]; tín hiệu ML → ml_points() theo cổng tin cậy (config v4):
    < min_score → 0; [min_score, confident_score) → ml_max_points × tỷ lệ; ≥ confident_score → confident_points
thưởng_đa_dạng = min(max, per_extra_category × (số cơ chế độc lập có điểm > 0 − 1));
  ML chỉ được tính là cơ chế độc lập khi có tín hiệu ≥ confident_score
Heuristic chưa hiệu chỉnh. Kết quả KHÔNG kích hoạt response (triggers_response luôn False)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .config import CATEGORIES, DIVERSITY_GROUP, LEVELS, ML_CATEGORIES, RiskConfig


@dataclass
class Component:
    category: str                       # RULE | CORRELATION | IOC | STATIC | EXTERNAL_AV | SIGMA | ML_STATIC | ML_BEHAVIOR
    ref_type: str                       # alert | ml_signal
    ref_id: str
    label: str = ""
    severity: Optional[str] = None      # với alert
    ml_score: Optional[float] = None    # với tín hiệu ML, trong [0,1]
    included: bool = True
    exclude_reason: str = ""
    allowlist_reason: str = ""          # khác rỗng => áp hệ số allowlist
    observed_at: Optional[object] = None
    hostname: Optional[str] = None
    process_guid: Optional[str] = None
    details: Dict[str, object] = field(default_factory=dict)


def _r(x: float) -> float:
    return round(float(x), 4)


def _level(score: float, cfg: RiskConfig) -> str:
    th, out = cfg.data["level_thresholds"], "NONE"
    for lv in LEVELS:
        if score >= th[lv]:
            out = lv
    return out


def ml_points(category: str, ml_score: float, cfg: RiskConfig) -> Tuple[float, str, str]:
    """Điểm gốc của một tín hiệu ML theo cổng tin cậy. Trả (điểm, vùng BELOW_MIN|GRADED|CONFIDENT, lý do)."""
    d, s = cfg.data, float(ml_score)
    g = d["ml_gate"]
    lo, hi, top = g["min_score"], g["confident_score"], d["ml_max_points"][category]
    if s >= hi:
        pts = g["confident_points"][category]
        return float(pts), "CONFIDENT", f"điểm ML={_r(s)} ≥ ngưỡng tin cậy {hi} → {pts} điểm"
    if s >= lo:
        pts = top * (s - lo) / (hi - lo)
        return pts, "GRADED", f"điểm ML={_r(s)} trong vùng [{lo}, {hi}) → {top} × ({_r(s)} − {lo}) / {_r(hi - lo)}"
    return 0.0, "BELOW_MIN", f"điểm ML={_r(s)} dưới ngưỡng tối thiểu {lo} → 0 điểm"


def explain(c: Component, cfg: RiskConfig) -> dict:
    if c.category not in CATEGORIES:
        raise ValueError(f"nhóm không hỗ trợ: {c.category}")
    d = cfg.data
    if c.category in ML_CATEGORIES:
        if c.ml_score is None or not 0.0 <= float(c.ml_score) <= 1.0:
            raise ValueError("tín hiệu ML phải có ml_score trong [0,1]; không chấm được thì để ở not_evaluated")
        base, band, why = ml_points(c.category, c.ml_score, cfg)
        why += " (mô hình nháp, ngưỡng heuristic chưa hiệu chỉnh)"
    else:
        band = None
        if c.severity not in d["severity_points"]:
            raise ValueError(f"severity không hợp lệ: {c.severity}")
        base = float(d["severity_points"][c.severity])
        why = f"severity={c.severity} do rule gán"
    weight = d["weights"][c.category]
    factor = d["allowlist_factor"] if c.allowlist_reason else 1.0
    points = base * weight * factor if c.included else 0.0
    why += f"; trọng số {c.category}={weight}"
    if c.allowlist_reason:
        why += f"; × {factor} vì {c.allowlist_reason}"
    if not c.included:
        why += f"; KHÔNG tính: {c.exclude_reason}"
    return {"category": c.category, "ref_type": c.ref_type, "ref_id": c.ref_id, "label": c.label,
            "severity": c.severity, "ml_score": c.ml_score, "ml_band": band, "base_points": _r(base), "weight": weight,
            "allowlist_factor": factor, "points": _r(points), "included": c.included, "reason": why,
            "observed_at": c.observed_at.isoformat() if hasattr(c.observed_at, "isoformat") else c.observed_at,
            "hostname": c.hostname, "process_guid": c.process_guid, "details": c.details}


def score_components(components: List[Component], cfg: RiskConfig, *, not_evaluated: Optional[List[dict]] = None,
                     data_gaps: Optional[List[dict]] = None) -> dict:
    d = cfg.data
    rows = [explain(c, cfg) for c in components]
    cats: Dict[str, dict] = {}
    for row in rows:
        cats.setdefault(row["category"], {"raw": 0.0, "capped": 0.0, "cap": d["category_caps"][row["category"]]})
        cats[row["category"]]["raw"] = _r(cats[row["category"]]["raw"] + row["points"])
    for v in cats.values():
        v["capped"] = _r(min(v["raw"], v["cap"]))
    # SIGMA và RULE gộp thành một nhóm (DIVERSITY_GROUP): cùng là rule trên cùng telemetry, không độc lập.
    # ML chỉ là cơ chế độc lập khi có tín hiệu đã tính, vượt ngưỡng tin cậy (ml_band CONFIDENT, điểm > 0).
    confident_ml = {r["category"] for r in rows if r["ml_band"] == "CONFIDENT" and r["points"] > 0}
    non_ml = {DIVERSITY_GROUP.get(k, k) for k, v in cats.items() if k not in ML_CATEGORIES and v["capped"] > 0}
    independent = sorted(non_ml | confident_ml)
    bonus = min(d["diversity_bonus"]["max"], d["diversity_bonus"]["per_extra_category"] * max(0, len(independent) - 1))
    total = min(100.0, sum(v["capped"] for v in cats.values()) + bonus)
    ml_only_cap = d["ml_gate"]["ml_only_cap"]
    ml_only_cap_applied = not non_ml and total > ml_only_cap
    score = _r(min(total, ml_only_cap) if ml_only_cap_applied else total)
    not_evaluated, data_gaps = list(not_evaluated or []), list(data_gaps or [])
    return {"score": score, "level": _level(score, cfg), "categories": cats, "diversity_bonus": bonus,
            "ml_only_cap_applied": ml_only_cap_applied,
            "components": rows, "not_evaluated": not_evaluated, "data_gaps": data_gaps,
            "completeness": "PARTIAL" if (not_evaluated or data_gaps) else "FULL",
            "config": cfg.summary(), "triggers_response": False,
            "formula": "min(100, Σ_nhóm min(Σ điểm, trần) + thưởng đa dạng (ML chỉ tính khi vượt ngưỡng tin cậy; "
                       "SIGMA và RULE tính là một)); chỉ có ML thì tối đa ml_only_cap; điểm = gốc × trọng số × hệ số "
                       "allowlist; điểm gốc ML theo cổng tin cậy (ml_gate)"}

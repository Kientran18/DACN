"""Đo điểm ML_STATIC (EMBER2024, NHÁP) trên các tệp PE COI LÀ LÀNH TÍNH của VM, để kiểm tra cổng tin cậy ML
của điểm rủi ro (config/risk-scoring.yaml v4, ml_gate).

CHỈ ĐỌC: không ghi DB, không tạo alert, không response. Chỉ đo BÁO NHẦM trên tệp được cho là lành tính theo thư mục
(chưa xác minh từng tệp); KHÔNG đo khả năng phát hiện; KHÔNG phải chất lượng phát hiện của DACN.

Mặc định báo cáo KHÔNG chứa đường dẫn (có thể lộ tên máy, tên người dùng); chỉ có sha256, loại tệp, điểm.
--show-paths chỉ để xem tại chỗ trên VM, không chia sẻ báo cáo có đường dẫn.

Ví dụ (PowerShell, từ thư mục gốc repository, cần lightgbm + thrember):
  python scripts/ml/measure_ml_static_benign.py --dir C:\\Windows\\System32 --dir "C:\\Program Files" `
      --max-files 3000 --out ml_static_benign_report.json
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from detection.ml.static_scorer import (DEFAULT_MAX_BYTES, SCORED, StaticScorer,  # noqa: E402
                                        StaticScorerConfig)
from risk.config import LEVELS, RiskConfig, load_risk_config  # noqa: E402
from risk.scoring import ml_points  # noqa: E402

TOOL_VERSION = "measure-ml-static-benign/1"
PE_SUFFIXES = {".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".drv", ".efi"}
NOTE = ("Tệp COI LÀ lành tính theo thư mục, chưa xác minh từng tệp; chỉ đo báo nhầm; không đo khả năng phát hiện; "
        "không phải chất lượng phát hiện của DACN. Một lần chạy trên một máy.")


def iter_files(dirs: Sequence[Path], *, all_files: bool = False) -> Iterable[Path]:
    """Duyệt theo thứ tự xác định, không theo symlink thư mục, bỏ qua thư mục không đọc được."""
    for d in dirs:
        for cur, subdirs, names in os.walk(d, followlinks=False, onerror=lambda e: None):
            subdirs.sort()
            for n in sorted(names):
                p = Path(cur) / n
                if all_files or p.suffix.lower() in PE_SUFFIXES:
                    yield p


def wilson95(k: int, n: int) -> Optional[List[float]]:
    if n == 0:
        return None
    z, ph = 1.96, k / n
    den = 1 + z * z / n
    mid = (ph + z * z / (2 * n)) / den
    half = z * math.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n)) / den
    return [round(max(0.0, mid - half), 6), round(min(1.0, mid + half), 6)]


def _pct(sorted_vals: List[float], q: float) -> Optional[float]:
    if not sorted_vals:
        return None
    i = min(len(sorted_vals) - 1, max(0, math.ceil(q * len(sorted_vals)) - 1))
    return round(sorted_vals[i], 6)


def _level(points: float, cfg: RiskConfig) -> str:
    out = "NONE"
    for lv in LEVELS:
        if points >= cfg.data["level_thresholds"][lv]:
            out = lv
    return out


def measure(dirs: Sequence[Path], scorer: StaticScorer, cfg: RiskConfig, *, max_files: Optional[int] = None,
            top: int = 20, show_paths: bool = False, all_files: bool = False) -> dict:
    gate = cfg.data["ml_gate"]
    seen, truncated, by_sha, not_scored = 0, False, {}, Counter()
    not_scored_kind: dict = {}
    for p in iter_files(dirs, all_files=all_files):
        if max_files is not None and seen >= max_files:
            truncated = True
            break
        seen += 1
        r = scorer.score_file(p)
        key = r.sha256 or f"nosha:{seen}"
        if key in by_sha:                       # cùng nội dung ở nhiều nơi: đếm một lần
            continue
        by_sha[key] = (r, p)
        if r.status != SCORED:
            not_scored[r.reason or "UNKNOWN"] += 1
            not_scored_kind.setdefault(r.file_kind or "unknown", Counter())[r.reason or "UNKNOWN"] += 1

    rows = []
    for sha, (r, p) in by_sha.items():
        if r.status != SCORED:
            continue
        pts, band, _ = ml_points("ML_STATIC", r.score, cfg)
        rows.append({"sha256": sha, "file_kind": r.file_kind, "score": round(r.score, 6), "band": band,
                     "ml_only_points": round(pts, 4), "ml_only_level": _level(pts, cfg),
                     "model_version": r.model_version, **({"path": str(p)} if show_paths else {})})

    by_kind = {}
    for kind in sorted({r["file_kind"] for r in rows}):
        vals = sorted(r["score"] for r in rows if r["file_kind"] == kind)
        n = len(vals)
        ge_min = sum(v >= gate["min_score"] for v in vals)
        ge_conf = sum(v >= gate["confident_score"] for v in vals)
        by_kind[kind] = {"count": n, "p50": _pct(vals, .5), "p90": _pct(vals, .9), "p99": _pct(vals, .99),
                         "max": vals[-1], "ge_min_score": ge_min, "ge_confident_score": ge_conf,
                         "confident_wilson95": wilson95(ge_conf, n),
                         "model_versions": sorted({r["model_version"] for r in rows if r["file_kind"] == kind})}
    n_all = len(rows)
    n_conf = sum(r["band"] == "CONFIDENT" for r in rows)
    rows.sort(key=lambda r: (-r["score"], r["sha256"]))
    return {
        "tool": TOOL_VERSION, "note": NOTE,
        "risk_config": {"version": cfg.version, "status": cfg.status, "sha256": cfg.sha256},
        "gate": gate, "dirs_count": len(dirs), "max_files": max_files, "truncated": truncated,
        "files_seen": seen, "unique_files": len(by_sha), "not_scored": dict(sorted(not_scored.items())),
        "not_scored_by_kind": {k: dict(sorted(v.items())) for k, v in sorted(not_scored_kind.items())},
        "scored": {"total": n_all, "by_kind": by_kind,
                   "bands": {b: sum(r["band"] == b for r in rows) for b in ("BELOW_MIN", "GRADED", "CONFIDENT")
                             if any(r["band"] == b for r in rows)},
                   "ml_only_level": dict(sorted(Counter(r["ml_only_level"] for r in rows).items())),
                   "confident": {"count": n_conf, "rate": round(n_conf / n_all, 6) if n_all else None,
                                 "wilson95": wilson95(n_conf, n_all)}},
        "top": rows[:max(0, top)],
        "paths_included": bool(show_paths),
    }


def build_scorer(args) -> StaticScorer:
    cfg = StaticScorerConfig(allowed_dirs=[Path(d).resolve() for d in args.dir], models_root=Path(args.models_root),
                             max_bytes=args.max_bytes)
    return StaticScorer(cfg)


def main(argv: Optional[Sequence[str]] = None) -> int:
    from common.console import force_utf8_stdio
    force_utf8_stdio()
    ap = argparse.ArgumentParser(description="Đo điểm ML_STATIC trên tệp coi là lành tính (chỉ đọc, NHÁP)")
    ap.add_argument("--dir", action="append", required=True, help="thư mục tệp coi là lành tính (lặp lại được)")
    ap.add_argument("--models-root", default=str(ROOT / "models" / "ember2024"))
    ap.add_argument("--risk-config", default=None, help="mặc định config/risk-scoring.yaml")
    ap.add_argument("--max-files", type=int, default=3000)
    ap.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    ap.add_argument("--top", type=int, default=20, help="số tệp điểm cao nhất ghi vào báo cáo (sha256, không đường dẫn)")
    ap.add_argument("--all-files", action="store_true", help="chấm mọi tệp, không lọc theo đuôi PE")
    ap.add_argument("--show-paths", action="store_true", help="ghi đường dẫn vào báo cáo (KHÔNG chia sẻ báo cáo này)")
    ap.add_argument("--out", default=None, help="tệp JSON đầu ra; mặc định in ra stdout")
    a = ap.parse_args(argv)
    cfg = load_risk_config(Path(a.risk_config) if a.risk_config else None)
    rep = measure([Path(d) for d in a.dir], build_scorer(a), cfg, max_files=a.max_files, top=a.top,
                  show_paths=a.show_paths, all_files=a.all_files)
    text = json.dumps(rep, ensure_ascii=False, indent=2)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    else:
        print(text)
    s = rep["scored"]
    print(f"Đã chấm {s['total']} tệp (duy nhất {rep['unique_files']}, đã duyệt {rep['files_seen']}); "
          f"vượt ngưỡng tin cậy {rep['gate']['confident_score']}: {s['confident']['count']}; "
          f"không chấm: {rep['not_scored']}", file=sys.stderr)
    if a.show_paths:
        print("CẢNH BÁO: báo cáo có đường dẫn, có thể lộ tên máy/tên người dùng; không chia sẻ.", file=sys.stderr)
    if rep["not_scored"].get("MODEL_REJECTED"):
        # Quan sát trên Windows 10 VM 2026-12-12: Git đổi LF -> CRLF ở tệp mô hình, sha256 lệch model_card.json.
        print("MODEL_REJECTED: loader từ chối mô hình (thường do sha256 tệp mô hình lệch model_card.json). Trên Windows, "
              "nếu bản clone tạo trước khi có .gitattributes: Remove-Item -Recurse -Force models\\ember2024; "
              "git checkout -- models\\ember2024", file=sys.stderr)
    if s["total"] == 0 and (rep["not_scored"].get("DEPENDENCY_MISSING") or rep["not_scored"].get("MODEL_REJECTED")):
        if rep["not_scored"].get("DEPENDENCY_MISSING"):
            print("Không chấm được tệp nào: thiếu lightgbm hoặc thrember (requirements-ml.txt; thrember không có trên PyPI).",
                  file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

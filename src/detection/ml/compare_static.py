"""So sánh HAI bộ mô hình PE tĩnh (ví dụ tự train và của tác giả EMBER2024) trên cùng tập tệp (THỬ NGHIỆM).

- Chỉ đọc tệp trong `--allow-dir` (qua StaticScorer: kiểm tra sau resolve, giới hạn kích thước, không thực thi tệp).
- Mỗi tệp trích đặc trưng MỘT lần (cache theo sha256) rồi chấm bằng cả hai bộ mô hình.
- Kết quả chỉ là phân bố điểm và mức đồng thuận giữa hai bộ mô hình trên tập tệp người dùng chọn. Nếu tập tệp là
  tệp lành tính của VM thì `frac_ge` xấp xỉ tỷ lệ cảnh báo nhầm ở ngưỡng đó; KHÔNG phải chất lượng phát hiện của DACN.
- Không ghi DB, không tạo alert, không kích hoạt response.

Dùng: PYTHONPATH=src python -m detection.ml.compare_static --models-a <dir> --models-b <dir> --allow-dir <dir> \\
        [--label-a tu_train] [--label-b tac_gia] [--threshold 0.5 ...] [--out-csv r.csv] [--out-json s.json]"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Callable, Iterable, Mapping, Optional, Sequence

from .static_scorer import (DEFAULT_MAX_BYTES, INSUFFICIENT, SCORED, StaticScorer, StaticScorerConfig,
                            _default_extractor, _default_predictor_factory)

NOTE = ("So sánh hai bộ mô hình trên tập tệp do người dùng chọn; không phải chất lượng phát hiện của DACN; "
        "số EMBER2024 không áp dụng cho DACN; không kích hoạt response")
DEFAULT_THRESHOLDS = (0.5, 0.9, 0.99)


class _CachedExtractor:
    """Bọc bộ trích đặc trưng: nạp lazy, nhớ vector của tệp vừa trích theo sha256 (hai bộ mô hình dùng chung)."""

    def __init__(self, extractor: Optional[Callable[[bytes], Sequence[float]]]):
        self._ext, self._key, self._vec = extractor, None, None

    def __call__(self, data: bytes):
        key = hashlib.sha256(data).hexdigest()
        if key != self._key:
            if self._ext is None:
                self._ext = _default_extractor()
            self._vec, self._key = list(self._ext(data)), key
        return self._vec


def iter_files(dirs: Iterable[Path]) -> list[Path]:
    seen = set()
    for d in dirs:
        for root, _subdirs, names in os.walk(Path(d)):
            for n in names:
                p = Path(root) / n
                if p.is_file():
                    seen.add(p.resolve())
    return sorted(seen)


def _quantile(xs: list[float], q: float) -> Optional[float]:
    if not xs:
        return None
    s = sorted(xs)
    return s[min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))]


def _stats(xs: list[float], thresholds) -> dict:
    return {"n_scored": len(xs), "p50": _quantile(xs, 0.5), "p90": _quantile(xs, 0.9), "p99": _quantile(xs, 0.99),
            "max": max(xs) if xs else None,
            "frac_ge": {str(t): (sum(x >= t for x in xs) / len(xs) if xs else None) for t in thresholds}}


def compare(*, models: Mapping[str, Path], allow_dirs: Sequence[Path], thresholds=DEFAULT_THRESHOLDS,
            max_bytes: int = DEFAULT_MAX_BYTES, max_files: Optional[int] = None,
            extractor: Optional[Callable[[bytes], Sequence[float]]] = None,
            predictor_factory=None) -> dict:
    if len(models) != 2:
        raise ValueError("cần đúng hai bộ mô hình")
    labels = list(models)
    ext = _CachedExtractor(extractor)
    scorers = {lb: StaticScorer(StaticScorerConfig(allowed_dirs=[Path(d) for d in allow_dirs], models_root=Path(m),
                                                   max_bytes=max_bytes),
                                extractor=ext, predictor_factory=predictor_factory or _default_predictor_factory)
               for lb, m in models.items()}
    files = iter_files(allow_dirs)
    if max_files is not None:
        files = files[:max_files]
    rows, reasons = [], {lb: Counter() for lb in labels}
    for p in files:
        row: dict = {"path": str(p), "sha256": None, "file_kind": None}
        for lb in labels:
            r = scorers[lb].score_file(p)
            row["sha256"] = row["sha256"] or r.sha256
            row["file_kind"] = row["file_kind"] or r.file_kind
            row.update({f"{lb}_status": r.status, f"{lb}_score": r.score, f"{lb}_reason": r.reason,
                        f"{lb}_model_version": r.model_version})
            if r.status == INSUFFICIENT:
                reasons[lb][r.reason or "UNKNOWN"] += 1
        rows.append(row)
    by_kind = {}
    for kind in sorted({r["file_kind"] for r in rows if r["file_kind"]}):
        kr = [r for r in rows if r["file_kind"] == kind]
        both = [r for r in kr if all(r[f"{lb}_status"] == SCORED for lb in labels)]
        a, b = labels
        entry = {lb: _stats([r[f"{lb}_score"] for r in kr if r[f"{lb}_status"] == SCORED], thresholds)
                 for lb in labels}
        entry["n_both_scored"] = len(both)
        entry["agree_at"] = {str(t): (sum((r[f"{a}_score"] >= t) == (r[f"{b}_score"] >= t) for r in both) / len(both)
                                      if both else None) for t in thresholds}
        entry["mean_abs_diff"] = (sum(abs(r[f"{a}_score"] - r[f"{b}_score"]) for r in both) / len(both)
                                  if both else None)
        by_kind[kind] = entry
    summary = {"labels": labels, "models": {lb: str(m) for lb, m in models.items()}, "n_files": len(rows),
               "thresholds": [float(t) for t in thresholds], "by_kind": by_kind,
               "insufficient_reasons": {lb: dict(sorted(c.items())) for lb, c in reasons.items()},
               "triggers_response": False, "note": NOTE}
    return {"rows": rows, "summary": summary}


def _default_components():
    return None, None          # None -> dùng thrember + lightgbm thật (nạp lazy)


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        from common.console import force_utf8_stdio
        force_utf8_stdio()
    except ImportError:
        pass
    ap = argparse.ArgumentParser(description="So sánh hai bộ mô hình PE tĩnh (THỬ NGHIỆM, không kích hoạt response)")
    ap.add_argument("--models-a", required=True, help="thư mục gốc bộ mô hình A (chứa win32/ win64/ dotnet/)")
    ap.add_argument("--models-b", required=True)
    ap.add_argument("--label-a", default="tu_train")
    ap.add_argument("--label-b", default="tac_gia")
    ap.add_argument("--allow-dir", action="append", required=True, help="thư mục tệp cần chấm (lặp lại được)")
    ap.add_argument("--threshold", type=float, action="append", default=None)
    ap.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    ap.add_argument("--max-files", type=int, default=None)
    ap.add_argument("--out-csv", default=None, help="kết quả từng tệp (chứa đường dẫn tệp: không công bố)")
    ap.add_argument("--out-json", default=None, help="bản tóm tắt (không có đường dẫn tệp)")
    a = ap.parse_args(argv)
    if a.label_a == a.label_b:
        ap.error("--label-a và --label-b phải khác nhau")
    extractor, factory = _default_components()
    res = compare(models={a.label_a: Path(a.models_a), a.label_b: Path(a.models_b)},
                  allow_dirs=[Path(d) for d in a.allow_dir], thresholds=a.threshold or DEFAULT_THRESHOLDS,
                  max_bytes=a.max_bytes, max_files=a.max_files, extractor=extractor, predictor_factory=factory)
    if a.out_csv:
        with open(a.out_csv, "w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(res["rows"][0]) if res["rows"] else ["path"])
            w.writeheader()
            w.writerows(res["rows"])
    text = json.dumps(res["summary"], ensure_ascii=False, indent=2)
    if a.out_json:
        Path(a.out_json).write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

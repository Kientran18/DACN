"""Báo cáo điểm rủi ro trên DB Silver thật (ví dụ của VM), so sánh nhiều cấu hình rủi ro. CHỈ ĐỌC.

Mở DuckDB ở chế độ read_only: không ghi DB, không tạo alert, không response. Dừng core trước (DuckDB trên Windows khóa tệp
khi có tiến trình ghi), hoặc chạy trên bản sao của tệp DB.

Báo cáo KHÔNG chứa hostname, process_guid hay đường dẫn: chủ thể được thay bằng 12 ký tự đầu của sha256(hostname|guid),
chỉ dùng để đối chiếu giữa các cấu hình trong cùng một báo cáo. rule_id và số lượng thì giữ.
Đây là so sánh công thức trên dữ liệu CHƯA CÓ NHÃN: không phải hiệu chỉnh, không đo độ chính xác.

Ví dụ (PowerShell, từ thư mục gốc repository, core đã dừng):
  python scripts/risk/risk_report.py --db C:\\dacn_edr\\silver\\endpoint_silver.duckdb --ioc C:\\dacn_edr\\ioc\\ioc.yaml `
      --compare-no-dedup --out risk_report_vm.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "src", ROOT / "src" / "pipeline", ROOT / "poc" / "sysmon-collector"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import duckdb  # noqa: E402
import yaml  # noqa: E402

from detection.loader import load_rules  # noqa: E402
from risk.config import DEFAULT_PATH, LEVELS, load_risk_config  # noqa: E402
from risk.service import RiskService  # noqa: E402

TOOL_VERSION = "risk-report/1"
NOTE = ("So sánh công thức điểm rủi ro trên dữ liệu chưa có nhãn: không phải hiệu chỉnh, không đo độ chính xác. "
        "Trọng số heuristic_uncalibrated. Điểm không kích hoạt response.")
LIMIT = 500        # RiskService.subjects trả tối đa 500 chủ thể mỗi loại


def _anon(subject: dict) -> str:
    key = f"{subject.get('hostname')}|{subject.get('process_guid') or ''}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]


def _rules(with_sigma: bool) -> dict:
    rules = load_rules()
    if with_sigma:
        from detection.sigma.loader import load_sigma
        rules = {**rules, **load_sigma(None).rules}
    return rules


def _ml_enabled(ml_config: Optional[Path]) -> dict:
    from detection.ml.runner import MLRunner, load_ml_config
    return MLRunner.from_config(load_ml_config(ml_config)).enabled()


def _summ(items: List[dict]) -> dict:
    scores = sorted(i["score"] for i in items)
    return {"count": len(items), "truncated": len(items) >= LIMIT,
            "levels": dict(sorted(Counter(i["level"] for i in items).items(),
                                  key=lambda kv: (["NONE", *LEVELS].index(kv[0])))),
            "score_max": scores[-1] if scores else None,
            "score_median": scores[len(scores) // 2] if scores else None,
            "ml_only_cap_applied": sum(1 for i in items if i.get("ml_only_cap_applied")),
            "subjects_with_dedup": sum(1 for i in items if i.get("dedup"))}


def _side(results: List[Tuple[str, List[dict]]], top: int) -> Tuple[dict, List[dict]]:
    names = [n for n, _ in results]
    by = {n: {_anon(i["subject"]): i for i in items} for n, items in results}
    keys = set().union(*[set(v) for v in by.values()])
    trans = Counter()
    rows = []
    for k in keys:
        first, last = by[names[0]].get(k), by[names[-1]].get(k)
        trans[f"{first['level'] if first else 'NONE'} -> {last['level'] if last else 'NONE'}"] += 1
        rows.append({
            "subject": k,
            "scores": {n: by[n][k]["score"] if k in by[n] else 0.0 for n in names},
            "levels": {n: by[n][k]["level"] if k in by[n] else "NONE" for n in names},
            "categories": {n: {c: v["capped"] for c, v in by[n][k]["categories"].items()} if k in by[n] else {}
                           for n in names},
            "diversity_bonus": {n: by[n][k]["diversity_bonus"] if k in by[n] else 0 for n in names},
            "dedup": {n: {r: d["occurrences"] for r, d in (by[n][k].get("dedup") or {}).items()} if k in by[n] else {}
                      for n in names},
            "components": {n: len(by[n][k]["components"]) if k in by[n] else 0 for n in names},
        })
    rows.sort(key=lambda r: (-max(r["scores"].values()), r["subject"]))
    return dict(sorted(trans.items())), rows[:max(0, top)]


def build_report(con, configs: Sequence[Tuple[str, Optional[Path]]], *, ioc=None, ml_enabled=None,
                 with_sigma: bool = False, top: int = 20) -> dict:
    rules = _rules(with_sigma)
    proc, host, cfg_out = [], [], []
    for name, path in configs:
        cfg = load_risk_config(path)
        svc = RiskService(con, rules, cfg, ioc=ioc, ml_enabled=ml_enabled)
        p_items = svc.subjects("process", limit=LIMIT)
        h_items = svc.subjects("host", limit=LIMIT)
        proc.append((name, p_items))
        host.append((name, h_items))
        cfg_out.append({"name": name, "version": cfg.version, "status": cfg.status, "sha256": cfg.sha256,
                        "rule_dedup": cfg.data["rule_dedup"], "process": _summ(p_items), "host": _summ(h_items)})
    p_trans, p_top = _side(proc, top)
    h_trans, h_top = _side(host, top)
    alerts_by_rule = dict(con.execute("select rule_id, count(*) from alerts group by 1 order by 2 desc").fetchall())
    return {"tool": TOOL_VERSION, "note": NOTE, "configs": cfg_out,
            "alerts_total": sum(alerts_by_rule.values()), "alerts_by_rule": alerts_by_rule,
            "ml_enabled": dict(ml_enabled or {}),
            "process_transitions": p_trans, "host_transitions": h_trans,
            "top_process": p_top, "top_host": h_top, "triggers_response": False}


def _no_dedup_copy(base: Optional[Path], tmpdir: Path) -> Path:
    raw = yaml.safe_load(Path(base or DEFAULT_PATH).read_text(encoding="utf-8"))
    raw["rule_dedup"] = False
    p = tmpdir / "risk-scoring.no-dedup.yaml"
    p.write_text(yaml.safe_dump(raw, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    from common.console import force_utf8_stdio
    force_utf8_stdio()
    ap = argparse.ArgumentParser(description="Báo cáo điểm rủi ro trên DB Silver (chỉ đọc), so sánh cấu hình")
    ap.add_argument("--db", required=True, type=Path, help="tệp endpoint_silver.duckdb (dừng core trước)")
    ap.add_argument("--config", action="append", default=[], type=Path,
                    help="cấu hình rủi ro bổ sung để so sánh, đặt TRƯỚC cấu hình hiện tại (lặp lại được)")
    ap.add_argument("--risk-config", type=Path, default=None, help="cấu hình 'hiện tại'; mặc định config/risk-scoring.yaml")
    ap.add_argument("--compare-no-dedup", action="store_true",
                    help="thêm cấu hình hiện tại với rule_dedup: false làm mốc 'trước'")
    ap.add_argument("--ioc", type=Path, default=None, help="ioc.yaml (allowlist); mặc định không áp allowlist")
    ap.add_argument("--ml-config", type=Path, default=None, help="mặc định config/ml-detectors.yaml")
    ap.add_argument("--with-sigma", action="store_true", help="nạp rule Sigma để phân loại alert (khi Sigma đã bật)")
    ap.add_argument("--top", type=int, default=20)
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args(argv)
    if not a.db.is_file():
        print(f"Lỗi: không mở được DB {a.db.name} (không tồn tại)", file=sys.stderr)
        return 2
    try:
        con = duckdb.connect(str(a.db), read_only=True)
    except duckdb.Error as exc:
        print(f"Lỗi: không mở được DB ở chế độ chỉ đọc ({type(exc).__name__}); dừng core hoặc dùng bản sao tệp DB",
              file=sys.stderr)
        return 2
    ioc = None
    if a.ioc:
        from detection.ioc import IocStore
        ioc = IocStore(a.ioc)
    with tempfile.TemporaryDirectory() as td:
        configs = [(f"cau_hinh_{i + 1}", p) for i, p in enumerate(a.config)]
        if a.compare_no_dedup:
            configs.append(("khong_gop_rule", _no_dedup_copy(a.risk_config, Path(td))))
        configs.append(("hien_tai", a.risk_config))
        try:
            rep = build_report(con, configs, ioc=ioc, ml_enabled=_ml_enabled(a.ml_config), with_sigma=a.with_sigma,
                               top=a.top)
        finally:
            con.close()
    text = json.dumps(rep, ensure_ascii=False, indent=2, default=str)
    if a.out:
        a.out.write_text(text, encoding="utf-8")
    else:
        print(text)
    cur = rep["configs"][-1]
    print(f"{rep['alerts_total']} alert; chủ thể tiến trình theo mức ({cur['name']}): {cur['process']['levels']}; "
          f"host: {cur['host']['levels']}; chuyển mức tiến trình: {rep['process_transitions']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

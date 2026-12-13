"""Script đo điểm ML_STATIC trên tệp coi là lành tính (scripts/ml/measure_ml_static_benign.py).
PE synthetic, extractor/predictor GIẢ: chỉ kiểm tra cách đếm, gộp và không lộ đường dẫn; không đo chất lượng mô hình."""
import importlib.util
import json
from pathlib import Path

import pytest

from detection.ml.static_scorer import NDIM, StaticScorer, StaticScorerConfig, classify_pe
from risk.config import load_risk_config
from test_static_scorer import make_pe, write_model

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("measure_ml", ROOT / "scripts/ml/measure_ml_static_benign.py")
mm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mm)


@pytest.fixture
def env(tmp_path):
    models = tmp_path / "models"
    for k in ("dotnet", "win64", "win32"):
        write_model(models, k)
    d = tmp_path / "benign" / "nguoi_dung_that"          # tên thư mục giả lập thông tin nhạy cảm trong đường dẫn
    d.mkdir(parents=True)
    # điểm giả theo kích thước padding: dễ điều khiển từng tệp
    files = {"a.exe": (0x20B, 0, 0.01), "b.dll": (0x20B, 1, 0.6), "c.dll": (0x10B, 2, 0.95),
             "d.sys": (0x10B, 3, 0.2), "dup.exe": (0x20B, 0, 0.01)}           # dup.exe trùng byte với a.exe
    for name, (magic, pad, _) in files.items():
        (d / name).write_bytes(make_pe(magic, padding=pad))
    (d / "notes.txt").write_text("không phải PE", encoding="utf-8")
    (d / "e.exe").write_bytes(b"MZ broken")
    by_pad = {pad: s for (_, pad, s) in files.values()}
    return tmp_path, models, d, by_pad


def make_scorer(models, d, by_pad, extractor=None):
    cfg = StaticScorerConfig(allowed_dirs=[d], models_root=models, max_bytes=1 << 20)
    l64, l32 = len(make_pe(0x20B)), len(make_pe(0x10B))

    def ext(b):  # mã hóa độ dài padding vào phần tử đầu để predictor giả trả điểm định trước
        return [float(len(b) - (l64 if classify_pe(b) == "win64" else l32))] + [0.0] * (NDIM - 1)
    return StaticScorer(cfg, extractor=extractor or ext,
                        predictor_factory=lambda p: (lambda f: by_pad[int(f["x"][0])]))


def test_measure_counts_bands_dedups_and_hides_paths(env):
    tmp, models, d, by_pad = env
    rep = mm.measure([d], make_scorer(models, d, by_pad), load_risk_config(), top=10)
    assert rep["files_seen"] == 6 and rep["unique_files"] == 5          # dup.exe gộp theo sha256; notes.txt bị lọc đuôi
    assert rep["not_scored"] == {"NOT_PE": 1}
    assert rep["not_scored_by_kind"] == {"unknown": {"NOT_PE": 1}}
    s = rep["scored"]
    assert s["total"] == 4
    assert s["by_kind"]["win64"]["count"] == 2 and s["by_kind"]["win32"]["count"] == 2
    assert s["bands"] == {"BELOW_MIN": 2, "GRADED": 1, "CONFIDENT": 1}
    assert s["ml_only_level"] == {"NONE": 2, "low": 1, "medium": 1}
    assert s["confident"]["count"] == 1 and 0 < s["confident"]["wilson95"][0] < 0.25 < s["confident"]["wilson95"][1]
    assert rep["top"][0]["score"] == 0.95 and rep["top"][0]["file_kind"] == "win32" and "path" not in rep["top"][0]
    dump = json.dumps(rep, ensure_ascii=False)
    assert "nguoi_dung_that" not in dump and str(tmp) not in dump       # không lộ đường dẫn
    assert rep["risk_config"]["version"] >= 4 and rep["gate"]["confident_score"] == 0.9
    assert "không phải chất lượng phát hiện" in rep["note"]


def test_show_paths_is_opt_in(env):
    tmp, models, d, by_pad = env
    rep = mm.measure([d], make_scorer(models, d, by_pad), load_risk_config(), top=1, show_paths=True)
    assert rep["top"][0]["path"].endswith("c.dll")


def test_max_files_limits_walk(env):
    tmp, models, d, by_pad = env
    rep = mm.measure([d], make_scorer(models, d, by_pad), load_risk_config(), max_files=2)
    assert rep["files_seen"] == 2 and rep["truncated"] is True


def test_main_writes_report_and_fails_when_dependencies_missing(env, tmp_path, monkeypatch, capsys):
    _, models, d, by_pad = env
    out = tmp_path / "rep.json"

    def no_thrember(b):
        raise ImportError("thrember")
    monkeypatch.setattr(mm, "build_scorer", lambda args: make_scorer(models, d, by_pad, extractor=no_thrember))
    code = mm.main(["--dir", str(d), "--models-root", str(models), "--out", str(out)])
    assert code == 2
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert rep["scored"]["total"] == 0 and rep["not_scored"]["DEPENDENCY_MISSING"] == 4
    assert rep["not_scored_by_kind"] == {"unknown": {"NOT_PE": 1}, "win32": {"DEPENDENCY_MISSING": 2},
                                         "win64": {"DEPENDENCY_MISSING": 2}}
    assert "thrember" in capsys.readouterr().err


def test_main_ok_returns_zero(env, tmp_path, monkeypatch):
    _, models, d, by_pad = env
    monkeypatch.setattr(mm, "build_scorer", lambda args: make_scorer(models, d, by_pad))
    out = tmp_path / "rep.json"
    assert mm.main(["--dir", str(d), "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["scored"]["total"] == 4


def test_main_hints_when_models_rejected(env, tmp_path, monkeypatch, capsys):
    _, models, d, by_pad = env
    for card in models.rglob("model_card.json"):          # sha256 lệch: giống tệp mô hình bị đổi CRLF khi checkout
        card.write_text(card.read_text(encoding="utf-8").replace('"artifact_sha256": "', '"artifact_sha256": "0'),
                        encoding="utf-8")
    monkeypatch.setattr(mm, "build_scorer", lambda args: make_scorer(models, d, by_pad))
    assert mm.main(["--dir", str(d), "--out", str(tmp_path / "r.json")]) == 2
    err = capsys.readouterr().err
    assert "MODEL_REJECTED" in err and "git checkout" in err

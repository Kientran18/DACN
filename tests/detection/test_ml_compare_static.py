"""Công cụ so sánh hai bộ mô hình PE tĩnh trên cùng tập tệp (nhánh thử nghiệm mô hình tác giả EMBER2024).
Dùng PE synthetic, bộ trích đặc trưng và predictor giả; không cần lightgbm/thrember; không đo chất lượng phát hiện."""
import csv
import json

import pytest

from detection.ml.compare_static import compare, iter_files, main
from detection.ml.static_scorer import NDIM

from test_static_scorer import make_pe, write_model


@pytest.fixture
def setup(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    for k in ("win64", "dotnet"):
        write_model(a, k, version="tu-train")
    for k in ("win32", "win64", "dotnet"):
        write_model(b, k, version="tac-gia")
    files = tmp_path / "files"
    (files / "sub").mkdir(parents=True)
    (files / "x64.exe").write_bytes(make_pe(0x20B))
    (files / "sub" / "x86.exe").write_bytes(make_pe(0x10B))
    (files / "net.dll").write_bytes(make_pe(0x10B, clr=True))
    (files / "readme.txt").write_bytes(b"khong phai pe")
    return a, b, files


def _pred(label_scores):
    # điểm giả theo tên thư mục mô hình (kind) và bộ mô hình
    return lambda path: (lambda f: label_scores[path.parent.parent.name][path.parent.name])


SCORES = {"a": {"win64": 0.2, "dotnet": 0.95}, "b": {"win32": 0.6, "win64": 0.3, "dotnet": 0.4}}


def test_iter_files_de_quy_va_on_dinh(setup):
    _, _, files = setup
    paths = list(iter_files([files, files / "sub"]))   # thư mục lồng nhau không bị đếm hai lần
    assert paths == sorted(paths)
    assert {"x64.exe", "x86.exe", "net.dll", "readme.txt"} == {p.name for p in paths}
    assert len(paths) == 4


def test_compare_tom_tat_theo_loai_va_trich_dac_trung_mot_lan(setup):
    a, b, files = setup
    calls = []

    def extractor(data):
        calls.append(data)
        return [0.0] * NDIM

    res = compare(models={"tu_train": a, "tac_gia": b}, allow_dirs=[files], thresholds=[0.5],
                  extractor=extractor, predictor_factory=_pred(SCORES))
    assert len(calls) == 3                      # 3 PE, mỗi tệp trích một lần dù chấm bằng 2 bộ mô hình
    rows = {r["path"].split("/")[-1].split("\\")[-1]: r for r in res["rows"]}
    assert rows["x64.exe"]["tu_train_score"] == 0.2 and rows["x64.exe"]["tac_gia_score"] == 0.3
    assert rows["x86.exe"]["tu_train_status"] == "INSUFFICIENT_TELEMETRY"
    assert rows["x86.exe"]["tu_train_reason"] == "NO_MODEL_FOR_KIND" and rows["x86.exe"]["tac_gia_score"] == 0.6
    assert rows["readme.txt"]["tac_gia_reason"] == "NOT_PE"
    s = res["summary"]
    assert s["n_files"] == 4 and s["labels"] == ["tu_train", "tac_gia"]
    assert s["triggers_response"] is False and "không phải chất lượng phát hiện" in s["note"]
    net = s["by_kind"]["dotnet"]
    assert net["n_both_scored"] == 1
    assert net["tu_train"]["frac_ge"]["0.5"] == 1.0 and net["tac_gia"]["frac_ge"]["0.5"] == 0.0
    assert net["agree_at"]["0.5"] == 0.0 and net["mean_abs_diff"] == pytest.approx(0.55)
    w32 = s["by_kind"]["win32"]
    assert w32["tu_train"]["n_scored"] == 0 and w32["tac_gia"]["n_scored"] == 1 and w32["n_both_scored"] == 0
    assert s["insufficient_reasons"]["tu_train"] == {"NO_MODEL_FOR_KIND": 1, "NOT_PE": 1}


def test_cli_ghi_csv_va_json(setup, tmp_path, monkeypatch):
    a, b, files = setup
    import detection.ml.compare_static as cs
    monkeypatch.setattr(cs, "_default_components", lambda: (lambda d: [0.0] * NDIM, _pred(SCORES)))
    out_csv, out_json = tmp_path / "r.csv", tmp_path / "s.json"
    rc = main(["--models-a", str(a), "--models-b", str(b), "--allow-dir", str(files),
               "--threshold", "0.5", "--out-csv", str(out_csv), "--out-json", str(out_json)])
    assert rc == 0
    rows = list(csv.DictReader(out_csv.open(encoding="utf-8")))
    assert len(rows) == 4 and "tu_train_score" in rows[0] and "tac_gia_score" in rows[0]
    assert json.loads(out_json.read_text(encoding="utf-8"))["n_files"] == 4


def test_cli_bat_buoc_allow_dir(setup):
    a, b, _ = setup
    with pytest.raises(SystemExit):
        main(["--models-a", str(a), "--models-b", str(b)])


def test_khoa_tin_hieu_ml_static_khac_ban_tu_train():
    # tránh tái dùng điểm của mô hình tự train trong _ml_signals khi chuyển sang mô hình tác giả
    from detection.ml.static_signal import SIGNAL_VERSION
    assert SIGNAL_VERSION != "ember2024-draft/thrember-v3-2568" and SIGNAL_VERSION.endswith("thrember-v3-2568")

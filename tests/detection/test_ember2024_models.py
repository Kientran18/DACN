"""Mô hình PE tĩnh EMBER2024 của TÁC GIẢ (HF joyce8/EMBER2024-benchmark-models), nhánh thử nghiệm so sánh.

Phạm vi: chỉ xác nhận file mô hình đúng bản đã ghim (sha256 theo HF), card đủ nguồn/giấy phép, nạp được.
KHÔNG đánh giá chất lượng phát hiện của DACN. Test nạp cần `lightgbm` (không nằm trong requirements.txt); thiếu thì bỏ qua."""
import hashlib
import json
from pathlib import Path

import pytest

from detection.ml.loader import ModelError, load_model

ROOT = Path(__file__).resolve().parents[2] / "models" / "ember2024"
SCHEMA = "thrember-v3-2568"
NDIM = 2568
HF_REVISION = "e5b945dd90e1a1a1ec0cc07b3a17b52e9ba2d0c2"
# sha256 do API Hugging Face công bố (trường lfs.sha256) tại HF_REVISION
PINNED = {
    "win32": ("EMBER2024_Win32.model", "b1e9fc174e4fcc6c0aba3ff29eb6d96ee9e240057f76940a8a1d6009ac0a4267"),
    "win64": ("EMBER2024_Win64.model", "8eddddc26eb346d74810a0dfcc672342eca5709ece4da259934d6d3c77ca971b"),
    "dotnet": ("EMBER2024_Dot_Net.model", "cbd91b4a823d5dac3f56f38640a5599836501ccbd4fcce273d28c9aed0afc24c"),
}
LOAI = sorted(PINNED)


def _card(ten):
    return json.loads((ROOT / ten / "model_card.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("ten", LOAI)
def test_card_ghim_dung_ban_cua_tac_gia(ten):
    card, (fname, sha) = _card(ten), PINNED[ten]
    assert card["artifact_file"] == fname and card["artifact_sha256"] == sha
    assert hashlib.sha256((ROOT / ten / fname).read_bytes()).hexdigest() == sha
    assert card["feature_schema_version"] == SCHEMA
    assert card["status"] == "THU_NGHIEM_CHUA_DUYET"
    nguon = card["nguon"]
    assert nguon["hf_repo"] == "joyce8/EMBER2024-benchmark-models" and nguon["hf_revision"] == HF_REVISION
    assert nguon["license"] == "apache-2.0"
    assert "Không phải chất lượng phát hiện của DACN" in card["luu_y"]


def test_co_license_va_notice():
    assert "Apache License" in (ROOT / "LICENSE-EMBER2024.txt").read_text(encoding="utf-8")
    assert "joyce8/EMBER2024-benchmark-models" in (ROOT / "NOTICE.md").read_text(encoding="utf-8")


def _factory(path):
    lgb = pytest.importorskip("lightgbm")
    np = pytest.importorskip("numpy")
    booster = lgb.Booster(model_file=str(path))
    assert booster.num_feature() == NDIM
    return lambda f: float(booster.predict(np.asarray(f["x"], dtype=np.float32).reshape(1, -1))[0])


@pytest.mark.parametrize("ten", LOAI)
def test_nap_qua_loader_va_diem_trong_0_1(ten):
    np = pytest.importorskip("numpy")
    m = load_model(ROOT / ten, expected_feature_schema_version=SCHEMA, predictor_factory=_factory)
    rng = np.random.default_rng(0)
    for x in (np.zeros(NDIM), rng.random(NDIM)):        # vector tổng hợp, chỉ để kiểm tra điểm hợp lệ
        r = m.score({"x": x})
        assert 0.0 <= r.score <= 1.0 and r.triggers_response is False
        assert r.model_version == _card(ten)["model_version"]


@pytest.mark.parametrize("ten", LOAI)
def test_tu_choi_sai_schema_va_file_bi_sua(ten, tmp_path):
    never = lambda p: pytest.fail("không được gọi factory khi model bị từ chối")
    with pytest.raises(ModelError, match="feature_schema_version"):
        load_model(ROOT / ten, expected_feature_schema_version="thrember-v3-9999", predictor_factory=never)
    d = tmp_path / ten
    d.mkdir()
    card = _card(ten)
    (d / "model_card.json").write_text(json.dumps(card), encoding="utf-8")
    (d / card["artifact_file"]).write_bytes((ROOT / ten / card["artifact_file"]).read_bytes() + b"\n#")
    with pytest.raises(ModelError, match="hash artifact"):
        load_model(d, expected_feature_schema_version=SCHEMA, predictor_factory=never)

"""Cấu hình Sigma bị PowerShell 5.1 ghi lại (Windows 10 VM 2026-12-14): Set-Content -Encoding UTF8 thêm BOM; Get-Content đọc
UTF-8 như ANSI rồi ghi lại làm hỏng chữ tiếng Việt. Loader phải nhận BOM và báo lỗi có hướng khắc phục khi tệp hỏng."""
from pathlib import Path

import pytest

from detection.sigma.errors import SigmaConfigError
from detection.sigma.loader import DEFAULT_CONFIG, load_sigma_config

ROOT = Path(__file__).resolve().parents[2]


def test_bom_is_accepted(tmp_path):
    p = tmp_path / "sigma-rules.yaml"
    p.write_bytes(b"\xef\xbb\xbf" + DEFAULT_CONFIG.read_bytes())
    assert load_sigma_config(p)["enabled"] is False


@pytest.mark.parametrize("data", [
    "enabled: true\n# lỗi: \x90\n".encode("utf-8"),          # ký tự điều khiển sau khi hỏng mã hóa (lỗi thấy trên VM)
    "# Cấu hình\nenabled: true\n".encode("cp1252", errors="replace").replace(b"?", b"\xe1\xba"),   # byte không phải UTF-8
    b"",                                                        # tệp rỗng
])
def test_broken_file_gives_actionable_error(tmp_path, data):
    p = tmp_path / "sigma-rules.yaml"
    p.write_bytes(data)
    with pytest.raises(SigmaConfigError) as e:
        load_sigma_config(p)
    assert "git checkout -- config/sigma-rules.yaml" in str(e.value)

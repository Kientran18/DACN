"""Tệp mô hình ML phải được Git coi là nhị phân (không đổi xuống dòng khi checkout).

Lỗi quan sát trên Windows 10 VM (2026-12-12): Git với core.autocrlf đổi LF -> CRLF ở `ember2024_*.txt` và
`EMBER2024_Win32.model`, sha256 lệch `model_card.json`, loader từ chối mọi mô hình (MODEL_REJECTED cho 2989/3000 tệp)."""
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "models").rglob("*") if p.is_file())


@pytest.mark.skipif(shutil.which("git") is None or not (ROOT / ".git").exists(), reason="cần Git và bản clone")
def test_model_files_are_not_text_converted():
    assert any(a.endswith(("ember2024_win64.txt", "EMBER2024_Win32.model")) for a in ARTIFACTS)
    out = subprocess.run(["git", "check-attr", "text", "eol", "--", *ARTIFACTS], cwd=ROOT, capture_output=True,
                         text=True, check=True).stdout.splitlines()
    text = {line.split(": ")[0]: line.split(": ")[2] for line in out if ": text: " in line}
    eol = {line.split(": ")[0]: line.split(": ")[2] for line in out if ": eol: " in line}
    bad = [a for a in ARTIFACTS if text.get(a) != "unset" or eol.get(a) not in ("unspecified", None)]
    assert not bad, f"tệp mô hình có thể bị đổi CRLF khi checkout trên Windows: {bad}"

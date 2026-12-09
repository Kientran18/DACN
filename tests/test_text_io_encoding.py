"""Chặn tái phát: test không được đọc/ghi tệp văn bản bằng encoding mặc định của nền tảng.

Trên Windows encoding mặc định là cp1252 nên json.loads(p.read_text()) hỏng khi tệp (do src ghi
bằng UTF-8) chứa tiếng Việt; trên Linux (UTF-8) lỗi này không lộ ra. Kiểm tra tĩnh bằng AST để
bắt được trên mọi hệ điều hành.
"""
import ast
from pathlib import Path

TESTS = Path(__file__).resolve().parent


def _offenders():
    out = []
    for p in sorted(TESTS.rglob("*.py")):
        for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            if not isinstance(n, ast.Call) or any(k.arg == "encoding" for k in n.keywords):
                continue
            f = n.func
            if isinstance(f, ast.Attribute) and f.attr in ("read_text", "write_text"):
                out.append(f"{p.relative_to(TESTS)}:{n.lineno} {f.attr}")
            elif isinstance(f, ast.Name) and f.id == "open":
                mode = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg == "mode"), None)
                if not (isinstance(mode, ast.Constant) and "b" in str(mode.value)):
                    out.append(f"{p.relative_to(TESTS)}:{n.lineno} open")
    return out


def test_tests_specify_text_encoding():
    assert _offenders() == []

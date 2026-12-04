# Nguồn và giấy phép các mô hình trong `models/ember2024/` (nhánh thử nghiệm)

Ba tệp mô hình dưới đây là **bản gốc, không sửa đổi** của tác giả EMBER2024, tải từ Hugging Face
`joyce8/EMBER2024-benchmark-models`, revision `e5b945dd90e1a1a1ec0cc07b3a17b52e9ba2d0c2`
(https://huggingface.co/joyce8/EMBER2024-benchmark-models), giấy phép **Apache License 2.0**
(bản sao: `LICENSE-EMBER2024.txt`, lấy từ https://github.com/FutureComputing4AI/EMBER2024/blob/main/LICENSE).

| Thư mục | Tệp | sha256 |
|---|---|---|
| `win32/` | `EMBER2024_Win32.model` | `b1e9fc174e4fcc6c0aba3ff29eb6d96ee9e240057f76940a8a1d6009ac0a4267` |
| `win64/` | `EMBER2024_Win64.model` | `8eddddc26eb346d74810a0dfcc672342eca5709ece4da259934d6d3c77ca971b` |
| `dotnet/` | `EMBER2024_Dot_Net.model` | `cbd91b4a823d5dac3f56f38640a5599836501ccbd4fcce273d28c9aed0afc24c` |

`model_card.json` trong mỗi thư mục do DACN viết (metadata cho `src/detection/ml/loader.py`), không thuộc bản gốc.

Trích dẫn: R. J. Joyce et al., "EMBER2024 - A Benchmark Dataset for Holistic Evaluation of Malware Classifiers",
KDD 2025, arXiv 2506.05074.

Mô hình tự train của DACN (Dot_Net, Win64) vẫn nằm trên nhánh `claude_implement` tại cùng đường dẫn.

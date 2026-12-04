# Mô hình có sẵn của tác giả EMBER2024 (Win32, Win64, Dot_Net) và so sánh với mô hình tự train

> **Trạng thái:** tham khảo và thử nghiệm trên nhánh `research/ember2024-author-models` (tạo 2026-12-04). Chưa được Cyber/Data duyệt.
> Mọi số liệu dưới đây là số của tác giả trên **EMBER2024**, **không phải chất lượng phát hiện của DACN**.
> Điểm ML chỉ góp vào điểm rủi ro (tối đa 24/100), không tạo alert, không kích hoạt response.

## 1. Nguồn đã xác minh (2026-12-04)

- Kho: Hugging Face `joyce8/EMBER2024-benchmark-models` (https://huggingface.co/joyce8/EMBER2024-benchmark-models), revision `e5b945dd90e1a1a1ec0cc07b3a17b52e9ba2d0c2` (sửa lần cuối 2025-06-10), giấy phép `apache-2.0`, không gated. Kho gồm 14 mô hình LightGBM; nhánh này chỉ dùng ba mô hình phát hiện cho Win32, Win64 và Dot_Net.
- sha256 của ba tệp lấy từ API HF (`lfs.sha256`) và đã tính lại sau khi tải: xem `models/ember2024/NOTICE.md`. Test `tests/detection/test_ember2024_models.py` ghim các giá trị này.
- Định dạng (kiểm tra trực tiếp trên tệp): LightGBM text `tree`/`version=v4`, `objective=binary`, `max_feature_idx=2567` (2568 đặc trưng), 500 cây; siêu tham số giống `lgbm_config.json` của mô hình tự train (64 lá, learning rate 0,1, `min_data_in_leaf` 100, `is_unbalance`).
- Đặc trưng: `thrember` (EMBER feature version 3), gói `version 0.1.0`, Apache-2.0, cài từ GitHub (https://github.com/FutureComputing4AI/EMBER2024, `pip install .`); không có trên PyPI. Kho HF **không ghi commit `thrember`** dùng khi train.
- Bài báo: arXiv 2506.05074 (https://arxiv.org/html/2506.05074).

| Mô hình | Train / test (bài báo, Table 3) | ROC AUC / PR AUC test (Table 5) | ROC AUC / PR AUC challenge (Table 6) |
|---|---|---|---|
| Win32 | 1.560.000 / 360.000 | 0,9984 / 0,9986 | 0,9689 / 0,6646 |
| Win64 | 520.000 / 120.000 | 0,9989 / 0,9990 | 0,9503 / 0,4651 |
| .NET | 260.000 / 60.000 | 0,9980 / 0,9981 | 0,9865 / 0,8539 |

"Challenge" là mã độc lúc đầu không AV nào phát hiện; Win64 yếu rõ ở tập này.

## 2. So với mô hình tự train (nhánh `claude_implement`)

- Cùng thuật toán, cùng số đặc trưng, cùng siêu tham số; AUC test của mô hình tự train (Win64 0,9989, Dot_Net 0,9980) trùng số của tác giả.
- Win32 trước đây không có mô hình (`NO_MODEL_FOR_KIND`); mô hình tác giả lấp chỗ này.
- **Mâu thuẫn chưa giải quyết:** `model_card.json` tự train ghi Win64 `n_train` 936.000, `n_test` 240.000 và Dot_Net `n_train` 468.000, trong khi bài báo ghi 520.000/120.000 và 260.000/60.000 (số test gấp đúng 2 lần). Có thể dữ liệu bị đọc trùng khi train, hoặc bộ dữ liệu HF khác số trong bài báo; chưa xác minh.
- Đo một lần trên container Linux, `lightgbm` 4.7.0 (không phải VM): nạp mỗi mô hình khoảng 0,02 s, một lần dự đoán dưới 1 ms, khoảng 115 MB RSS khi nạp cả 5 mô hình; chưa tính trích đặc trưng bằng `thrember`.

## 3. Thay đổi trên nhánh thử nghiệm

- `models/ember2024/{win32,win64,dotnet}/`: tệp gốc của tác giả + `model_card.json` (trạng thái `THU_NGHIEM_CHUA_DUYET`, ghi nguồn, revision, giấy phép, số liệu bài báo); `NOTICE.md`, `LICENSE-EMBER2024.txt`.
- `src/detection/ml/static_scorer.py`: thêm `win32`; thiếu thư mục mô hình của một loại → `NO_MODEL_FOR_KIND` (trước đây sẽ thành `MODEL_REJECTED`).
- `src/detection/ml/static_signal.py`: đổi `SIGNAL_VERSION` thành `ember2024-author-e5b945dd/thrember-v3-2568` để `_ml_signals` không tái dùng điểm của mô hình tự train.
- `src/detection/ml/compare_static.py` (mới): so sánh hai bộ mô hình trên cùng tập tệp, mỗi tệp trích đặc trưng một lần.
- Không đổi contract, DDL, ADR, `requirements*.txt`; `static_pe.enabled` vẫn `false`.

## 4. Cách đánh giá hai bộ mô hình (người dùng chạy)

Chỉ dùng **tệp lành tính** (ví dụ bản sao `.exe`/`.dll` từ `C:\Windows\System32`, `C:\Program Files`, bộ cài phần mềm hợp lệ) chép vào một thư mục lab; **không dùng mã độc thật**.

```bash
# 1) Lấy mô hình tự train từ nhánh claude_implement ra thư mục riêng (không đổi nhánh hiện tại)
mkdir ..\selftrained
git archive claude_implement models/ember2024 -o selftrained.tar && tar -xf selftrained.tar -C ..\selftrained

# 2) Cài phụ thuộc ML (tùy chọn) và thrember từ GitHub (ghim commit đã dùng, ghi lại trong báo cáo)
pip install -r requirements.txt -r requirements-ml.txt
pip install "git+https://github.com/FutureComputing4AI/EMBER2024@<commit>"

# 3) So sánh (PowerShell: $env:PYTHONPATH="src")
python -m detection.ml.compare_static --models-a ..\selftrained\models\ember2024 --label-a tu_train ^
  --models-b models\ember2024 --label-b tac_gia --allow-dir D:\lab\benign ^
  --threshold 0.5 --threshold 0.9 --threshold 0.99 --out-csv ket_qua.csv --out-json tom_tat.json
```

Đọc kết quả:
- `by_kind.<loại>.<nhãn>.frac_ge` trên tệp lành tính ≈ tỷ lệ cảnh báo nhầm ở ngưỡng đó cho tập tệp đã chọn.
- `agree_at` và `mean_abs_diff`: mức đồng thuận giữa hai bộ mô hình; Win32 chỉ có ở `tac_gia`.
- `insufficient_reasons`: `DEPENDENCY_MISSING` = thiếu `thrember`/`lightgbm`; `FILE_TOO_LARGE` = vượt `--max-bytes`.
- `ket_qua.csv` chứa đường dẫn tệp trên máy: **không công bố** và không đưa vào repo.

Chưa có tập mã độc có nhãn trong DACN, nên công cụ này **không đo được tỷ lệ phát hiện**; chỉ so sánh phân bố điểm và cảnh báo nhầm trên tệp lành tính.

## 5. Rủi ro

- Lệch phiên bản `thrember` so với lúc tác giả train làm vector sai mà không báo lỗi (kiểm tra số chiều không phát hiện được).
- Dương tính giả trên phần mềm hợp lệ hiếm, đóng gói, hoặc tự viết; Win64 yếu với mã độc né tránh.
- Hiệu năng trích đặc trưng và RAM trên VM 2 GB chưa đo; `thrember` kéo theo polars, scikit-learn, matplotlib, huggingface_hub.
- Giấy phép Apache-2.0: giữ `LICENSE-EMBER2024.txt` và `NOTICE.md` khi phân phối lại.

# Mô hình PE tĩnh EMBER2024 (Dot_Net, Win64 tự train; Win32 của tác giả) — trạng thái NHÁP

> **Trạng thái:** `DRAFT_CHUA_DUYET`. Chưa được Cyber hoặc Data duyệt; chưa nối vào Detection Engine; không kích hoạt response.
> Số liệu bên dưới **chỉ phản ánh dữ liệu EMBER2024**, **không phải chất lượng phát hiện của DACN**.

## 1. Đây là gì

Ba bộ phân loại LightGBM nhị phân (độc hại / lành tính) cho tệp PE tĩnh, cùng đặc trưng EMBER2024 (`thrember-v3-2568`). Mỗi loại tệp có một mô hình riêng, theo cách tác giả EMBER2024 làm.

| Thư mục | Loại tệp | Nguồn | Số dòng train | File mô hình |
|---|---|---|---|---|
| `models/ember2024/dotnet/` | .NET | **DACN tự train** trên Hugging Face `joyce8/EMBER2024` (apache-2.0) | 468.000 | `ember2024_dotnet.txt` |
| `models/ember2024/win64/` | PE 64-bit | **DACN tự train** | 936.000 | `ember2024_win64.txt` |
| `models/ember2024/win32/` | PE 32-bit | **Mô hình công bố của tác giả EMBER2024**, `joyce8/EMBER2024-benchmark-models` commit `e5b945dd`, apache-2.0, lấy nguyên vẹn | không rõ (tác giả train) | `EMBER2024_Win32.model` |

**Quyết định (người dùng, 2026-12-12):** dùng mô hình tự train cho Dot_Net và Win64, dùng mô hình của tác giả cho Win32 vì Win32 chưa train được trên Kaggle (hệ tệp chuyển sang chỉ-đọc giữa chừng, xem `handover/ML_SESSION_HANDOVER.md`). Căn cứ so sánh ở mục 3.1. Quyết định này chưa được Cyber/Data review.

Thư mục `dotnet/` và `win64/` gồm: mô hình dạng text của LightGBM, `model_card.json`, `report_*.json`, `lgbm_config.json`, `pip_freeze_*.txt`. Thư mục `win32/` chỉ có tệp mô hình gốc, `model_card.json` (ghi nguồn, commit, giấy phép) và `README.md`; **không có `report_win32.json`** vì DACN không train và không có số đánh giá riêng cho mô hình này.

Hệ quả cần nhớ: hai nhóm mô hình có **nguồn gốc khác nhau**. Điểm của tệp Win32 và Win64 không nhất thiết so sánh được với nhau; ngưỡng (khi có) nên đo riêng cho từng loại.

## 2. Cách huấn luyện (để tái lập)

- Đặc trưng: gói `thrember` (feature version 3, 2568 đặc trưng, trích bằng `pefile`).
- Tách dữ liệu: train = 52 tuần đầu, test = 12 tuần cuối của EMBER2024 (tách theo thời gian). Validation = 10% ngẫu nhiên của train.
- Cấu hình: `lgbm_config.json` (500 vòng, learning rate 0,1, 64 lá, `min_data_in_leaf` 100, `is_unbalance`).
- Script: `scripts/ml/train_ember2024.py` (đặt `DACN_LOAI=Dot_Net` hoặc `Win64`). Chạy bằng `lgb.Sequence` để giảm RAM (Dot_Net đo được đỉnh khoảng 8 GB, so với khoảng 13 GB của `thrember.train_model`).
- Môi trường chạy thật: Kaggle CPU, Python 3.13, `lightgbm 4.6.0` (xem `pip_freeze_*.txt`). Script trong repo là dạng gần nhất với lần chạy; không đảm bảo byte-giống-byte (bản Kaggle nhúng sẵn mã `thrember` vì Kaggle không clone được github).
- Kỳ vọng tái lập: cùng seed và cùng dữ liệu cho kết quả gần giống, không cam kết giống tuyệt đối khi đổi phiên bản `lightgbm`.

## 3. Kết quả trên EMBER2024

| | Dot_Net | Win64 |
|---|---|---|
| AUC test (tách theo thời gian) | 0,9980 | 0,9989 |
| TPR khi FPR = 1% | 95,9% | 98,4% |
| TPR khi FPR = 0,1% | 82,9% | 93,0% |
| Ngưỡng ứng với FPR = 0,1% (trên EMBER2024) | 0,998 | 0,976 |
| Số mẫu test | 120.000 | 240.000 |

Điều cần đọc đúng:
- Tập test **cân bằng 50/50**. Precision và recall ở ngưỡng 0,5 sẽ **không** giữ nguyên khi tệp độc hại hiếm như trên máy thật.
- AUC trên validation ngẫu nhiên cao hơn AUC test tách theo thời gian (Win64 khoảng 0,9999 so với 0,9989): mô hình kém đi nhẹ với mẫu mới hơn.
- Ngưỡng ở bảng chỉ đúng với EMBER2024. Ngưỡng cho DACN phải đo trên tệp lành tính của VM.

### 3.1. So sánh tự train và tác giả trên tệp lành tính của một máy Windows (người dùng chạy, gửi 2026-12-11)

- Tập: 1.063 tệp PE lấy từ thư mục hệ thống, thư mục 32-bit trên Windows 64-bit, Program Files và thư mục .NET của **một máy**; coi là lành tính theo thư mục, **chưa xác minh từng tệp**. Chạy **một lần**. Công cụ so sánh nằm ngoài repo.
- Không tệp nào được xếp loại `dotnet` trong lần chạy này (tệp ở thư mục .NET được xếp vào win32/win64), nên **mô hình Dot_Net chưa được so sánh**; chọn mô hình tự train cho Dot_Net là theo quyết định của người dùng, không dựa trên số đo.
- 6 tệp vượt giới hạn kích thước (`FILE_TOO_LARGE`), không chấm.

| Win64 (549 tệp, cả hai đều chấm) | Tự train | Tác giả |
|---|---|---|
| p50 / p90 / p99 | 0,0003 / 0,004 / 0,317 | 0,0003 / 0,006 / 0,400 |
| Điểm cao nhất | 0,830 | 0,674 |
| Tỷ lệ ≥ 0,5 | 4/549 (0,73%) | 5/549 (0,91%) |
| Tỷ lệ ≥ 0,9 | 0 | 0 |

- Hai mô hình cùng kết luận ở 99,8% số tệp tại ngưỡng 0,5; chênh điểm trung bình 0,0055. Chênh lệch 1 tệp **không có ý nghĩa thống kê** (khoảng tin cậy 95% xấp xỉ 0,3–1,9% và 0,4–2,1%).
- Win32 (508 tệp): chỉ mô hình tác giả chấm được; p99 0,092, cao nhất 0,956; 1/508 tệp ≥ 0,5 (cũng ≥ 0,9).
- Các tệp ≥ 0,5 là **ứng viên báo nhầm** nếu đúng là lành tính; chưa kiểm tra chữ ký số.
- Đọc đúng: chỉ đo được báo nhầm trên tệp được cho là lành tính, **không đo khả năng phát hiện**, **không phải chất lượng phát hiện của DACN**, chưa đủ để chọn ngưỡng.

### 3.2. Lỗi trên Windows 10 VM: mô hình bị từ chối do Git đổi xuống dòng (2026-12-12)

Lần chạy `scripts/ml/measure_ml_static_benign.py` đầu tiên trên VM trả `MODEL_REJECTED` cho 2989/3000 tệp (1 `FILE_TOO_LARGE`). Nguyên nhân: Git trên Windows (`core.autocrlf`) đổi LF thành CRLF ở `ember2024_*.txt` và `EMBER2024_Win32.model` khi checkout (ví dụ `ember2024_dotnet.txt` 3.714.679 → 3.725.216 byte), sha256 lệch `model_card.json`, loader từ chối đúng thiết kế. Sửa: `.gitattributes` đặt `models/** -text`, test `tests/detection/test_model_artifacts_gitattributes.py`. Bản clone có từ trước phải lấy lại thư mục mô hình sau khi `git pull`:

```powershell
Remove-Item -Recurse -Force models\ember2024
git checkout -- models\ember2024
```

Đã chạy lại sau bản sửa, xem mục 3.3.

### 3.3. Báo nhầm ML_STATIC trên Windows 10 VM sau bản sửa (người dùng chạy 2026-12-13, một lần)

`scripts/ml/measure_ml_static_benign.py --dir C:\Windows\System32 --dir "C:\Program Files" --dir "C:\Program Files (x86)" --max-files 3000`, cấu hình rủi ro v7. Tệp **coi là** lành tính theo thư mục, chưa xác minh từng tệp. Dừng ở 3.000 tệp đầu theo thứ tự duyệt (phần lớn trong System32), nên Program Files gần như chưa được duyệt.

| | Win64 (tự train) | Win32 (mô hình tác giả) |
|---|---|---|
| Số tệp chấm được | 2.514 | 12 |
| p50 / p90 / p99 | 0,0003 / 0,005 / 0,104 | 0,002 / 0,037 / 0,042 |
| Điểm cao nhất | 0,711 | 0,042 |
| ≥ 0,5 | 1 | 0 |
| ≥ 0,9 (ngưỡng tin cậy) | **0** (Wilson 95%: 0–0,15%) | 0 (mẫu quá nhỏ) |

- Không chấm được: 463 `FEATURE_EXTRACTION_FAILED`, 1 `FILE_TOO_LARGE` (chưa tách theo loại tệp ở lượt này; từ 2026-12-13 báo cáo có `not_scored_by_kind`). Dot_Net: 0 tệp được chấm, chưa có số đo.
- Theo cổng tin cậy v4: 2.525 tệp ra 0 điểm, 1 tệp ra 5,1 điểm (mức low); **không tệp nào tự lên medium**.
- Demo bước 9 PASS: ML_STATIC `SCORED` với bản sao `whoami.exe` (điểm 0,004, 0 điểm rủi ro).
- Đọc đúng: chỉ đo báo nhầm trên một mẫu tệp hệ thống của một máy; không đo khả năng phát hiện; Win32 và Dot_Net gần như chưa được đo; chưa đủ để gọi là hiệu chỉnh ngưỡng.

### 3.4. Báo nhầm của mô hình Win32 trên VM (người dùng chạy 2026-12-14, một lần)

`--dir C:\Windows\SysWOW64 --dir C:\Windows\Microsoft.NET --max-files 3000`. Dừng ở 3.000 tệp đầu, toàn bộ nằm trong SysWOW64, nên thư mục .NET **chưa được duyệt**: mô hình Dot_Net vẫn chưa có số đo.

| Win32 (mô hình tác giả) | Giá trị |
|---|---|
| Số tệp chấm được | 2.286 |
| p50 / p90 / p99 | 0,0008 / 0,008 / 0,067 |
| Điểm cao nhất | 0,887 |
| ≥ 0,5 | 7 |
| ≥ 0,9 (ngưỡng tin cậy) | **0** (Wilson 95%: 0–0,17%) |

- Không chấm được: 683 tệp Win32 `FEATURE_EXTRACTION_FAILED` (khoảng 23% tệp Win32 đã duyệt), 1 `NOT_PE`. Nguyên nhân chưa điều tra (cần xem `thrember` lỗi ở loại tệp nào).
- Gộp với mục 3.3: 4.812 tệp coi là lành tính được chấm qua hai lượt, **0 tệp ≥ 0,9**; điểm cao nhất 0,887, sát ngưỡng. Vẫn chỉ đo báo nhầm, không đo phát hiện.

### 3.5. Lượt 5 trên VM: hai lỗi làm sai số đo ở mục 3.3–3.4 (2026-12-14)

**Lỗi 1: không tệp nào được xếp loại `dotnet`.** `classify_pe` (`src/detection/ml/static_scorer.py`) đọc `NumberOfRvaAndSizes` và mục CLR (DataDirectory[14]) lệch 4 byte so với đặc tả PE/COFF, nên **mô hình Dot_Net chưa từng được dùng** trên tệp thật: assembly .NET bị chấm bằng mô hình Win32/Win64. Lượt 5 quét `C:\Windows\Microsoft.NET` (566 tệp duy nhất) không có tệp `dotnet` nào. Hàm dựng PE giả trong test cũng ghi lệch y hệt nên test không phát hiện. Đã sửa ngày 2026-12-14: test mới đối chiếu bố cục với `pefile`; đối chiếu trên tệp thật (6 tệp native Win32/Win64 và một assembly .NET `Python.Runtime.dll` của gói `pythonnet`) khớp `pefile`. Hệ quả: số đo Win32/Win64 ở mục 3.3–3.4 có lẫn assembly .NET (chưa biết tỷ lệ).

**Lỗi 2: `FEATURE_EXTRACTION_FAILED` ở tệp có chữ ký số.** Script chẩn đoán chạy `thrember` trên 800 tệp SysWOW64: 121 tệp lỗi, **toàn bộ** cùng một lỗi `TypeError: 'CertificateStore' object is not subscriptable`. `thrember` cắt lát `signed_data.certificates`; chỉ `signify` 0.7.x có `CertificateStore` là list, còn `requirements-ml.txt` ghim 0.8.1. Đã đổi sang `signify==0.7.1` (đối chiếu mã nguồn 0.7.1, 0.8.1, 0.9.2; 0.7.1 có đủ API `thrember` dùng). **Chưa cài thử 0.7.1 trên Windows.** Trong mẫu chẩn đoán, 100% lỗi là lỗi này; nhiều khả năng đây cũng là nguyên nhân chính của 463, 683 và 444 tệp lỗi ở các lượt đo (chưa kiểm từng tệp). Vì vậy các số đo báo nhầm đến nay **có thể thiếu phần lớn tệp có chữ ký số** (đa số tệp hệ thống); cần đo lại.

Số đo lượt 5 (chạy với cả hai lỗi): `Microsoft.NET`, 1.116 tệp duyệt, 122 chấm được (Win32 112, Win64 10), 0 tệp ≥ 0,5; 444 lỗi trích đặc trưng.

## 4. Cách nạp (qua `src/detection/ml/loader.py`)

`loader.py` không giải tuần tự hóa (không pickle); bạn cung cấp `predictor_factory`:

```python
import lightgbm as lgb, numpy as np
from pathlib import Path
from detection.ml.loader import load_model

def factory(path):
    booster = lgb.Booster(model_file=str(path))
    return lambda f: float(booster.predict(np.asarray(f["x"], dtype=np.float32).reshape(1, -1))[0])

m = load_model(Path("models/ember2024/win64"), expected_feature_schema_version="thrember-v3-2568",
               predictor_factory=factory)
```

`f["x"]` là vector 2568 đặc trưng do `thrember.PEFeatureExtractor().feature_vector(bytes)` trả về. Loader từ chối model khi thiếu/hỏng `model_card.json`, sai `feature_schema_version` hoặc sai sha256.

Test: `tests/detection/test_ember2024_models.py` (cần `lightgbm`; thiếu thì bỏ qua). Lệnh: `python -m pytest -q tests/detection/test_ember2024_models.py`.

## 5. Chưa có và chưa được duyệt

- **Bộ chấm điểm tĩnh:** đã có bản NHÁP chạy theo yêu cầu ở `src/detection/ml/static_scorer.py` (mục 5.1). **Từ 2026-11-25**, bộ chấm điểm được nối vào luồng như nguồn tín hiệu tùy chọn `ML_STATIC` (`src/detection/ml/static_signal.py`, tắt mặc định). Kết quả lưu ở `_ml_signals` và chỉ góp vào điểm rủi ro, không tạo `DetectionResult` hay alert ([ML_SIGNALS.md](ML_SIGNALS.md)). Đường trích đặc trưng thật (`thrember`) vẫn chưa được chạy.
- **Ngưỡng cho DACN** đo trên tệp lành tính của VM; thời gian mỗi tệp và RAM trên VM 2 GB chưa đo. Mọi số đo trên Windows chưa có.
- DACN chưa tự train Win32 (đang dùng mô hình của tác giả); mô hình khác (APK, ELF, PDF) chưa có.
- `DetectionResult`, hợp đồng dữ liệu của điểm ML và phạm vi "static scoring" cần Cyber/Data duyệt.
- Tệp không đọc được hoặc loại không hỗ trợ ⇒ `INSUFFICIENT_TELEMETRY`, không điền điểm giả.
- Điểm ML chỉ để tăng rủi ro, **không kích hoạt response**.
- Phụ thuộc ML nằm ở `requirements-ml.txt` (tùy chọn, không thuộc `requirements.txt`). `thrember` **không có trên PyPI** (kiểm tra 2026-11-18): phải cài từ GitHub, chưa thử trên Windows VM; `oscrypto` từng lỗi với OpenSSL 3.x trên Kaggle.

### 5.1. Bộ chấm điểm tĩnh (NHÁP)

- Dùng: `PYTHONPATH=src python -m detection.ml.static_scorer <file> --allow-dir <thư mục>`; hoặc `StaticScorer(StaticScorerConfig(...)).score_file(path)`.
- Chỉ đọc tệp trong `allowed_dirs` (mặc định rỗng = từ chối), kiểm tra sau `resolve()`; không thực thi tệp; giới hạn `max_bytes` (64 MiB là giá trị tạm, chưa đo trên VM).
- Chọn mô hình theo header PE: có CLR → `dotnet`; PE32+ → `win64`; PE32 → `win32` (mô hình của tác giả, từ 2026-12-12). Thư mục mô hình của một loại vắng mặt ⇒ `NO_MODEL_FOR_KIND`; có nhưng hỏng (thiếu card, sai hash, sai schema) ⇒ `MODEL_REJECTED`.
- Không chấm được ⇒ `INSUFFICIENT_TELEMETRY` kèm `reason` (`DIR_NOT_ALLOWED`, `FILE_UNREADABLE`, `FILE_TOO_LARGE`, `NOT_PE`, `NO_MODEL_FOR_KIND`, `MODEL_REJECTED`, `DEPENDENCY_MISSING`, `FEATURE_EXTRACTION_FAILED`, `FEATURE_DIM_MISMATCH`, `SCORING_FAILED`); không điền điểm giả.
- Kết quả là dataclass nội bộ `StaticScoreResult`, **chưa phải `DetectionResult`**; `triggers_response` luôn `False`; `threshold` mặc định `None` (chưa có ngưỡng cho DACN).
- Test: `tests/detection/test_static_scorer.py` dùng PE synthetic, bộ trích đặc trưng và predictor giả (không cần `lightgbm`/`thrember`). Chưa kiểm chứng đường `thrember` thật và chưa đo thời gian/RAM trên VM.
- Đã hiện thực tạm (2026-11-25, chờ Cyber/Data duyệt): chấm theo sự kiện Event 1 có ảnh nằm trong `allowed_dirs`, điểm lưu ở bảng nội bộ `_ml_signals` và **không** tạo `DetectionResult`. Có chuyển sang `DetectionResult` hay alert hay không vẫn chưa quyết định.

## 6. Nguồn và giấy phép

- Dữ liệu và mã đặc trưng: EMBER2024 / `thrember` (FutureComputing4AI), giấy phép apache-2.0. Mô hình Win32 là mô hình công bố sẵn của tác giả: `joyce8/EMBER2024-benchmark-models`, tệp `EMBER2024_Win32.model`, commit `e5b945dd90e1a1a1ec0cc07b3a17b52e9ba2d0c2`, apache-2.0, giữ nguyên không sửa (sha256 trong `models/ember2024/win32/model_card.json`).
- Không có mã độc thật trong repo; dữ liệu train không được đưa vào repo.

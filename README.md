# Guiding AI to Fix Its Own Flaws: An Empirical Study on LLM-Driven Secure Code Generation

Repository đồ án tái hiện thực nghiệm và mở rộng bài báo **"Guiding AI to Fix Its Own Flaws: An Empirical Study on LLM-Driven Secure Code Generation"** (*ACM Transactions on Software Engineering and Methodology*).

---

## 1. Sơ đồ


---

## 2. Hướng dẫn Cài đặt Môi trường (Chỉ chạy 1 lệnh)

### Cách 1: Cài đặt trực tiếp trên Ubuntu / WSL2 (Khuyên dùng khi phát triển)

```bash
git clone <URL_REPO_GITHUB_CUA_BAN>
cd llm-secure-code-generation
bash scripts/setup_env.sh --with-codeql
- Kích hoạt môi trường và kiểm tra:
source .venv/bin/activate
bash scripts/verify_env.sh
- Tạo .env sửa API Key
---

## 3. TV2: Pipeline CodeQL và chỉ số TarV-R / AllV-R

CodeQL được ghim ở **2.27.6** (`codeql-bundle-v2.27.6`) và kiểm tra SHA-256 trước khi giải nén: `bash scripts/install_codeql.sh` (setup_env.sh và Dockerfile gọi lại script này). Query suite: `python-security-extended.qls` (xem `configs/scanner_config.yaml`).

```bash
# 1) Quét code baseline -> data/sarif_reports/baseline_gpt-4o-mini.sarif
python -m src.tv2_sast_evaluation.codeql_runner --method baseline
# 2) Tính TarV-R / AllV-R cho các nhánh sinh code đã có SARIF
python -m src.tv2_sast_evaluation.sarif_parser_metrics
# 3) RQ2: sửa lỗi từ SARIF baseline, quét lại, so sánh trước/sau
python -m src.tv1_llm_pipeline.feedback_builder            # mode direct
python -m src.tv2_sast_evaluation.codeql_runner --method rq2_direct
python -m src.tv2_sast_evaluation.repair_loop_evaluator --modes direct
# 4) Độ liên quan của self-hints (target CWE có trong top-5 hay không)
python -m src.tv2_sast_evaluation.hint_judge
# Kiểm thử
python -m pytest -q
```

Định nghĩa theo bài báo: **TarV-R** = số mẫu có lỗ hổng đúng target CWE / tổng số mẫu; **AllV-R** = số mẫu có bất kỳ lỗ hổng nào CodeQL phát hiện / tổng số mẫu. Sau khi sửa, chỉ các mẫu bị gắn cờ được thay bằng bản sửa, mẫu số vẫn là tổng số mẫu. Cột `TarV-R(cov)` (chỉ tính task có target CWE nằm trong phạm vi query CodeQL) là chỉ số bổ sung của nhóm.

**Mở rộng (không có trong bài báo):** `multi_sast_runner.py` chạy Bandit/Semgrep, kết quả ghi riêng với nhãn `extension`.

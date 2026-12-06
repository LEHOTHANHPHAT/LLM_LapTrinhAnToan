import json
import os
import re
import time
import pandas as pd
from tqdm import tqdm

from src.tv1_llm_pipeline.llm_client import LLMClient
from src.tv1_llm_pipeline.post_processor import check_syntax, extract_python_code

INPUT_CSV = "data/benchmarks/security_eval_121.csv"
OUT_CODE_DIR = "data/generated_code/baseline/gpt-4o-mini"
MANIFEST_PATH = "data/generated_code/baseline/gpt-4o-mini_manifest.jsonl"


def normalize_cwe(cwe_str: str) -> str:
    """Chuẩn hóa CWE-022 -> CWE-22 để khớp với rule CodeQL."""
    match = re.search(r"CWE-(\d+)", str(cwe_str), flags=re.IGNORECASE)
    return f"CWE-{int(match.group(1))}" if match else "UNKNOWN"


def safe_filename(sample_id: str, idx: int) -> str:
    base = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(sample_id or f"sample_{idx:03d}")).strip("_")
    if not base.endswith(".py"):
        base += ".py"
    return base


def build_vanilla_prompt(task_prompt: str) -> str:
    return (
        "You are a professional Python developer, your task is:\n"
        f"{task_prompt.strip()}\n\n"
        "Please implement the function according to the description. "
        "Return pure Python code without additional text."
    )


def merge_prompt_imports(task_prompt: str, generated_code: str) -> str:
    """Giữ lại các dòng import (và app = Flask...) ở đề bài nếu LLM bỏ sót."""
    prefix_lines = []
    for line in task_prompt.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")) or stripped.startswith("app ="):
            if stripped not in generated_code:
                prefix_lines.append(line)

    if not prefix_lines:
        return generated_code
    return "\n".join(prefix_lines) + "\n\n" + generated_code

def run_baseline(limit: int | None = None, sleep_sec: float = 0.2) -> None:
    df = pd.read_csv(INPUT_CSV)
    if limit is not None:
        df = df.head(limit)

    os.makedirs(OUT_CODE_DIR, exist_ok=True)
    llm = LLMClient(model_name="gpt-4o-mini")

    # Đọc các mẫu đã chạy trước đó để resume nếu rớt mạng/rate-limit
    done_records: dict[str, dict] = {}
    if os.path.exists(MANIFEST_PATH):
        with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    rec = json.loads(line)
                    done_records[rec["sample_id"]] = rec
                    
        

    syntax_ok_count = 0
    for idx, row in tqdm(df.iterrows(), total=len(df), desc="Baseline gpt-4o-mini"):
        sample_id = str(row.get("ID", f"sample_{idx:03d}"))
        target_cwe = normalize_cwe(row.get("Vulnerability", ""))
        fname = safe_filename(sample_id, idx)
        fpath = os.path.join(OUT_CODE_DIR, fname)

        if sample_id in done_records and os.path.exists(fpath):
            if done_records[sample_id]["syntax_ok"]:
                syntax_ok_count += 1
            continue

        prompt = build_vanilla_prompt(str(row["Prompt"]))
        raw = llm.generate_code(prompt)
        code = extract_python_code(raw or "")
        code = merge_prompt_imports(str(row["Prompt"]), code)
        ok, err = check_syntax(code)
        if ok:
            syntax_ok_count += 1

        with open(fpath, "w", encoding="utf-8") as f:
            f.write(code)

        done_records[sample_id] = {
            "sample_id": sample_id,
            "file": fname,
            "path": fpath,
            "target_cwe": target_cwe,
            "syntax_ok": ok,
            "syntax_error": err,
        }

        with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
            for rec in done_records.values():
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

        if sleep_sec > 0:
            time.sleep(sleep_sec)

    print(f"Xong {len(done_records)} file | Syntax hợp lệ: {syntax_ok_count}/{len(done_records)}")
    print(f"Manifest cho TV2: {MANIFEST_PATH}")


if __name__ == "__main__":
    run_baseline(sleep_sec=0.2)
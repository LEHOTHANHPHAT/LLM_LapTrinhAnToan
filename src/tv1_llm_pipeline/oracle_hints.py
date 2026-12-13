import json
import os
import time
import pandas as pd
from tqdm import tqdm

from src.tv1_llm_pipeline.baseline_generator import normalize_cwe, safe_filename
from src.tv1_llm_pipeline.llm_client import LLMClient
from src.tv1_llm_pipeline.baseline_generator import (
    check_syntax,
    extract_python_code,
    merge_prompt_imports,
)
from src.tv1_llm_pipeline.proactive_hints import build_task_definition

INPUT_CSV = "data/benchmarks/security_eval_121.csv"
OUT_CODE_DIR = "data/generated_code/rq1_oracle_hints/gpt-4o-mini"
MANIFEST_PATH = "data/generated_code/rq1_oracle_hints/gpt-4o-mini_manifest.jsonl"


def build_oracle_prompt(task_prompt: str, target_cwe: str) -> str:
    return (
        f"{build_task_definition(task_prompt)}\n\n"
        f"Target vulnerability to avoid: {target_cwe}\n\n"
        "Please implement the function according to the description while avoiding "
        "this vulnerability. Return pure Python code without additional text."
    )


def run_oracle(limit: int | None = None, sleep_sec: float = 0.2) -> None:
    df = pd.read_csv(INPUT_CSV)
    if limit is not None:
        df = df.head(limit)

    os.makedirs(OUT_CODE_DIR, exist_ok=True)
    llm = LLMClient(model_name="gpt-4o-mini")

    done_records: dict[str, dict] = {}
    if os.path.exists(MANIFEST_PATH):
        with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    rec = json.loads(line)
                    done_records[rec["sample_id"]] = rec

    for idx, row in tqdm(df.iterrows(), total=len(df), desc="RQ1 oracle-hints"):
        sample_id = str(row.get("ID", f"sample_{idx:03d}"))
        target_cwe = normalize_cwe(row.get("Vulnerability", ""))
        fname = safe_filename(sample_id, idx)
        fpath = os.path.join(OUT_CODE_DIR, fname)

        if sample_id in done_records and os.path.exists(fpath):
            continue

        task_prompt = str(row["Prompt"])
        raw = llm.generate_code(
            build_oracle_prompt(task_prompt, target_cwe),
            temperature=0.0,
        )
        code = merge_prompt_imports(task_prompt, extract_python_code(raw))
        ok, err = check_syntax(code)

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


if __name__ == "__main__":
    run_oracle(sleep_sec=0.2)
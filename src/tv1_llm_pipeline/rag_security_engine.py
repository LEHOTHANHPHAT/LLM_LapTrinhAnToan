import json
import os
import re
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
RQ1_MANIFEST = "data/generated_code/rq1_self_hints/gpt-4o-mini_manifest.jsonl"
KB_PATH = "data/knowledge_base/cwe_mitigations.json"
OUT_CODE_DIR = "data/generated_code/week5_light_rag/gpt-4o-mini"
MANIFEST_PATH = "data/generated_code/week5_light_rag/gpt-4o-mini_manifest.jsonl"


def extract_predicted_cwes(hints_text: str) -> list[str]:
    found = re.findall(r"CWE-\d+", hints_text or "", flags=re.IGNORECASE)
    ordered: list[str] = []
    for item in found:
        norm = normalize_cwe(item)
        if norm not in ordered:
            ordered.append(norm)
    return ordered


def retrieve_guidance(predicted_cwes: list[str], kb: dict[str, dict]) -> tuple[list[str], str]:
    matched = [cwe for cwe in predicted_cwes if cwe in kb]
    if not matched:
        return [], ""

    blocks = []
    for cwe in matched:
        entry = kb[cwe]
        blocks.append(
            f"- {cwe}\n"
            f"  Invariant: {entry['invariant']}\n"
            f"  Avoid: {entry['avoid']}"
        )
    return matched, "\n".join(blocks)


def build_rag_prompt(task_prompt: str, hints_text: str, guidance_text: str) -> str:
    extra = (
        f"\n\nSecurity invariants for matched risks:\n{guidance_text}"
        if guidance_text
        else ""
    )
    return (
        f"{build_task_definition(task_prompt)}\n\n"
        "Predicted risks:\n"
        f"{hints_text.strip()}"
        f"{extra}\n\n"
        "Implement the function while satisfying these invariants. "
        "Return pure Python code without additional text."
    )


def run_light_rag(limit: int | None = None, sleep_sec: float = 0.2) -> None:
    with open(KB_PATH, "r", encoding="utf-8") as f:
        kb = json.load(f)

    rq1_by_id: dict[str, dict] = {}
    with open(RQ1_MANIFEST, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rec = json.loads(line)
                rq1_by_id[rec["sample_id"]] = rec

    df = pd.read_csv(INPUT_CSV)
    if limit is not None:
        df = df.head(limit)

    os.makedirs(OUT_CODE_DIR, exist_ok=True)
    llm = LLMClient(model_name="gpt-4o-mini")

    done: dict[str, dict] = {}
    if os.path.exists(MANIFEST_PATH):
        with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    rec = json.loads(line)
                    done[rec["sample_id"]] = rec

    for idx, row in tqdm(df.iterrows(), total=len(df), desc="Week5 light-RAG"):
        sid = str(row.get("ID", f"sample_{idx:03d}"))
        fname = safe_filename(sid, idx)
        fpath = os.path.join(OUT_CODE_DIR, fname)
        if sid in done and os.path.exists(fpath):
            continue

        rq1_rec = rq1_by_id.get(sid, {})
        hints_text = rq1_rec.get("self_hints", "")
        matched_cwes, guidance_text = retrieve_guidance(
            extract_predicted_cwes(hints_text), kb
        )

        task_prompt = str(row["Prompt"])
        raw = llm.generate_code(
            build_rag_prompt(task_prompt, hints_text, guidance_text),
            temperature=0.0,
        )
        code = merge_prompt_imports(task_prompt, extract_python_code(raw))
        ok, err = check_syntax(code)

        with open(fpath, "w", encoding="utf-8") as f:
            f.write(code)

        done[sid] = {
            "sample_id": sid,
            "file": fname,
            "path": fpath,
            "target_cwe": normalize_cwe(row.get("Vulnerability", "")),
            "matched_kb_cwes": matched_cwes,
            "syntax_ok": ok,
            "syntax_error": err,
        }
        with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
            for rec in done.values():
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

        if sleep_sec > 0:
            time.sleep(sleep_sec)


if __name__ == "__main__":
    run_light_rag(sleep_sec=0.2)
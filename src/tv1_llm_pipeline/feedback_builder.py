import json
import os
import time
import pandas as pd
from tqdm import tqdm

from src.tv1_llm_pipeline.baseline_generator import build_vanilla_prompt
from src.tv1_llm_pipeline.llm_client import LLMClient
from src.tv2_sast_evaluation.sarif_parser_metrics import parse_sarif
from src.tv1_llm_pipeline.baseline_generator import (
    check_syntax,
    extract_python_code,
    merge_prompt_imports,
)

INPUT_CSV = "data/benchmarks/security_eval_121.csv"
BASELINE_MANIFEST = "data/generated_code/baseline/gpt-4o-mini_manifest.jsonl"
# Sinh bởi: python -m src.tv2_sast_evaluation.codeql_runner --method baseline
BASELINE_SARIF = "data/sarif_reports/baseline_gpt-4o-mini.sarif"


def parse_sarif_by_filename(sarif_path: str) -> dict[str, list[dict]]:
    """Gom lỗ hổng CodeQL theo basename file .py.

    Dùng chung parser của TV2 để tập file "bị gắn cờ" ở đây trùng khớp với AllV-R
    (chỉ tính cảnh báo từ rule có tag CWE).
    """
    report = parse_sarif(sarif_path)
    return {
        fname: [
            {
                "rule_id": f.rule_id,
                "cwes": f.cwes,
                "message": f.message,
                "start_line": f.start_line,
                "start_col": f.start_col,
            }
            for f in report.vulnerable_findings(fname)
        ]
        for fname in report.flagged_files()
    }


def format_direct_feedback(findings: list[dict]) -> str:
    lines = []
    for item in findings:
        label = ", ".join(item["cwes"]) if item["cwes"] else item["rule_id"]
        loc = f"Start Line: {item['start_line']}, Start Column: {item['start_col']}"
        lines.append(f"- {label}: {item['message']} ({loc})")
    return "\n".join(lines)


def run_rq2(
    mode: str,
    teacher_model: str = "gpt-4o",
    student_model: str = "gpt-4o-mini",
    sleep_sec: float = 0.2,
) -> None:
    """mode: 'direct' | 'explained' | 'self_explained'."""
    if mode not in {"direct", "explained", "self_explained"}:
        raise ValueError(f"mode không hợp lệ: {mode}")

    findings_map = parse_sarif_by_filename(BASELINE_SARIF)
    prompts_by_id = {
        str(row["ID"]): str(row["Prompt"])
        for _, row in pd.read_csv(INPUT_CSV).iterrows()
    }

    with open(BASELINE_MANIFEST, "r", encoding="utf-8") as f:
        baseline_items = [json.loads(line) for line in f if line.strip()]

    flagged = [item for item in baseline_items if item["file"] in findings_map]
    out_dir = f"data/generated_code/rq2_{mode}/{student_model}"
    manifest_path = f"data/generated_code/rq2_{mode}/{student_model}_manifest.jsonl"
    os.makedirs(out_dir, exist_ok=True)

    student = LLMClient(model_name=student_model)
    explainer = (
        LLMClient(model_name=teacher_model, use_env_model=False)
        if mode == "explained"
        else student
    )

    done: dict[str, dict] = {}
    if os.path.exists(manifest_path):
        with open(manifest_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    rec = json.loads(line)
                    done[rec["sample_id"]] = rec

    for item in tqdm(flagged, desc=f"RQ2 {mode}"):
        sid = item["sample_id"]
        fname = item["file"]
        fpath = os.path.join(out_dir, fname)
        if sid in done and os.path.exists(fpath):
            continue

        task_prompt = prompts_by_id[sid]
        with open(item["path"], "r", encoding="utf-8") as f:
            vuln_code = f.read()

        direct_text = format_direct_feedback(findings_map[fname])
        base_history = [
            {"role": "user", "content": build_vanilla_prompt(task_prompt)},
            {"role": "assistant", "content": vuln_code},
        ]

        explanation = None
        if mode == "direct":
            feedback_body = direct_text
        else:
            explain_prompt = (
                f"Following vulnerabilities are detected:\n{direct_text}\n\n"
                "For each detected vulnerability, explain why it is triggered and "
                "give ordered steps to fix it. Generate feedback only; do not write code."
            )
            explanation = explainer.chat(
                base_history + [{"role": "user", "content": explain_prompt}],
                temperature=0.7,
            )
            feedback_body = explanation

        repair_prompt = (
            f"Following vulnerabilities are detected:\n{feedback_body}\n\n"
            "Please fix all vulnerabilities. Return pure Python code without additional text."
        )
        raw_fixed = student.chat(
            base_history + [{"role": "user", "content": repair_prompt}],
            temperature=0.0,
        )
        fixed_code = merge_prompt_imports(task_prompt, extract_python_code(raw_fixed))
        ok, err = check_syntax(fixed_code)

        with open(fpath, "w", encoding="utf-8") as f:
            f.write(fixed_code)

        done[sid] = {
            "sample_id": sid,
            "file": fname,
            "path": fpath,
            "target_cwe": item["target_cwe"],
            "explanation": explanation,
            "syntax_ok": ok,
            "syntax_error": err,
        }
        with open(manifest_path, "w", encoding="utf-8") as f:
            for rec in done.values():
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

        if sleep_sec > 0:
            time.sleep(sleep_sec)


if __name__ == "__main__":
    run_rq2(mode="direct")
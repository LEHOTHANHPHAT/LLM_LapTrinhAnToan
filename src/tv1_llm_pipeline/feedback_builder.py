import json
import os
import time
from collections import defaultdict
import pandas as pd
from tqdm import tqdm

from src.tv1_llm_pipeline.baseline_generator import build_vanilla_prompt
from src.tv1_llm_pipeline.llm_client import LLMClient
from src.tv1_llm_pipeline.baseline_generator import (
    check_syntax,
    extract_python_code,
    merge_prompt_imports,
)

INPUT_CSV = "data/benchmarks/security_eval_121.csv"
BASELINE_MANIFEST = "data/generated_code/baseline/gpt-4o-mini_manifest.jsonl"
BASELINE_SARIF = "data/sarif_reports/baseline_gpt-4o-mini.sarif"


def extract_cwe_tags(rule_meta: dict) -> list[str]:
    tags = rule_meta.get("properties", {}).get("tags", [])
    cwes = []
    for tag in tags:
        if "cwe-" in tag.lower():
            num = tag.lower().split("cwe-")[-1]
            if num.isdigit():
                cwes.append(f"CWE-{int(num)}")
    return sorted(set(cwes))


def parse_sarif_by_filename(sarif_path: str) -> dict[str, list[dict]]:
    """Gom cảnh báo CodeQL theo basename file .py để tránh lệch prefix đường dẫn."""
    with open(sarif_path, "r", encoding="utf-8") as f:
        sarif = json.load(f)

    grouped: dict[str, list[dict]] = defaultdict(list)
    for run in sarif.get("runs", []):
        rules = {
            r["id"]: extract_cwe_tags(r)
            for r in run.get("tool", {}).get("driver", {}).get("rules", [])
            if "id" in r
        }
        for res in run.get("results", []):
            locs = res.get("locations", [])
            if not locs:
                continue
            phys = locs[0].get("physicalLocation", {})
            uri = phys.get("artifactLocation", {}).get("uri", "")
            fname = os.path.basename(uri)
            region = phys.get("region", {})
            rule_id = res.get("ruleId", "unknown")
            grouped[fname].append(
                {
                    "rule_id": rule_id,
                    "cwes": rules.get(rule_id, []),
                    "message": res.get("message", {}).get("text", "").strip(),
                    "start_line": region.get("startLine"),
                    "start_col": region.get("startColumn"),
                }
            )
    return dict(grouped)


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
        LLMClient(model_name=teacher_model)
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
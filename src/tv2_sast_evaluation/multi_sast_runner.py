"""[MỞ RỘNG - KHÔNG CÓ TRONG BÀI BÁO GỐC] Đối chiếu với Bandit và Semgrep.

Bài báo chỉ dùng CodeQL. Kết quả của module này được ghi riêng vào
data/sarif_reports/extensions/ và data/evaluation_results/extension_*.json,
có trường "extension": true, và KHÔNG được trộn vào TarV-R/AllV-R chính thức.

Ví dụ:
    python -m src.tv2_sast_evaluation.multi_sast_runner --method baseline --tools bandit
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
from collections import defaultdict

from src.tv2_sast_evaluation import dataset_loader as dl
from src.tv2_sast_evaluation.sarif_parser_metrics import (
    Finding,
    SarifReport,
    compute_metrics,
    evaluate_samples,
    format_table,
    parse_sarif,
)

EXT_SARIF_ROOT = os.path.join(dl.SARIF_ROOT, "extensions")


def parse_bandit_json(path: str) -> SarifReport:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for item in data.get("results", []):
        cwe_id = (item.get("issue_cwe") or {}).get("id")
        fname = os.path.basename(item.get("filename", ""))
        grouped[fname].append(
            Finding(
                file=fname,
                rule_id=f"{item.get('test_id')}:{item.get('test_name')}",
                cwes=[f"CWE-{int(cwe_id)}"] if cwe_id else [],
                message=item.get("issue_text", ""),
                start_line=item.get("line_number"),
                start_col=(item.get("col_offset") or 0) + 1,
                level=str(item.get("issue_severity", "")).lower() or None,
                tool="Bandit",
            )
        )
    # Bandit không liệt kê phạm vi CWE như CodeQL -> covered_cwes để trống
    return SarifReport(findings=dict(grouped))


def run_bandit(source_dir: str, out_json: str) -> SarifReport:
    if not shutil.which("bandit"):
        raise FileNotFoundError("Chưa cài bandit (pip install bandit)")
    os.makedirs(os.path.dirname(out_json), exist_ok=True)
    # bandit trả mã 1 khi có phát hiện -> không dùng check=True
    subprocess.run(["bandit", "-r", source_dir, "-f", "json", "-o", out_json, "-q"], check=False)
    return parse_bandit_json(out_json)


def run_semgrep(source_dir: str, out_sarif: str, ruleset: str = "p/python") -> SarifReport:
    if not shutil.which("semgrep"):
        raise FileNotFoundError("Chưa cài semgrep (pip install semgrep)")
    os.makedirs(os.path.dirname(out_sarif), exist_ok=True)
    subprocess.run(
        ["semgrep", "scan", "--config", ruleset, "--sarif", "--output", out_sarif,
         "--metrics=off", "--quiet", source_dir],
        check=True,
    )
    return parse_sarif(out_sarif, tool_name="Semgrep")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", default="gpt-4o-mini")
    parser.add_argument("--method", default="baseline", choices=dl.ALL_METHODS)
    parser.add_argument("--tools", nargs="+", default=["bandit", "semgrep"], choices=["bandit", "semgrep"])
    parser.add_argument("--semgrep-ruleset", default="p/python")
    args = parser.parse_args(argv)

    samples = dl.load_manifest(dl.manifest_path(args.method, args.model))
    src_dir = dl.code_dir(args.method, args.model)
    results = []
    for tool in args.tools:
        stem = os.path.join(EXT_SARIF_ROOT, f"{tool}_{args.method}_{args.model}")
        report = (run_bandit(src_dir, stem + ".json") if tool == "bandit"
                  else run_semgrep(src_dir, stem + ".sarif", args.semgrep_ruleset))
        metrics = compute_metrics(evaluate_samples(samples, report))
        results.append({"extension": True, "tool": tool, "method": f"{tool}:{args.method}",
                        "model": args.model, **metrics})

    print("[EXTENSION - không phải chỉ số chính thức của bài báo]")
    print(format_table(results))
    os.makedirs(dl.RESULTS_ROOT, exist_ok=True)
    out = os.path.join(dl.RESULTS_ROOT, f"extension_multi_sast_{args.method}_{args.model}.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(f"Đã ghi: {out}")


if __name__ == "__main__":
    main()

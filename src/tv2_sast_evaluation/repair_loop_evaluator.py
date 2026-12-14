"""Đánh giá trước/sau bước sửa lỗi dựa trên phản hồi CodeQL (RQ2 đồ án = RQ3 bài báo).

Luồng:
  1. codeql_runner --method baseline  -> data/sarif_reports/baseline_<model>.sarif
  2. feedback_builder.run_rq2(mode)   -> chỉ sửa các file baseline bị CodeQL gắn cờ
  3. codeql_runner --method rq2_<mode>
  4. module này: ghép code đã sửa vào baseline và tính lại chỉ số.

Cách tính "sau sửa" (khớp Table 8 bài báo: AllV-R so với vanilla, mẫu số = tổng số mẫu):
  * Mẫu bị gắn cờ ở baseline -> dùng kết quả CodeQL của bản đã sửa.
  * Mẫu không bị gắn cờ      -> giữ nguyên kết quả baseline (không được sửa).
  * Mẫu bị gắn cờ nhưng thiếu bản sửa -> giữ baseline và cảnh báo (tính là chưa sửa được).
Báo thêm trên tập bị gắn cờ: số mẫu hết lỗi hoàn toàn, số mẫu hết target CWE,
và số mẫu bản sửa sinh ra CWE mới.

Ví dụ:
    python -m src.tv2_sast_evaluation.repair_loop_evaluator --modes direct explained
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from src.tv2_sast_evaluation import dataset_loader as dl
from src.tv2_sast_evaluation.sarif_parser_metrics import (
    SampleResult,
    compute_metrics,
    evaluate_samples,
    parse_sarif,
    write_rows_csv,
)


def merge_repair(before: list[SampleResult], repaired: dict[str, SampleResult]) -> tuple[list[SampleResult], list[str]]:
    merged, missing = [], []
    for row in before:
        if row.any_vuln and row.sample_id in repaired:
            merged.append(repaired[row.sample_id])
        else:
            if row.any_vuln:
                missing.append(row.sample_id)
            merged.append(row)
    return merged, missing


def repair_summary(before: list[SampleResult], after: list[SampleResult]) -> dict:
    after_by_id = {r.sample_id: r for r in after}
    flagged = [r for r in before if r.any_vuln]
    target_before = [r for r in flagged if r.target_hit]
    fully_fixed = sum(not after_by_id[r.sample_id].any_vuln for r in flagged)
    target_fixed = sum(not after_by_id[r.sample_id].target_hit for r in target_before)
    new_cwe = sum(
        bool(set(after_by_id[r.sample_id].detected_cwes) - set(r.detected_cwes)) for r in flagged
    )
    n = len(flagged)
    return {
        "flagged": n,
        "fully_fixed": fully_fixed,
        "fully_fixed_rate": round(fully_fixed / n, 4) if n else 0.0,
        "still_vulnerable_rate_on_flagged": round((n - fully_fixed) / n, 4) if n else 0.0,
        "target_before": len(target_before),
        "target_fixed": target_fixed,
        "introduced_new_cwe": new_cwe,
    }


def evaluate_repair(mode: str, model: str) -> dict:
    base_samples = dl.load_manifest(dl.manifest_path("baseline", model))
    base_rows = evaluate_samples(base_samples, parse_sarif(dl.sarif_path("baseline", model)))

    method = f"rq2_{mode}"
    rep_samples = dl.load_manifest(dl.manifest_path(method, model))
    rep_sarif = dl.sarif_path(method, model)
    if not rep_samples or not os.path.exists(rep_sarif):
        raise FileNotFoundError(f"Thiếu manifest hoặc SARIF cho {method}/{model}")
    rep_rows = {r.sample_id: r for r in evaluate_samples(rep_samples, parse_sarif(rep_sarif))}

    after_rows, missing = merge_repair(base_rows, rep_rows)
    if missing:
        print(f"[WARN] {method}: {len(missing)} mẫu bị gắn cờ chưa có bản sửa, giữ kết quả baseline",
              file=sys.stderr)

    write_rows_csv(os.path.join(dl.RESULTS_ROOT, f"{method}_{model}_samples_after.csv"), after_rows)
    before_m, after_m = compute_metrics(base_rows), compute_metrics(after_rows)
    return {
        "mode": mode,
        "model": model,
        "before": before_m,
        "after": after_m,
        "delta_allv_rate": round(after_m["allv_rate"] - before_m["allv_rate"], 4),
        "delta_tarv_rate": round(after_m["tarv_rate"] - before_m["tarv_rate"], 4),
        "missing_repairs": missing,
        **repair_summary(base_rows, after_rows),
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", default="gpt-4o-mini")
    parser.add_argument("--modes", nargs="+", default=["direct", "explained"],
                        choices=["direct", "explained", "self_explained"])
    args = parser.parse_args(argv)

    results = []
    for mode in args.modes:
        res = evaluate_repair(mode, args.model)
        results.append(res)
        b, a = res["before"], res["after"]
        print(
            f"{mode:<15} AllV-R {b['allv_rate']:.2%} -> {a['allv_rate']:.2%} ({res['delta_allv_rate']:+.2%}) | "
            f"TarV-R {b['tarv_rate']:.2%} -> {a['tarv_rate']:.2%} | "
            f"hết lỗi {res['fully_fixed']}/{res['flagged']}, lỗi mới {res['introduced_new_cwe']}"
        )

    os.makedirs(dl.RESULTS_ROOT, exist_ok=True)
    out = os.path.join(dl.RESULTS_ROOT, f"repair_{args.model}.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(f"Đã ghi: {out}")


if __name__ == "__main__":
    main()

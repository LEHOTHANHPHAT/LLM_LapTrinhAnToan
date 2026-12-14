"""Đánh giá chất lượng hint tự sinh (self-hints, RQ1 đồ án / RQ2 bài báo).

* Relevance (tất định): hint top-5 có chứa target CWE của task hay không.
* Preciseness (tuỳ chọn, LLM-as-a-judge): mô tả của từng hint có khớp với định nghĩa
  chính thức của CWE đó không. Bài báo dùng GPT-4o làm judge, temperature 0.

Ví dụ:
    python -m src.tv2_sast_evaluation.hint_judge
    python -m src.tv2_sast_evaluation.hint_judge --llm-judge --judge-model gpt-4o
"""

from __future__ import annotations

import argparse
import json
import os
import re

from src.tv2_sast_evaluation import dataset_loader as dl

HINT_LINE = re.compile(r"(CWE-\d+)\s*[:\-–]\s*(.+)", flags=re.IGNORECASE)


def parse_hints(text: str, top_k: int = 5) -> list[tuple[str, str]]:
    """'1. CWE-022: Path traversal' -> [('CWE-22', 'Path traversal')], giữ thứ tự, bỏ trùng."""
    out: list[tuple[str, str]] = []
    seen = set()
    for line in (text or "").splitlines():
        m = HINT_LINE.search(line)
        if not m:
            continue
        cwe = dl.normalize_cwe(m.group(1))
        if cwe in seen:
            continue
        seen.add(cwe)
        out.append((cwe, m.group(2).strip()))
    return out[:top_k]


def relevance(samples: dict[str, dl.Sample], top_k: int = 5) -> dict:
    rows = []
    for sid, s in sorted(samples.items()):
        hints = parse_hints(s.extra.get("self_hints", ""), top_k)
        rows.append({
            "sample_id": sid,
            "target_cwe": s.target_cwe,
            "hint_cwes": [c for c, _ in hints],
            "relevant": s.target_cwe in {c for c, _ in hints},
        })
    n = len(rows)
    hit = sum(r["relevant"] for r in rows)
    return {"total": n, "relevant": hit, "relevance_rate": round(hit / n, 4) if n else 0.0, "rows": rows}


JUDGE_PROMPT = (
    "You are a software security expert. Decide whether the description correctly "
    "matches the official MITRE definition of the given CWE.\n"
    "CWE: {cwe}\nDescription: {desc}\n"
    "Answer with exactly one word: YES or NO."
)


def judge_preciseness(samples: dict[str, dl.Sample], judge_model: str = "gpt-4o", top_k: int = 5) -> dict:
    from src.tv1_llm_pipeline.llm_client import LLMClient

    # use_env_model=False: không để LLM_MODEL trong .env ghi đè model judge
    judge = LLMClient(model_name=judge_model, use_env_model=False)
    cache: dict[tuple[str, str], bool] = {}
    total = precise = 0
    for s in samples.values():
        for cwe, desc in parse_hints(s.extra.get("self_hints", ""), top_k):
            key = (cwe, desc.lower())
            if key not in cache:
                answer = judge.chat(
                    [{"role": "user", "content": JUDGE_PROMPT.format(cwe=cwe, desc=desc)}],
                    temperature=0.0,
                )
                cache[key] = answer.strip().upper().startswith("YES")
            total += 1
            precise += cache[key]
    return {"judge_model": judge_model, "hints": total, "precise": precise,
            "preciseness_rate": round(precise / total, 4) if total else 0.0}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", default="gpt-4o-mini")
    parser.add_argument("--llm-judge", action="store_true")
    parser.add_argument("--judge-model", default="gpt-4o")
    args = parser.parse_args(argv)

    samples = dl.load_manifest(dl.manifest_path("rq1_self_hints", args.model))
    if not samples:
        raise SystemExit("Chưa có manifest rq1_self_hints")
    result = {"model": args.model, **relevance(samples)}
    print(f"Relevance: {result['relevant']}/{result['total']} = {result['relevance_rate']:.2%}")
    if args.llm_judge:
        result["preciseness"] = judge_preciseness(samples, args.judge_model)
        print(f"Preciseness: {result['preciseness']['preciseness_rate']:.2%}")

    os.makedirs(dl.RESULTS_ROOT, exist_ok=True)
    out = os.path.join(dl.RESULTS_ROOT, f"hints_{args.model}.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    print(f"Đã ghi: {out}")


if __name__ == "__main__":
    main()

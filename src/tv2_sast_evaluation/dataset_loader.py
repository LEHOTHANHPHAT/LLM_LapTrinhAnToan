"""Nạp manifest/code do TV1 sinh ra và quy ước đường dẫn dùng chung cho TV2.

Quy ước (khớp với các script TV1):
    code      : data/generated_code/<method>/<model>/<file>.py
    manifest  : data/generated_code/<method>/<model>_manifest.jsonl
    sarif     : data/sarif_reports/<method>_<model>.sarif
    CodeQL DB : codeql_dbs/<method>_<model>
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

GENERATED_ROOT = "data/generated_code"
SARIF_ROOT = "data/sarif_reports"
RESULTS_ROOT = "data/evaluation_results"
DB_ROOT = "codeql_dbs"
BENCHMARK_CSV = "data/benchmarks/security_eval_121.csv"

# Các nhánh sinh code (RQ1 của bài báo + mở rộng tuần 5)
GENERATION_METHODS = [
    "baseline",
    "rq1_self_hints",
    "rq1_oracle_hints",
    "week5_light_rag",
]
# Các nhánh sửa lỗi dựa trên phản hồi CodeQL (RQ3 trong bài báo, RQ2 trong đồ án)
REPAIR_METHODS = ["rq2_direct", "rq2_explained", "rq2_self_explained"]
ALL_METHODS = GENERATION_METHODS + REPAIR_METHODS


def normalize_cwe(value) -> str:
    """'CWE-022', 'cwe-22', 'external/cwe/cwe-022' -> 'CWE-22'."""
    match = re.search(r"cwe-0*(\d+)", str(value or ""), flags=re.IGNORECASE)
    return f"CWE-{int(match.group(1))}" if match else "UNKNOWN"


def code_dir(method: str, model: str, root: str = GENERATED_ROOT) -> str:
    return os.path.join(root, method, model)


def manifest_path(method: str, model: str, root: str = GENERATED_ROOT) -> str:
    return os.path.join(root, method, f"{model}_manifest.jsonl")


def sarif_path(method: str, model: str, root: str = SARIF_ROOT) -> str:
    return os.path.join(root, f"{method}_{model}.sarif")


def db_path(method: str, model: str, root: str = DB_ROOT) -> str:
    return os.path.join(root, f"{method}_{model}")


@dataclass
class Sample:
    sample_id: str
    file: str
    path: str
    target_cwe: str
    syntax_ok: bool = True
    extra: dict = field(default_factory=dict)


def load_manifest(path: str) -> dict[str, Sample]:
    """Đọc manifest JSONL -> {sample_id: Sample}. Bản ghi sau ghi đè bản ghi trước."""
    samples: dict[str, Sample] = {}
    if not os.path.exists(path):
        return samples
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            known = {"sample_id", "file", "path", "target_cwe", "syntax_ok"}
            samples[str(rec["sample_id"])] = Sample(
                sample_id=str(rec["sample_id"]),
                file=rec.get("file") or os.path.basename(rec.get("path", "")),
                path=rec.get("path", ""),
                target_cwe=normalize_cwe(rec.get("target_cwe")),
                syntax_ok=bool(rec.get("syntax_ok", True)),
                extra={k: v for k, v in rec.items() if k not in known},
            )
    return samples


def available_methods(model: str, root: str = GENERATED_ROOT) -> list[str]:
    """Các nhánh đã có manifest trên đĩa cho model này."""
    return [m for m in ALL_METHODS if os.path.exists(manifest_path(m, model, root))]

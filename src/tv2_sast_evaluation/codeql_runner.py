"""Chạy CodeQL (Python, security-extended) trên code do LLM sinh ra và xuất SARIF.

Mỗi nhánh (method) x model được tạo một database riêng, rồi phân tích ra
data/sarif_reports/<method>_<model>.sarif. File SARIF baseline chính là đầu vào
cho bước sửa lỗi RQ2 (src/tv1_llm_pipeline/feedback_builder.py).

Ví dụ:
    python -m src.tv2_sast_evaluation.codeql_runner --method baseline
    python -m src.tv2_sast_evaluation.codeql_runner --all --model gpt-4o-mini
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys

import yaml

from src.tv2_sast_evaluation import dataset_loader as dl

SCANNER_CONFIG = "configs/scanner_config.yaml"
DEFAULT_CLI_CANDIDATES = ["./.tools/codeql/codeql", "/opt/codeql/codeql"]


def load_codeql_config(path: str = SCANNER_CONFIG) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)["codeql"]


def resolve_codeql_cli(explicit: str | None = None) -> str:
    """Thứ tự: tham số -> $CODEQL_CLI_PATH -> ./.tools/codeql -> /opt/codeql -> PATH."""
    candidates = [explicit, os.getenv("CODEQL_CLI_PATH"), *DEFAULT_CLI_CANDIDATES]
    for cand in candidates:
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    on_path = shutil.which("codeql")
    if on_path:
        return on_path
    raise FileNotFoundError(
        "Không tìm thấy CodeQL CLI. Chạy: bash scripts/install_codeql.sh "
        "hoặc đặt CODEQL_CLI_PATH trong .env"
    )


def parse_cli_version(version_output: str) -> str | None:
    match = re.search(r"release\s+(\d+\.\d+\.\d+)", version_output)
    return match.group(1) if match else None


def get_cli_version(cli: str) -> str | None:
    out = subprocess.run([cli, "version"], capture_output=True, text=True, check=True)
    return parse_cli_version(out.stdout)


def check_version(cli: str, expected: str, allow_mismatch: bool = False) -> str:
    actual = get_cli_version(cli)
    if actual != expected:
        msg = (
            f"CodeQL CLI đang là {actual}, nhưng cấu hình ghim {expected}. "
            "Kết quả có thể khác giữa các thành viên."
        )
        if not allow_mismatch:
            raise RuntimeError(msg + " Dùng --allow-version-mismatch để bỏ qua.")
        print(f"[WARN] {msg}", file=sys.stderr)
    return actual or "unknown"


def build_create_cmd(cli: str, db_dir: str, source_dir: str, language: str = "python") -> list[str]:
    return [
        cli, "database", "create", db_dir,
        f"--language={language}",
        f"--source-root={source_dir}",
        "--overwrite",
        "--quiet",
    ]


def build_analyze_cmd(
    cli: str, db_dir: str, suite: str, sarif_out: str,
    output_format: str = "sarif-latest", threads: int = 0,
) -> list[str]:
    return [
        cli, "database", "analyze", db_dir, suite,
        f"--format={output_format}",
        f"--output={sarif_out}",
        f"--threads={threads}",
        "--quiet",
    ]


def run_codeql(
    source_dir: str,
    sarif_out: str,
    db_dir: str,
    cli: str | None = None,
    config: dict | None = None,
    threads: int = 0,
    allow_version_mismatch: bool = False,
) -> str:
    """Tạo DB + phân tích một thư mục code. Trả về đường dẫn SARIF."""
    config = config or load_codeql_config()
    cli = resolve_codeql_cli(cli)
    check_version(cli, str(config["version"]), allow_version_mismatch)

    if not os.path.isdir(source_dir) or not any(
        name.endswith(".py") for name in os.listdir(source_dir)
    ):
        raise FileNotFoundError(f"Không có file .py nào trong {source_dir}")

    os.makedirs(os.path.dirname(sarif_out) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(db_dir) or ".", exist_ok=True)

    subprocess.run(build_create_cmd(cli, db_dir, source_dir, config.get("language", "python")), check=True)
    subprocess.run(
        build_analyze_cmd(
            cli, db_dir, config["query_suite"], sarif_out,
            config.get("output_format", "sarif-latest"), threads,
        ),
        check=True,
    )
    return sarif_out


def run_method(method: str, model: str, **kwargs) -> str:
    return run_codeql(
        source_dir=dl.code_dir(method, model),
        sarif_out=dl.sarif_path(method, model),
        db_dir=dl.db_path(method, model),
        **kwargs,
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", default="gpt-4o-mini")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--method", choices=dl.ALL_METHODS)
    group.add_argument("--all", action="store_true", help="Quét mọi nhánh đã có manifest")
    parser.add_argument("--codeql", default=None, help="Đường dẫn CodeQL CLI")
    parser.add_argument("--threads", type=int, default=0)
    parser.add_argument("--allow-version-mismatch", action="store_true")
    args = parser.parse_args(argv)

    methods = dl.available_methods(args.model) if args.all else [args.method]
    if not methods:
        sys.exit(f"Không thấy manifest nào cho model {args.model} trong {dl.GENERATED_ROOT}")

    for method in methods:
        print(f"== CodeQL: {method} / {args.model}")
        out = run_method(
            method, args.model, cli=args.codeql, threads=args.threads,
            allow_version_mismatch=args.allow_version_mismatch,
        )
        print(f"   SARIF -> {out}")


if __name__ == "__main__":
    main()

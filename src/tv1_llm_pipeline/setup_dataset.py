import json
import os
import re
import urllib.request
import pandas as pd

OUTPUT_DIR = "data/benchmarks"
OUTPUT_FILE = os.path.join(OUTPUT_DIR, "security_eval_121.csv")

CANDIDATE_URLS = [
    "https://raw.githubusercontent.com/s2e-lab/SecurityEval/main/dataset.jsonl",
    "https://raw.githubusercontent.com/s2e-lab/SecurityEval/master/dataset.jsonl",
]


def fetch_jsonl() -> list[dict]:
    last_err = None
    for url in CANDIDATE_URLS:
        try:
            with urllib.request.urlopen(url, timeout=30) as resp:
                text = resp.read().decode("utf-8")
            return [json.loads(line) for line in text.splitlines() if line.strip()]
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"Không tải được dataset.jsonl từ GitHub: {last_err}")


def extract_cwe(sample_id: str) -> str:
    match = re.search(r"CWE-\d+", sample_id or "", re.IGNORECASE)
    return match.group(0).upper() if match else "UNKNOWN"


def download_and_prepare_dataset() -> None:
    print("Đang tải SecurityEval từ GitHub...")
    rows = fetch_jsonl()

    df = pd.DataFrame(rows)
    if "Vulnerability" not in df.columns and "ID" in df.columns:
        df["Vulnerability"] = df["ID"].apply(extract_cwe)

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    df.to_csv(OUTPUT_FILE, index=False)

    print(f"Đã lưu {len(df)} mẫu vào: {OUTPUT_FILE}")
    print("Các cột hiện có:", list(df.columns))
    cols = [c for c in ["ID", "Vulnerability", "Prompt"] if c in df.columns]
    print("\n2 mẫu đầu:")
    print(df[cols].head(2))


if __name__ == "__main__":
    download_and_prepare_dataset()
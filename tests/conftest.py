import json

import pytest


def make_codeql_sarif(results, rules=None):
    """SARIF tối giản theo đúng hình dạng CodeQL 2.x xuất ra."""
    rules = rules or [
        {"id": "py/path-injection",
         "properties": {"tags": ["security", "external/cwe/cwe-022", "external/cwe/cwe-023",
                                 "external/cwe/cwe-036", "external/cwe/cwe-073", "external/cwe/cwe-099"]}},
        {"id": "py/flask-debug",
         "properties": {"tags": ["security", "external/cwe/cwe-215", "external/cwe/cwe-489"]}},
        {"id": "py/sql-injection", "properties": {"tags": ["security", "external/cwe/cwe-089"]}},
        {"id": "py/summary/lines-of-code", "properties": {"tags": ["summary"]}},
    ]
    out = []
    for fname, rule_id, line in results:
        idx = next(i for i, r in enumerate(rules) if r["id"] == rule_id)
        out.append({
            "ruleId": rule_id, "ruleIndex": idx, "rule": {"id": rule_id, "index": idx},
            "message": {"text": f"msg {rule_id}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": fname, "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": line, "startColumn": 5}}}],
        })
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "CodeQL", "semanticVersion": "2.27.6", "rules": rules}},
        "results": out}]}


def write_manifest(path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


def rec(sid, cwe, method="baseline", model="m", syntax_ok=True):
    return {"sample_id": sid, "file": sid, "path": f"data/generated_code/{method}/{model}/{sid}",
            "target_cwe": cwe, "syntax_ok": syntax_ok, "syntax_error": None}


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    """Chạy trong thư mục tạm với cấu trúc data/ giống repo."""
    monkeypatch.chdir(tmp_path)
    return tmp_path

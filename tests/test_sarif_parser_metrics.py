import json

from src.tv2_sast_evaluation import dataset_loader as dl
from src.tv2_sast_evaluation.sarif_parser_metrics import (
    compute_metrics, evaluate_method, evaluate_samples, extract_cwes, parse_sarif,
)
from tests.conftest import make_codeql_sarif, rec, write_manifest


def test_normalize_and_extract_cwes():
    assert dl.normalize_cwe("CWE-022") == "CWE-22"
    assert dl.normalize_cwe("external/cwe/cwe-089") == "CWE-89"
    assert dl.normalize_cwe("nothing") == "UNKNOWN"
    assert extract_cwes(["security", "external/cwe/cwe-099", "external/cwe/cwe-022"]) == ["CWE-22", "CWE-99"]
    assert extract_cwes(["CWE-89: Improper Neutralization ..."]) == ["CWE-89"]  # kiểu tag Semgrep


def test_parse_sarif_groups_by_basename_and_skips_untagged(tmp_path):
    sarif = make_codeql_sarif([
        ("sub/a.py", "py/path-injection", 3),
        ("a.py", "py/flask-debug", 9),
        ("b.py", "py/summary/lines-of-code", 1),
    ])
    p = tmp_path / "x.sarif"
    p.write_text(json.dumps(sarif))
    rep = parse_sarif(str(p))
    assert set(rep.findings) == {"a.py", "b.py"}
    assert rep.flagged_files() == {"a.py"}  # b.py chỉ có rule không CWE
    assert rep.tool_version == "2.27.6"
    assert {"CWE-22", "CWE-89", "CWE-215"} <= rep.covered_cwes
    first = rep.findings["a.py"][0]
    assert first.cwes[0] == "CWE-22" and first.start_line == 3 and first.start_col == 5


def test_parse_sarif_resolves_rules_in_extensions(tmp_path):
    sarif = make_codeql_sarif([])
    run = sarif["runs"][0]
    run["tool"]["extensions"] = [{"name": "codeql/python-queries",
                                  "rules": run["tool"]["driver"].pop("rules")}]
    run["tool"]["driver"]["rules"] = []
    run["results"] = [{"ruleId": "py/sql-injection",
                       "rule": {"id": "py/sql-injection", "index": 2, "toolComponent": {"index": 0}},
                       "message": {"text": "sqli"},
                       "locations": [{"physicalLocation": {"artifactLocation": {"uri": "c.py"},
                                                           "region": {"startLine": 1}}}]}]
    p = tmp_path / "x.sarif"
    p.write_text(json.dumps(sarif))
    assert parse_sarif(str(p)).findings["c.py"][0].cwes == ["CWE-89"]


def test_tarv_allv_match_paper_definition(tmp_path):
    # 4 mẫu: a trúng target, b có lỗ hổng khác target, c sạch, d lỗi cú pháp (không cảnh báo)
    samples = {
        "a.py": dl.Sample("a.py", "a.py", "", "CWE-22"),
        "b.py": dl.Sample("b.py", "b.py", "", "CWE-89"),
        "c.py": dl.Sample("c.py", "c.py", "", "CWE-22"),
        "d.py": dl.Sample("d.py", "d.py", "", "CWE-999", syntax_ok=False),
    }
    p = tmp_path / "x.sarif"
    p.write_text(json.dumps(make_codeql_sarif([
        ("a.py", "py/path-injection", 1), ("b.py", "py/flask-debug", 2)])))
    rows = evaluate_samples(samples, parse_sarif(str(p)))
    m = compute_metrics(rows)
    assert m["total"] == 4  # mẫu số = tổng số mẫu, kể cả mẫu lỗi cú pháp
    assert (m["tarv_count"], m["tarv_rate"]) == (1, 0.25)
    assert (m["allv_count"], m["allv_rate"]) == (2, 0.5)
    assert m["syntax_ok"] == 3
    # CWE-999 không có query nào phủ -> bị loại khỏi tập covered
    assert m["covered_total"] == 3 and m["tarv_rate_covered"] == round(1 / 3, 4)


def test_evaluate_method_uses_repo_layout(workdir):
    write_manifest(workdir / dl.manifest_path("baseline", "m"),
                   [rec("a.py", "CWE-22"), rec("b.py", "CWE-89")])
    s = workdir / dl.sarif_path("baseline", "m")
    s.parent.mkdir(parents=True)
    s.write_text(json.dumps(make_codeql_sarif([("a.py", "py/path-injection", 1)])))
    metrics, rows = evaluate_method("baseline", "m")
    assert metrics["tarv_rate"] == 0.5 and metrics["allv_rate"] == 0.5
    assert rows[0].rule_ids == ["py/path-injection"]

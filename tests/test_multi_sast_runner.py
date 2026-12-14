import json

from src.tv2_sast_evaluation.multi_sast_runner import parse_bandit_json


def test_parse_bandit_json(tmp_path):
    p = tmp_path / "b.json"
    p.write_text(json.dumps({"results": [{
        "filename": "x/CWE-078_a.py", "test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true",
        "issue_text": "shell=True", "line_number": 4, "col_offset": 0,
        "issue_severity": "HIGH", "issue_cwe": {"id": 78, "link": "..."}}]}))
    rep = parse_bandit_json(str(p))
    f = rep.findings["CWE-078_a.py"][0]
    assert f.cwes == ["CWE-78"] and f.tool == "Bandit" and f.start_col == 1

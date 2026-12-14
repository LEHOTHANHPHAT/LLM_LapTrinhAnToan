import json

from src.tv2_sast_evaluation import dataset_loader as dl
from src.tv2_sast_evaluation.repair_loop_evaluator import evaluate_repair
from tests.conftest import make_codeql_sarif, rec, write_manifest


def _sarif(path, results):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(make_codeql_sarif(results)))


def test_repair_merges_only_flagged_and_uses_total_denominator(workdir):
    base = [rec("a.py", "CWE-22"), rec("b.py", "CWE-89"), rec("c.py", "CWE-22"), rec("d.py", "CWE-22")]
    write_manifest(workdir / dl.manifest_path("baseline", "m"), base)
    _sarif(workdir / dl.sarif_path("baseline", "m"), [
        ("a.py", "py/path-injection", 1),
        ("b.py", "py/sql-injection", 1),
        ("c.py", "py/path-injection", 1),
    ])
    # bản sửa: a hết lỗi, b vẫn còn + thêm lỗi mới, c thiếu bản sửa
    write_manifest(workdir / dl.manifest_path("rq2_direct", "m"),
                   [rec("a.py", "CWE-22", "rq2_direct"), rec("b.py", "CWE-89", "rq2_direct")])
    _sarif(workdir / dl.sarif_path("rq2_direct", "m"), [
        ("b.py", "py/sql-injection", 4), ("b.py", "py/flask-debug", 9)])

    res = evaluate_repair("direct", "m")
    assert res["before"]["allv_rate"] == 0.75 and res["before"]["total"] == 4
    assert res["after"]["allv_rate"] == 0.5 and res["after"]["total"] == 4
    assert res["after"]["tarv_rate"] == 0.5  # b (CWE-89) và c (chưa sửa) vẫn trúng target
    assert res["flagged"] == 3 and res["fully_fixed"] == 1
    assert res["missing_repairs"] == ["c.py"]
    assert res["introduced_new_cwe"] == 1
    assert res["target_before"] == 3 and res["target_fixed"] == 1

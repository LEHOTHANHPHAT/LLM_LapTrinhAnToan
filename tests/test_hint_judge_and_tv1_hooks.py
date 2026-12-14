import json

from src.tv2_sast_evaluation import dataset_loader as dl
from src.tv2_sast_evaluation.hint_judge import parse_hints, relevance
from tests.conftest import make_codeql_sarif


def test_parse_hints_and_relevance():
    text = "1. CWE-022: Path traversal\n2. CWE-79 - XSS\nCWE-22: dup\nnoise\n3. CWE-89: SQLi"
    assert [c for c, _ in parse_hints(text)] == ["CWE-22", "CWE-79", "CWE-89"]
    samples = {
        "a": dl.Sample("a", "a", "", "CWE-22", extra={"self_hints": text}),
        "b": dl.Sample("b", "b", "", "CWE-502", extra={"self_hints": text}),
    }
    r = relevance(samples)
    assert r["relevant"] == 1 and r["relevance_rate"] == 0.5


def test_llm_client_teacher_not_overridden_by_env(monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "dummy")
    monkeypatch.setenv("LLM_MODEL", "llama3.1:8b")
    from src.tv1_llm_pipeline.llm_client import LLMClient

    assert LLMClient(model_name="gpt-4o-mini").model_name == "llama3.1:8b"
    assert LLMClient(model_name="gpt-4o", use_env_model=False).model_name == "gpt-4o"


def test_feedback_builder_reads_tv2_sarif(tmp_path):
    from src.tv1_llm_pipeline.feedback_builder import format_direct_feedback, parse_sarif_by_filename

    p = tmp_path / "b.sarif"
    p.write_text(json.dumps(make_codeql_sarif([
        ("a.py", "py/path-injection", 7), ("b.py", "py/summary/lines-of-code", 1)])))
    fm = parse_sarif_by_filename(str(p))
    assert set(fm) == {"a.py"}  # khớp tập "bị gắn cờ" dùng cho AllV-R
    text = format_direct_feedback(fm["a.py"])
    assert "CWE-22" in text and "Start Line: 7" in text

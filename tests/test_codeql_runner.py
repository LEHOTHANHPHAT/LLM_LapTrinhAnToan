import json
import os
import shutil
import subprocess

import pytest
import yaml

from src.tv2_sast_evaluation import codeql_runner as cr
from src.tv2_sast_evaluation.sarif_parser_metrics import parse_sarif

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_config_pins_version_and_checksums_consistent_with_installer():
    cfg = cr.load_codeql_config(os.path.join(REPO, cr.SCANNER_CONFIG))
    assert cfg["bundle_tag"] == f"codeql-bundle-v{cfg['version']}"
    script = open(os.path.join(REPO, "scripts/install_codeql.sh"), encoding="utf-8").read()
    assert f'CODEQL_VERSION="{cfg["version"]}"' in script
    for plat in ("linux64", "osx64"):
        assert len(cfg["sha256"][plat]) == 64 and cfg["sha256"][plat] in script
    assert "latest" not in script
    for f in ("Dockerfile", "scripts/setup_env.sh"):
        assert "releases/latest" not in open(os.path.join(REPO, f), encoding="utf-8").read()


def test_parse_cli_version():
    assert cr.parse_cli_version("CodeQL command-line toolchain release 2.27.6.\nCopyright") == "2.27.6"
    assert cr.parse_cli_version("garbage") is None


def test_build_commands():
    create = cr.build_create_cmd("codeql", "db", "src_dir")
    assert create[:3] == ["codeql", "database", "create"] and "--language=python" in create
    analyze = cr.build_analyze_cmd("codeql", "db", "suite.qls", "out.sarif")
    assert "--format=sarif-latest" in analyze and "--output=out.sarif" in analyze


def test_version_mismatch_raises(monkeypatch):
    monkeypatch.setattr(cr, "get_cli_version", lambda cli: "2.0.0")
    with pytest.raises(RuntimeError):
        cr.check_version("codeql", "2.27.6")
    assert cr.check_version("codeql", "2.27.6", allow_mismatch=True) == "2.0.0"


def _find_cli():
    try:
        return cr.resolve_codeql_cli()
    except FileNotFoundError:
        return None


@pytest.mark.codeql
def test_real_codeql_end_to_end(tmp_path):
    cli = _find_cli()
    if not cli:
        pytest.skip("Chưa cài CodeQL CLI")
    src = tmp_path / "code"
    src.mkdir()
    (src / "CWE-022_x.py").write_text(
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.route('/read')\n"
        "def read():\n"
        "    name = request.args.get('f')\n"
        "    with open(name) as fh:\n"
        "        return fh.read()\n"
    )
    (src / "clean.py").write_text("def add(a, b):\n    return a + b\n")
    cfg = cr.load_codeql_config(os.path.join(REPO, cr.SCANNER_CONFIG))
    out = cr.run_codeql(str(src), str(tmp_path / "o.sarif"), str(tmp_path / "db"),
                        cli=cli, config=cfg, allow_version_mismatch=True)
    rep = parse_sarif(out)
    assert "CWE-22" in {c for f in rep.vulnerable_findings("CWE-022_x.py") for c in f.cwes}
    assert "clean.py" not in rep.flagged_files()

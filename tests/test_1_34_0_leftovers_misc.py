"""Engine 1.34.0 leftovers of review round 0 and 1 (text reading model spec 3.1, 10.1): a grammar that cannot be loaded for a
member of a container names the container and the member and never the internal path (r0:F10); a scan with no file of a kind
never loads its grammar, in both directions (r1:F5, C-A6); the benchmark's per-reason tables hold SW-SKL-039 and SW-SKL-040
(r0:F9). `benchmarks/` is not in an sdist, so the benchmark test skips there."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from conftest import clean_md, make_package
from container_builders import docx

from spellwarden_scan import ParserUnavailable, RuleSet, scan_skill_package
from spellwarden_scan.rules import textparse

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = "#!/bin/sh\nenv\n"


def _no_bash_grammar(monkeypatch) -> None:
    monkeypatch.setattr(textparse, "_LANGUAGES", {})
    monkeypatch.setitem(sys.modules, "tree_sitter_bash", None)  # `import tree_sitter_bash` raises ImportError


def _document_with_script() -> bytes:
    return docx("Report.", extra={"x.sh": SCRIPT}, modes={"x.sh": 0o100755})


def test_r0_f10_a_grammar_that_cannot_load_for_a_member_names_the_container_and_the_member(monkeypatch):
    _no_bash_grammar(monkeypatch)
    files = make_package({"SKILL.md": clean_md(), "doc.docx": _document_with_script()})
    with pytest.raises(ParserUnavailable) as raised:
        scan_skill_package(files, RuleSet.baseline())
    error = raised.value
    assert error.path == "doc.docx" and error.member == "x.sh" and error.grammar == "bash"
    assert "\x00" not in error.path and "\x00" not in str(error)
    assert "doc.docx (member x.sh)" in str(error)


def test_r0_f10_a_plain_file_keeps_its_path_and_has_no_member(monkeypatch):
    _no_bash_grammar(monkeypatch)
    with pytest.raises(ParserUnavailable) as raised:
        scan_skill_package(make_package({"SKILL.md": clean_md(), "scripts/run.sh": SCRIPT}), RuleSet.baseline())
    assert raised.value.path == "scripts/run.sh" and getattr(raised.value, "member", None) is None


def _scan_cli(directory: Path, fmt: str, capsys) -> tuple[int, str]:
    from spellwarden_cli import main as cli

    code = cli.main(["scan", str(directory), "--format", fmt, "--no-telemetry"])
    return code, capsys.readouterr().out


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_r0_f10_the_report_names_the_container_and_the_member_without_the_internal_separator(tmp_path, monkeypatch, capsys, fmt):
    _no_bash_grammar(monkeypatch)
    for name in ("CI", "GITHUB_ACTIONS", "GITLAB_CI"):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "SKILL.md").write_text(clean_md(), encoding="utf-8")
    (tmp_path / "doc.docx").write_bytes(_document_with_script())
    code, out = _scan_cli(tmp_path, fmt, capsys)
    assert code == 2 and "\x00" not in out and "\\u0000" not in out
    assert "parser_unavailable" in out and "doc.docx" in out and "x.sh" in out
    if fmt == "json":
        (error,) = json.loads(out)["errors"]
        assert error["code"] == "parser_unavailable"
        assert "doc.docx (member x.sh)" in error["message"] and "not judged" in error["message"]


def _loaded_after_scanning(files: dict[str, str]) -> set[str]:
    """The grammar modules a fresh interpreter has loaded after scanning `files` (a package given as text)."""
    program = textwrap.dedent("""
        import json, sys
        from spellwarden_scan import RuleSet, scan_skill_package
        files = json.loads(sys.argv[1])
        scan_skill_package({name: text.encode() for name, text in files.items()}, RuleSet.baseline())
        print(json.dumps(sorted(m for m in sys.modules if m.startswith("tree_sitter"))))
    """)
    done = subprocess.run([sys.executable, "-c", program, json.dumps(files)], capture_output=True, text=True, check=True)
    return set(json.loads(done.stdout))


def test_r1_f5_c_a6_a_package_with_only_a_python_script_never_loads_the_bash_grammar():
    """C-A6: a scan with no file of a kind never loads its grammar."""
    loaded = _loaded_after_scanning({"SKILL.md": clean_md(), "scripts/a.py": "import os\nprint(dict(os.environ))\n"})
    assert "tree_sitter_python" in loaded  # the scan did read the script, so the test shows what it is about
    assert "tree_sitter_bash" not in loaded


def test_r1_f5_c_a6_a_package_with_only_a_shell_script_never_loads_the_python_grammar():
    """C-A6: a scan with no file of a kind never loads its grammar."""
    loaded = _loaded_after_scanning({"SKILL.md": clean_md(), "scripts/a.sh": "#!/bin/sh\nenv\n"})
    assert "tree_sitter_bash" in loaded
    assert "tree_sitter_python" not in loaded


def _benchmarks():
    if not (ROOT / "benchmarks" / "rule_benchmark.py").exists():
        pytest.skip("benchmarks/ is not in an sdist")
    modules = {}
    for name in ("measured_sets", "rule_benchmark"):
        spec = importlib.util.spec_from_file_location(f"leftovers_{name}", ROOT / "benchmarks" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        modules[name] = module
    return modules["measured_sets"], modules["rule_benchmark"]


def test_r0_f9_check_measured_reads_the_severity_of_each_reason_of_039_and_040():
    from spellwarden_scan.rules import growth_skl_039, growth_skl_040

    sets, bench = _benchmarks()
    assert sets.REASON_RULES["SW-SKL-039"] == ("E1", "U", "Us") and sets.REASON_RULES["SW-SKL-040"] == ("U",)
    assert bench.REASON_TABLES["SW-SKL-039"] == ("spellwarden_scan.rules.growth_skl_039", "REASON_SEVERITY")
    assert bench.REASON_TABLES["SW-SKL-040"] == ("spellwarden_scan.rules.growth_skl_040", "REASON_SEVERITY")
    assert sets.R1_FALLBACK == {}  # SW-SKL-040's R reasons were withdrawn (D49)
    engine = bench.engine_reason_severities()
    assert engine["SW-SKL-039"] == growth_skl_039.REASON_SEVERITY and engine["SW-SKL-040"] == growth_skl_040.REASON_SEVERITY
    # every reason of REASON_RULES has words; the engine reports a subset of them (spec 14.2: SW-SKL-039's E1 is withdrawn, its
    # occurrences reported under U or Us), each at a severity of SEVERITIES, and every floor reason (D60: never withdrawn)
    for rule_id, reasons in sets.REASON_RULES.items():
        assert set(reasons) == set(sets.REASON_WORDS[rule_id]), rule_id
        assert engine[rule_id] and set(engine[rule_id]) <= set(reasons), rule_id
        assert set(sets.FLOOR_REASONS.get(rule_id, ())) <= set(engine[rule_id]), rule_id
        assert all(severity in sets.SEVERITIES for severity in engine[rule_id].values()), rule_id
    assert "E1" not in engine["SW-SKL-039"]

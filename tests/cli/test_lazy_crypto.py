"""Engine 1.34.0 (text reading model spec 11; claims C-F1 to C-F4): `cryptography` is imported only where a signature is checked.
`spellwarden_cli/jws.py` is pure; `jws_verify.py` is the one module that imports the package, and `jws.verify` imports that module
when it is called. A scan with no signature to check never needs it; one that does ends exit 2 `signature_check_unavailable`."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import jsonschema

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "a2a" / "signed"
SCHEMA = json.loads((ROOT / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
WELL_KNOWN = "public/.well-known/agent-card.json"
KEYS = "version: 1\na2a:\n  keys: .well-known/jwks.json\n"

BLOCKED = """
import sys
sys.modules["cryptography"] = None  # `import cryptography` raises ImportError, as on a Python it cannot load on
sys.path.insert(0, {src!r})
from spellwarden_cli.entry import main
sys.exit(main({argv!r}))
"""

WALK = """
import importlib, pkgutil, sys
sys.modules["cryptography"] = None
sys.path.insert(0, {src!r})
import spellwarden_cli, spellwarden_scan
loaded = []
for package in (spellwarden_scan, spellwarden_cli):
    for module in pkgutil.walk_packages(package.__path__, package.__name__ + "."):
        if module.name in ("spellwarden_cli.jws_verify", "spellwarden_cli.__main__"):
            continue
        importlib.import_module(module.name)
        loaded.append(module.name)
assert not any(name.split(".")[0] == "cryptography" and sys.modules[name] is not None for name in sys.modules)
print(len(loaded))
"""


def _blocked(argv: list[str], cwd: Path, *, block: bool = True) -> subprocess.CompletedProcess:
    code = BLOCKED.format(src=str(ROOT / "src"), argv=argv)
    if not block:
        code = code.replace('sys.modules["cryptography"] = None', "pass")
    return subprocess.run([sys.executable, "-c", code], cwd=cwd, capture_output=True,
                          text=True, env={"PATH": "", "HOME": str(cwd), "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""), "PYTHONDONTWRITEBYTECODE": "1"})


def test_c_f1_every_module_but_jws_verify_imports_without_cryptography(tmp_path):
    """C-F1: with `cryptography` blocked, every module of both packages except `jws_verify` imports, and none leaves a loaded
    `cryptography` module behind."""
    done = subprocess.run([sys.executable, "-c", WALK.format(src=str(ROOT / "src"))], cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr[-2000:]
    assert int(done.stdout.strip()) > 100


def test_c_f1_the_commands_that_check_no_signature_run_without_cryptography(tmp_path):
    """C-F1: `version`, `--version`, `rules`, `scan` (text and JSON) and `baseline list` of a fixture exit as they do with
    `cryptography` loadable, with it blocked, and never with a traceback (r0:F11 added `--version` and `baseline`; `--version` is
    no option of the command, so both exit 2 with the usage line)."""
    repo = tmp_path / "repo"
    (repo / "skills" / "demo").mkdir(parents=True)
    (repo / "skills" / "demo" / "SKILL.md").write_text("---\nname: demo\ndescription: A demo skill for the tests.\n---\n\nRead it.\n")
    for argv in (["version"], ["--version"], ["rules"], ["scan", str(repo), "--no-telemetry"],
                 ["scan", str(repo), "--format", "json", "--no-telemetry"], ["baseline", "list", str(repo)]):
        done = _blocked(argv, tmp_path)
        assert done.returncode == _blocked(argv, tmp_path, block=False).returncode, (argv, done.stderr[-1500:])
        assert done.returncode in ((2,) if argv == ["--version"] else (0, 1)), (argv, done.stderr[-1500:])
        assert "Traceback" not in done.stderr and "cryptography" not in done.stderr, argv
    assert "SW-" in _blocked(["rules"], tmp_path).stdout


def _signed_repo(run_cli, make_repo, tmp_path, files):
    repo = make_repo(tmp_path / "repo", files)
    code, out, _ = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry"], env={})
    return code, json.loads(out)


def test_c_f2_a_signed_card_with_a_candidate_key_ends_exit_2_when_cryptography_cannot_be_imported(run_cli, make_repo, tmp_path,
                                                                                               monkeypatch):
    """C-F2: exit 2, the error `signature_check_unavailable` naming `cryptography`, the signature outcome `key_unavailable` with
    that detail, and the card's status `unverified` (never `verified`, never a pass)."""
    monkeypatch.setitem(sys.modules, "spellwarden_cli.jws_verify", None)  # `from spellwarden_cli.jws_verify import verify` raises
    files = {WELL_KNOWN: (FIXTURES / "es256.json").read_bytes(), ".spellwarden/config.yml": KEYS,
             ".well-known/jwks.json": (FIXTURES / "jwks.json").read_bytes()}
    code, report = _signed_repo(run_cli, make_repo, tmp_path, files)
    jsonschema.validate(report, SCHEMA)
    assert code == 2
    [error] = [e for e in report["errors"] if e["code"] == "signature_check_unavailable"]
    assert "`cryptography`" in error["message"] and "a2a.keys" in error["message"] and "--probe" in error["message"]
    [agent] = report["agents"]
    assert agent["signature_status"] == "unverified"
    assert (agent["signatures"][0]["outcome"], agent["signatures"][0]["detail"]) == ("key_unavailable", "signature_check_unavailable")


def test_c_f3_a_card_with_no_candidate_key_or_no_signature_needs_no_cryptography(run_cli, make_repo, tmp_path, monkeypatch):
    """C-F3: no candidate key (a stranger's key id) and a key set with no signed card run as in 1.33.0."""
    monkeypatch.setitem(sys.modules, "spellwarden_cli.jws_verify", None)
    files = {WELL_KNOWN: (FIXTURES / "es256.json").read_bytes()}  # signed, and no key source at all
    code, report = _signed_repo(run_cli, make_repo, tmp_path / "a", files)
    assert code == 0 and not [e for e in report["errors"] if e["code"] == "signature_check_unavailable"]
    assert report["agents"][0]["signature_status"] == "unverified"
    files = {".spellwarden/config.yml": KEYS, ".well-known/jwks.json": (FIXTURES / "jwks.json").read_bytes(), "README.md": "x"}
    code, report = _signed_repo(run_cli, make_repo, tmp_path / "b", files)
    assert report["errors"] == [] and code == 0


def test_c_f4_the_verified_outcomes_do_not_change_with_cryptography_present(run_cli, make_repo, tmp_path):
    """C-F4: with `cryptography` importable, the trusted-key card is `verified` as in 1.33.0."""
    files = {WELL_KNOWN: (FIXTURES / "es256.json").read_bytes(), ".spellwarden/config.yml": KEYS,
             ".well-known/jwks.json": (FIXTURES / "jwks.json").read_bytes()}
    code, report = _signed_repo(run_cli, make_repo, tmp_path, files)
    assert code == 0 and report["errors"] == [] and report["agents"][0]["signature_status"] == "verified"


def test_c_f4_a_candidate_that_is_no_key_is_skipped_as_1_33_0_dropped_it(run_cli, make_repo, tmp_path):
    """C-F4 (spec 11): a key set whose only key of the card's `kid` is a point off its curve gives `untrusted_key`, as 1.33.0 (which
    dropped that entry at load) did, never `bad_signature`."""
    off = {"keys": [{"kty": "EC", "crv": "P-256", "kid": "es256", "x": "AAAA", "y": "AAAA"}]}
    files = {WELL_KNOWN: (FIXTURES / "es256.json").read_bytes(), ".spellwarden/config.yml": KEYS,
             ".well-known/jwks.json": json.dumps(off)}
    code, report = _signed_repo(run_cli, make_repo, tmp_path, files)
    assert report["errors"] == [] and code == 1
    assert [signature["outcome"] for signature in report["agents"][0]["signatures"]] == ["untrusted_key"]


def test_c_f4_the_report_schema_validates_a_report_holding_each_new_error_code():
    """C-F4 (review M13): `signature_check_unavailable` and `parser_unavailable` are values of the schema's error code enum, and a
    report that holds them validates and exits 2."""
    from test_outputs import make_finding, make_report

    from spellwarden_cli.output import FORMATS
    from spellwarden_cli.report import ERROR_CODES, Notice

    enum = SCHEMA["$defs"]["error"]["properties"]["code"]["enum"]
    for code in ("signature_check_unavailable", "parser_unavailable"):
        assert code in enum and code in ERROR_CODES
        report = make_report([make_finding()], errors=[Notice(code, "", "the check could not run")])
        jsonschema.validators.validator_for(SCHEMA)(SCHEMA).validate(json.loads(FORMATS["json"](report)))
        assert report.exit_code() == 2

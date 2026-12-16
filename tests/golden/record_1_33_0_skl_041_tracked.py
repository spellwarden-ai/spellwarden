"""Engine 1.33.0 (skill recall spec claim C51, review r1 F26): the JSON report of the SW-SKL-041 recall fixture
(`fixtures/skills/SW-SKL-041/positive`, built by `tests/conftest.py` from the committed `fixtures/bytecode/` caches) installed as
`.claude/skills/table-helper/` in a git repository that tracks every file, its `__pycache__` included, so the cache ships (spec
7.8). `tests/cli/test_pycache_listings.py` scans the same repository with this scanner and wants these bytes, with only
`scanner_version` and `rules_version` set to the running release's.

Unlike the recorders of earlier releases this one records from this tree's own source: the golden pins 1.33.0's report of the
fixture, so a later change to the listings, SW-SKL-041 or SW-SKL-010 that moves it shows as a diff to review. Re-record after an
intended change, from the repository root, and commit the file with that change:

    uv run --locked --offline python tests/golden/record_1_33_0_skl_041_tracked.py

The fixture is hand-written and harmless (a summariser and a cache compiled from a variant of it); the git repository is made in
a temporary directory with the global and system git configuration left out, and nothing is fetched."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = Path(__file__).resolve().parent / "1.33.0" / "skl-041-recall-tracked.json"
SKILL = ".claude/skills/table-helper"
AS_OF = "2026-12-08"
GIT_ENV = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_COUNT": "1",
           "GIT_CONFIG_KEY_0": "core.excludesFile", "GIT_CONFIG_VALUE_0": os.devnull,
           "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.com", "GIT_AUTHOR_DATE": "2026-12-08T00:00:00Z",
           "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.com",
           "GIT_COMMITTER_DATE": "2026-12-08T00:00:00Z"}


def recall_files() -> dict[str, bytes]:
    """The package of the recall fixture, from the generator `tests/conftest.py` uses for the rule's fixture test."""
    sys.path.insert(0, str(ROOT / "tests"))
    spec = importlib.util.spec_from_file_location("spellwarden_recall_fixture_conftest", ROOT / "tests" / "conftest.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.GENERATED["SW-SKL-041/positive"]()


def environment() -> dict[str, str]:
    """The environment of the git calls and the scan: no CI, Spellwarden or git variables of the caller, a hermetic git."""
    kept = {key: value for key, value in os.environ.items()
            if not key.startswith(("SPELLWARDEN_", "GITHUB_", "GITLAB_", "CI", "RUNNER_", "GIT_"))}
    return {**kept, **GIT_ENV}


def write_repository(root: Path, env: dict[str, str] | None = None) -> Path:
    """A git repository at `root` tracking the recall fixture under `SKILL`, its cache included."""
    env = environment() if env is None else env
    for relative, data in recall_files().items():
        path = root.joinpath(*SKILL.split("/"), *relative.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    for args in (("init", "-q"), ("add", "-A"), ("commit", "-q", "-m", "fixture")):
        subprocess.run(["git", "-C", str(root), *args], check=True, env=env, capture_output=True)
    return root


def as_current(text: str, scanner: str, rules: str) -> str:
    """The report with its `scanner_version` and `rules_version` set to `scanner` and `rules`."""
    document = json.loads(text)
    document["scanner_version"], document["rules_version"] = scanner, rules
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def main() -> int:
    sys.path.insert(0, str(ROOT / "src"))
    from spellwarden_scan import RULES_VERSION, __version__

    env = environment()
    env["PYTHONPATH"] = str(ROOT / "src")
    with tempfile.TemporaryDirectory() as tmp:
        root = write_repository(Path(tmp) / "repo", env)
        run = subprocess.run([sys.executable, "-m", "spellwarden_cli", "scan", str(root), "--format", "json", "--no-telemetry",
                              "--as-of", AS_OF], capture_output=True, env=env, check=False)
    report = json.loads(run.stdout)
    assert run.returncode == 1, (run.returncode, run.stderr.decode("utf-8", "replace"))
    assert sorted(f["rule_id"] for f in report["findings"]) == ["SW-SKL-010", "SW-SKL-041"], report["findings"]
    GOLDEN.parent.mkdir(parents=True, exist_ok=True)
    GOLDEN.write_bytes(as_current(run.stdout.decode("utf-8"), __version__, RULES_VERSION).encode("utf-8"))
    print(f"recorded {GOLDEN.relative_to(ROOT)}: exit {run.returncode}, {len(report['findings'])} findings")
    return 0


if __name__ == "__main__":
    sys.exit(main())

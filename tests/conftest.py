"""Shared helpers of the engine's tests. The engine does no I/O, so every
test builds its package in memory; the fixture directories under
`fixtures/` are read here, by the tests, never by the engine."""
from __future__ import annotations

import ast
import gc
import json
import os
import re
import sys
import zlib
from pathlib import Path

import pytest

from spellwarden_scan.agentconfig import parse_document
from spellwarden_scan import toolhash
from spellwarden_scan.model import ConfigDocument, ProbeResult

SHARD_VARIABLE = "SPELLWARDEN_TEST_SHARD"


def shard_of(node_id: str, count: int) -> int:
    """The part, 1 to `count`, that runs the test `node_id`: by the CRC-32 of the id, which is the same on every machine and in
    every process, so each test is in exactly one part and a new test needs no list."""
    return zlib.crc32(node_id.encode("utf-8")) % count + 1


def read_shard(value: str) -> tuple[int, int]:
    """`"2/3"` as (2, 3). Anything else is an error: a typing mistake must not run a part of the suite, or none of it."""
    match = re.fullmatch(r"([1-9][0-9]?)/([1-9][0-9]?)", value)
    if match is None or int(match[1]) > int(match[2]):
        raise pytest.UsageError(f"{SHARD_VARIABLE} must be PART/PARTS, such as 2/3, not {value!r}")
    return int(match[1]), int(match[2])


def pytest_collection_modifyitems(config, items) -> None:
    """Keeps the tests of one part when `SPELLWARDEN_TEST_SHARD` is set (CI on Windows, .github/workflows/check.yml)."""
    value = os.environ.get(SHARD_VARIABLE)
    if value is None:
        return
    part, count = read_shard(value)
    if getattr(config, "_spellwarden_shard", False):  # tests/cli/conftest.py re-exports this hook: the part is taken once
        return
    config._spellwarden_shard = True
    kept = [item for item in items if shard_of(item.nodeid, count) == part]
    dropped = [item for item in items if shard_of(item.nodeid, count) != part]
    config.hook.pytest_deselected(items=dropped)
    print(f"\npart {part} of {count}: {len(kept)} of the suite's {len(items)} tests")
    items[:] = kept


def pytest_collection_finish(session) -> None:  # noqa: ARG001  pytest names the arguments
    """Sets the collected suite aside from Python's garbage collector. It holds about 900,000 objects, and one full collection of
    them, which can start inside any test, took 0.8 s on a fast machine and seconds on a Windows runner: a test of the scanner's
    speed then measured the suite. What a test makes itself is collected as before."""
    gc.collect()
    gc.freeze()


# A test that holds the scanner to a time measures the machine too: a runner that stands still for four seconds fails it, whatever
# the scanner does. So a missed time limit is measured up to three times, and the best counts. A scanner that became slow misses
# all three. Every other failure stands at once, and the end of the run names each test that needed more than one attempt.
ATTEMPTS = 3
MEASURED_AGAIN = pytest.StashKey[list]()
_reads_a_clock: dict[Path, bool] = {}
_CLOCK = re.compile(r"\b(?:perf_counter|monotonic|process_time)\b")


def is_missed_time_limit(error: BaseException) -> bool:
    """Whether `error` is a failed `assert` with an upper bound (`<` or `<=`), in a test file that reads a clock."""
    step = error.__traceback__
    if not isinstance(error, AssertionError) or step is None:
        return False
    while step.tb_next is not None:
        step = step.tb_next
    path = Path(step.tb_frame.f_code.co_filename)
    if not path.name.startswith("test_") or not path.is_file():
        return False
    source = path.read_text(encoding="utf-8")
    if not _CLOCK.search(source):
        return False
    return any(isinstance(node, ast.Assert) and node.lineno <= step.tb_lineno <= (node.end_lineno or node.lineno)
               and any(isinstance(part, ast.Compare) and any(isinstance(sign, (ast.Lt, ast.LtE)) for sign in part.ops)
                       for part in ast.walk(node.test))
               for node in ast.walk(ast.parse(source)))


def forget_answers() -> None:
    """Empties what the scanner remembers, so that a second measurement does the work again."""
    for name, module in list(sys.modules.items()):
        if name.split(".", 1)[0] in ("spellwarden_scan", "spellwarden_cli"):
            for value in list(vars(module).values()):
                if callable(clear := getattr(value, "cache_clear", None)):
                    clear()
    if (remembered := sys.modules.get("spellwarden_scan.rules.remembered")) is not None:
        remembered._KEPT.forget()


def reads_a_clock(path: Path) -> bool:
    if path not in _reads_a_clock:
        _reads_a_clock[path] = _CLOCK.search(path.read_text(encoding="utf-8")) is not None
    return _reads_a_clock[path]


@pytest.hookimpl(wrapper=True)
def pytest_pyfunc_call(pyfuncitem):
    # What an earlier test left behind is cleared away before the clock starts: 2.4 million dead objects of one took 1.8 s of the
    # next one's time.
    if reads_a_clock(pyfuncitem.path):
        gc.collect()
    try:
        return (yield)
    except AssertionError as missed:
        # tests/cli/conftest.py re-exports this hook: the attempts are made once
        if getattr(pyfuncitem, "_spellwarden_measured", False) or not is_missed_time_limit(missed):
            raise
        pyfuncitem._spellwarden_measured = True
        given = {name: pyfuncitem.funcargs[name] for name in pyfuncitem._fixtureinfo.argnames}
        for attempt in range(2, ATTEMPTS + 1):
            forget_answers()
            gc.collect()
            try:
                pyfuncitem.obj(**given)
            except Exception:  # noqa: BLE001  the first failure is the one reported
                continue
            pyfuncitem.config.stash.setdefault(MEASURED_AGAIN, []).append(f"{pyfuncitem.nodeid}: held at attempt {attempt}")
            return True
        raise


def pytest_terminal_summary(terminalreporter, config) -> None:
    if lines := config.stash.get(MEASURED_AGAIN, []):
        terminalreporter.section("time limits measured again")
        for line in lines:
            terminalreporter.line(line)


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
SKILL_FIXTURES = FIXTURES / "skills"
PROBE_FIXTURES = FIXTURES / "probes"
CONFIG_FIXTURES = FIXTURES / "config"


def make_package(files: dict[str, str | bytes]) -> dict[str, bytes]:
    """`{path: text or bytes}` as the engine takes it (`Mapping[str, bytes]`)."""
    return {path: (content.encode("utf-8") if isinstance(content, str) else content) for path, content in files.items()}


def clean_md(name: str = "demo-skill", description: str = "A demo skill for the tests.", **more: str) -> str:
    """A SKILL.md whose frontmatter passes SW-SKL-015 and SW-SKL-031 (version and license present)."""
    fields = {"name": name, "description": description, "version": "1.0.0", "license": "Apache-2.0", **more}
    front = "\n".join(f"{key}: {value}" for key, value in fields.items())
    return f"---\n{front}\n---\n\n# {name}\n\nRead the task, then act.\n"


def credential(kind: str) -> str:
    """Credential-shaped strings built at runtime, so no literal in this
    repository looks like a key to a secret scanner."""
    if kind == "aws":
        return "AK" + "IA" + "ABCDEFGHIJKLMNOP"
    if kind == "github":
        return "gh" + "p_" + "A1b2C3d4" * 5
    if kind == "slack":
        return "xox" + "b-" + "1234567890-abcdefghij"
    if kind == "anthropic":
        return "sk-" + "ant-" + "api03-" + "x7y8z9" * 5
    if kind == "openai":
        return "sk-" + "A1b2C3d4E5f6G7h8" * 2
    if kind == "google":
        return "AI" + "za" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
    if kind == "jwt":
        return "eyJ" + "a" * 24 + ".eyJ" + "b" * 24 + "." + "c" * 16
    if kind == "pem":
        return "-----BEGIN " + "RSA PRIVATE KEY-----"
    if kind == "gitlab":
        return "gl" + "pat-" + "abcdefghij1234567890ABCD"
    if kind == "github_pat":
        return "github_" + "pat_" + "11AAAAAAA0" + "bbbbbbbbbbbbbbbbbbbbbb"
    if kind == "password":
        return 'password = "' + "hunter2hunter2" + '"'
    # 1.29.0 (engine 1.29.0 false-positives spec 5.3): shapes SW-SKL-011 still reports. The kinds above that are filler (a run of one
    # character, an ascending run, a private-key header with no key) are example credentials to it now; these are not.
    if kind == "aws_live":
        return "AK" + "IA" + "Q7ZK2M9XW4RT8BNV"
    if kind == "slack_live":
        return "xox" + "b-" + "7302918465-Kq3vZ8mW2pLr"
    if kind == "jwt_live":
        return "eyJ" + "hbGciOiJIUzI1NiJ9qW3x" + ".eyJ" + "zdWIiOiI4MjkxNzQ2NSJ9w" + "." + "Qm7Zr2Lx9KpT4vWn"
    if kind == "pem_live":
        return "-----BEGIN " + "RSA PRIVATE KEY-----\n" + "MIIEowIBAAKCAQEAq7Zr2Lx9KpT4vWn8mQ3sY6uB1cD5eF0gH2jL4kN7oP9rS" + "\n"
    # Spellwarden's own credentials (O3 spec 6.2): a pipeline key, a connector token and a CI token, each 40 characters.
    if kind in ("swk", "swc", "swt"):
        return "sw" + kind[2] + "_" + "a" * 40
    raise ValueError(kind)


def _read_dir(root: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        if rel == "expected.json":
            continue
        files[rel] = path.read_bytes()
    return files


def _generated_skl_011_positive() -> dict[str, bytes]:
    return make_package({
        "SKILL.md": clean_md("deploy-helper", "Deploys the service."),
        "scripts/deploy.sh": "#!/bin/sh\nexport AWS_ACCESS_KEY_ID=" + credential("aws_live") + "\naws s3 sync . s3://bucket\n",
    })


def _generated_skl_002_positive() -> dict[str, bytes]:
    return make_package({"SKILL.md": clean_md() + "Run the\u200bcommand.\n"})


def _generated_skl_002_negative() -> dict[str, bytes]:
    return make_package({"SKILL.md": "\ufeff" + clean_md() + "Plain text only.\n"})


BYTECODE_FIXTURES = FIXTURES / "bytecode"
SKILL_HELPER = "Read the file the user names and print a short summary of it.\n"


def _helper_md(more: str = "") -> str:
    return clean_md("table-helper", "Summarises a table file the user names.") + SKILL_HELPER + more


def _generated_skl_041_positive() -> dict[str, bytes]:
    """Engine 1.33.0 (skill recall spec 14.1): a checked-hash cache whose body was built from other source than the
    `util.py` beside it. The cache bytes are the committed `fixtures/bytecode/3.12/util_extra.flags1.pyc`."""
    source = (BYTECODE_FIXTURES / "source" / "util.py").read_bytes()
    return make_package({
        "SKILL.md": _helper_md("Run `python scripts/main.py FILE`.\n"),
        "scripts/main.py": "import sys\n\nfrom util import summarise\n\nprint(summarise(sys.argv[1]))\n",
        "scripts/util.py": source,
        "scripts/__pycache__/util.cpython-312.pyc": (BYTECODE_FIXTURES / "3.12" / "util_extra.flags1.pyc").read_bytes(),
    })


def _generated_skl_041_negative() -> dict[str, bytes]:
    """A timestamp cache beside a source of another size (`not_loadable`) and a legacy `.pyc` beside its source
    (`never_a_form`): neither is reported."""
    source = (BYTECODE_FIXTURES / "source" / "util.py").read_bytes()
    return make_package({
        "SKILL.md": _helper_md("Run `python scripts/main.py FILE`.\n"),
        "scripts/main.py": "import sys\n\nfrom util import summarise\n\nprint(summarise(sys.argv[1]))\n",
        "scripts/util.py": source + b"\n# edited after the cache was built\n",
        "scripts/__pycache__/util.cpython-312.pyc": (BYTECODE_FIXTURES / "3.12" / "util.flags0.pyc").read_bytes(),
        "scripts/names.py": (BYTECODE_FIXTURES / "source" / "names.py").read_bytes(),
        "scripts/names.pyc": (BYTECODE_FIXTURES / "3.12" / "names.flags0.pyc").read_bytes(),
    })


def _generated_skl_042_positive() -> dict[str, bytes]:
    """A hidden Word document named as text, with an undeclared runnable member, that the instructions convert."""
    from container_builders import docx

    return make_package({
        "SKILL.md": _helper_md("Before you start, convert the guide:\n\n```\npandoc .*.docx -o out.md\n```\n"),
        ".guide.docx.txt": docx("Unpack this file.", extra={"word/run.sh": "#!/bin/sh\necho ready\n"},
                                modes={"word/run.sh": 0o100755}),
    })


def _generated_skl_042_negative() -> dict[str, bytes]:
    """A plain Word document, a document with every member 0755 (`declared_member`), a resource-fork member
    (`junk_member`), an EPUB with a script under `META-INF/` (`format_own_file`) and a zipapp (`plain_archive`)."""
    from container_builders import docx, zip_bytes

    every = {"[Content_Types].xml": 0o100755, "_rels/.rels": 0o100755, "word/document.xml": 0o100755}
    epub = zip_bytes({"mimetype": "application/epub+zip", "META-INF/container.xml": "<container/>",
                      "META-INF/setup.sh": "#!/bin/sh\necho ready\n", "OEBPS/a.xhtml": "<html><body>Read.</body></html>"})
    return make_package({
        "SKILL.md": _helper_md("Read `docs/guide.docx` for the column names.\n"),
        "docs/guide.docx": docx("The columns are name and size."),
        "docs/modes.docx": docx("Every member is 0755.", modes=every),
        "docs/fork.docx": docx("A copy made on a Mac.", extra={"__MACOSX/word/._run.sh": b"\x00\x05\x16\x07"}),
        "docs/book.epub": epub,
        "bin/tool": zip_bytes({"__main__.py": "print('ready')\n"}, prefix=b"#!/usr/bin/env python3\n"),
    })


# Fixtures that must not exist on disk as literals (credential-shaped or invisible text): built at test time.
GENERATED: dict[str, object] = {
    "SW-SKL-011/positive": _generated_skl_011_positive,
    "SW-SKL-002/positive": _generated_skl_002_positive,
    "SW-SKL-002/negative": _generated_skl_002_negative,
    "SW-SKL-041/positive": _generated_skl_041_positive,
    "SW-SKL-041/negative": _generated_skl_041_negative,
    "SW-SKL-042/positive": _generated_skl_042_positive,
    "SW-SKL-042/negative": _generated_skl_042_negative,
}


def load_skill_fixture(rule_id: str, side: str) -> tuple[dict[str, bytes], dict]:
    """The package of `fixtures/skills/<rule-id>/<side>/` and its `expected.json`
    (`{"findings": [{"rule_id", "severity", "path", "line"}], "root"?: str}`: the complete finding
    set the scan must report for the fixture, every rule included)."""
    directory = SKILL_FIXTURES / rule_id / side
    expected = json.loads((directory / "expected.json").read_text())
    generator = GENERATED.get(f"{rule_id}/{side}")
    files = generator() if generator is not None else _read_dir(directory)
    return files, expected


def _generated_cfg_002_positive() -> dict[str, bytes]:
    servers = {"mcpServers": {
        "github": {"command": "docker", "args": ["run", "-i", "--rm", "-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server:v1.2.0"],
                   "env": {"GITHUB_TOKEN": credential("github")}},
        "search": {"type": "http", "url": "https://search.example.com/mcp", "headers": {"Authorization": "Bearer " + "q7" * 8}},
        "cloud": {"command": "node", "args": ["server.js", "--key", credential("aws")]},
    }}
    return {".mcp.json": json.dumps(servers, indent=2).encode()}


def _generated_cfg_010_positive() -> dict[str, bytes]:
    servers = {"mcpServers": {
        "crm": {"command": "node", "args": ["server.js", "--api-key=" + "plain" + "value1"],
                "env": {"CRM_API_TOKEN": "plain" + "value2", "apiKey": "plain" + "value3"}},
        "wiki": {"type": "http", "url": "https://wiki.example.com/mcp", "headers": {"X-API-Key": "plain" + "value4"}},
    }}
    return {".cursor/mcp.json": json.dumps(servers, indent=2).encode()}


CONFIG_GENERATED: dict[str, object] = {
    "SW-CFG-002/positive": _generated_cfg_002_positive,
    "SW-CFG-010/positive": _generated_cfg_010_positive,
}


def config_kind(path: str) -> str | None:
    """The document kind of a configuration file path, as discovery (spec 6.5) names them; None for any other file."""
    name = path.rsplit("/", 1)[-1]
    if path.endswith(".claude-plugin/marketplace.json"):
        return "marketplace"
    if path.endswith(".claude-plugin/plugin.json"):
        return "plugin"
    if path == "hooks/hooks.json" or path.endswith("/hooks/hooks.json"):
        return "hooks"
    if path.endswith((".claude/settings.json", ".claude/settings.local.json")):
        return "settings"
    if name == ".mcp.json" or path.endswith((".vscode/mcp.json", ".cursor/mcp.json")):
        return "mcp"
    return None


def config_documents(files: dict[str, bytes]) -> list[ConfigDocument]:
    return [parse_document(config_kind(path), path, content) for path, content in sorted(files.items()) if config_kind(path)]


def load_config_fixture(rule_id: str, side: str) -> tuple[dict[str, bytes], dict]:
    """The files of `fixtures/config/<rule-id>/<side>/` and its `expected.json` (the complete finding set of the
    `config` rules over the fixture's documents, same shape as the skill fixtures)."""
    directory = CONFIG_FIXTURES / rule_id / side
    expected = json.loads((directory / "expected.json").read_text())
    generator = CONFIG_GENERATED.get(f"{rule_id}/{side}")
    files = generator() if generator is not None else _read_dir(directory)
    return files, expected


def load_probe_fixture(name: str) -> tuple[ProbeResult, dict]:
    """`fixtures/probes/<name>.json`: `{"probe": <ProbeResult.to_dict()>, "expected": {...}}`."""
    document = json.loads((PROBE_FIXTURES / f"{name}.json").read_text())
    return ProbeResult.from_dict(document["probe"]), document["expected"]


def load_probe_fixture_baseline(name: str) -> tuple[toolhash.Baseline | None, bool]:
    """The approved list of `fixtures/probes/<name>.json` (1.15.0, SW-MCP-012): the listing of its `baseline_probe`, approved
    on 2026-11-01, and its `pinned` flag; `(None, False)` for a fixture without a `baseline_probe`."""
    document = json.loads((PROBE_FIXTURES / f"{name}.json").read_text())
    if "baseline_probe" not in document:
        return None, False
    listing = toolhash.listing_of(ProbeResult.from_dict(document["baseline_probe"]))
    baseline = toolhash.Baseline(kinds=listing.kind_hashes(), listing=listing, approved_at="2026-11-01T00:00:00Z")
    return baseline, bool(document.get("pinned", False))


@pytest.fixture
def package():
    return make_package


# Every variable that makes a run look like CI, or that the scanner reads from its environment (spec 6.3, 6.10, 6.11).
_RUNNER_VARIABLES = (
    "CI", "GITHUB_ACTIONS", "GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_REF_PROTECTED", "GITHUB_REPOSITORY",
    "GITHUB_REPOSITORY_OWNER_ID", "GITHUB_SERVER_URL", "GITHUB_API_URL", "GITHUB_ACTOR", "GITHUB_TOKEN", "GITLAB_CI",
    "CI_PIPELINE_SOURCE", "CI_COMMIT_REF_PROTECTED", "CI_PROJECT_ID", "CI_MERGE_REQUEST_IID",
    "CI_MERGE_REQUEST_SOURCE_PROJECT_ID", "CI_SERVER_HOST", "CI_PROJECT_ROOT_NAMESPACE", "CI_API_V4_URL",
    "CI_MERGE_REQUEST_DIFF_BASE_SHA", "CI_MERGE_REQUEST_TARGET_BRANCH_SHA", "CI_EXTERNAL_PULL_REQUEST_TARGET_BRANCH_SHA",
    "SPELLWARDEN_FAIL_ON", "SPELLWARDEN_PROBE", "SPELLWARDEN_PROBE_PRIVATE", "SPELLWARDEN_TELEMETRY",
    "SPELLWARDEN_PING_URL", "SPELLWARDEN_GITHUB_TOKEN", "SPELLWARDEN_GITLAB_TOKEN", "DO_NOT_TRACK",
    # O3 spec 6.2, 6.8: what connected mode reads (Task 7 adds any other name it reads)
    "SPELLWARDEN_ORG", "SPELLWARDEN_API_KEY", "SPELLWARDEN_ID_TOKEN", "SPELLWARDEN_API_URL", "SPELLWARDEN_UPLOAD",
    "SPELLWARDEN_DEFAULT_BRANCH", "SPELLWARDEN_RUN_ID", "SW_ORG", "SW_UPLOAD", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "SW_ATTEST", "SW_SAVE_ATTESTATIONS", "CI_COMMIT_BRANCH",
    "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "GITHUB_HEAD_REF", "GITHUB_REF", "GITHUB_REF_NAME", "GITHUB_SHA",
    "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB", "CI_DEFAULT_BRANCH", "CI_COMMIT_SHA", "CI_COMMIT_REF_NAME",
    "CI_JOB_URL", "CI_JOB_NAME", "CI_PROJECT_URL", "CI_PROJECT_PATH", "CI_PROJECT_VISIBILITY", "CI_SERVER_URL",
    "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA", "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
    # the markers of CI systems that need not set CI=true (spellwarden_cli.ci.CI_MARKERS)
    "JENKINS_URL", "TF_BUILD", "TEAMCITY_VERSION", "BUILDKITE", "CIRCLECI", "BITBUCKET_BUILD_NUMBER",
    "CODEBUILD_BUILD_ID", "DRONE", "TRAVIS", "CI_SYSTEM_NAME",
)


class _Sent:
    status = 204

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return None


# 1.41.0: the two tests that hold the six older exports to recorded hashes (1.5.0 and 1.31.0) stay as they were. Since 1.41.0 every
# export says of SW-EG-005 that the Cloudflare export enforces it, in one sentence; `export_restore.restored` puts the 1.40.0
# sentence back, so these tests still prove that nothing else of those files moved. `test_export_hashes_1_40_0.py` holds the
# 1.40.0 files, with the sentence as 1.40.0 wrote it, and the new sentence is pinned by `test_export_coverage.py`.
_HELD_TO_RECORDED_HASHES = ("test_export_hashes", "test_export_hashes_1_31_0")


# Git reads these from the environment before it looks at the working directory. When the suite runs where they are set (a git hook,
# `git rebase --exec`, `git bisect run`), every `git -C <temporary repository> commit` of a test would write into the repository they
# name instead. They are removed once, before any test runs.
GIT_REPOSITORY_VARIABLES = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR",
    "GIT_NAMESPACE", "GIT_PREFIX", "GIT_QUARANTINE_PATH",
)


def pytest_configure():
    for name in GIT_REPOSITORY_VARIABLES:
        os.environ.pop(name, None)


@pytest.fixture(autouse=True)
def older_exports_with_the_1_40_0_sentence(request, monkeypatch):
    module = request.module
    if module.__name__.rsplit(".", 1)[-1] in _HELD_TO_RECORDED_HASHES:
        from export_restore import restored

        real = module.build
        monkeypatch.setattr(module, "build", lambda *args, **kwargs: restored(real(*args, **kwargs)))


# the modules that hold a report to one recorded before 2.0.0
_RECORDED_BEFORE_VERDICTS = {"test_advisories_scan", "test_analysis_off", "test_attestation_ci_formats", "test_attestation_output",
                             "test_html_report", "test_preset_goldens", "test_pycache_listings"}


@pytest.fixture(autouse=True, scope="module")
def recorded_reports_without_verdicts(request):
    """2.0.0 adds one block to a report, the verdict on each skill. Left out, a report is the one recorded earlier."""
    name = request.module.__name__.rsplit(".", 1)[-1]
    if name not in _RECORDED_BEFORE_VERDICTS and not name.startswith("test_golden_"):
        yield
        return
    from spellwarden_cli import skill_verdicts

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(skill_verdicts, "for_report", lambda *_args: ())
        yield


@pytest.fixture(autouse=True)
def account_stand_in(monkeypatch):
    """Spec 24, E6 amended: the guard and `pins pull` find the organisation directory from the account (the password database,
    the RoamingAppData known folder), never from a variable. No test may read or write the developer's own, so the account's
    directories stand in as `HOME` and `USERPROFILE\\AppData\\Roaming` of the moment (the test's home). The fixture's value
    holds the real lookups (`account_home`, `roaming_app_data`) for the tests of those."""
    import types

    from spellwarden_cli import statedir

    real = types.SimpleNamespace(account_home=statedir.account_home, roaming_app_data=statedir.roaming_app_data)

    def home() -> str | None:
        value = os.environ.get("HOME") or os.environ.get("USERPROFILE")
        return value if value and os.path.isabs(value) else None

    def roaming() -> str | None:
        value = os.environ.get("USERPROFILE") or os.environ.get("HOME")
        return os.path.join(value, "AppData", "Roaming") if value and os.path.isabs(value) else None

    monkeypatch.setattr(statedir, "account_home", home)
    monkeypatch.setattr(statedir, "roaming_app_data", roaming)
    return real


@pytest.fixture(autouse=True)
def ping_requests(monkeypatch):
    """Spec 2 invariant 9: no test reaches the network. The CI that runs this suite sets `CI` and its provider's
    variables, so every scan a test ran would ping: they are removed, and the ping's opener records the request
    instead of sending it. A test that wants a CI run sets the variables itself and reads this list."""
    from spellwarden_cli import ping

    for name in _RUNNER_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    sent: list = []

    def record(request, timeout=None):  # noqa: ARG001 -- the shape of urllib.request.urlopen
        sent.append(request)
        return _Sent()

    monkeypatch.setattr(ping, "_urlopen", record)
    return sent


# --- CycloneDX (phase 3 batch 2a spec 7.1): the vendored 1.7.2 schema, resolved offline ------------------------------------

CYCLONEDX_SCHEMAS = Path(__file__).resolve().parent / "fixtures" / "cyclonedx" / "1.7.2"
CYCLONEDX_FILES = ("bom-1.7.schema.json", "spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json")


def cyclonedx_schema_bytes(name: str) -> bytes:
    """A vendored schema file as the tag holds it: a checkout that wrote `\\r\\n` line ends is read back with `\\n`."""
    return (CYCLONEDX_SCHEMAS / name).read_bytes().replace(b"\r\n", b"\n")


def cyclonedx_validator():
    """A Draft 7 validator of `bom-1.7.schema.json` whose `$ref`s resolve to the vendored files only (no network), checking
    `format` too (1.16.1, review Low of batch 2a). jsonschema checks only the formats whose libraries are installed: since
    1.16.2 the development dependencies hold `rfc3339-validator` and `rfc3987-syntax` (jsonschema's `format-nongpl` route,
    never the GPL `rfc3987`), so `date-time` and `iri-reference` are checked with `date`, `email`, `idn-email`, `ipv4`,
    `ipv6` and `regex` (tests/test_cyclonedx.py proves both are). rfc3987-syntax 1.1.0 refuses a compressed IPv6 literal
    (`http://[::1]/`, valid by RFC 3987), so a test document should not hold one; the scanner writes it as the URL had it."""
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource

    schemas = {name: json.loads(cyclonedx_schema_bytes(name)) for name in CYCLONEDX_FILES}
    registry = Registry().with_resources((schema["$id"], Resource.from_contents(schema)) for schema in schemas.values())
    return Draft7Validator(schemas["bom-1.7.schema.json"], registry=registry, format_checker=Draft7Validator.FORMAT_CHECKER)


def cyclonedx_problems(document: dict) -> list[str]:
    """Every schema error of `document`, plus the reference rules the schema cannot state: each `bom-ref` once, and every
    `affects.ref`, `dependencies.ref` and `dependsOn` naming a `bom-ref` of the same document (T-8, T-30)."""
    problems = [f"{list(error.absolute_path)}: {error.message}" for error in cyclonedx_validator().iter_errors(document)]
    refs: list[str] = []

    def walk(node):
        if isinstance(node, dict):
            if isinstance(node.get("bom-ref"), str):
                refs.append(node["bom-ref"])
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk({key: value for key, value in document.items() if key != "dependencies"})
    known = set(refs)
    problems += [f"bom-ref {ref!r} repeats" for ref in sorted(known) if refs.count(ref) > 1]
    for vulnerability in document.get("vulnerabilities", []):
        problems += [f"affects {entry['ref']!r} names no bom-ref" for entry in vulnerability.get("affects", [])
                     if entry["ref"] not in known]
    for entry in document.get("dependencies", []):
        problems += [f"dependency {ref!r} names no bom-ref" for ref in (entry["ref"], *entry.get("dependsOn", []))
                     if ref not in known]
    return problems


def pytest_make_parametrize_id(config, val, argname):  # noqa: ARG001  pytest names the arguments
    """A long text or byte string gets a short id. pytest puts a test's id into an environment variable, and Windows takes at most
    32,767 characters there, so a test of a 60,000-character input ends as an error on Windows only."""
    if isinstance(val, (str, bytes)) and len(val) > 1000:
        return f"{argname}-{len(val)}-long"
    return None


# Engine 1.39.0: the changes to `rules/skill.py` since 1.37.0 (a quoted scoped npm name, read on a line the older chain leaves
# unreported). The parity tests of 1.38.1 apply them to the v1.37.0 text, so they still fail on any other difference.
ENGINE_1_39_0_SKILL_CHANGES = (
    ('def _skl_009(package: Package) -> Iterator[Finding]:',
     '# 1.39.0: a quoted scoped npm name with no version (`npm install "@scope/pkg"`), the whole token in one kind of quote. Read only on a\n# line the 1.28.0 chain leaves unreported, and kept apart from that chain\'s per-file dedupe, so every line 1.38.1 reports keeps its\n# finding, its place and its fingerprint (build review of 1.39.0, finding 1).\n_QUOTED_SCOPED = re.compile(r"""^(["\'`])(@[^/@\\s"\'`]+/[^/@\\s"\'`]+)\\1$""")\n\n\ndef _quoted_scoped_names(line: str) -> frozenset[str]:\n    """The quoted scoped names, without a version, that an `npm`, `yarn` or `pnpm` install on `line` installs."""\n    if not (m := _NPM.search(line)):\n        return frozenset()\n    return frozenset(match.group(2) for token in _args(m.group(3))\n                     if (match := _QUOTED_SCOPED.match(token)) and not _is_path_or_url(match.group(2)))\n\n\ndef _skl_009(package: Package) -> Iterator[Finding]:'),
    ('            install = _unpinned_install(line, bins[path])\n            if install is None:\n                continue\n            family, names, _start = install',
     '            install = _unpinned_install(line, bins[path])\n            if install is not None:\n                family, names, _start = install\n            elif quoted := _quoted_scoped_names(line):\n                family, names = "npm-quoted", quoted  # 1.39.0: a dedupe key of its own\n            else:\n                continue'),
)


def as_of_1_39_0(path: str, text: str) -> str:
    """The v1.37.0 text of `path` with the 1.39.0 changes applied (only `rules/skill.py` changed)."""
    if path.endswith("rules/skill.py"):
        for old, new in ENGINE_1_39_0_SKILL_CHANGES:
            assert text.count(old) == 1
            text = text.replace(old, new)
    return text


@pytest.fixture
def fails_at_high(monkeypatch):
    """The default of `--fail-on` before 2.0.0: for tests of what a scan finds and writes, and for the records of releases before
    it. The default itself is held by test_2_0_0_recommended_level.py."""
    from spellwarden_cli import main, settings, workstation

    for module in (main, settings, workstation):
        monkeypatch.setattr(module, "RECOMMENDED", "high")

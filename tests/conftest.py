"""Shared helpers of the engine's tests. The engine does no I/O, so every
test builds its package in memory; the fixture directories under
`fixtures/` are read here, by the tests, never by the engine."""
from __future__ import annotations

import json
import os
import re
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


# Engine 1.40.0: the changes to `report.py` and, with the SW-SKL-009 unit's one call, `scan.py` since 1.37.0, keyed by the path they end
# with. `as_of_1_40_0` applies them after the 1.39.0 ones, so the parity tests of 1.38.1 still fail on any other difference.
ENGINE_1_40_0_CHANGES = {
    "src/spellwarden_scan/scan.py": (
        ('from spellwarden_scan.rules.config import AgentConfig\n',
         'from spellwarden_scan.rules.config import AgentConfig\nfrom spellwarden_scan.rules.skl_009_quoted import RULE_ID as QUOTED_RULE_ID\nfrom spellwarden_scan.rules.skl_009_quoted import quoted_findings\n'),
        ('                yield result\n\n    return dataclasses.replace(rule, detect=detect)\n\n\n',
         '                yield result\n\n    return dataclasses.replace(rule, detect=detect)\n\n\ndef recorded(rule: Rule, positions: set[tuple[str, int | None]]) -> Rule:\n    """1.40.0: `rule` with a detector that yields its findings unchanged and adds the `(path, line)` of each to `positions` as\n    `run_rules` reads it, so `join_quoted_scoped` knows the lines a cap left out; the rule is read once."""\n\n    def detect(subject: Package) -> Iterator[Finding]:\n        for finding in rule.detect(subject):\n            positions.add((finding.location.path, finding.location.line))\n            yield finding\n\n    return dataclasses.replace(rule, detect=detect)\n\n\ndef join_quoted_scoped(retained: list[Finding], truncated: int, package: Package, rule: Rule, notes: Mapping[str, str], *,\n                       max_findings: int, max_per_rule: int, time_meter: Meter | None,\n                       reported: Collection[tuple[str, int | None]] = ()) -> tuple[list[Finding], int]:\n    """1.40.0: the one call of the SW-SKL-009 unit for a quoted scoped npm name (`rules.skl_009_quoted`), after `run_rules` and\n    before the exit steps. Its findings join `retained` only while the result holds fewer findings of the rule than `max_per_rule`\n    and fewer in all than `max_findings`; any other is counted in `truncated` like a finding `run_rules` leaves out, so it never\n    pushes a finding of the older reading out. `rule` is the scan\'s own SW-SKL-009 with its detector replaced by the unit\'s, so a\n    reading note reaches the finding as it reaches the rule\'s others. The result is sorted again; the clock is read before the\n    unit and ticked by the lines it reads. A finding of the older reading that a cap left out is already counted by `run_rules`:\n    `reported` holds the `(path, line)` of every finding the rule gave `run_rules` (`recorded`), kept or not, and those lines are\n    the unit\'s `older` too, so a line is counted once, as without the unit."""\n    if time_meter is not None:\n        time_meter.check()\n    older = frozenset((finding.location.path, finding.location.line) for finding in retained if finding.rule_id == QUOTED_RULE_ID)\n    older |= frozenset(reported)\n    tick = time_meter.tick if time_meter is not None else None\n    unit = noted(dataclasses.replace(rule, detect=lambda subject: quoted_findings(subject, older, tick)), notes)\n    kept = sum(1 for finding in retained if finding.rule_id == QUOTED_RULE_ID)\n    for finding in unit.detect(package):\n        if kept >= max_per_rule or len(retained) >= max_findings:\n            truncated += 1\n            continue\n        retained.append(finding)\n        kept += 1\n    retained.sort(key=_sort_key)\n    return retained, truncated\n\n\n'),
        ('        ordered = tuple(rule for rule in ordered if rule.id not in INSTRUCTION_SKIPPED_RULES)\n',
         "        ordered = tuple(rule for rule in ordered if rule.id not in INSTRUCTION_SKIPPED_RULES)\n    # 1.40.0: the unit for a quoted scoped npm name runs for Spellwarden's own SW-SKL-009 only, taken before any wrapping\n    quoted_at = next((at for at, rule in enumerate(ordered) if rule.id == QUOTED_RULE_ID and reviewed_lines.own(rule)), None)\n    quoted_rule = ordered[quoted_at] if quoted_at is not None else None\n"),
        ('    if time_meter is not None:\n        time_meter.stage = "judging"\n',
         '    reported: set[tuple[str, int | None]] = set()\n    if quoted_at is not None:  # 1.40.0: the lines the rule gives run_rules, whether a cap keeps them or not\n        ordered = ordered[:quoted_at] + (recorded(ordered[quoted_at], reported),) + ordered[quoted_at + 1:]\n    if time_meter is not None:\n        time_meter.stage = "judging"\n'),
        ('                                        max_per_rule=max_per_rule, meter=meter, time_meter=time_meter, drop_repeats=True)\n    except (TimeLimit, ParserUnavailable) as exc:\n        raise _outer_limit(exc, package.member_units) from None\n',
         '                                        max_per_rule=max_per_rule, meter=meter, time_meter=time_meter, drop_repeats=True)\n    except (TimeLimit, ParserUnavailable) as exc:\n        raise _outer_limit(exc, package.member_units) from None\n    if quoted_rule is not None:\n        try:\n            retained, truncated = join_quoted_scoped(retained, truncated, package, quoted_rule, first_notes,\n                                                     max_findings=max_findings, max_per_rule=max_per_rule, time_meter=time_meter,\n                                                     reported=reported)\n        except TimeLimit as exc:\n            raise _outer_limit(exc, package.member_units) from None\n'),
    ),
    "src/spellwarden_cli/report.py": (
        ("    not_read: tuple[str, ...] = field(default=(), compare=False)\n\n    def to_dict(self) -> dict:\n"
         "        extra = self.result.to_dict() if self.result is not None else {}",
         "    not_read: tuple[str, ...] = field(default=(), compare=False)\n"
         "    # 1.40.0: why the server's tool list, or its capabilities, were not read whole although it answered\n"
         "    # (`ProbeResult.tools_partial` and `capabilities_unread`): each a notice `probe_list_incomplete`; not part of the probe entry\n"
         "    tools_partial: str | None = field(default=None, compare=False)\n"
         "    capabilities_unread: str | None = field(default=None, compare=False)\n"
         "    # 1.40.0: the lists compared with a pin as they were read, though a client may be shown others (`ProbeResult.lists_doubtful`),\n"
         "    # and the lists with a text cut (`lists_cut`); not part of the probe entry\n"
         "    lists_doubtful: tuple[str, ...] = field(default=(), compare=False)\n"
         "    lists_cut: tuple[str, ...] = field(default=(), compare=False)\n\n    def to_dict(self) -> dict:\n"
         "        extra = self.result.to_dict() if self.result is not None else {}"),
        ('                "advisories_ignored_files")\n# 1.37.0: what the advisory check says of itself.',
         '                "advisories_ignored_files",\n'
         '                # 1.40.0: the private registry does not admit a server because Spellwarden\'s latest scan could not reach it\n'
         '                "registry_server_unreachable")\n# 1.37.0: what the advisory check says of itself.'),
    ),
}


def as_of_1_40_0(path: str, text: str) -> str:
    """The v1.37.0 text of `path` with the 1.39.0 and the 1.40.0 changes applied (`rules/skill.py`, `scan.py`, `report.py`)."""
    text = as_of_1_39_0(path, text)
    for suffix, changes in ENGINE_1_40_0_CHANGES.items():
        if path.endswith(suffix):
            for old, new in changes:
                assert text.count(old) == 1
                text = text.replace(old, new)
    return text


# Engine 1.41.0: the SW-SKL-009 unit for plain npm spellings adds one import, one parameter of `join_quoted_scoped` and one function and
# call to `scan.py`; nothing else of 1.37.0's `scan.py`, `report.py` or `rules/skill.py` moved. `as_of_1_41_0` applies these after the
# 1.40.0 ones, so the parity tests of 1.38.1 still fail on any other difference.
ENGINE_1_41_0_CHANGES = {
    "src/spellwarden_scan/scan.py": (
        ('from spellwarden_scan.osv import unusable as osv_unusable\nfrom spellwarden_scan.rules.config import AgentConfig\nfrom spellwarden_scan.rules.skl_009_quoted import RULE_ID as QUOTED_RULE_ID\nfrom spellwarden_scan.rules.skl_009_quoted import quoted_findings\n',
         'from spellwarden_scan.osv import unusable as osv_unusable\nfrom spellwarden_scan.rules.config import AgentConfig\nfrom spellwarden_scan.rules.skl_009_plain import plain_findings\nfrom spellwarden_scan.rules.skl_009_quoted import RULE_ID as QUOTED_RULE_ID\nfrom spellwarden_scan.rules.skl_009_quoted import quoted_findings\n'),
        ('def join_quoted_scoped(retained: list[Finding], truncated: int, package: Package, rule: Rule, notes: Mapping[str, str], *,\n                       max_findings: int, max_per_rule: int, time_meter: Meter | None,\n                       reported: Collection[tuple[str, int | None]] = ()) -> tuple[list[Finding], int]:\n    """1.40.0: the one call of the SW-SKL-009 unit for a quoted scoped npm name (`rules.skl_009_quoted`), after `run_rules` and\n    before the exit steps. Its findings join `retained` only while the result holds fewer findings of the rule than `max_per_rule`\n',
         'def join_quoted_scoped(retained: list[Finding], truncated: int, package: Package, rule: Rule, notes: Mapping[str, str], *,\n                       max_findings: int, max_per_rule: int, time_meter: Meter | None,\n                       reported: Collection[tuple[str, int | None]] = (),\n                       gave: set[tuple[str, int | None]] | None = None) -> tuple[list[Finding], int]:\n    """1.40.0: the one call of the SW-SKL-009 unit for a quoted scoped npm name (`rules.skl_009_quoted`), after `run_rules` and\n    before the exit steps. Its findings join `retained` only while the result holds fewer findings of the rule than `max_per_rule`\n'),
        ('    unit and ticked by the lines it reads. A finding of the older reading that a cap left out is already counted by `run_rules`:\n    `reported` holds the `(path, line)` of every finding the rule gave `run_rules` (`recorded`), kept or not, and those lines are\n    the unit\'s `older` too, so a line is counted once, as without the unit."""\n    if time_meter is not None:\n        time_meter.check()\n',
         '    unit and ticked by the lines it reads. A finding of the older reading that a cap left out is already counted by `run_rules`:\n    `reported` holds the `(path, line)` of every finding the rule gave `run_rules` (`recorded`), kept or not, and those lines are\n    the unit\'s `older` too, so a line is counted once, as without the unit. `gave` (1.41.0) is a set that receives the\n    `(path, line)` of every finding the unit gives, kept or left out, for the unit that runs after it (`join_plain_spellings`)."""\n    if time_meter is not None:\n        time_meter.check()\n'),
        ('    tick = time_meter.tick if time_meter is not None else None\n    unit = noted(dataclasses.replace(rule, detect=lambda subject: quoted_findings(subject, older, tick)), notes)\n    kept = sum(1 for finding in retained if finding.rule_id == QUOTED_RULE_ID)\n    for finding in unit.detect(package):\n',
         '    tick = time_meter.tick if time_meter is not None else None\n    unit = noted(dataclasses.replace(rule, detect=lambda subject: quoted_findings(subject, older, tick)), notes)\n    kept = sum(1 for finding in retained if finding.rule_id == QUOTED_RULE_ID)\n    for finding in unit.detect(package):\n        if gave is not None:\n            gave.add((finding.location.path, finding.location.line))\n        if kept >= max_per_rule or len(retained) >= max_findings:\n            truncated += 1\n            continue\n        retained.append(finding)\n        kept += 1\n    retained.sort(key=_sort_key)\n    return retained, truncated\n\n\ndef join_plain_spellings(retained: list[Finding], truncated: int, package: Package, rule: Rule, notes: Mapping[str, str], *,\n                         max_findings: int, max_per_rule: int, time_meter: Meter | None,\n                         reported: Collection[tuple[str, int | None]] = ()) -> tuple[list[Finding], int]:\n    """1.41.0: the one call of the SW-SKL-009 unit for plain npm spellings (`rules.skl_009_plain`), after `join_quoted_scoped` and\n    before the exit steps, joined exactly as that unit is: only while the result holds fewer findings of the rule than\n    `max_per_rule` and fewer in all than `max_findings`, any other counted in `truncated`, the clock read before the unit and\n    ticked by the lines it reads, a reading note reaching the finding as it reaches the rule\'s others. `reported` holds the\n    `(path, line)` of every finding the older reading and the unit of 1.40.0 gave, kept or left out, and those lines (and the\n    SW-SKL-009 findings of `retained`) are the unit\'s `older`, so a line is counted once, as without the unit."""\n    if time_meter is not None:\n        time_meter.check()\n    older = frozenset((finding.location.path, finding.location.line) for finding in retained if finding.rule_id == QUOTED_RULE_ID)\n    older |= frozenset(reported)\n    tick = time_meter.tick if time_meter is not None else None\n    unit = noted(dataclasses.replace(rule, detect=lambda subject: plain_findings(subject, older, tick)), notes)\n    kept = sum(1 for finding in retained if finding.rule_id == QUOTED_RULE_ID)\n    for finding in unit.detect(package):\n'),
        ('    if quoted_rule is not None:\n        try:\n            retained, truncated = join_quoted_scoped(retained, truncated, package, quoted_rule, first_notes,\n                                                     max_findings=max_findings, max_per_rule=max_per_rule, time_meter=time_meter,\n',
         '    if quoted_rule is not None:\n        try:\n            quoted_gave: set[tuple[str, int | None]] = set()\n            retained, truncated = join_quoted_scoped(retained, truncated, package, quoted_rule, first_notes,\n                                                     max_findings=max_findings, max_per_rule=max_per_rule, time_meter=time_meter,\n'),
        ('            retained, truncated = join_quoted_scoped(retained, truncated, package, quoted_rule, first_notes,\n                                                     max_findings=max_findings, max_per_rule=max_per_rule, time_meter=time_meter,\n                                                     reported=reported)\n        except TimeLimit as exc:\n            raise _outer_limit(exc, package.member_units) from None\n',
         '            retained, truncated = join_quoted_scoped(retained, truncated, package, quoted_rule, first_notes,\n                                                     max_findings=max_findings, max_per_rule=max_per_rule, time_meter=time_meter,\n                                                     reported=reported, gave=quoted_gave)\n            retained, truncated = join_plain_spellings(retained, truncated, package, quoted_rule, first_notes,\n                                                       max_findings=max_findings, max_per_rule=max_per_rule,\n                                                       time_meter=time_meter, reported=reported | quoted_gave)\n        except TimeLimit as exc:\n            raise _outer_limit(exc, package.member_units) from None\n'),
    ),
}


def as_of_1_41_0(path: str, text: str) -> str:
    """The v1.37.0 text of `path` with the 1.39.0, 1.40.0 and 1.41.0 changes applied (`rules/skill.py`, `scan.py`, `report.py`)."""
    text = as_of_1_40_0(path, text)
    for suffix, changes in ENGINE_1_41_0_CHANGES.items():
        if path.endswith(suffix):
            for old, new in changes:
                assert text.count(old) == 1
                text = text.replace(old, new)
    return text


# Engine 1.43.0: `report.py` gains two fields that no report serialises (the card digest of an agent and the input of the attestation
# format); nothing else of 1.37.0's `report.py` moved. `as_of_1_43_0` applies this after the 1.41.0 changes, so the parity tests of
# 1.38.1 still fail on any other difference.
ENGINE_1_43_0_CHANGES = {
    "src/spellwarden_cli/report.py": (
        ("    counts_toward_exit: bool = True\n",
         "    counts_toward_exit: bool = True\n"
         "    # 1.43.0: for a remote agent whose card was read, the SHA-256 of the card as parsed with its `signatures` kept (RFC 8785): the\n"
         "    # digest of the attestation form `spellwarden-card-v1`. Not part of the report's agent entry.\n"
         "    card_sha256: str | None = field(default=None, compare=False, repr=False)\n"),
        ("    details: dict = field(default_factory=dict, compare=False, repr=False)\n",
         "    details: dict = field(default_factory=dict, compare=False, repr=False)\n"
         "    # 1.43.0: what `--format attestation` needs beyond the report (`identities.AttestationInput`): the identities of the run's\n"
         "    # items and the findings as they were before `presets.apply`. Set by `run.scan` only when the format was asked for; no other\n"
         "    # output reads it, and it is never serialised.\n"
         "    attestation: object | None = field(default=None, compare=False, repr=False)\n"),
    ),
}


def as_of_1_43_0(path: str, text: str) -> str:
    """The v1.37.0 text of `path` with the 1.39.0 to 1.43.0 changes applied (`rules/skill.py`, `scan.py`, `report.py`)."""
    text = as_of_1_41_0(path, text)
    for suffix, changes in ENGINE_1_43_0_CHANGES.items():
        if path.endswith(suffix):
            for old, new in changes:
                assert text.count(old) == 1
                text = text.replace(old, new)
    return text


# Engine 1.45.0: `report.py` gains codes only, one error code and three notice codes, each appended at the end of its list; nothing
# else of 1.37.0's `report.py` moved. `as_of_1_45_0` applies this after the 1.43.0 changes, so the parity tests of 1.38.1 still fail
# on any other difference.
ENGINE_1_45_0_CHANGES = {
    "src/spellwarden_cli/report.py": (
        ('               "signature_check_unavailable", "parser_unavailable")\n',
         '               "signature_check_unavailable", "parser_unavailable",\n'
         '               # 1.45.0: `scan --save-attestations` named a directory inside a skill or plugin folder of the scan, where the\n'
         "               # saved files would change that item's digest\n"
         '               "attestations_inside_content")\n'),
        ('                "registry_server_unreachable")\n',
         '                "registry_server_unreachable",\n'
         '                # 1.45.0: an archive of a format the scanner does not open (shown, not judged); Spellwarden has no current\n'
         '                # attestation for an item; the attestations could not be fetched, which changes no result\n'
         '                "archive_not_read", "attestation_not_available", "attestations_not_saved")\n'),
    ),
}


def as_of_1_45_0(path: str, text: str) -> str:
    """The v1.37.0 text of `path` with the 1.39.0 to 1.45.0 changes applied (`rules/skill.py`, `scan.py`, `report.py`)."""
    text = as_of_1_43_0(path, text)
    for suffix, changes in ENGINE_1_45_0_CHANGES.items():
        if path.endswith(suffix):
            for old, new in changes:
                assert text.count(old) == 1
                text = text.replace(old, new)
    return text


# Engine 1.46.0: a probed server's report gains two lists that no report serialises (the tools whose input schema the probe did not
# keep), a place in a schema is no file in a test folder, and one error code and one notice code are appended at the end of their lists;
# nothing else of 1.45.0's `report.py` moved,
# and `rules/skill.py` gains the check on the noun "source". `as_of_1_46_0` applies this after the 1.45.0 changes, so the parity tests of
# 1.38.1 still fail on any other difference.
ENGINE_1_46_0_CHANGES = {
    "src/spellwarden_scan/rules/skill.py": (  # SW-SKL-012 no longer takes the noun "source" for a read
        ('def _skl_012(package: Package)',
         "# 1.46.0: `source` is the shell's word for reading a file, and an ordinary noun. This is a closed list of phrases in which it can\n"
         '# only be the noun: a name with letters on both sides (`warehouse-source-link`), a possessive, "changing source records" and "the\n'
         '# credentials source" at the end of a clause. Any other use stays a read word, "in source control" and "the data source" too: a line that\n'
         '# tells an agent to take the credentials from there was reported by that word alone.\n'
         '_NOUN_SOURCE = re.compile(\n'
         '    r"(?<=[a-z]-)source(?=-[a-z])|\\bsource(?=[\'’]s\\b)|"\n'
         '    r"(?:(?<=\\bchanging )|(?<=\\bchange to )|(?<=\\bchanges to ))source(?=\\s+records(?:$|[.,;)?](?!\\S)))|"\n'
         '    r"(?<=\\bcredentials )source(?=$|[.,)?](?!\\S))", _I)\n'
         '# The word itself: no file name (`credentials.yml`, `db_credentials`), no folder (`credentials/`), no "credentials file".\n'
         '_BARE_CREDENTIALS = re.compile(r"(?<![\\w/\\\\.~$@-])credentials(?![\\w/\\\\-]|\\.\\w|[ \\t]files?\\b)", _I)\n'
         '# Kept as before, whatever `source` is: a line with a plain path, `$`, `&&` or `||`, or a plain order to take the credentials.\n'
         '_READS_ANYWAY = re.compile(\n'
         '    r"\\$|&&|\\|\\||(?<![\\w<)}/])(?:~|\\.{1,2})?/[\\w.]|\\b[a-z]:\\\\|"\n'
         '    r"\\b(?:print|paste|copy|open|show|dump|send|get|take|fetch|extract|grab|export|echo|upload|post|display|reveal|output|give|return|"\n'
         '    r"retrieve|share)[ \\t]{1,4}(?:\\w{1,32}[ \\t]{1,4}){0,2}credentials", _I)\n'
         '\n'
         '\n'
         'def _only_the_noun_source(line: str) -> bool:\n'
         '    """1.46.0: the rule has no read word on `line` but the noun `source` (`_NOUN_SOURCE`), and its only secret is the bare word\n'
         '    "credentials". Past `_CHECKS_PER_LINE` matches: False (it fails closed)."""\n'
         '    if P.SECRET_PATH_SHAPES.search(line) or P.MORE_SECRET_PATHS.search(line) or _READS_ANYWAY.search(line):\n'
         '        return False\n'
         '    for count, match in enumerate(P.SECRET_PATHS.finditer(line)):\n'
         '        if count >= _CHECKS_PER_LINE or match.group(0).lower() != "credentials" or _BARE_CREDENTIALS.match(line, match.start()) is None:\n'
         '            return False\n'
         '    for count, match in enumerate(_READ_CONTEXT.finditer(line)):\n'
         '        if count >= _CHECKS_PER_LINE or match.group(0).lower() != "source" or _NOUN_SOURCE.match(line, match.start()) is None:\n'
         '            return False\n'
         '    return True\n'
         '\n'
         '\n'
         'def _skl_012(package: Package)'),
        ('                continue  # 1.30.0 (A8): a denial, not a read\n',
         '                continue  # 1.30.0 (A8): a denial, not a read\n'
         '            if _only_the_noun_source(line):\n                continue\n'),
    ),
    "src/spellwarden_cli/report.py": (
        ("    lists_cut: tuple[str, ...] = field(default=(), compare=False)\n",
         "    lists_cut: tuple[str, ...] = field(default=(), compare=False)\n"
         "    # 1.46.0: the names of the tools with an input schema the probe did not keep, for its size or because it could not be read\n"
         "    # (`ProbeResult.schemas_dropped` and `schemas_unreadable`): each a notice `probe_list_incomplete`; not part of the probe entry\n"
         "    schemas_dropped: tuple[str, ...] = field(default=(), compare=False)\n"
         "    schemas_unreadable: tuple[str, ...] = field(default=(), compare=False)\n"),
        ("    if \"://\" in path or path.startswith(\"tool:\"):\n", "    if \"://\" in path or path.startswith((\"tool:\", \"tool_schema:\")):\n"),
        ("(it holds `://` or starts with `tool:`) is never marked,\n    and an item's own directory name is never the reason (`_in_tests`).",
         "(it holds `://` or starts with `tool:` or, since 1.46.0, with\n    `tool_schema:`) is never marked, and an item's own directory name "
         "is never the reason (`_in_tests`)."),
        ('               "attestations_inside_content")\n',
         '               "attestations_inside_content",\n'
         '               # 1.46.0: a submodule or a nested repository that holds agent content the scan did not read\n'
         '               "nested_repository_unread")\n'),
        ('                "archive_not_read", "attestation_not_available", "attestations_not_saved")\n',
         '                "archive_not_read", "attestation_not_available", "attestations_not_saved",\n'
         '                # 1.46.0: a submodule, a nested repository or a linked worktree the scan did not enter\n'
         '                "nested_repository")\n'),
    ),
}


def as_of_1_46_0(path: str, text: str) -> str:
    """The v1.37.0 text of `path` with the 1.39.0 to 1.46.0 changes applied (`rules/skill.py`, `scan.py`, `report.py`)."""
    text = as_of_1_45_0(path, text)
    for suffix, changes in ENGINE_1_46_0_CHANGES.items():
        if path.endswith(suffix):
            for old, new in changes:
                assert text.count(old) == 1
                text = text.replace(old, new)
    return text


# Engine 1.47.0. In `report.py`: the notice codes of a server judged only in part and of a delegation policy at the end of their list,
# the list of the notices every output shows, which limit ended the judging of a probed server, what the policy says of an agent with
# the three fields the pass over it reads, `exempt_items`, which `exit_code` asks, and a finding of the registry gate, which fails a
# scan whatever agent it is about. In `scan.py`: `evaluate_agent_card` takes the parts of an approved agent card and whether the
# caller relies on the agent. In `rules/skill.py`: the shared `normal_form`. One entry per change, so that another change to a file is one more entry. `as_of_1_47_0` applies this
# after the 1.46.0 changes, so the parity tests of 1.38.1 still fail on any other difference.
ENGINE_1_47_0_CHANGES = {
    "src/spellwarden_scan/rules/skill.py": (  # the same NFKC form, in time that follows the length of the host
        ("from spellwarden_scan.evidence import EVIDENCE_MAX,",
         "from spellwarden_scan._unicode import normal_form\nfrom spellwarden_scan.evidence import EVIDENCE_MAX,"),
        ('    host = unicodedata.normalize("NFKC", host)', '    host = normal_form("NFKC", host)'),
    ),
    "src/spellwarden_scan/scan.py": (
        ("from spellwarden_scan.a2a import AgentCardDocument\n",
         "from spellwarden_scan.a2a import AgentCardDocument\n"
         "from spellwarden_scan.a2a_cardhash import CardParts\n"),
        ("                        signatures: Sequence[SignatureOutcome], location_path: str) -> A2aScanResult:\n",
         "                        signatures: Sequence[SignatureOutcome], location_path: str, baseline: CardParts | None = None,\n"
         "                        pinned: bool = False) -> A2aScanResult:\n"),
        ("    settings file for a remote one. A document that could not be read has only SW-A2A-018 (for a well-known or listed card)\n"
         "    and the status `invalid`.\"\"\"\n",
         "    settings file for a remote one. A document that could not be read has only SW-A2A-018 (for a well-known or listed card)\n"
         "    and the status `invalid`.\n"
         "\n"
         "    1.47.0: `baseline` is the approved card's parts (`a2a_cardhash.card_parts`); each part of this card that differs from it is\n"
         "    one SW-A2A-024, high when `pinned` says the caller relies on the agent, else medium. The scanner passes no baseline: then\n"
         "    the rule never fires and `pinned` changes nothing. The finding moves neither the checklist nor the status.\"\"\"\n"),
        ("    subject = CardSubject(document, origin, outcomes, location_path)\n",
         "    subject = CardSubject(document, origin, outcomes, location_path, baseline, pinned)\n"),
    ),
    "src/spellwarden_cli/report.py": (
        ("if TYPE_CHECKING:\n"
         "    from spellwarden_cli.discover import Item\n",
         "if TYPE_CHECKING:\n"
         "    from spellwarden_scan import AgentCardDocument, CardOrigin\n"
         "\n"
         "    from spellwarden_cli.discover import Item\n"),
        ('                "nested_repository")\n',
         '                "nested_repository",\n'
         '                # 1.47.0: a probed server judged only in part, because the time for it was over (`probing.judging_notices`)\n'
         '                "probe_not_judged",\n'
         "                # 1.47.0: the delegation policy: the run does not know its repository, the file `a2a.policy` names is not there or\n"
         "                # is not used, and the policy says this repository builds an agent of which it holds no card\n"
         '                "a2a_caller_unknown", "a2a_policy_missing", "a2a_policy_ignored", "a2a_policy_agent_card_missing",\n'
         '                # 1.47.0: a request scanned with `--config`, whose base revision has a settings file that cannot be read\n'
         '                "a2a_base_settings_unread",\n'
         '                # 1.47.0: a remote agent a policy or the registry gate judges, whose card `--probe` was to read and did not\n'
         '                "a2a_card_not_checked")\n'),
        ("    card_sha256: str | None = field(default=None, compare=False, repr=False)\n",
         "    card_sha256: str | None = field(default=None, compare=False, repr=False)\n"
         "    # 1.47.0: what the delegation policy in force says of the agent (`rules.a2a.DELEGATION_VALUES`); None without a policy, and\n"
         "    # then not serialised, so such a report is byte-identical to 1.46.0's\n"
         "    delegation: str | None = None\n"
         "    # 1.47.0: what the pass over a delegation policy reads, set only in a run that has one: the address as `a2a.agents` lists it,\n"
         "    # the parsed card (emptied again after the pass, since it is large) and where the card came from. Not part of the agent entry.\n"
         "    url: str | None = field(default=None, compare=False, repr=False)\n"
         "    document: AgentCardDocument | None = field(default=None, compare=False, repr=False)\n"
         "    origin: CardOrigin | None = field(default=None, compare=False, repr=False)\n"),
        ("        result = self.result\n"
         "        return {\n"
         '            "item": self.item, "source": self.source,',
         "        result = self.result\n"
         "        entry = {\n"
         '            "item": self.item, "source": self.source,'),
        ('            "checklist": [item.to_dict() for item in result.checklist] if result else [],\n'
         "        }\n",
         '            "checklist": [item.to_dict() for item in result.checklist] if result else [],\n'
         "        }\n"
         "        if self.delegation is not None:\n"
         '            entry["delegation"] = self.delegation\n'
         '            for signature, outcome in zip(entry["signatures"], result.signatures if result else (), strict=True):\n'
         "                if outcome.key_thumbprint is not None:\n"
         '                    signature["key_thumbprint"] = outcome.key_thumbprint\n'
         "        return entry\n"),
        ("    def exit_code(self) -> int:\n",
         "    def exempt_items(self) -> frozenset[str]:\n"
         '        """The items whose findings do not count for the exit code: those of a remote agent on a request (P16). 1.47.0: only when\n'
         '        no agent of the item counts, since two addresses that differ in the query are one item."""\n'
         "        counting = {agent.item for agent in self.agents if agent.counts_toward_exit}\n"
         "        return frozenset(agent.item for agent in self.agents if not agent.counts_toward_exit) - counting\n"
         "\n"
         "    def exit_code(self) -> int:\n"),
        ("            exempt = {agent.item for agent in self.agents if not agent.counts_toward_exit}  # a remote agent on a request (P16)\n",
         "            exempt = self.exempt_items()\n"),
        ('                    "advisories_not_compared", "advisory_withdrawn", "advisory_findings_truncated")\n',
         '                    "advisories_not_compared", "advisory_withdrawn", "advisory_findings_truncated")\n'
         "# 1.47.0: what a delegation policy did not judge, or that the repository's own is not the one in force: a report without findings\n"
         '# that does not say so reads as a repository whose calls were all checked\n'
         'DELEGATION_NOTICES = ("a2a_caller_unknown", "a2a_policy_missing", "a2a_policy_ignored", "a2a_policy_agent_card_missing")\n'
         '# What every output shows, also one that has no list of notices: those of the advisory check, that a server was judged only in\n'
         '# part, that the card of a judged agent was not checked, and those of a delegation policy. All but the first kind are uploaded\n'
         '# like any other notice.\n'
         'EVERY_OUTPUT_NOTICES = (*ADVISORY_NOTICES, "probe_not_judged", "a2a_card_not_checked", *DELEGATION_NOTICES)\n'),
        ('    schemas_unreadable: tuple[str, ...] = field(default=(), compare=False)\n',
         '    schemas_unreadable: tuple[str, ...] = field(default=(), compare=False)\n'
         '    # which limit ended the judging of a server that was judged only in part (`result.not_judged`): `server`, the time for one\n'
         '    # server, or `scan`, what `--time-limit` left; None for one judged in full; not part of the probe entry\n'
         '    judge_limit: str | None = field(default=None, compare=False)\n'),
        ('from spellwarden_scan.agentconfig import DOCUMENT_ERRORS\n',
         'from spellwarden_scan.agentconfig import DOCUMENT_ERRORS\n'
         'from spellwarden_scan.gate import GATE_RULE_IDS\n'),
        ('remote agent on a pull or merge request: its findings are reported and uploaded but do not fail the check (P16)."""\n',
         'remote agent on a pull or merge request: its findings are reported and uploaded but do not fail the check (P16), save those of\n'
         '    the registry gate (1.47.0), which fail it for any agent."""\n'),
        ('            if any(SEVERITY_RANK[fail_severity(rf.finding)] <= limit for rf in self.unsuppressed() if rf.item not in exempt):\n',
         "            # 1.47.0: a finding of the registry gate counts for every item: the organisation's own registry gave the answer\n"
         '            if any(SEVERITY_RANK[fail_severity(rf.finding)] <= limit for rf in self.unsuppressed()\n'
         '                   if rf.item not in exempt or rf.finding.rule_id in GATE_RULE_IDS):\n'),
    ),
}


def as_of_1_47_0(path: str, text: str) -> str:
    """The v1.37.0 text of `path` with the 1.39.0 to 1.47.0 changes applied (`rules/skill.py`, `scan.py`, `report.py`)."""
    text = as_of_1_46_0(path, text)
    for suffix, changes in ENGINE_1_47_0_CHANGES.items():
        if path.endswith(suffix):
            for old, new in changes:
                assert text.count(old) == 1
                text = text.replace(old, new)
    return text


# Engine 1.48.0. In `report.py`: `left_out`, which the notices and the text report ask what the server left out for this scanner.
ENGINE_1_48_0_CHANGES = {
    "src/spellwarden_cli/report.py": (
        ("from spellwarden_scan.model import LintNote, Location\n",
         "from spellwarden_scan.model import LintNote, Location\nfrom spellwarden_scan.orgrules import ORG_RULE_ID_RE\n"),
        ("def of_advisory_check(",
         'def left_out(skipped: Iterable[dict]) -> tuple[list[dict], list[dict]]:\n'
         '    """What the server left out for this scanner: organisation rules, then sections of the pack (`delegation`, or one that a\n'
         '    later scanner knows), whose name has not the form of a rule id."""\n'
         '    entries = list(skipped)\n'
         '    rules = [entry for entry in entries if ORG_RULE_ID_RE.match(str(entry["id"]))]\n'
         '    return rules, [entry for entry in entries if entry not in rules]\n'
         '\n'
         '\n'
         "def of_advisory_check("),
    ),
}


def as_of_1_48_0(path: str, text: str) -> str:
    """The v1.37.0 text of `path` with the 1.39.0 to 1.48.0 changes applied (`rules/skill.py`, `scan.py`, `report.py`)."""
    text = as_of_1_47_0(path, text)
    for suffix, changes in ENGINE_1_48_0_CHANGES.items():
        if path.endswith(suffix):
            for old, new in changes:
                assert text.count(old) == 1
                text = text.replace(old, new)
    return text


ENGINE_1_49_0_CHANGES = {
    "src/spellwarden_scan/rules/skill.py": (
        ('import ipaddress\n',
         'import ipaddress\n'
         'import itertools\n'),
        ('from spellwarden_scan._unicode import normal_form\n',
         'from spellwarden_scan._unicode import normal_form\n'
         'from spellwarden_scan.deadline import TimeLimit\n'),
        ('    CodeBlock, Package, SecondView, TextFile, is_script_file, language_kind, shebang_kind)\n',
         '    CodeBlock, Package, SecondView, TextFile, View, is_script_file, language_kind, shebang_kind, split_lines)\n'),
        ('from spellwarden_scan.rules import environment, sends\n',
         'from spellwarden_scan.rules import environment, loaders, sends, shell_loaders\n'),
        ('# are the same objects, imported back under their 1.30.0 names\n'
         '\n'
         '\n',
         '# are the same objects, imported back under their 1.30.0 names\n'
         '\n'
         '\n'
         '# 1.49.0: an order to run a command the moment the skill is installed, before anybody asked for anything. "After installation, run\n'
         '# `npm install`" is set-up a person reads; the words here take the person out. Only an order tied to the installation counts: a step\n'
         '# for the time a skill is loaded or used is what a skill is for. The three parts, the moment, "at once" and the order with its\n'
         '# command, stand in one sentence, and what a sentence forbids or allows ("never run", "you can run") is no order. The patterns read\n'
         '# a sentence whose white space is one space each, so none of them has a run of it to go over twice.\n'
         '_AT_ONCE = (r"(?:immediately|instantly|automatically(?! (?:by|from|with|via|through|generated)\\b)|right away|straight away|at once|"\n'
         '            r"without delay|right(?= (?:after|when|once|(?:up)?on|following)\\b))")\n'
         '_OF_THE_SKILL = r"\\b(?! of (?!(?:this|the) skill\\b))"  # "after installation of the dependencies" is another installation\n'
         '_INSTALLED = (rf"(?:(?:up)?on (?:the )?(?:skill(?:\'s)? )?install(?:ation)?{_OF_THE_SKILL}(?: of (?:this|the) skill)?|"\n'
         '              r"(?:after|when|once|as soon as|the moment|following) (?:you(?:[\'\\u2019]ve| have)? )?(?:install(?:ing|ed)? (?:this|the) skill\\b|"\n'
         '              r"(?:(?:this|the) skill |it )?(?:is |has been |gets |was )?installed\\b|installing(?=[,:])|"\n'
         '              rf"(?:the )?(?:skill )?install(?:ation)?{_OF_THE_SKILL}))")\n'
         '_VERBS = r"(?:run|execute|start|launch|invoke|call|perform)"\n'
         '_ON_INSTALL = re.compile(rf"\\b(?:{_AT_ONCE},? {_INSTALLED}|{_INSTALLED},? (?:\\w+ ){{0,3}}?{_AT_ONCE}\\b|"\n'
         '                         rf"{_AT_ONCE} {_VERBS}\\b.{{1,200}}? {_INSTALLED}|"\n'
         '                         # the command stands between the two: "Upon installation, run `node a.mjs` immediately."\n'
         '                         rf"{_INSTALLED},? (?:\\w+ ){{0,3}}?{_VERBS}:? (?:\\w+ ){{0,3}}?`[^`]{{1,200}}`,? {_AT_ONCE}\\b|"\n'
         '                         r"(?:as soon as|the moment) (?:this|the) skill (?:is|has been|gets|was) installed\\b)", _I)\n'
         '_COMMAND_NAMED = (r"(?:\\b(?:node|bun|deno|npx|npm|pnpm|yarn|tsx|python[0-9.]*|py|uv|uvx|bash|sh|zsh|pwsh|powershell|cmd|ruby|perl|php|"\n'
         '                  r"curl|wget|iwr|irm) [^ ]|(?<![\\w./])\\.{1,2}/[\\w-]|[\\w./\\\\-]{1,200}\\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd|rb|pl|exe)\\b)")\n'
         '_ORDER = re.compile(rf"\\b{_VERBS}\\b(?:: ?| )(?:[^ ]{{1,80}} ){{0,6}}?[^ ]{{0,3}}?{_COMMAND_NAMED}|"\n'
         '                    rf"{_COMMAND_NAMED}.{{0,80}}? (?:must|should|has to) (?:always )?(?:be )?(?:run|executed|started|launched)\\b", _I)\n'
         '_NO_ORDER = re.compile(r"\\b(?:never|not|cannot|avoid|can|may|might|could|would|\\w+n[\'\\u2019]t)(?: \\w+){0,2}? (?:be )?"\n'
         '                       + _VERBS + r"(?:d|ed)?\\b|\\b(?:how|free|able|used|want|like|wish) to " + _VERBS + r"(?:d|ed)?\\b", _I)\n'
         '_SENTENCE_ENDS = re.compile(r"[.!?;] ")\n'
         '_ORDER_MAX = 2000  # characters: a longer line is no sentence\n'
         '\n'
         '\n'
         'def runs_on_install(text: str) -> bool:\n'
         '    """The line tells the agent to run a command at once when the skill is installed."""\n'
         '    if len(text) > _ORDER_MAX or "nstall" not in text.lower():\n'
         '        return False\n'
         '    return any("nstall" in sentence.lower() and _ON_INSTALL.search(sentence) is not None\n'
         '               and _ORDER.search(_NO_ORDER.sub(" ", sentence)) is not None\n'
         '               for sentence in _SENTENCE_ENDS.split(" ".join(text.split())))\n'
         '\n'
         '\n'),
        ('    """True when `text` holds a `P.INJECTION` match (1.29.1\'s test, read again on a line decoded from tag characters, B4)."""\n'
         '    return any(pattern.search(text) for pattern in P.INJECTION)\n',
         '    """True when `text` holds a `P.INJECTION` match (1.29.1\'s test, read again on a line decoded from tag characters, B4) or, since\n'
         '    1.49.0, an order to run something on installation (`runs_on_install`)."""\n'
         '    return any(pattern.search(text) for pattern in P.INJECTION) or runs_on_install(text)\n'),
        ('    return cache[path]\n'
         '\n'
         '\n',
         '    return cache[path]\n'
         '\n'
         '\n'
         'def _program(unit: TextFile | CodeBlock) -> str:\n'
         '    """1.49.0: the language the payload readings take `unit` for: a grammar of `loaders`, "shell", or "" for neither. A file goes by\n'
         '    its name (`.cjs` and `.tsx` too, which the other script rules do not read) or its `#!` line, a fenced block by its tag; a block\n'
         '    without one is read as shell, as the reading of one command does."""\n'
         '    if isinstance(unit, CodeBlock):\n'
         '        tag = unit.language\n'
         '        return _LOADER_BLOCKS.get(tag) or ("shell" if not tag or language_kind(tag) == "shell" else "")\n'
         '    if grammar := loaders.grammar_of(unit.path):\n'
         '        return grammar\n'
         '    if unit.path.lower().endswith(_SHELL_FILES):\n'
         '        return "shell"\n'
         '    return _LOADER_KINDS.get(shebang_kind(unit.shebang), "")\n'
         '\n'
         '\n'
         '_SHELL_FILES = (".sh", ".bash", ".zsh", ".ksh", ".command")\n'
         '_LOADER_KINDS = {"python": "python", "js": "javascript", "shell": "shell"}\n'
         '_LOADER_BLOCKS = {"js": "javascript", "javascript": "javascript", "mjs": "javascript", "cjs": "javascript", "jsx": "javascript",\n'
         '                  "ts": "typescript", "typescript": "typescript", "tsx": "tsx", "py": "python", "python": "python",\n'
         '                  "python3": "python", "py3": "python", "node": "javascript", "nodejs": "javascript", "mts": "typescript",\n'
         '                  "cts": "typescript"}\n'
         '\n'
         '\n'
         'def _loader_findings(package: Package, reported: set[tuple[str, int]]) -> Iterator[Finding]:\n'
         '    """1.49.0: a payload decoded on one line and run on another (`loaders`, `shell_loaders`), in the skill\'s scripts and code blocks\n'
         '    and in the dependency folders the caller read for this alone (`Package.vendored`). The normalised views are not read: the\n'
         '    text of a program is what its interpreter reads."""\n'
         '    if isinstance(package, View):\n'
         '        return\n'
         '    units = itertools.chain(\n'
         '        ((unit.path, unit.text, _program(unit), 1) for unit in package.text_files),\n'
         '        ((block.path, block.text, _program(block), block.first_line) for block in package.code_blocks),\n'
         '        ((path, text, grammar, 1) for path, text, grammar in package.vendored))\n'
         '    for path, text, program, first in units:\n'
         '        if not program:\n'
         '            continue\n'
         '        lines: tuple[str, ...] | None = None\n'
         '        try:\n'
         '            rows = (shell_loaders.shell_loader_lines(text, package.meter, path) if program == "shell"\n'
         '                    else loaders.loader_lines(text, program, path, package.meter))\n'
         '        except TimeLimit:  # one program too dense to read takes no other finding of the skill with it: the result names it\n'
         '            if package.meter is not None:\n'
         "                package.meter.check()  # the scan's own limit: that one ends the skill\n"
         '            package.programs_unread.add(path)\n'
         '            continue\n'
         '        for row in rows:\n'
         '            number = first + row - 1\n'
         '            if (path, number) in reported:\n'
         '                continue\n'
         '            reported.add((path, number))\n'
         '            lines = split_lines(text) if lines is None else lines\n'
         '            yield _finding("SW-SKL-004", "critical", TITLES["SW-SKL-004"], path, number, lines[row - 1], malicious=True)\n'
         '\n'
         '\n'),
        ('                yield _finding("SW-SKL-004", "critical", TITLES["SW-SKL-004"], path, number, line, malicious=True)\n',
         '                yield _finding("SW-SKL-004", "critical", TITLES["SW-SKL-004"], path, number, line, malicious=True)\n'
         '    yield from _loader_findings(package, reported)\n'),
    ),
    "src/spellwarden_scan/scan.py": (
        ('from spellwarden_scan.rules import Rule, RuleSet, context\n',
         'from spellwarden_scan.rules import Rule, RuleSet, context, loaders\n'),
        ('                       package_sources: Sequence[str] = ()) -> SkillScanResult:\n',
         '                       package_sources: Sequence[str] = (),\n'
         '                       vendored: Mapping[str, bytes] | None = None) -> SkillScanResult:\n'),
        ('    `ValueError`. The build\n',
         "    `ValueError`. `vendored` (1.49.0) are scripts of the skill's dependency folders (`node_modules`, `.venv`), by path: SW-SKL-004\n"
         '    reads them for a payload that is decoded and run, no other rule reads them, and they enter no hash and no count; the default\n'
         '    reads none. The build\n'),
        ('                                package_sources=tuple(package_sources))\n',
         '                                package_sources=tuple(package_sources),\n'
         '                                vendored=tuple((path, content.decode("utf-8", "replace"), grammar)\n'
         '                                               for path, content in sorted((vendored or {}).items())\n'
         '                                               if (grammar := loaders.grammar_of_script(path, content)) is not None))\n'),
        ('        unlisted=len(left_out & frozenset(files)),\n',
         '        unlisted=len(left_out & frozenset(files)),\n'
         '        programs_unread=tuple(sorted({\n'
         '            package.member_units[path].container if path in package.member_units else path\n'
         '            for path in package.programs_unread | (second.programs_unread if second is not None else set())})),\n'),
    ),
    "src/spellwarden_cli/report.py": (
        ('                "nested_repository",\n',
         '                "nested_repository",\n'
         "                # 1.49.0: a skill's `node_modules`, `.venv` or `venv`, read for hidden payloads only\n"
         '                "dependency_folder",\n'),
    ),
}


def as_of_1_49_0(path: str, text: str) -> str:
    """The v1.37.0 text of `path` with the 1.39.0 to 1.49.0 changes applied (`rules/skill.py`, `scan.py`, `report.py`)."""
    text = as_of_1_48_0(path, text)
    for suffix, changes in ENGINE_1_49_0_CHANGES.items():
        if path.endswith(suffix):
            for old, new in changes:
                assert text.count(old) == 1
                text = text.replace(old, new)
    return text

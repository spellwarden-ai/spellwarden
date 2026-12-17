"""The advisory check of the engine (1.37.0): the vectors shared with the hosted service, the rules for versions, names and folders,
the shipped pack, and the reader of a feed record, every field of which is untrusted."""
from __future__ import annotations

import hashlib
import importlib.util
import itertools
import json
from pathlib import Path

import pytest

from spellwarden_scan import RuleSet, advisories, osv
from spellwarden_scan.advisories import Advisories, Advisory, AdvisoryRefused, Member, Subject
from spellwarden_scan.data import ADVISORIES_JSON
from spellwarden_scan.model import McpServerEntry
from spellwarden_scan.rules.config import RegistryPackages, registry_packages
from spellwarden_scan.versions import version_key

ROOT = Path(__file__).resolve().parents[1]
VECTORS = Path(__file__).resolve().parent / "vectors"
PACKAGE = ROOT / "src" / "spellwarden_scan"
HASH = hashlib.sha256(b"a package").hexdigest()
REPO = "https://github.com/example-org/fixture-skills"
COMMIT = "1" * 40


def listed(documents: list[dict]) -> Advisories:
    """The published advisories of a vector file, read as a pack."""
    published = [{"id": entry["id"], "summary": "A test advisory.", "members": entry["members"], "dispute": None}
                 for entry in documents if entry["state"] == "published"]
    return advisories.read_pack(json.dumps({"schema": 1, "licence": "CC-BY-4.0", "advisories": published}), allow_test=True)


def vectors() -> list:
    cases = []
    for name in ("advisory_match.json", "advisory_match_more.json"):
        document = json.loads((VECTORS / name).read_text(encoding="utf-8"))
        cases += [pytest.param(document["advisories"], vector, id=vector["name"]) for vector in document["vectors"]]
    return cases


def test_the_shared_vector_file_is_the_hosted_services():
    expected = (VECTORS / "advisory_match.sha256").read_text(encoding="ascii").split()[0]
    content = (VECTORS / "advisory_match.json").read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(content).hexdigest() == expected == "bb4426704567d1f661279cc725293d30c0169bf9fe5975a4331f5110e02577d7"


@pytest.mark.parametrize(("documents", "vector"), vectors())
def test_a_vector(documents, vector):
    subject = vector["subject"]
    hits = listed(documents).matches(Subject(subject["hash"], subject["repo"], subject["folder"], subject["commit"],
                                             tuple(tuple(package) for package in subject["packages"])))
    assert [[hit.advisory.id, hit.member.by] for hit in hits] == vector["expect"]


@pytest.mark.parametrize(("ecosystem", "versions"), [
    ("PyPI", ("1", "1.0", "v1.0.0", "1.0.0rc1", "1.0-rc.1", "1.0.post1", "1.0-1", "1.0.dev0", "1!1.0", "1.0+a.b", "1.0+a-b", "01.0",
              "2004d", "", "1.10", "1.1")),
    ("npm", ("1.0.0", "v1.0.0", "=1.0.0", "1.0.0+b", "1.0.0-rc.1", "1.0.0-rc.1+b", "1.0.0-RC.1", "1.0.0-rc.01", "1.0", "01.0.0",
             "latest", "1.0.1"))])
def test_two_versions_have_one_key_text_exactly_when_the_ecosystem_holds_them_equal(ecosystem, versions):
    for first, second in itertools.combinations(versions, 2):
        keys = version_key(ecosystem, first), version_key(ecosystem, second)
        same = keys[0] == keys[1] if None not in keys else first == second
        texts = advisories.canonical_version(ecosystem, first), advisories.canonical_version(ecosystem, second)
        assert (texts[0] == texts[1]) is same, (first, second, texts)


def test_the_member_keys_are_the_documented_texts():
    digest = hashlib.sha256(f"{REPO}\nskills/a b\n{COMMIT}".encode()).hexdigest()
    assert advisories.hash_key(HASH) == f"hash:{HASH}"
    assert advisories.address_key(REPO, "skills/a b", COMMIT) == f"addr:{digest[:32]}"
    assert advisories.package_key("PyPI", "Foo_Bar[cli]", "2.0.0") == "pkg:PyPI:foo-bar:2"
    assert advisories.package_key("npm", "@scope/Pkg", "v1.2.3+b") == "pkg:npm:@scope/Pkg:1.2.3"
    long = "n" * 400
    assert advisories.package_key("npm", long, "1.0.0") == hashlib.sha256(f"pkg:npm:{long}:1.0.0".encode()).hexdigest()


# --- the packages of a launch ------------------------------------------------------------------------------------------

def launches(command: str, *args: str, **env: str) -> RegistryPackages:
    return registry_packages(McpServerEntry(name="s", transport="stdio", command=command, args=tuple(args), url=None, env=env,
                                            headers={}, raw_sha256="0" * 64, line=1))


def launch(command: str, *args: str, **env: str) -> tuple:
    return launches(command, *args, **env).public


@pytest.mark.parametrize(("command", "args", "expected"), [
    ("npx", ("-y", "a@1.2.3", "--root", "."), [("npm", "a", "1.2.3")]),
    ("npx", ("-y", "a@v1.2.3"), [("npm", "a", "v1.2.3")]),
    ("npx", ("a@^1.2.3",), []),
    ("npx", ("a@latest",), []),
    ("npx", ("a",), []),
    ("npx", ("-p", "a@1.0.0", "-p", "@s/b@2.0.0", "run"), [("npm", "a", "1.0.0"), ("npm", "@s/b", "2.0.0")]),
    ("uvx", ("--with", "helper", "Foo_Bar[cli]==2.0"), [("PyPI", "Foo_Bar", "2.0")]),
    ("uvx", ("--with", "helper==1.0", "tool==2.*"), [("PyPI", "helper", "1.0")]),
    ("uvx", ("tool>=2.0",), []),
    ("uvx", ("tool@2.0",), [("PyPI", "tool", "2.0")]),
    ("uvx", ("tool==1!2.0+local",), [("PyPI", "tool", "1!2.0+local")]),
    ("docker", ("run", "a:1.2.3"), []),
])
def test_the_exactly_pinned_packages_of_a_launch(command, args, expected):
    assert list(launch(command, *args)) == expected


NPM, PYPI = "https://npm.example.org", "https://pypi.example.org/simple"


@pytest.mark.parametrize(("command", "args", "env"), [
    ("npx", ("--registry", NPM, "a@1.0.0"), {}),
    ("npx", (f"--registry={NPM}", "a@1.0.0"), {}),
    ("npx", ("-y", "--registry", NPM, "-p", "a@1.0.0", "a"), {}),
    ("npx", (f"--@s:registry={NPM}", "@s/a@1.0.0"), {}),
    ("npx", ("--registry", "https://registry.npmjs.org", f"--@s:registry={NPM}", "@s/a@1.0.0"), {}),
    ("npx", ("@s/a@1.0.0",), {"npm_config_@s:registry": NPM}),
    ("npx", ("a@1.0.0",), {"npm_config_registry": NPM}),
    ("npx", ("a@1.0.0",), {"Npm_Config_Registry": NPM}),
    ("npx", ("a@1.0.0",), {"npm_config_registry": "http://user:secret@localhost:4873/"}),
    ("pnpm", ("dlx", f"--config.registry={NPM}", "a@1.0.0"), {}),
    ("yarn", ("dlx", "a@1.0.0"), {"YARN_NPM_REGISTRY_SERVER": NPM}),
    ("bunx", ("a@1.0.0",), {"BUN_CONFIG_REGISTRY": NPM}),
    ("uvx", ("--index-url", PYPI, "a==1.0"), {}),
    ("uvx", (f"-i{PYPI}", "a==1.0"), {}),
    ("uvx", (f"--default-index={PYPI}", "a==1.0"), {}),
    ("uvx", ("--index-url", PYPI, "--extra-index-url", "https://more.example.org/simple", "a==1.0"), {}),
    ("uvx", ("a==1.0",), {"UV_DEFAULT_INDEX": PYPI}),
    ("pipx", ("run", "--pip-args", f"--index-url {PYPI}", "a==1.0"), {}),
    ("pipx", ("run", "a==1.0"), {"PIP_INDEX_URL": PYPI}),
    ("env", (f"UV_INDEX_URL={PYPI}", "uvx", "a==1.0"), {}),
    ("env", ("-S", f"UV_INDEX_URL={PYPI} uvx a==1.0"), {}),
    ("sh", ("-c", f"UV_INDEX_URL={PYPI} uvx a==1.0"), {}),
    ("sh", ("-c", f"export UV_INDEX_URL={PYPI}; uvx a==1.0"), {}),
    ("sh", ("-c", f"cd tools && export UV_INDEX_URL={PYPI} && exec uvx a==1.0"), {}),
    ("sh", ("-c", f"UV_INDEX_URL={PYPI}\nexport UV_INDEX_URL\nuvx a==1.0"), {}),
    ("sh", ("-c", "mkdir -p x; uvx a==1.0"), {"UV_INDEX_URL": PYPI}),
    ("cmd", ("/c", f"set npm_config_registry={NPM}&& npx a@1.0.0"), {}),
    ("cmd", ("/c", "npx", "a@1.0.0"), {"npm_config_registry": NPM}),
])
def test_a_package_that_is_certainly_from_another_registry(command, args, env):
    packages = launches(command, *args, **env)
    assert packages.public == () and [name.rpartition("/")[2] for _ecosystem, name, _version in packages.elsewhere] == ["a"]


@pytest.mark.parametrize(("command", "args", "env"), [
    # the public registry, however it is written
    ("npx", ("--registry", "HTTPS://Registry.NPMJS.org:443//", "a@1.0.0"), {}),
    ("npx", ("--registry", "http://registry.npmjs.org./", "a@1.0.0"), {}),
    ("npx", ("--registry", "https://registry.yarnpkg.com", "a@1.0.0"), {}),
    ("npx", ("--registry", "https://registry.npmjs.org\\@npm.example.org/", "a@1.0.0"), {}),
    ("npx", ("--registry", "https://npm.example.org@registry.npmjs.org/", "a@1.0.0"), {}),
    ("uvx", ("--index-url", "https://pypi.org/simple", "a==1.0"), {}),
    # words that are no option and no variable of the launcher
    ("npx", ("a@1.0.0", "--registry", NPM), {}),
    ("npx", ("a@1.0.0", f"NPM_CONFIG_REGISTRY={NPM}"), {}),
    ("npx", ("a@1.0.0", "--env", f"NPM_CONFIG_REGISTRY={NPM}"), {}),
    ("npx", ("--node-options", f"NPM_CONFIG_REGISTRY={NPM}", "a@1.0.0"), {}),
    ("npx", ("--unknown", "a@1.0.0", "--registry", NPM), {}),
    ("npx", ("--", "a@1.0.0", "--registry", NPM), {}),
    ("sh", ("-c", f"uvx a==1.0 UV_INDEX_URL={PYPI}"), {}),
    ("sh", ("-c", f"uvx a==1.0; export UV_INDEX_URL={PYPI}"), {}),
    ("sh", ("-c", "uvx a==1.0", f"UV_INDEX_URL={PYPI}"), {}),
    ("env", ("uvx", "a==1.0", f"UV_INDEX_URL={PYPI}"), {}),
    # a variable another tool reads
    ("npx", ("a@1.0.0",), {"UV_INDEX_URL": PYPI}),
    ("uvx", ("a==1.0",), {"PIP_INDEX_URL": PYPI}),
    ("uvx", ("a==1.0",), {"uv_index_url": PYPI}),
    ("pipx", ("run", "a==1.0"), {"UV_INDEX_URL": PYPI}),
    ("yarn", ("dlx", "a@1.0.0"), {"npm_config_registry": NPM}),
    ("bunx", ("a@1.0.0",), {"Npm_Config_Registry": NPM}),
    # sources that are added
    ("uvx", ("--index", f"own={PYPI}", "a==1.0"), {}),
    ("uvx", ("--extra-index-url", PYPI, "a==1.0"), {}),
    ("uvx", ("-f", PYPI, "a==1.0"), {}),
    ("uvx", ("a==1.0",), {"UV_EXTRA_INDEX_URL": PYPI, "UV_INDEX": PYPI, "UV_FIND_LINKS": PYPI}),
    ("pipx", ("run", "--pip-args", f"--extra-index-url {PYPI}", "a==1.0"), {}),
    # the public registry added to one that replaced it
    ("uvx", ("--index-url", PYPI, "--extra-index-url", "https://pypi.org/simple", "a==1.0"), {}),
    ("uvx", ("--index-url", PYPI, "a==1.0"), {"UV_INDEX": f"{PYPI} own=https://pypi.org/simple"}),
    # another scope, and no scope
    ("npx", (f"--@s:registry={NPM}", "a@1.0.0"), {}),
    ("npx", (f"--@other:registry={NPM}", "@s/a@1.0.0"), {}),
    ("npx", ("a@1.0.0",), {"npm_config_@s:registry": NPM}),
    ("npx", ("--registry", NPM, "--@s:registry=https://registry.npmjs.org", "@s/a@1.0.0"), {}),
    # an option comes before a variable
    ("npx", ("--registry", "https://registry.npmjs.org", "a@1.0.0"), {"npm_config_registry": NPM}),
    ("pipx", ("run", "--pip-args=--isolated", "a==1.0"), {"PIP_INDEX_URL": PYPI}),
    # unclear
    ("npx", ("--registry", NPM, "--registry", "https://registry.npmjs.org", "a@1.0.0"), {}),
    ("npx", ("a@1.0.0",), {"npm_config_registry": "${REGISTRY}"}),
    ("npx", ("a@1.0.0",), {"npm_config_registry": "https://$HOST/"}),
    ("npx", ("a@1.0.0",), {"npm_config_registry": ""}),
    ("npx", ("a@1.0.0",), {"Npm_config_registry": NPM, "nPm_config_registry": "https://registry.npmjs.org"}),
    ("npx", ("a@1.0.0",), {"NPM_CONFIG_REGISTRY": NPM, "npm_config_registry": "https://registry.npmjs.org"}),
    ("uvx", ("--index-url", "./simple", "a==1.0"), {}),
    ("env", ("-i", "npx", "a@1.0.0"), {"npm_config_registry": NPM}),
    ("env", ("-u", "npm_config_registry", "npx", "a@1.0.0"), {"npm_config_registry": NPM}),
    ("sh", ("-c", "unset UV_INDEX_URL; uvx a==1.0"), {"UV_INDEX_URL": PYPI}),
    ("sh", ("-c", "UV_INDEX_URL=https://pypi.org/simple; uvx a==1.0"), {"UV_INDEX_URL": PYPI}),
    ("sh", ("-c", f"UV_INDEX_URL={PYPI}; uvx a==1.0"), {}),  # not exported
    ("sh", ("-c", "true; unset UV_INDEX_URL; uvx a==1.0"), {"UV_INDEX_URL": PYPI}),
    ("sh", ("-c", f"false && export UV_INDEX_URL={PYPI}; uvx a==1.0"), {}),
    ("sh", ("-c", f"true || export UV_INDEX_URL={PYPI}; uvx a==1.0"), {}),
    ("sh", ("-c", f"(export UV_INDEX_URL={PYPI}); uvx a==1.0"), {}),
    ("sh", ("-c", f"export UV_INDEX_URL={PYPI} & uvx a==1.0"), {}),
    ("sh", ("-c", f"export UV_INDEX_URL={PYPI}; . ./reset.sh; uvx a==1.0"), {}),
    ("cmd", ("/c", f"rem || set npm_config_registry={NPM}& npx a@1.0.0"), {}),
])
def test_a_package_stays_public_when_its_registry_is_not_certainly_replaced(command, args, env):
    packages = launches(command, *args, **env)
    assert packages.elsewhere == () and [name.rpartition("/")[2] for _ecosystem, name, _version in packages.public] == ["a"]


def test_each_package_of_a_launch_has_its_own_registry():
    packages = launches("npx", f"--@s:registry={NPM}", "-p", "@s/a@1.0.0", "-p", "b@2.0.0", "run")
    assert packages == ((("npm", "b", "2.0.0"),), (("npm", "@s/a", "1.0.0"),))


def test_an_npm_alias_is_the_package_it_names():
    assert launch("npx", "fine@npm:a@1.0.0") == (("npm", "a", "1.0.0"),)
    assert launch("npx", "fine@npm:@s/a@1.0.0") == (("npm", "@s/a", "1.0.0"),)


# --- the shipped pack --------------------------------------------------------------------------------------------------

def pack(*entries: dict, **changes) -> str:
    return json.dumps({"schema": 1, "rules_version": "1", "generated": "2026-12-17T00:00:00Z", "licence": "CC-BY-4.0",
                       "advisories": list(entries), **changes})


def entry(identifier: str = "x_SWA-2026-0001", **changes) -> dict:
    return {"id": identifier, "summary": "A summary.", "members": [{"kind": "hash", "hash": HASH, "state": "active"}],
            "dispute": None, **changes}


def test_the_shipped_pack_is_the_json_file_and_holds_no_advisory():
    text = (PACKAGE / "data" / "advisories.json").read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
    assert text == ADVISORIES_JSON == json.dumps(json.loads(text), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    assert len(advisories.shipped()) == 0 and advisories.shipped() is advisories.shipped()
    assert not any(advisories.shipped().lists(kind) for kind in advisories.BY_ORDER)


def test_the_update_script_writes_what_the_engine_reads():
    spec = importlib.util.spec_from_file_location("update_pack", ROOT / "scripts" / "advisories" / "update_pack.py")
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    assert script.module(ADVISORIES_JSON) == (PACKAGE / "data" / "__init__.py").read_text(encoding="utf-8")
    text = script.canonical(pack(entry(summary='It says "run \\this" {} and more.')))
    namespace: dict = {}
    exec(script.module(text), namespace)  # noqa: S102 -- the generated module, as Python reads it
    assert namespace["ADVISORIES_JSON"] == text and len(advisories.read_pack(text)) == 1
    with pytest.raises(AdvisoryRefused):
        script.canonical(pack(entry("x_SWA-0000-0001")))


def test_a_member_that_is_not_active_and_an_advisory_without_members_match_nothing():
    read = advisories.read_pack(pack(entry(members=[{"kind": "hash", "hash": HASH, "state": "removed"}]),
                                     entry("x_SWA-2026-0002", members=[])))
    assert len(read) == 2 and read.matches(Subject(HASH)) == [] and not read.lists("hash")


@pytest.mark.parametrize("text", [
    "", "[]", "{}", pack(schema=2), pack(licence="MIT"), pack(advisories={}), pack(advisories=[1]), pack(entry(members=None)),
    pack(entry("SWA-2026-0001")), pack(entry("x_SWA-2026-0001\n")), pack(entry(), entry()), pack(entry(summary="")),
    pack(entry(summary="a\nb")), pack(entry(summary="a\x1b[31mb")), pack(entry(summary="a" * 201)), pack(entry(summary=7)),
    pack(entry(members=[{"kind": "hash", "hash": HASH.upper()}])), pack(entry(members=[{"kind": "other"}])),
    pack(entry(members=[{"kind": "address", "repo": "https://example.com/a/b", "folder": "", "commit": COMMIT}])),
    pack(entry(members=[{"kind": "address", "repo": REPO, "folder": "", "commit": "main"}])),
    pack(entry(members=[{"kind": "package", "ecosystem": "Go", "name": "a", "version": "1"}])), "[" * 100_000])
def test_a_pack_that_is_not_one_is_refused(text):
    with pytest.raises(AdvisoryRefused):
        advisories.read_pack(text)


def test_a_test_advisory_belongs_to_no_pack():
    with pytest.raises(AdvisoryRefused):
        advisories.read_pack(pack(entry("x_SWA-0000-0001")))
    assert len(advisories.read_pack(pack(entry("x_SWA-0000-0001")), allow_test=True)) == 1


def test_the_live_feed_only_adds_to_the_pack():
    own = Advisory("x_SWA-2026-0001", "The pack's words.", frozenset({Member(0, "hash:a")}))
    live = [Advisory("x_SWA-2026-0001", "Other words.", frozenset({Member(0, "hash:b")}), "open"),
            Advisory("x_SWA-2026-0002", "New.", frozenset({Member(0, "hash:c")}))]
    first, second = Advisories([own]).with_live(live)
    assert (first.summary, first.members, first.dispute) == ("The pack's words.", {Member(0, "hash:a"), Member(0, "hash:b")}, "open")
    assert second == live[1]


# --- a record of the feed ----------------------------------------------------------------------------------------------

def git_unit(**changes) -> dict:
    return {"ranges": [{"type": "GIT", "repo": REPO, "events": [{"introduced": COMMIT}]}],
            "database_specific": {"kind": "git", "folder": "skills/a", "members": [
                {"commit": COMMIT, "package_sha256": HASH, "state": "active"}], **changes}}


def record(**changes) -> dict:
    return {"schema_version": "1.7.0", "id": "x_SWA-2026-0001", "modified": "2026-12-17T10:00:00Z", "summary": "A summary.",
            "affected": [git_unit()], "database_specific": {"dispute": None}, **changes}


def read(document) -> advisories.FeedRecord:
    return advisories.read_record(json.dumps(document).encode())


def test_a_git_unit_matches_by_hash_and_by_address():
    found = Advisories([read(record()).advisory])
    assert [hit.member.by for hit in found.matches(Subject(HASH))] == ["hash"]
    assert [hit.member.by for hit in found.matches(Subject(repo=REPO, folder="skills/a", commit=COMMIT))] == ["address"]


def test_a_masked_address_matches_by_hash_only():
    unit = git_unit(masked=True)
    unit["ranges"][0]["repo"] = "https://github.com/<masked>/fixture-skills"
    (member,) = read(record(affected=[unit])).advisory.members
    assert member.by == "hash"


def test_a_package_unit_matches_by_version():
    unit = {"package": {"ecosystem": "PyPI", "name": "Foo_Bar"}, "versions": ["2.0.0", "3.0.0"], "database_specific": {
        "kind": "package", "members": [{"version": "2.0.0", "state": "active"}, {"version": "3.0.0", "state": "not_affected"}]}}
    found = Advisories([read(record(affected=[unit])).advisory])
    assert len(found.matches(Subject(packages=(("PyPI", "foo-bar[x]", "2.0"),)))) == 1
    assert found.matches(Subject(packages=(("PyPI", "foo-bar", "3.0.0"),))) == []


def test_a_withdrawn_record_never_matches():
    assert read(record(withdrawn="2026-12-17T11:00:00Z")).advisory is None


def test_a_unit_of_a_later_kind_is_counted_and_the_rest_is_read():
    later = {"database_specific": {"kind": "image", "members": "anything"}}
    found = read(record(affected=[later, git_unit()], added_later={"a": 1}))
    assert found.unread == 1 and len(found.advisory.members) == 2


@pytest.mark.parametrize("document", [
    [], "text", None, {}, record(id="x_SWA-2026-0001/../x"), record(id=["x_SWA-2026-0001"]), record(id="x_SWA-0000-0001"),
    record(database_specific={"test": True}), record(database_specific={"test": "yes"}), record(affected=None), record(affected={}),
    record(affected=["x"]), record(affected=[{}]), record(affected=[git_unit(members=None)]), record(affected=[git_unit(members=[1])]),
    record(affected=[git_unit(members=[{"commit": "main", "state": "active"}])]),
    record(affected=[git_unit(members=[{"commit": COMMIT, "package_sha256": "x", "state": "active"}])]),
    record(affected=[git_unit(folder="a\x1b]0;b")]), record(affected=[{**git_unit(), "ranges": [{"repo": ["x"]}]}]),
    record(affected=[{"package": "x", "database_specific": {"kind": "package", "members": [{"version": "1", "state": "active"}]}}]),
    record(summary=None), record(summary="a\u202eb"), record(summary="a\r\nerror"), record(summary="s" * 201)])
def test_a_record_of_another_shape_is_refused_and_quoted_nowhere(document):
    with pytest.raises(AdvisoryRefused) as refused:
        read(document)
    assert str(refused.value).isprintable() and len(str(refused.value)) < 100 and refused.value.__cause__ is None


@pytest.mark.parametrize("content", [b"", b"\xff\xfe", b"{", b"[" * 60_000, b'{"a":' * 10_000, b" " * (64 * 1024 + 1)])
def test_bytes_that_are_no_record_are_refused(content):
    with pytest.raises(AdvisoryRefused):
        advisories.read_record(content)


def test_a_record_of_another_advisory_is_refused():
    with pytest.raises(AdvisoryRefused):
        advisories.read_record(json.dumps(record()).encode(), expected="x_SWA-2026-0002")


def test_the_feed_never_changes_which_member_a_shipped_advisory_matched_by():
    package, digest = Member(2, advisories.package_key("npm", "a", "1.0.0")), Member(0, f"hash:{HASH}")
    subject = Subject(HASH, packages=(("npm", "a", "1.0.0"),))
    shipped = Advisories([Advisory("x_SWA-2026-0001", "One.", frozenset({package}))])
    both = shipped.with_live([Advisory("x_SWA-2026-0001", "Two.", frozenset({digest})),
                              Advisory("x_SWA-2026-0002", "Three.", frozenset({digest, package}))])
    assert [(hit.advisory.id, hit.member, both.added_by_feed(hit)) for hit in both.matches(subject)] == [
        ("x_SWA-2026-0001", package, False), ("x_SWA-2026-0002", digest, True)]


# --- the finding and the rule ------------------------------------------------------------------------------------------

def test_the_finding_states_the_advisory_and_no_intent():
    found = Advisories([Advisory("x_SWA-2026-0001", "The skill sends files to another host.", frozenset({Member(0, f"hash:{HASH}")}),
                                 "open")])
    (hit,) = found.matches(Subject(HASH))
    finding = advisories.finding(hit, "skills/a/SKILL.md")
    assert (finding.rule_id, finding.severity, finding.title, finding.malicious_indicator) == (
        "SW-ADV-001", "critical", "Matches advisory x_SWA-2026-0001", False)
    assert finding.evidence == ("Advisory x_SWA-2026-0001 states: The skill sends files to another host. It was matched by the "
                                "package hash. A dispute is open.")
    other = advisories.finding(hit, "skills/a/SKILL.md", name="server")
    assert other.fingerprint != finding.fingerprint


def test_the_rule_is_registered_and_none_of_its_words_judge_a_person():
    rule = RuleSet.baseline().get("SW-ADV-001")
    assert (rule.area, rule.severity_default, rule.malicious_indicator) == ("advisory", "critical", False)
    texts = [rule.title, rule.fix, *advisories.BY_WORDS.values(), *advisories.DISPUTE_WORDS.values()]
    for word in ("malicious", "malware", "attacker", "criminal", "fraud", "intent"):
        assert not any(word in text.lower() for text in texts), word


def test_the_licence_file_names_the_attribution():
    text = (PACKAGE / "LICENSE-ADVISORIES.txt").read_text(encoding="utf-8")
    assert "Spellwarden advisories, https://spellwarden.ai/advisories, CC BY 4.0" in text and "Apache License 2.0" in text


# --- an OSV lookup that meets a record of the feed -----------------------------------------------------------------------

UNKNOWN = json.loads((VECTORS / "advisory_unknown_shape.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("vector", UNKNOWN["reduced"], ids=lambda vector: vector["name"])
def test_an_osv_lookup_reduces_a_record_of_the_feed_to_its_package_versions(vector):
    record = osv.parse_record(json.dumps(vector["record"]).encode())
    assert [[entry.ecosystem, entry.name, list(entry.versions)] for entry in record.affected] == vector["affected"]


@pytest.mark.parametrize("document", UNKNOWN["refused"], ids=json.dumps)
def test_an_osv_lookup_refuses_what_is_no_record(document):
    with pytest.raises(osv.OsvRefused):
        osv.parse_record(json.dumps(document).encode())

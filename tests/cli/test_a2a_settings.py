"""O4 spec 6.2 and claims S5, S10 (settings part): the `a2a` mapping of `.spellwarden/config.yml`, its limits, the key file
read through the same reader as the setting that names it, and which keys are the base revision's on a pull or merge request."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from conftest import git, write_tree

from spellwarden_cli import paths
from spellwarden_cli.settings import A2A_KEYS_MAX, A2A_POLICY_MAX, A2a, Flags, SettingsError, load_settings, request_a2a

JWKS = json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": "AAAA"}]}).encode()


def load(tmp_path: Path, config_text: str | None = None, files: dict | None = None, **kwargs):
    tree = dict(files or {})
    if config_text is not None:
        tree[".spellwarden/config.yml"] = config_text
    write_tree(tmp_path, tree)
    return load_settings(str(tmp_path), config=kwargs.pop("config", None), flags=Flags(), env={}, **kwargs)


def reader_of(files: dict[str, bytes]):
    """A base revision reader: the bytes of `files`, `FileNotFoundError` for any other path."""
    def read(relative: str, max_bytes: int) -> bytes:
        if relative not in files:
            raise FileNotFoundError(relative)
        if len(files[relative]) > max_bytes:
            raise paths.TooLarge(relative)
        return files[relative]

    return read


FULL = """version: 1
a2a:
  cards:
    - deploy/agent/card.json
  keys: .well-known/jwks.json
  agents:
    - https://agent.example.com/
    - https://example.com/agents/billing/card.json
    - http://10.0.0.5:8080/
"""


def test_the_a2a_mapping_is_read_and_the_key_file_with_it(tmp_path):
    settings = load(tmp_path, FULL, {".well-known/jwks.json": JWKS})
    assert settings.a2a.cards == ("deploy/agent/card.json",) and settings.a2a.keys == ".well-known/jwks.json"
    assert settings.a2a.agents == ("https://agent.example.com/", "https://example.com/agents/billing/card.json", "http://10.0.0.5:8080/")
    assert settings.a2a.keys_bytes == JWKS


def test_no_a2a_mapping_is_the_empty_default_and_a_missing_key_file_is_none(tmp_path):
    settings = load(tmp_path, "version: 1\n")
    assert (settings.a2a.cards, settings.a2a.keys, settings.a2a.agents, settings.a2a.keys_bytes) == ((), None, (), None)
    absent = load(tmp_path / "other", "version: 1\na2a:\n  keys: keys/missing.json\n")
    assert absent.a2a.keys == "keys/missing.json" and absent.a2a.keys_bytes is None  # `a2a_keys_missing` is the scan's notice


@pytest.mark.parametrize(("mapping", "fragment"), [
    ("a2a: yes", "`a2a` must be a mapping"),
    ("a2a:\n  card: [x]", "unknown key 'card'"),
    ("a2a:\n  cards: x", "`a2a.cards` must be a list of non-empty strings"),
    ("a2a:\n  cards: ['']", "`a2a.cards` must be a list of non-empty strings"),
    ("a2a:\n  cards:\n" + "".join(f"    - c{n}.json\n" for n in range(51)), "lists 51 entries; at most 50"),
    ("a2a:\n  cards: ['../x.json']", "is not a path inside the scan root"),
    ("a2a:\n  cards: ['/etc/x.json']", "is not a path inside the scan root"),
    ("a2a:\n  keys: ['a']", "`a2a.keys` must be one relative path"),
    ("a2a:\n  keys: ../jwks.json", "`a2a.keys`: '../jwks.json' is not a path inside the scan root"),
    ("a2a: yes", "with the keys cards, keys, agents, policy"),
    ("a2a:\n  policies: p.json", "a2a: unknown key 'policies'"),
    ("a2a:\n  policy: ['a.json']", "`a2a.policy` must be one relative path"),
    ("a2a:\n  policy: 7", "`a2a.policy` must be one relative path"),
    ("a2a:\n  policy: ''", "`a2a.policy` must be one relative path"),
    ("a2a:\n  policy:", "`a2a.policy` must be one relative path"),
    ("a2a:\n  policy: ../policy.json", "`a2a.policy`: '../policy.json' is not a path inside the scan root"),
    ("a2a:\n  policy: /etc/policy.json", "`a2a.policy`: '/etc/policy.json' is not a path inside the scan root"),
    ("a2a:\n  agents:\n" + "".join(f"    - https://a{n}.example.com/\n" for n in range(21)), "lists 21 entries; at most 20"),
    ("a2a:\n  agents: ['ftp://a.example.com/']", "is not an absolute http or https URL"),
    ("a2a:\n  agents: ['agent.example.com']", "is not an absolute http or https URL"),
    ("a2a:\n  agents: ['https://u:p@a.example.com/']", "holds userinfo"),
    ("a2a:\n  agents: ['https://tok@a.example.com/']", "holds userinfo"),
    ("a2a:\n  agents: ['https://a.example.com/#x']", "holds a fragment"),
    ("a2a:\n  agents: ['https://a.example.com/${HOST}/']", "holds a ${...} reference"),
    ("a2a:\n  agents: ['https://a.example.com/" + "p" * 1000 + "']", "is longer than 1000 characters"),
    ("a2a:\n  agents: ['https://a.example.com:99999/']", "is not an absolute http or https URL"),
])
def test_an_invalid_a2a_mapping_is_a_settings_error_naming_the_rule(tmp_path, mapping, fragment):
    with pytest.raises(SettingsError) as caught:
        load(tmp_path, f"version: 1\n{mapping}\n")
    assert fragment in str(caught.value) and str(caught.value).startswith(".spellwarden/config.yml: ")


def test_an_agent_url_of_exactly_1000_characters_is_accepted_and_http_is_accepted_and_never_fetched_by_the_settings(tmp_path):
    url = "https://a.example.com/" + "p" * (1000 - len("https://a.example.com/"))
    assert len(url) == 1000
    settings = load(tmp_path, f"version: 1\na2a:\n  agents: ['{url}', 'http://localhost:9000/']\n")
    assert settings.a2a.agents == (url, "http://localhost:9000/")


def test_a_key_file_over_64_kib_or_a_link_is_settings_invalid_naming_the_setting(tmp_path):
    with pytest.raises(SettingsError, match=r"a2a\.keys: k\.json is over 65536 bytes"):
        load(tmp_path, "version: 1\na2a:\n  keys: k.json\n", {"k.json": b"x" * (A2A_KEYS_MAX + 1)})
    root = tmp_path / "linked"
    write_tree(root, {"real.json": JWKS, ".spellwarden/config.yml": "version: 1\na2a:\n  keys: link.json\n"})
    (root / "link.json").symlink_to(root / "real.json")
    with pytest.raises(SettingsError, match=r"a2a\.keys: link\.json cannot be read"):
        load_settings(str(root), config=None, flags=Flags(), env={})


def test_the_key_file_is_read_through_the_same_reader_as_the_settings_file(tmp_path):
    """On a pull or merge request the settings file comes from the base revision, and so does the key file: a key file the
    working tree holds and the base lacks is not read (S5)."""
    files = {".spellwarden/config.yml": FULL.encode()}
    write_tree(tmp_path, {".well-known/jwks.json": b'{"keys": []}'})
    settings = load_settings(str(tmp_path), config=None, flags=Flags(), env={}, read=reader_of(files))
    assert settings.a2a.keys == ".well-known/jwks.json" and settings.a2a.keys_bytes is None
    files[".well-known/jwks.json"] = JWKS
    assert load_settings(str(tmp_path), config=None, flags=Flags(), env={}, read=reader_of(files)).a2a.keys_bytes == JWKS


BASE = {".spellwarden/config.yml": b"version: 1\na2a:\n  keys: base-keys.json\n  agents: ['https://base.example.com/']\n  cards: ['base-card.json']\n",
        "base-keys.json": JWKS}
HEAD_CONFIG = ("version: 1\na2a:\n  keys: head-keys.json\n  agents: ['https://head.example.com/']\n  cards: ['head-card.json']\n"
               "include: ['src/**']\n")


def test_s5_under_config_on_a_request_agents_and_keys_are_the_base_revisions_and_cards_the_config_files(tmp_path):
    write_tree(tmp_path, {"head.yml": HEAD_CONFIG, "head-keys.json": b'{"keys": []}'})
    settings = load_settings(str(tmp_path), config=str(tmp_path / "head.yml"), flags=Flags(), env={}, connected_read=reader_of(BASE))
    assert settings.a2a.agents == ("https://base.example.com/",)
    assert (settings.a2a.keys, settings.a2a.keys_bytes) == ("base-keys.json", JWKS)
    assert settings.a2a.cards == ("head-card.json",) and settings.include == ("src/**",)


def test_s5_the_base_revision_decides_even_when_it_has_no_a2a_mapping(tmp_path):
    write_tree(tmp_path, {"head.yml": HEAD_CONFIG})
    for base in ({".spellwarden/config.yml": b"version: 1\n"}, {}):
        settings = load_settings(str(tmp_path), config=str(tmp_path / "head.yml"), flags=Flags(), env={}, connected_read=reader_of(base))
        assert (settings.a2a.agents, settings.a2a.keys, settings.a2a.keys_bytes) == ((), None, None)
        assert settings.a2a.cards == ("head-card.json",)


def test_the_base_files_other_defects_do_not_matter_under_config_but_a_defect_in_its_a2a_mapping_is_refused(tmp_path):
    write_tree(tmp_path, {"head.yml": "version: 1\n"})
    other = {".spellwarden/config.yml": b"version: 1\nfail-on: sometimes\na2a:\n  agents: ['https://base.example.com/']\n"}
    settings = load_settings(str(tmp_path), config=str(tmp_path / "head.yml"), flags=Flags(), env={}, connected_read=reader_of(other))
    assert settings.a2a.agents == ("https://base.example.com/",)
    broken = {".spellwarden/config.yml": b"version: 1\na2a:\n  agents: ['ftp://x/']\n"}
    with pytest.raises(SettingsError, match="is not an absolute http or https URL"):
        load_settings(str(tmp_path), config=str(tmp_path / "head.yml"), flags=Flags(), env={}, connected_read=reader_of(broken))
    unreadable = {".spellwarden/config.yml": b"\xff\xfe"}
    assert load_settings(str(tmp_path), config=str(tmp_path / "head.yml"), flags=Flags(), env={},
                         connected_read=reader_of(unreadable)).a2a.agents == ()
    with pytest.raises(SettingsError):
        load_settings(str(tmp_path), config=str(tmp_path / "head.yml"), flags=Flags(), env={}, connected_read=reader_of(unreadable),
                      connected_credential=True)


def test_outside_a_request_config_decides_everything_and_the_key_file_is_the_working_trees(tmp_path):
    write_tree(tmp_path, {"head.yml": HEAD_CONFIG, "head-keys.json": JWKS})
    settings = load_settings(str(tmp_path), config=str(tmp_path / "head.yml"), flags=Flags(), env={})
    assert settings.a2a.agents == ("https://head.example.com/",) and settings.a2a.keys_bytes == JWKS


def test_the_settings_schema_describes_the_a2a_mapping():
    import jsonschema

    schema = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "settings.schema.json").read_text(encoding="utf-8"))
    props = schema["properties"]["a2a"]["properties"]
    assert sorted(props) == ["agents", "cards", "keys", "policy"]
    validator = jsonschema.Draft202012Validator(schema)
    validator.validate({"version": 1, "a2a": {"cards": ["a.json"], "keys": "k.json", "agents": ["https://a.example.com/", "http://a/"],
                                            "policy": "p.json"}})
    for bad in ({"card": []}, {"cards": "x"}, {"keys": 1}, {"agents": ["ftp://a/"]}, {"agents": ["https://u@a/"]},
                {"agents": ["https://a/" + "p" * 1000]}, {"cards": ["c"] * 51}, {"agents": ["https://a/"] * 21},
                {"policy": ""}, {"policy": 1}, {"policy": ["p.json"]}, {"policy": "p" * 4097}):
        assert list(validator.iter_errors({"version": 1, "a2a": bad})), bad
    assert list(validator.iter_errors({"version": 1, "a2a": "on"}))


# --- r0:F5: listed paths are stored normalised ------------------------------------------------------------------------------

def test_r0_f5_listed_cards_and_the_key_file_are_stored_as_the_normalised_path(tmp_path):
    """(r0:F5) `./deploy/card.json` names `deploy/card.json` and a trailing `/` is dropped: the setting keeps what `contain` returns, so
    the file set (which holds normalised paths) finds the file."""
    config = "version: 1\na2a:\n  cards: ['./deploy/card.json', 'deploy/agents/', './x/y.json/']\n  keys: ./keys/jwks.json\n"
    settings = load(tmp_path, config, {"keys/jwks.json": JWKS})
    assert settings.a2a.cards == ("deploy/card.json", "deploy/agents", "x/y.json")
    assert (settings.a2a.keys, settings.a2a.keys_bytes) == ("keys/jwks.json", JWKS)


def test_r0_f5_the_base_revision_key_file_named_with_a_dot_slash_is_still_the_base_revisions(tmp_path):
    base = {".spellwarden/config.yml": b"version: 1\na2a:\n  keys: ./base-keys.json\n", "base-keys.json": JWKS}
    write_tree(tmp_path, {"head.yml": "version: 1\na2a:\n  keys: head-keys.json\n  cards: ['./head-card.json']\n",
                          "head-keys.json": b'{"keys": []}'})
    settings = load_settings(str(tmp_path), config=str(tmp_path / "head.yml"), flags=Flags(), env={}, connected_read=reader_of(base))
    assert (settings.a2a.keys, settings.a2a.keys_bytes) == ("base-keys.json", JWKS)
    assert settings.a2a.cards == ("head-card.json",)


def test_r0_f5_a_card_listed_with_a_dot_slash_is_found_and_checked_not_file_missing(run_cli, make_repo, tmp_path):
    from jsonschema import validate

    schema = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
    repo = make_repo(tmp_path / "repo", {"deploy/card.json": b'{"name": 1}',
                                         ".spellwarden/config.yml": "version: 1\na2a:\n  cards: ['./deploy/card.json']\n"})
    _, out, _ = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry"], env={})
    report = json.loads(out)
    validate(report, schema)
    assert [(f["rule_id"], f["location"]["path"]) for f in report["findings"]] == [("SW-A2A-001", "deploy/card.json")]
    assert [n for n in report["notices"] if n["code"] == "file_missing"] == []
    assert [(a["path_form"], a["item"]) for a in report["agents"]] == [("listed", "a2a-card:deploy/card.json")]


# --- the request's own mapping, read apart from the settings -----------------------------------------------------------------

REQUESTS_FILE = "the request's .spellwarden/config.yml"


def test_the_requests_a2a_mapping_is_read_alone(tmp_path):
    def read(name: str, text: str | None) -> dict:
        root = tmp_path / name
        root.mkdir()
        if text is not None:
            write_tree(root, {".spellwarden/config.yml": text})
        return request_a2a(str(root))

    assert read("absent", None) == {}
    assert read("empty", "") == read("comment", "# nothing yet\n") == {}
    assert read("without", "version: 1\nexclude: [docs]\n") == {}
    assert read("nothing", "a2a: {}\n") == {}
    mapping = "a2a:\n  agents: ['https://a.example.com/']\n  cards: ['./deploy/card.json']\n  keys: ./k.json\n"
    expected = {"agents": ["https://a.example.com/"], "cards": ["deploy/card.json"], "keys": "k.json"}
    policy = "a2a:\n  policy: ./policies/a2a.json\n"
    assert read("policy", policy) == {"policy": "policies/a2a.json"}  # the file is absent here: only its path is looked at
    assert read("alone", mapping) == expected  # neither the version nor the key file (absent here) is asked for
    assert read("beside", f"version: 7\nfail-on: sometimes\nno-such-key: [1]\nconnected: 3\n{mapping}") == expected


@pytest.mark.parametrize(("content", "fragment"), [
    (b"- a2a\n", "the file must be a mapping"),
    (b"text\n", "the file must be a mapping"),
    (b"#" * (64 * 1024 + 1), "too_large"),
    (b"\xff\xfe", "not UTF-8"),
    (b"a2a: [\n", "not_yaml"),
    (b"when: 2026-13-45\na2a: {}\n", "not_yaml"),  # a date the YAML reader fails on with an error of its own
    (b"x: &x {}\na2a: *x\n", "refused (anchor)"),
    (b"a2a:\n", "`a2a` must be a mapping"),
    (b"a2a: null\n", "`a2a` must be a mapping"),
    (b"a2a: ['https://a.example.com/']\n", "`a2a` must be a mapping"),
    (b"a2a:\n  agent: []\n", "a2a: unknown key at position 1; the keys are cards, keys, agents, policy"),
    (b"a2a:\n  agents: ['ftp://a.example.com/']\n", "is not an absolute http or https URL"),
    (b"a2a:\n  agents: ['https://u:p@a.example.com/']\n", "holds userinfo"),
    (b"a2a:\n  keys: ../k.json\n", "is not a path inside the scan root"),
    (b"a2a:\n  policy: ../p.json\n", "`a2a.policy`: its value is not a path inside the scan root"),
    (b"a2a:\n  policy: [p.json]\n", "`a2a.policy` must be one relative path"),
], ids=lambda value: value if isinstance(value, str) else "content")
def test_a_request_mapping_that_cannot_be_used_names_the_requests_file(tmp_path, content, fragment):
    write_tree(tmp_path, {".spellwarden/config.yml": content})
    with pytest.raises(SettingsError) as caught:
        request_a2a(str(tmp_path))
    assert str(caught.value).startswith(REQUESTS_FILE) and fragment in str(caught.value)


def test_a_request_file_that_is_a_folder_is_refused_and_not_read_as_absent(tmp_path):
    (tmp_path / ".spellwarden" / "config.yml").mkdir(parents=True)
    with pytest.raises(SettingsError) as caught:
        request_a2a(str(tmp_path))
    assert str(caught.value).startswith(f"{REQUESTS_FILE}: cannot be read")


def test_the_request_reader_follows_no_link_out_of_the_root(tmp_path):
    outside, root = tmp_path / "outside", tmp_path / "root"
    write_tree(outside, {"config.yml": "a2a:\n  agents: ['https://outside.example.com/']\n"})
    (root / ".spellwarden").mkdir(parents=True)
    (root / ".spellwarden" / "config.yml").symlink_to(outside / "config.yml")
    linked_folder = tmp_path / "folder"
    linked_folder.mkdir()
    (linked_folder / ".spellwarden").symlink_to(outside, target_is_directory=True)
    for case in (root, linked_folder):
        with pytest.raises(SettingsError) as caught:
            request_a2a(str(case))
        assert str(caught.value).startswith(f"{REQUESTS_FILE}: cannot be read") and "outside.example.com" not in str(caught.value)


# --- the delegation policy file (`a2a.policy`) -------------------------------------------------------------------------------

POLICY = b'{"agents": []}'
NAMES_POLICY = "version: 1\na2a:\n  policy: policy.json\n"
BASE_POLICY = {".spellwarden/config.yml": NAMES_POLICY.encode(), "policy.json": POLICY}


def test_the_policy_file_is_read_with_the_setting_and_its_path_is_normalised(tmp_path):
    settings = load(tmp_path, "version: 1\na2a:\n  policy: ./policies/a2a.json\n", {"policies/a2a.json": POLICY})
    assert (settings.a2a.policy, settings.a2a.policy_bytes, settings.a2a.policy_problem) == ("policies/a2a.json", POLICY, None)


def test_without_the_setting_the_settings_are_what_they_were(tmp_path):
    settings = load(tmp_path, FULL, {".well-known/jwks.json": JWKS, "policy.json": POLICY})
    assert settings.a2a == A2a(cards=("deploy/agent/card.json",), keys=".well-known/jwks.json", agents=settings.a2a.agents)
    assert (settings.a2a.policy, settings.a2a.policy_bytes, settings.a2a.policy_problem) == (None, None, None)


def test_a_policy_file_is_not_parsed_and_an_empty_one_is_not_an_absent_one(tmp_path):
    for name, content in (("text", b"\xff not json"), ("empty", b"")):
        a2a = load(tmp_path / name, NAMES_POLICY, {"policy.json": content}).a2a
        assert (a2a.policy_bytes, a2a.policy_problem) == (content, None)


def test_an_absent_policy_file_has_neither_bytes_nor_a_problem(tmp_path):
    a2a = load(tmp_path, NAMES_POLICY).a2a
    assert (a2a.policy, a2a.policy_bytes, a2a.policy_problem) == ("policy.json", None, None)


def test_a_policy_file_of_262144_bytes_is_read_and_one_byte_more_is_a_problem_that_is_kept(tmp_path):
    assert A2A_POLICY_MAX == 262_144
    full = load(tmp_path / "full", NAMES_POLICY, {"policy.json": b"x" * 262_144}).a2a
    assert full.policy_bytes == b"x" * 262_144 and full.policy_problem is None
    over = load(tmp_path / "over", NAMES_POLICY, {"policy.json": b"x" * 262_145}).a2a
    assert (over.policy_bytes, over.policy_problem) == (None, "a2a.policy: policy.json is over 262144 bytes")


def test_a_policy_file_that_cannot_be_read_is_a_problem_and_never_an_absent_file(tmp_path):
    outside, root = tmp_path / "outside", tmp_path / "root"
    write_tree(outside, {"policy.json": POLICY})
    write_tree(root, {"real.json": POLICY, "file": b"", "folder/policy.json": POLICY})
    (root / "out.json").symlink_to(outside / "policy.json")
    (root / "linked").symlink_to(outside, target_is_directory=True)
    (root / "inside.json").symlink_to(root / "real.json")
    (root / "nowhere.json").symlink_to(root / "gone.json")
    for named in ("out.json", "linked/policy.json", "inside.json", "nowhere.json", "folder", "file/policy.json"):
        a2a = load(root, f"version: 1\na2a:\n  policy: {named}\n").a2a
        assert a2a.policy == named and a2a.policy_bytes is None
        if named == "file/policy.json" and os.name == "nt":  # Windows says of a path below a file that there is no such file
            assert a2a.policy_problem is None
            continue
        assert (a2a.policy_problem or "").startswith(f"a2a.policy: {named} cannot be read ("), named


def test_a_reader_that_fails_is_a_problem_too(tmp_path):
    def failing(relative: str, max_bytes: int) -> bytes:
        if relative == "policy.json":
            raise OSError("git exited 128")
        return reader_of(BASE_POLICY)(relative, max_bytes)

    a2a = load_settings(str(tmp_path), config=None, flags=Flags(), env={}, read=failing).a2a
    assert (a2a.policy_bytes, a2a.policy_problem) == (None, "a2a.policy: policy.json cannot be read (git exited 128)")


def test_the_policy_file_is_read_through_the_same_reader_as_the_settings_file(tmp_path):
    write_tree(tmp_path, {"policy.json": b"the request's"})
    base = dict(BASE_POLICY)
    assert load_settings(str(tmp_path), config=None, flags=Flags(), env={}, read=reader_of(base)).a2a.policy_bytes == POLICY
    del base["policy.json"]
    a2a = load_settings(str(tmp_path), config=None, flags=Flags(), env={}, read=reader_of(base)).a2a
    assert (a2a.policy, a2a.policy_bytes, a2a.policy_problem) == ("policy.json", None, None)


def test_under_config_on_a_request_the_policy_is_the_base_revisions_setting_and_file(tmp_path):
    """The file `--config` names is part of the request when it lies in the checkout: it neither replaces nor removes the policy."""
    write_tree(tmp_path, {"names-another.yml": "version: 1\na2a:\n  policy: loose.json\n", "names-none.yml": "version: 1\n",
                          "loose.json": b"the request's", "policy.json": b"the request's"})

    def under(config: str, base: dict[str, bytes]):
        return load_settings(str(tmp_path), config=str(tmp_path / config), flags=Flags(), env={}, connected_read=reader_of(base)).a2a

    for config in ("names-another.yml", "names-none.yml"):
        a2a = under(config, BASE_POLICY)
        assert (a2a.policy, a2a.policy_bytes, a2a.policy_problem) == ("policy.json", POLICY, None)
    over = under("names-none.yml", {**BASE_POLICY, "policy.json": b"x" * 262_145})
    assert (over.policy_bytes, over.policy_problem) == (None, "a2a.policy: policy.json is over 262144 bytes")
    for base in ({".spellwarden/config.yml": b"version: 1\n"}, {}):
        a2a = under("names-another.yml", base)
        assert (a2a.policy, a2a.policy_bytes, a2a.policy_problem) == (None, None, None)
    with pytest.raises(SettingsError, match=r"`a2a\.policy` must be one relative path"):
        under("names-none.yml", {".spellwarden/config.yml": b"version: 1\na2a:\n  policy: 1\n"})


@pytest.mark.parametrize("content", [
    b"version: 1\na2a:\n  policy: [\n", b"version: 1\na2a: {'policy' : policy.json\n",
    "version: 1\na2a:\n  policy: policy.json\n".encode("utf-16"), b"policy: x\n" + b"#" * 300_000])
def test_under_config_on_a_request_a_base_file_that_cannot_be_read_and_may_name_a_policy_is_refused(tmp_path, content):
    write_tree(tmp_path, {"scan.yml": "version: 1\n"})

    def under(base: bytes):
        return load_settings(str(tmp_path), config=str(tmp_path / "scan.yml"), flags=Flags(), env={},
                             connected_read=reader_of({".spellwarden/config.yml": base})).a2a

    with pytest.raises(SettingsError, match=r"^the base revision's \.spellwarden/config\.yml: "):
        under(content)
    # without a policy in it the scan goes on, as in 1.46.0
    assert under(b"version: 1\na2a: {agents: [\n") == under(b"version: 1\n")


def test_outside_a_request_config_names_the_policy_and_the_file_is_the_working_trees(tmp_path):
    write_tree(tmp_path, {"own.yml": "version: 1\na2a:\n  policy: own.json\n", "own.json": POLICY,
                          ".spellwarden/config.yml": NAMES_POLICY, "policy.json": b"not this one"})
    a2a = load_settings(str(tmp_path), config=str(tmp_path / "own.yml"), flags=Flags(), env={}).a2a
    assert (a2a.policy, a2a.policy_bytes) == ("own.json", POLICY)


@pytest.mark.parametrize("flags", [(), ("--baseline",), ("--config",), ("--config", "--baseline")], ids=" ".join)
def test_a_request_is_judged_by_the_base_revisions_policy_whatever_the_flags(run_cli, make_repo, tmp_path, monkeypatch, flags):
    """The whole command over a real repository: the request changes the policy file, its setting and the file `--config` names; a
    push at the same commit reads the working tree's."""
    from test_base_revision import commit, pull_request, push

    from spellwarden_cli import main

    repo = make_repo(tmp_path / "repo", {"README.md": "agents\n", ".spellwarden/config.yml": NAMES_POLICY, "policy.json": POLICY})
    base = git(repo, "rev-parse", "HEAD").strip()
    commit(repo, {".spellwarden/config.yml": "version: 1\na2a:\n  policy: loose.json\n", "policy.json": b"loose", "loose.json": b"loose",
                  "own.yml": "version: 1\na2a:\n  policy: loose.json\n", "accepted.yml": "version: 1\naccepted: []\n"})
    seen = []

    def recording(*args, **kwargs):
        seen.append(load_settings(*args, **kwargs))
        return seen[-1]

    monkeypatch.setattr(main, "load_settings", recording)
    named = {"--config": str(repo / "own.yml"), "--baseline": "accepted.yml"}
    extra = [part for flag in flags for part in (flag, named[flag])]
    for env, expected in ((pull_request(tmp_path, base), ("policy.json", POLICY)), (push(tmp_path), ("loose.json", b"loose"))):
        seen.clear()
        _, out, err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry", *extra], env=env)
        assert "baseline_invalid" not in out, err
        assert [(settings.a2a.policy, settings.a2a.policy_bytes) for settings in seen] == [expected]


def test_a_staged_scan_reads_the_policy_from_the_index(make_repo, tmp_path):
    from spellwarden_cli.files import StagedIndex

    repo = make_repo(tmp_path / "repo", {".spellwarden/config.yml": NAMES_POLICY, "policy.json": b"committed"})
    write_tree(repo, {"policy.json": POLICY})
    git(repo, "add", "policy.json")
    write_tree(repo, {"policy.json": b"not staged"})
    index = StagedIndex(str(repo))
    try:
        a2a = load_settings(str(repo), config=None, flags=Flags(), env={}, read=index.read).a2a
    finally:
        index.close()
    assert (a2a.policy, a2a.policy_bytes) == ("policy.json", POLICY)


def test_verify_takes_no_policy_from_the_folder_it_checks(tmp_path):
    """Whoever hands over the folder wrote its policy file, as its key file: `verify` keeps the cards and agents alone, and a
    policy file it could not read does not end the run."""
    from spellwarden_cli.verify import settings_of

    write_tree(tmp_path, {".spellwarden/config.yml": "version: 1\na2a: {cards: [agent.json], policy: policy.json}\n", "policy.json": POLICY})
    for content in (POLICY, b"x" * 262_145):
        write_tree(tmp_path, {"policy.json": content})
        a2a = settings_of(str(tmp_path), {}, probe=False, online=False).a2a
        assert a2a.cards == ("agent.json",)
        assert (a2a.policy, a2a.policy_bytes, a2a.policy_problem) == (None, None, None)


def test_the_settings_schema_says_what_the_policy_file_is():
    schema = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "settings.schema.json").read_text(encoding="utf-8"))
    policy = schema["properties"]["a2a"]["properties"]["policy"]
    assert (policy["type"], policy["minLength"], policy["maxLength"]) == ("string", 1, 4096)
    for said in ("JSON file", "delegation policy", "at most 256 KiB", "read from the base revision on a pull or merge request",
                 "ignored in connected mode", "needs scanner 1.47.0 or later; older scanners refuse the file"):
        assert said.lower() in policy["description"].lower(), said

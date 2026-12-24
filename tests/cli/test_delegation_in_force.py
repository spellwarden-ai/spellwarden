"""1.47.0: which delegation policy is in force, and what a pull or merge request may do to it.

The policy is the organisation's when its pack holds one, and the repository's own file otherwise, connected or not. A request is
judged by the settings of the base revision. Its own files are never quoted, accept nothing of the organisation's policy, and
decide at most what a notice says. Whatever could not be judged is said, in every output where a silent report would read as a
pass. What the pass itself says is in `tests/cli/test_delegation_run.py`, what a request adds in
`tests/cli/test_delegation_request.py`. Nothing here opens a connection."""
from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jsonschema
import pytest
from a2a_cards import card_bytes, clean_card
from conftest import SCANS_PATH, policy_answer, write_tree
from test_a2a_run import CONFIG, SCHEMA, WELL_KNOWN
from test_base_revision import codes, commit, notice, two_commits
from test_connected_agents import OWN_FILE, answering, gated
from test_connected_agents import config as listing
from test_connected_gate import skill
from test_connected_policy import env_of, serve
from test_delegation_connected import NEEDS_SCANNER, codes_of, on_merge_request, on_pull_request_without_a_base, served, uploaded, values
from test_delegation_connected import scan as scan_connected
from test_delegation_request import BASE, OTHER, calls_refused, on_request, said_of, scan
from test_delegation_run import (BILLING, ENDPOINT, HERE, NOT_LISTED, POLICY, REPOSITORY, a_call, judge_here, on_push, policy_of,
                                 settings_of)
from test_html_report import report_of
from test_rules_a2a_delegation import policy_agent

from spellwarden_cli import delegation, escape, paths, safe_yaml, settings
from spellwarden_cli.output import FORMATS
from spellwarden_cli.output.attestation import STATEMENT_FORMATS
from spellwarden_cli.output.markdown import POLICY_NOT_CHECKED
from spellwarden_cli.output.notices import shown_everywhere
from spellwarden_cli.report import DELEGATION_NOTICES, EVERY_OUTPUT_NOTICES, NOTICE_CODES, Notice
from spellwarden_cli.settings import CONFIG_PATH, Flags, SettingsError, load_settings, request_a2a

ARCHIVE = "https://archive.example.com/"
ALLOWS_ARCHIVE = policy_of(policy_agent("archive"))  # every other call is refused
BASE_FILE = "the base revision's .spellwarden/config.yml"
NO_BASE = "9" * 40  # a commit no checkout here has
QUICK_S = 5.0 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))  # generous: what is measured takes a part of a second


# --- builders ---------------------------------------------------------------------------------------------------------

def every_output(run_cli, repo: Path, env: dict, out: Path, *args: str) -> tuple[int, dict[str, str]]:
    """One scan written in every format: its exit code and the text of each."""
    words = [word for name in FORMATS for word in ("--format", name, "--output", str(out / name))]
    code, _, err = run_cli(["scan", str(repo), "--no-telemetry", *words, *args], env=env)
    assert "Traceback" not in err, err
    return code, {name: (out / name).read_text(encoding="utf-8") for name in FORMATS if (out / name).exists()}


def shows(texts: dict[str, str], code: str, message: str) -> None:
    """`message` stands in every report a person or a service reads, written the way each of them escapes a text."""
    for name, escaped in (("text", escape.terminal), ("markdown", escape.markdown), ("html", escape.html)):
        assert escaped(message) in texts[name], name
    assert (code, message) in [(entry["code"], entry["message"]) for entry in json.loads(texts["json"])["notices"]]
    (run,) = json.loads(texts["sarif"])["runs"]
    assert (code, "note", message) in [(entry["descriptor"]["id"], entry["level"], entry["message"]["text"])
                                       for invocation in run["invocations"] for entry in invocation["toolExecutionNotifications"]]
    assert message in json.loads(texts["gitlab-codequality"])[0]["description"].split("\n")
    assert (f"spellwarden:{code}", message) in [(entry["name"], entry["value"])
                                                for entry in json.loads(texts["cyclonedx"])["metadata"]["properties"]]


def accepting(rows: list[dict]) -> str:
    """A baseline file that accepts the findings `rows`; connected mode takes no `--as-of`, so the dates follow the clock."""
    today = datetime.now(UTC).date()
    entries = [{"fingerprint": row["fingerprint"], "rule": row["rule_id"], "path": row["location"]["path"], "reason": "accepted",
                "added": (today - timedelta(days=1)).isoformat(), "expires": (today + timedelta(days=20)).isoformat()} for row in rows]
    return json.dumps({"version": 1, "accepted": entries})


def suppressed(report: dict, rule: str) -> list[bool]:
    return [row["suppressed"] for row in report["findings"] if row["rule_id"] == rule]


def under_config(root: Path, base: bytes | None, own: str = "version: 1\n", *, credential: bool = False,
                 failure: Exception | None = None) -> settings.A2a:
    """The `a2a` settings of a request scanned with `--config`, whose base revision holds the settings file `base`."""
    write_tree(root, {"scan.yml": own})

    def read(relative: str, max_bytes: int) -> bytes:
        if failure is not None:
            raise failure
        if relative != CONFIG_PATH or base is None:
            raise FileNotFoundError(relative)
        if len(base) > max_bytes:
            raise paths.TooLarge(relative)
        return base

    return load_settings(str(root), config=str(root / "scan.yml"), flags=Flags(), env={}, connected_read=read,
                         connected_credential=credential).a2a


# --- what every output says -------------------------------------------------------------------------------------------

def caller_unknown(make_repo, tmp_path) -> tuple[Path, dict]:
    files = {CONFIG: settings_of(BILLING), POLICY: policy_of(policy_agent(callers=[f"repo:{REPOSITORY}"]))}
    return make_repo(tmp_path / "repo", files), {}


def policy_missing(make_repo, tmp_path) -> tuple[Path, dict]:
    return make_repo(tmp_path / "repo", {CONFIG: settings_of(BILLING)}), on_push(tmp_path)


def card_missing(make_repo, tmp_path) -> tuple[Path, dict]:
    files = {CONFIG: settings_of(), "README.md": "agents\n", POLICY: policy_of(policy_agent(repository=REPOSITORY, endpoint=ENDPOINT))}
    return make_repo(tmp_path / "repo", files), on_push(tmp_path)


def policy_ignored(make_repo, tmp_path) -> tuple[Path, dict]:
    return make_repo(tmp_path / "repo", {CONFIG: settings_of(BILLING), POLICY: ALLOWS_ARCHIVE}), env_of()


@pytest.mark.parametrize(("code", "of_a_repository"), [
    ("a2a_caller_unknown", caller_unknown), ("a2a_policy_missing", policy_missing),
    ("a2a_policy_agent_card_missing", card_missing), ("a2a_policy_ignored", policy_ignored)],
    ids=["caller unknown", "policy missing", "card missing", "policy ignored"])
def test_every_output_says_what_a_policy_could_not_judge(run_cli, make_repo, tmp_path, api_double, code, of_a_repository):
    """No finding and exit 0 in each case, so a report without the notice would read as a repository that was checked."""
    shown = ("text", "markdown", "html", "json", "sarif", "gitlab-codequality", "cyclonedx")
    assert sorted([*shown, *STATEMENT_FORMATS]) == sorted(FORMATS)  # a format added later has to say here what it shows
    fake, _ = api_double
    serve(fake, served(policy_agent()))
    fake.script("POST", SCANS_PATH, 201, {"scan_id": "s1"})
    repo, env = of_a_repository(make_repo, tmp_path)
    exit_code, texts = every_output(run_cli, repo, env, tmp_path / "out")
    report = json.loads(texts["json"])
    assert exit_code == 0 and report["findings"] == [] and report["errors"] == []
    (message,) = [entry["message"] for entry in report["notices"] if entry["code"] == code]
    shows(texts, code, message)


def test_the_four_notices_of_a_policy_are_one_list_in_every_place():
    assert DELEGATION_NOTICES == ("a2a_caller_unknown", "a2a_policy_missing", "a2a_policy_ignored", "a2a_policy_agent_card_missing")
    # the comment on a request also says that the settings, which may name a policy, could not be read
    assert POLICY_NOT_CHECKED == (*DELEGATION_NOTICES, "a2a_base_settings_unread") and set(DELEGATION_NOTICES) <= set(EVERY_OUTPUT_NOTICES)
    assert set(EVERY_OUTPUT_NOTICES) <= set(NOTICE_CODES) and "a2a_base_settings_unread" in NOTICE_CODES
    # said to repositories without a policy too, whose machine-readable reports stay as they were
    assert "a2a_base_settings_unread" not in EVERY_OUTPUT_NOTICES


def test_every_report_a_person_reads_says_that_the_settings_of_the_base_could_not_be_read(run_cli, make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {CONFIG: "exclude: [docs\n"}, {CONFIG: "version: 1\n", "head.yml": "version: 1\n"})
    code, texts = every_output(run_cli, repo, on_request(tmp_path, base), tmp_path / "out", "--config", str(repo / "head.yml"))
    said = notice(json.loads(texts["json"]), "a2a_base_settings_unread")["message"]
    assert code == 0 and said.endswith("If it names a delegation policy, no delegation rule ran.")
    for name, escaped in (("text", escape.terminal), ("markdown", escape.markdown), ("html", escape.html)):
        assert escaped(said) in texts[name], name
    assert texts["markdown"].index("Not checked against the delegation policy") < texts["markdown"].index(escape.markdown(said))
    # the reports a service reads stay as they are for a repository without a policy
    for name in ("sarif", "gitlab-codequality", "cyclonedx"):
        assert "a2a_base_settings_unread" not in texts[name] and "could not be read as" not in texts[name], name


def test_a_notice_of_a_policy_names_its_agent_itself_so_nothing_stands_before_it():
    said = Notice("a2a_caller_unknown", f"a2a-agent:{BILLING}", f"Could not check the call to {BILLING}")
    probe = Notice("probe_not_judged", ".mcp.json#docs", "judged in part")
    assert [entry.message for entry in shown_everywhere(report_of([], notices=[said, probe]))] == [
        said.message, ".mcp.json#docs: judged in part"]


@pytest.mark.parametrize(("others", "check"), [
    ((), "spellwarden-delegation"), (("probe_not_judged",), "spellwarden-probe"),
    (("probe_not_judged", "advisories_live"), "spellwarden-advisories")])
def test_code_quality_has_a_check_name_for_a_policy_that_could_not_judge(others, check):
    report = report_of([], notices=[Notice(code, "", f"{code} said") for code in ("a2a_policy_missing", *others)])
    (issue,) = json.loads(FORMATS["gitlab-codequality"](report))
    assert (issue["check_name"], issue["fingerprint"]) == (check, hashlib.sha256(check.encode()).hexdigest())
    assert sorted(issue["description"].split("\n")) == sorted(f"{entry.code} said" for entry in report.notices)


# --- the organisation's policy, else the repository's file -----------------------------------------------------------

@pytest.mark.parametrize("skipped", [[], NEEDS_SCANNER], ids=["a pack without one", "one this scanner is not sent"])
def test_connected_to_a_pack_without_a_policy_the_repositorys_own_file_judges(run_cli, make_repo, tmp_path, api_double, skipped):
    """Connecting a repository never turns the policy its team wrote off."""
    fake, _ = api_double
    serve(fake, policy_answer_without_a_policy(skipped))
    files = {CONFIG: settings_of(BILLING), POLICY: ALLOWS_ARCHIVE, WELL_KNOWN: card_bytes(clean_card())}
    code, report = scan_connected(run_cli, make_repo(tmp_path / "repo", files), env_of())
    assert code == 1 and calls_refused(report) == [a_call(BILLING, NOT_LISTED)] and report["errors"] == []
    assert values(report) == {BILLING: "not_allowed", WELL_KNOWN: "not_governed"}  # the report on the machine says all of it
    assert "a2a_policy_ignored" not in codes_of(report)
    # what the organisation gets says nothing in its name: no value of an agent, and no policy in the block about its pack
    body = uploaded(fake)
    assert "delegation" not in report["connected"]["policy"] and "delegation" not in body["connected"]["policy"]
    assert values(body) == {BILLING: None, WELL_KNOWN: None}
    assert calls_refused(body) == [a_call(BILLING, NOT_LISTED)] and body["exit_code"] == 1  # the finding is the scan's


def policy_answer_without_a_policy(skipped: list | None = None) -> dict:
    return policy_answer([], skipped=skipped or [])


@pytest.mark.parametrize(("own", "exit_code", "said"), [
    (None, 0, ("notices", "a2a_policy_missing")), ("not json", 2, ("errors", "settings_invalid"))], ids=["absent", "not JSON"])
def test_connected_to_a_pack_without_a_policy_the_file_is_read_as_in_free_mode(run_cli, make_repo, tmp_path, api_double, own,
                                                                               exit_code, said):
    fake, _ = api_double
    serve(fake, policy_answer_without_a_policy())
    files = {CONFIG: settings_of(BILLING), **({POLICY: own} if own is not None else {})}
    code, report = scan_connected(run_cli, make_repo(tmp_path / "repo", files), env_of())
    where, expected = said
    assert code == exit_code and expected in codes(report[where])
    assert [entry["item"] for entry in report["agents"] if "delegation" not in entry] == [f"a2a-agent:{BILLING}"]


def test_connected_to_a_pack_without_a_policy_a_request_is_judged_by_the_file_of_the_base(run_cli, make_repo, tmp_path, api_double):
    fake, _ = api_double
    serve(fake, policy_answer_without_a_policy())
    loose = policy_of(policy_agent(), policy_agent("other"))
    repo, base = two_commits(make_repo, tmp_path, BASE, {CONFIG: settings_of(BILLING, OTHER), POLICY: loose})
    code, report = scan_connected(run_cli, repo, on_merge_request(base))
    assert code == 1 and calls_refused(report) == [a_call(OTHER, NOT_LISTED)]
    assert said_of(report) == {BILLING: ("allowed_unchecked", "probe_off", False), OTHER: ("not_allowed", "from_request", True)}
    assert values(uploaded(fake)) == {BILLING: None, OTHER: None}


# --- a base revision whose settings cannot be read, under --config ---------------------------------------------------

@pytest.mark.parametrize("content", [
    b"# our security policy: see wiki\nexclude: [docs\n", b"exclude: [docs  # the policy: ask first\n",
    b"note: it's # policy: x\nexclude: [docs\n", b"#policy: x\rexclude: [docs\r", b"exclude: [docs\n" + b"#" * 70_000,
    "# our policy: see wiki\nexclude: []\n".encode("utf-16"), b"- docs\n", b"when: 2026-13-45\n",
    b'a2a: {"pol\\x69cy": policy.json\n',  # the key is there, written so that no search finds it
    b'note: "a\n  b"  # policy: x\nexclude: [docs\n', b"note: 'a\n  b'  # policy: x\nexclude: [docs\n",
    b'exclude: ["docs]\n# our policy: see wiki\ninclude: ["src"]\n', b"exclude: ['docs]\n# our policy: see wiki\ninclude: ['src']\n",
], ids=["comment", "comment after a value", "apostrophe", "line ends", "too large", "utf-16", "no mapping", "no date", "escape",
        "comment after a text of two lines", "comment after one in single quotes", "comment between two quotes",
        "comment between two single quotes"])
def test_under_config_a_base_file_that_names_no_policy_is_a_notice(tmp_path, content):
    a2a = under_config(tmp_path, content)
    assert (a2a.agents, a2a.keys, a2a.policy) == ((), None, None)
    [said] = delegation.of_the_config_file(a2a, str(tmp_path), judging=False)
    assert (said.code, said.path) == ("a2a_base_settings_unread", CONFIG_PATH)
    assert said.message.startswith(f"T{BASE_FILE[1:]} ") and "delegation policy" in said.message


@pytest.mark.parametrize("content", [
    b"a2a:\n  policy: [\n", b"a2a: {'policy' : policy.json\n", b"a2a:\n  policy: x  # note\n  agents: [\n",
    b'a2a: {note: "a # b", policy: policy.json\n', b"a2a: {note: 'a # b', policy: policy.json\n",
    b"a2a: {note: 'it''s # b', policy: policy.json\n", b"a2a: {agents: [a#b], policy: policy.json\n",
    b"a2a:\n  ? policy # the file\n  : [\n", b"policy: x\n" + b"#" * 300_000, "a2a:\n  policy: x\n".encode("utf-16"),
    b"- a2a:\n    policy: policy.json\n", b"a2a:\n  policy: policy.json\nwhen: 2026-13-45\n",
    b'a2a: {note: "a\n  b # c", policy: p.json, agents: [\n', b"a2a: {note: 'a\n  b # c', policy: p.json, agents: [\n",
    b'a2a: {note: "a \\" b\r\n  c # d", policy: p.json, agents: [\n', b"a2a: {note: 'it''s\n  b # c', policy: p.json, agents: [\n",
    b'a2a: {note: say "hi, then # c\n  policy: p.json, other: "x # y", agents: [\n',
    b"a2a: {note: the 'best, then # c\n  policy: p.json, other: 'x # y', agents: [\n",
    b'a2a: {note: say "hi, more: "x # y", policy: p.json, agents: [\n',
    b'a2a: {note: "a\n  b # c", policy: "p.json", agents: [\n', b"a2a: {note: 'a\n  b # c', 'policy': 'p.json', agents: [\n",
], ids=["plain", "quoted", "beside a comment", "double quotes", "single quotes", "doubled quote", "no comment", "explicit key", "too large",
        "utf-16", "no mapping", "no date", "over a line", "over a line in single quotes", "an escaped quote over a line",
        "a doubled quote over a line", "a lone quote", "a lone single quote", "a lone quote on its line",
        "quoted after a text of two lines", "quoted after one in single quotes"])
def test_under_config_a_base_file_that_seems_to_name_a_policy_is_refused_by_its_name(tmp_path, content):
    with pytest.raises(SettingsError) as refused:
        under_config(tmp_path, content)
    assert str(refused.value).startswith(f"{BASE_FILE}: ") and refused.value.path == CONFIG_PATH


def test_under_config_a_base_file_whose_bytes_cannot_be_had_is_refused(tmp_path):
    for failure in (paths.UnsafePath(f"{CONFIG_PATH}: symlink"), OSError("git exited 128")):
        with pytest.raises(SettingsError) as refused:
            under_config(tmp_path, b"", failure=failure)
        assert str(refused.value).startswith(f"{BASE_FILE}: cannot be read") and refused.value.path == CONFIG_PATH


def test_under_config_an_invalid_a2a_mapping_of_the_base_is_named_as_the_bases(tmp_path):
    with pytest.raises(SettingsError) as refused:
        under_config(tmp_path, b"version: 1\na2a:\n  policy: 1\n")
    assert str(refused.value) == f"{BASE_FILE}: `a2a.policy` must be one relative path" and refused.value.path == CONFIG_PATH


@pytest.mark.parametrize(("content", "credential", "message"), [
    (b"- docs\n", True, "the file must be a mapping with `version: 1`"),
    (b"exclude: [docs\n", True, "refused (not_yaml): while parsing a flow sequence"),
    (b"# our policy: see wiki\nexclude: [docs\n", True, "refused (not_yaml): while parsing a flow sequence"),
    (b"version: 1\na2a: {agent: []}\n", True, "a2a: unknown key 'agent'"),
    (b"version: 1\na2a: {agent: []}\n", False, "a2a: unknown key 'agent'"),
    (b"version: 1\na2a: []\n", False, "`a2a` must be a mapping with the keys cards, keys, agents, policy"),
], ids=["no mapping", "not YAML", "a comment", "a key", "a key, no credential", "a list, no credential"])
def test_under_config_a_base_file_without_a_policy_is_refused_in_the_words_of_1_46_0(tmp_path, content, credential, message):
    """The refusal names the base revision's file only when a policy is at stake; every other run reads as before."""
    with pytest.raises(SettingsError) as refused:
        under_config(tmp_path, content, credential=credential)
    assert (str(refused.value), refused.value.path) == (f"{CONFIG_PATH}: {message}", None)


NOT_BUILT = "refused (not_yaml): it holds a value that looks like a date or a number and is none; put it in quotes"
NO_VALUES = {"a month": "2026-13-45", "a day": "2026-02-30", "an hour": "2026-12-24T25:00:00Z", "a time zone": "2026-12-24T10:00:00+99:00",
             "digits": "0x_", "past every limit": "1" + ":1" * 200 + ".0"}


@pytest.mark.parametrize("value", NO_VALUES.values(), ids=NO_VALUES.keys())
@pytest.mark.parametrize("credential", [False, True], ids=["free", "a credential"])
@pytest.mark.parametrize("named", [False, True], ids=["its own file", "--config"])
def test_a_date_that_does_not_exist_in_the_settings_is_an_error_in_a_report(run_cli, make_repo, tmp_path, named, credential, value):
    """Every requested report is written and names the file. No word of the file stands in it, since it can be a request's."""
    repo = make_repo(tmp_path / "repo", {"ci.yml" if named else CONFIG: f"version: 1\nwhen: {value}\n"})
    where = str(repo / "ci.yml") if named else CONFIG_PATH
    code, texts = every_output(run_cli, repo, {"SPELLWARDEN_ORG": "acme"} if credential else {}, tmp_path / "out",
                               *(("--config", where) if named else ()))
    assert code == 2 and set(FORMATS) - set(texts) <= set(STATEMENT_FORMATS)
    [error] = json.loads(texts["json"])["errors"]
    assert (error["code"], error["path"], error["message"]) == ("settings_invalid", where, f"{where}: {NOT_BUILT}")
    assert not [name for name, text in texts.items() if value in text or "internal error" in text]


@pytest.mark.parametrize("credential", [False, True], ids=["free", "a credential"])
def test_on_a_request_the_date_of_the_base_revisions_settings_is_that_error_too(run_cli, make_repo, tmp_path, credential):
    repo, base = two_commits(make_repo, tmp_path, {CONFIG: "version: 1\nwhen: 2026-13-45\n"}, {CONFIG: "version: 1\n"})
    env = {**on_request(tmp_path, base), **({"SPELLWARDEN_ORG": "acme"} if credential else {})}
    code, report = scan(run_cli, repo, env)
    [error] = report["errors"]
    assert (code, error["code"], error["path"], error["message"]) == (2, "settings_invalid", CONFIG_PATH, f"{CONFIG_PATH}: {NOT_BUILT}")


@pytest.mark.parametrize(("content", "credential", "refused"), [
    ("version: 1\nwhen: 2026-13-45\n", True, True), ("a2a: {policy: policy.json}\nwhen: 2026-13-45\n", True, True),
    ("a2a: {policy: policy.json}\nwhen: 2026-13-45\n", False, True), ("version: 1\nwhen: 2026-13-45\n", False, False),
], ids=["a credential", "a policy and a credential", "a policy", "neither"])
def test_under_config_the_date_of_the_base_revisions_settings_is_said_of_that_file(run_cli, make_repo, tmp_path, content, credential,
                                                                                  refused):
    """The run was given another file, so the message says whose it is. Where neither a credential nor a policy depends on it, the
    scan goes on with a notice, as for a file that is no YAML at all."""
    repo, base = two_commits(make_repo, tmp_path, {CONFIG: content}, {CONFIG: "version: 1\n", "head.yml": "version: 1\n"})
    env = {**on_request(tmp_path, base), **({"SPELLWARDEN_ORG": "acme"} if credential else {})}
    code, report = scan(run_cli, repo, env, "--config", str(repo / "head.yml"))
    if refused:
        [error] = report["errors"]
        assert (code, error["code"], error["path"], error["message"]) == (2, "settings_invalid", CONFIG_PATH, f"{BASE_FILE}: {NOT_BUILT}")
    else:
        assert (code, report["errors"]) == (0, [])
        assert f"({NOT_BUILT})" in notice(report, "a2a_base_settings_unread")["message"]


def test_the_other_commands_say_it_in_the_same_words(run_cli, make_repo, tmp_path):
    repo = make_repo(tmp_path / "repo", {CONFIG: "version: 1\nwhen: 2026-13-45\n"})
    for command in (["lock"], ["baseline", "list"], ["verify", "--attestations", str(tmp_path)]):
        code, _out, err = run_cli([*command, str(repo)])
        assert code == 2 and f"{CONFIG_PATH}: {NOT_BUILT}" in err and "internal error" not in err, command


def test_the_requests_own_file_with_such_a_date_is_read_for_a_notice_and_for_its_agents(tmp_path):
    write_tree(tmp_path, {CONFIG: "version: 1\nwhen: 2026-13-45\n"})
    assert settings.names_a_policy(str(tmp_path)) is None
    write_tree(tmp_path, {CONFIG: "a2a: {policy: policy.json}\nwhen: 2026-13-45\n"})
    assert settings.names_a_policy(str(tmp_path)) == "may name"
    with pytest.raises(SettingsError) as refused:
        request_a2a(str(tmp_path))
    assert str(refused.value) == f"{OWN_FILE}: {NOT_BUILT}"


def test_a_base_file_that_is_read_or_absent_is_no_notice(tmp_path):
    for content in (None, b"", b"version: 1\n", b"version: 1\na2a: {}\n", b"no-such-key: 1\n"):
        assert delegation.of_the_config_file(under_config(tmp_path, content), str(tmp_path), judging=False) == []


@pytest.mark.parametrize("part", [
    b'\\"', b', \\"', b', "a\n', b", 'a\n", b', "\\"\n', b', "a" \'b\n', b" # \"'\n", b", '' ", b"''", b", '\"\n", b',           ', b"\n",
], ids=["escaped", "escaped after a comma", "double", "single", "a double one with an escaped one", "a pair and a lone one", "in comments",
        "empty", "doubled", "both", "spaces", "empty lines"])
def test_the_search_for_the_key_follows_the_length_of_the_file(tmp_path, part):
    """Quotes that never close: each could start a search to the end of its line or of the file."""
    for first in (b'note: "', b"note: '", b""):
        text = b"[" + first + part * (2**20 // len(part))
        started = time.perf_counter()
        a2a = under_config(tmp_path, text)
        assert time.perf_counter() - started < QUICK_S
        assert a2a.base_problem is not None and a2a.policy is None


@pytest.mark.parametrize(("content", "exit_code"), [
    ("# our security policy: see wiki\nversion: 1\nexclude: [docs\n", 0), ("version: 1\na2a:\n  policy: [\n", 2)],
    ids=["names none", "names one"])
def test_the_command_says_which_file_it_could_not_read(run_cli, make_repo, tmp_path, content, exit_code):
    repo, base = two_commits(make_repo, tmp_path, {CONFIG: content}, {CONFIG: "version: 1\n", "head.yml": "version: 1\n"})
    code, report = scan(run_cli, repo, on_request(tmp_path, base), "--config", str(repo / "head.yml"))
    assert code == exit_code
    if exit_code:
        [error] = report["errors"]
        assert (error["code"], error["path"]) == ("settings_invalid", CONFIG_PATH)
        assert error["message"].startswith(f"{BASE_FILE}: refused (not_yaml)")
    else:
        assert report["errors"] == [] and notice(report, "a2a_base_settings_unread")["path"] == CONFIG_PATH


def test_an_error_in_the_file_named_on_the_command_line_still_names_that_file(run_cli, make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, BASE, {"head.yml": "version: 2\n"})
    code, report = scan(run_cli, repo, on_request(tmp_path, base), "--config", str(repo / "head.yml"))
    [error] = report["errors"]
    assert code == 2 and error["path"] == str(repo / "head.yml") and "`version` must be 1" in error["message"]


# --- agents of the --config file on a request ------------------------------------------------------------------------

def of_config(report: dict) -> list[str]:
    return [entry["message"] for entry in report["notices"] if entry["code"] == "settings_from_base" and "--config" in entry["message"]]


@pytest.mark.parametrize(("base", "own", "count", "todo"), [
    ({**BASE, "ci.yml": settings_of(BILLING, policy=None)}, settings_of(BILLING, OTHER, policy=None), "1 agent", "List it in"),
    ({**BASE, "ci.yml": settings_of()}, settings_of("https://BILLING.example.com:443/", OTHER, ARCHIVE, OTHER), "2 agents", "List them in"),
    ({POLICY: ALLOWS_ARCHIVE, "ci.yml": settings_of(BILLING)}, settings_of(BILLING, OTHER), "2 agents", "List them in"),
    ({**BASE, "ci.yml": settings_of()}, settings_of(BILLING), None, None),
    ({CONFIG: settings_of(BILLING, policy=None), "ci.yml": "version: 1\n"}, settings_of(BILLING, OTHER, policy=None), None, None),
], ids=["the base's policy", "in another spelling", "a policy only that file names", "none of its own", "no policy anywhere"])
def test_agents_only_the_config_file_lists_are_said_not_to_be_judged_on_a_request(run_cli, make_repo, tmp_path, base, own, count, todo):
    repo, sha = two_commits(make_repo, tmp_path, base, {"ci.yml": own})
    code, report = scan(run_cli, repo, on_request(tmp_path, sha), "--config", str(repo / "ci.yml"))
    assert code == 0 and report["errors"] == []
    messages = of_config(report)
    assert [message.split(" that the --config file lists")[0].rsplit("so ", 1)[1] for message in messages] == ([count] if count else [])
    assert [message.rsplit(". ", 1)[1] for message in messages] == ([f"{todo} {CONFIG_PATH}."] if todo else [])
    assert not [message for message in messages if "example.com" in message]  # the file can be the request's own text
    _code, pushed = scan(run_cli, repo, on_push(tmp_path), "--config", str(repo / "ci.yml"))
    assert of_config(pushed) == []


@pytest.mark.parametrize(("listed", "own", "ending"), [
    ((BILLING,), (BILLING,), f"was not judged. The request's {CONFIG_PATH} lists it; that applies once it is merged."),
    ((BILLING, OTHER), (OTHER, BILLING, ARCHIVE), f"were not judged. The request's {CONFIG_PATH} lists them; that applies once it is merged."),
    ((BILLING, OTHER, ARCHIVE), (ARCHIVE,), f"were not judged. The request's {CONFIG_PATH} lists 1 of them, which applies once it is "
     "merged. List the others there too."),
], ids=["the one", "all", "some"])
def test_where_no_policy_judged_the_agents_the_request_lists_itself_are_said_to_wait_for_the_merge(run_cli, make_repo, tmp_path, listed,
                                                                                                    own, ending):
    repo, base = two_commits(make_repo, tmp_path, {POLICY: ALLOWS_ARCHIVE}, {"ci.yml": settings_of(*listed), CONFIG: settings_of(*own, policy=None)})
    _code, report = scan(run_cli, repo, on_request(tmp_path, base), "--config", str(repo / "ci.yml"))
    [message] = of_config(report)
    assert message.endswith(ending) and "example.com" not in message


def test_an_agent_the_request_also_adds_to_its_settings_file_is_judged_and_not_counted(run_cli, make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, BASE, {CONFIG: settings_of(BILLING, OTHER), "ci.yml": settings_of(OTHER, policy=None)})
    code, report = scan(run_cli, repo, on_request(tmp_path, base), "--config", str(repo / "ci.yml"))
    assert code == 1 and calls_refused(report) == [a_call(OTHER, NOT_LISTED)] and of_config(report) == []


@pytest.mark.parametrize("own_policy", [False, True], ids=["the registry gate", "the organisation's policy"])
def test_connected_the_gate_and_the_organisations_policy_say_it_too(run_cli, make_repo, tmp_path, api_double, own_policy):
    fake, _ = api_double
    repo, base = two_commits(make_repo, tmp_path, {"ci.yml": listing(BILLING)}, {"ci.yml": listing(BILLING, OTHER)})
    options = ("--config", str(repo / "ci.yml"))
    if own_policy:
        serve(fake, served(policy_agent()))
        code, report = scan_connected(run_cli, repo, on_merge_request(base), *options)
    else:
        code, report = gated(fake, run_cli, repo, on_merge_request(base), answering(), *options)
    [message] = of_config(report)
    assert code == 0 and "so 2 agents that the --config file lists were not judged" in message


# --- a request's own file is not quoted -------------------------------------------------------------------------------

HIDDEN = ("tok3n", "internal-host")
BAD = "//internal-host.example/tok3n"
QUOTED = {
    "a key": (f"a2a: {{agents: [], '{BAD}': 1}}", "a2a: unknown key at position 2"),
    "a card": (f"a2a: {{cards: [a.json, '{BAD[1:]}']}}", "`a2a.cards`: entry 2 is not a path inside the scan root (absolute path)"),
    "a share": ("a2a: {cards: ['\\\\internal-host\\tok3n']}", "`a2a.cards`: entry 1 is not a path inside the scan root (backslash in path)"),
    "a policy": ("a2a: {policy: '../../internal-host/tok3n'}", "`a2a.policy`: its value is not a path inside the scan root (parent segment)"),
    "the keys": (f"a2a: {{keys: '{BAD}'}}", "`a2a.keys`: its value is not a path inside the scan root"),
    "an agent": (f"a2a: {{agents: ['{BILLING}', 'internal-host/tok3n']}}", "`a2a.agents`: entry 2 is not an absolute http or https URL"),
    "a tag": ("version: 1\na2a: !internal-host%2Ftok3n {}", "refused (tag): it holds a YAML tag, line 2"),
    "a tag without a handle": ("a2a: !internal-host!tok3n {}", "refused (not_yaml): the text is not YAML the scanner reads, line 1"),
    "a doubled tag handle": ("%TAG !tok3n! internal-host\n%TAG !tok3n! internal-host\n--- 1", "refused (not_yaml)"),
    "an anchor": ("\n\na2a: &tok3n {}", "refused (anchor): it holds a YAML anchor, line 3"),
    "an alias": ("a2a: *tok3n", "refused (alias)"),
    "a doubled key": (f"a2a: {{cards: [a.json]}}\na2a: {{'{BAD}': 1, '{BAD}': 2}}", "a2a: unknown key at position 1"),
    "a key that is a list": (f"a2a:\n  ? ['{BAD}']\n  : 1", "refused (not_yaml): the text is not YAML the scanner reads, line 2"),
    "no mapping": (f"- '{BAD}'", "the file must be a mapping"),
    "no a2a mapping": (f"a2a: ['{BAD}']", "`a2a` must be a mapping with the keys cards, keys, agents, policy"),
    "a text": ("tok3n", "the file must be a mapping"),
    "no text": ("a2a: \"internal-host tok3n \\q\"", "refused (not_yaml)"),
    "no date": ("tok3n: 1\nwhen: 2026-13-45", "refused (not_yaml): it holds a value that looks like a date or a number and is none"),
    "no number": ("tok3n: 0x_", "refused (not_yaml): it holds a value that looks like a date or a number and is none"),
    "a number past every limit": ("tok3n: 1" + ":1" * 200 + ".0",
                                  "refused (not_yaml): it holds a value that looks like a date or a number and is none"),
    "a character of no text": ("a2a: tok3n\x01", "refused (not_yaml)"),
    "many quotes": ("a2a: !tok3n" + "''" * 20_000 + " x", "refused (tag): it holds a YAML tag, line 1"),
}


@pytest.mark.parametrize(("text", "said"), QUOTED.values(), ids=QUOTED.keys())
def test_what_a_request_wrote_is_not_in_the_error_about_it(tmp_path, text, said):
    write_tree(tmp_path, {CONFIG: text + "\n"})
    with pytest.raises(SettingsError) as refused:
        request_a2a(str(tmp_path))
    message = str(refused.value)
    assert message.startswith(f"{OWN_FILE}: ") and said in message
    assert not [word for word in HIDDEN if word in message] and len(message) <= 300  # so the upload cuts none of it


def test_the_error_reaches_no_output_with_a_word_of_the_request(run_cli, make_repo, tmp_path):
    repo, base = two_commits(make_repo, tmp_path, {**BASE, "skills/review/SKILL.md": skill("review")},
                             {CONFIG: QUOTED["a key"][0] + "\n"})
    code, texts = every_output(run_cli, repo, on_request(tmp_path, base), tmp_path / "out")
    assert code == 2 and sorted(texts) == sorted(FORMATS)
    assert not [(name, word) for name, text in texts.items() for word in HIDDEN if word in text]


def test_a_file_that_is_a_link_or_a_folder_is_not_named_by_its_place_on_the_disk(tmp_path):
    linked, folder = tmp_path / "tok3n" / "linked", tmp_path / "tok3n" / "folder"
    (linked / ".spellwarden").mkdir(parents=True)
    write_tree(tmp_path, {"tok3n/internal-host.yml": "a2a: {}\n"})
    (linked / CONFIG).symlink_to(tmp_path / "tok3n" / "internal-host.yml")
    (folder / CONFIG).mkdir(parents=True)
    for root in (linked, folder):
        with pytest.raises(SettingsError) as refused:
            request_a2a(str(root))
        assert str(refused.value).startswith(f"{OWN_FILE}: cannot be read (")
        assert not [word for word in HIDDEN if word in str(refused.value)]


def test_the_same_fault_in_the_repositorys_own_settings_is_still_quoted(tmp_path):
    """Whoever runs the scanner on their own file is helped by the words; only a request's are not repeated."""
    write_tree(tmp_path, {CONFIG: "version: 1\na2a: {cards: ['../tok3n']}\n"})
    with pytest.raises(SettingsError, match=r"^\.spellwarden/config\.yml: `a2a\.cards`: '\.\./tok3n' is not a path inside"):
        load_settings(str(tmp_path), config=None, flags=Flags(), env={})


def test_a_key_written_twice_is_read_as_the_settings_reader_reads_it(tmp_path):
    write_tree(tmp_path, {CONFIG: f"version: 1\na2a: {{agents: ['{BILLING}']}}\na2a: {{agents: ['{OTHER}']}}\n"})
    assert request_a2a(str(tmp_path))["agents"] == [OTHER]
    assert load_settings(str(tmp_path), config=None, flags=Flags(), env={}).a2a.agents == (OTHER,)


def test_a_refusal_of_the_reader_says_its_line():
    for text, line in (("a: 1\nb: &x 2\n", 2), ("a: 1\n\nb: !t 2\n", 3), ("a: [\n", 2), ("<<: {a: 1}\n", 1), ("a: \x01", None)):
        with pytest.raises(safe_yaml.YamlRefused) as refused:
            safe_yaml.loads(text.encode(), max_bytes=100, name="x")
        assert refused.value.line == line, text


# --- a base revision that is not there --------------------------------------------------------------------------------

@pytest.mark.parametrize("flags", [(), ("--config",), ("--baseline",), ("--config", "--baseline")], ids=lambda flags: " ".join(flags) or "none")
def test_without_the_base_the_notice_names_what_is_read_from_the_request(run_cli, make_repo, tmp_path, api_double, flags):
    fake, _ = api_double
    serve(fake, served(policy_agent()))
    files = {CONFIG: settings_of(BILLING, OTHER, policy=None), "ci.yml": "version: 1\n", "own.yml": "version: 1\naccepted: []\n"}
    repo, _base = two_commits(make_repo, tmp_path, files, {"README.md": "x\n"})
    named = {"--config": str(repo / "ci.yml"), "--baseline": "own.yml"}
    options = [part for flag in flags for part in (flag, named[flag])]
    code, report = scan_connected(run_cli, repo, on_pull_request_without_a_base(tmp_path), *options)
    assert code == 1 and calls_refused(report) == [a_call(OTHER, NOT_LISTED)]
    message = notice(report, "base_unavailable")["message"]
    assert message.endswith(delegation.REQUEST_AGENTS_READ.format("the delegation policy")) and message.count(CONFIG_PATH) == 1
    if flags == ("--config",):  # the notice is about the baseline, and says it of the settings too
        assert "used no baseline. " in message and f". T{BASE_FILE[1:]} could not be read either. Only the agents" in message
    # and none that no rule ran: the organisation's policy did not need the base
    assert "a2a_policy_missing" not in codes_of(report)


NAMES_ONE = settings_of(BILLING, OTHER)


@pytest.mark.parametrize(("own", "said"), [
    (NAMES_ONE, True), ("a2a:\n  policy: [\n", True), (settings_of(BILLING, policy=None), False), (None, False),
    ("# policy: none\nexclude: [\n", False), ("version: 1\na2a: 3\n", False)],
    ids=["names one", "seems to", "names none", "no file", "a comment", "no mapping"])
def test_without_the_base_a_policy_the_working_tree_names_is_said_not_to_have_judged(run_cli, make_repo, tmp_path, own, said):
    repo = make_repo(tmp_path / "repo", {"README.md": "x\n", POLICY: ALLOWS_ARCHIVE, **({CONFIG: own} if own is not None else {})})
    code, texts = every_output(run_cli, repo, on_request(tmp_path, NO_BASE), tmp_path / "out")
    report = json.loads(texts["json"])
    assert code == 0 and report["findings"] == [] and report["errors"] == [] and "agents" not in report  # it judges nothing
    assert "base_unavailable" in codes(report["notices"])
    messages = [entry["message"] for entry in report["notices"] if entry["code"] == "a2a_policy_missing"]
    assert len(messages) == said
    if said:
        assert "base revision" in messages[0] and messages[0].endswith("no delegation rule ran.")
        assert POLICY not in messages[0]  # the request's own word
        shows(texts, "a2a_policy_missing", messages[0])


@pytest.mark.parametrize("flags", [(), ("--config",), ("--baseline",), ("--config", "--baseline")], ids=lambda flags: " ".join(flags) or "none")
def test_without_the_base_it_is_said_whatever_files_the_command_names(run_cli, make_repo, tmp_path, flags):
    repo = make_repo(tmp_path / "repo", {CONFIG: NAMES_ONE, POLICY: ALLOWS_ARCHIVE, "ci.yml": "version: 1\n",
                                         "own.yml": "version: 1\naccepted: []\n"})
    named = {"--config": str(repo / "ci.yml"), "--baseline": "own.yml"}
    options = [part for flag in flags for part in (flag, named[flag])]
    _code, report = scan(run_cli, repo, on_request(tmp_path, NO_BASE), *options)
    assert codes(report["notices"]).count("a2a_policy_missing") == 1


def test_connected_without_the_base_a_pack_without_a_policy_says_it_too(run_cli, make_repo, tmp_path, api_double):
    fake, _ = api_double
    serve(fake, policy_answer_without_a_policy())
    repo = make_repo(tmp_path / "repo", {CONFIG: NAMES_ONE, POLICY: ALLOWS_ARCHIVE})
    code, report = scan_connected(run_cli, repo, on_pull_request_without_a_base(tmp_path))
    assert code == 0 and codes_of(report).count("a2a_policy_missing") == 1


def test_with_the_base_the_working_trees_word_is_not_asked_for(run_cli, make_repo, tmp_path):
    """The base names no policy, so the request that writes one is told by the notice about the settings, as for every other key."""
    repo, base = two_commits(make_repo, tmp_path, {CONFIG: "version: 1\n"}, {CONFIG: NAMES_ONE, POLICY: ALLOWS_ARCHIVE})
    for env in (on_request(tmp_path, base), None):
        _code, report = scan(run_cli, repo, env)
        assert ("a2a_policy_missing" in codes(report["notices"])) is False


# --- a policy that only the --config file of a request names ----------------------------------------------------------------

STRICT = policy_of(policy_agent("invoices", endpoint=ENDPOINT, skills=["pay"]))  # the clean card offers another skill


def no_rule_ran(report: dict) -> list[str]:
    return [entry["message"] for entry in report["notices"] if entry["code"] == "a2a_policy_missing"]


@pytest.mark.parametrize("own_baseline", [False, True], ids=["", "with a baseline file"])
@pytest.mark.parametrize("agents", [(), (BILLING,)], ids=["no agents", "an agent"])
@pytest.mark.parametrize("base_is_there", [True, False], ids=["the base", "no base"])
def test_a_policy_only_the_config_file_names_is_said_not_to_judge_a_request(run_cli, make_repo, tmp_path, base_is_there, agents,
                                                                            own_baseline):
    """On a push the same command judges the repository's card by that policy, so a silent request would read as a pass."""
    files = {"ci/scan.yml": settings_of(*agents), POLICY: STRICT, WELL_KNOWN: card_bytes(clean_card()), "own.yml": "version: 1\naccepted: []\n"}
    repo, base = two_commits(make_repo, tmp_path, files, {"README.md": "x\n"})
    options = ("--config", str(repo / "ci" / "scan.yml"), *(("--baseline", "own.yml") if own_baseline else ()))
    code, texts = every_output(run_cli, repo, on_request(tmp_path, base if base_is_there else NO_BASE), tmp_path / "out", *options)
    report = json.loads(texts["json"])
    assert code == 0 and report["errors"] == [] and [entry.get("delegation") for entry in report["agents"]] == [None]
    [message] = no_rule_ran(report)
    for words in ("on a pull or merge request", BASE_FILE, "--config file", "no delegation rule ran"):
        assert words in message, words
    assert POLICY not in message  # the file can be the request's own text
    shows(texts, "a2a_policy_missing", message)
    _code, pushed = scan(run_cli, repo, on_push(tmp_path), *options)
    assert "SW-A2A-021" in [row["rule_id"] for row in pushed["findings"]] and no_rule_ran(pushed) == []


SET_IT = f"Set a2a.policy in {CONFIG_PATH} to have a policy judge requests."
ONCE_MERGED = f"The request's {CONFIG_PATH} names a delegation policy; it applies once it is merged."
UNREADABLE = (f"The request's {CONFIG_PATH} seems to name a delegation policy but cannot be read as settings. Correct the file; the policy "
              "applies once it is merged.")


@pytest.mark.parametrize(("own", "named", "ending"), [
    (settings_of(BILLING), CONFIG, ONCE_MERGED), (settings_of(BILLING), "ci.yml", ONCE_MERGED), ("a2a:\n  policy: [\n", "ci.yml", UNREADABLE),
    (settings_of(BILLING, policy=None), "ci.yml", SET_IT), ("# policy: none\nexclude: [\n", "ci.yml", SET_IT), (None, "ci.yml", SET_IT),
], ids=["that very file", "it names one too", "it seems to", "it names none", "a comment", "no file"])
@pytest.mark.parametrize("before", [None, "version: 1\n", "exclude: [docs\n"], ids=["no settings", "settings without one", "unread settings"])
def test_a_request_is_told_what_is_missing_for_a_policy_to_judge(run_cli, make_repo, tmp_path, before, own, named, ending):
    """Whoever has set `a2a.policy` in the repository's settings already is not told to set it, and only the merge is missing."""
    head = {POLICY: ALLOWS_ARCHIVE, "ci.yml": settings_of(BILLING), CONFIG: own}
    repo, base = two_commits(make_repo, tmp_path, {CONFIG: before} if before else {},
                             {path: text for path, text in head.items() if text is not None or before})
    _code, texts = every_output(run_cli, repo, on_request(tmp_path, base), tmp_path / "out", "--config", str(repo / named))
    report = json.loads(texts["json"])
    [message] = no_rule_ran(report)
    assert message.endswith(f"None was read there, so no delegation rule ran. {ending}") and report["errors"] == []
    shows(texts, "a2a_policy_missing", message)


@pytest.mark.parametrize(("base", "own", "count"), [
    ({**BASE, "ci.yml": settings_of()}, settings_of(), 0),
    ({CONFIG: settings_of(BILLING), "ci.yml": settings_of()}, settings_of(), 1),
    ({CONFIG: settings_of(BILLING), POLICY: "not json", "ci.yml": settings_of()}, settings_of(), 0),
    ({CONFIG: settings_of(BILLING, policy=None), POLICY: STRICT, "ci.yml": "version: 1\n"}, settings_of(policy=None), 0),
], ids=["the base's policy judges", "the base's policy file is not there", "the base's policy is an error", "it names none"])
def test_a_request_is_told_once_at_most_that_no_policy_judged_it(run_cli, make_repo, tmp_path, base, own, count):
    repo, sha = two_commits(make_repo, tmp_path, base, {"ci.yml": own, "README.md": "x\n"})
    _code, report = scan(run_cli, repo, on_request(tmp_path, sha), "--config", str(repo / "ci.yml"))
    assert len(no_rule_ran(report)) == count


def test_without_the_base_two_files_that_name_a_policy_are_one_notice(run_cli, make_repo, tmp_path):
    repo = make_repo(tmp_path / "repo", {CONFIG: NAMES_ONE, POLICY: STRICT, "ci.yml": settings_of()})
    _code, report = scan(run_cli, repo, on_request(tmp_path, NO_BASE), "--config", str(repo / "ci.yml"))
    [message] = no_rule_ran(report)
    assert message.startswith(f"The request's {CONFIG_PATH} names a delegation policy")


@pytest.mark.parametrize(("own_policy", "count"), [(False, 1), (True, 0)], ids=["the registry gate alone", "the organisation's policy"])
def test_connected_a_policy_only_the_config_file_names_is_missed_where_no_policy_judges(run_cli, make_repo, tmp_path, api_double,
                                                                                        own_policy, count):
    fake, _ = api_double
    repo, base = two_commits(make_repo, tmp_path, {"ci.yml": settings_of(), POLICY: STRICT, CONFIG: listing(BILLING)}, {"README.md": "x\n"})
    options = ("--config", str(repo / "ci.yml"))
    if own_policy:
        serve(fake, served(policy_agent()))
        code, report = scan_connected(run_cli, repo, on_merge_request(base), *options)
    else:
        code, report = gated(fake, run_cli, repo, on_merge_request(base), answering(None), *options)
    assert code == 0 and len(no_rule_ran(report)) == count


# --- the baseline of a request ----------------------------------------------------------------------------------------

def test_a_request_cannot_accept_a_finding_of_the_organisations_policy_with_a_baseline_of_its_own(run_cli, make_repo, tmp_path,
                                                                                                 api_double):
    fake, _ = api_double
    serve(fake, served(policy_agent()))
    repo, base = two_commits(make_repo, tmp_path, {CONFIG: settings_of(BILLING, policy=None)}, {CONFIG: settings_of(BILLING, OTHER, policy=None)})
    _code, first = scan_connected(run_cli, repo, on_merge_request(base))
    commit(repo, {"own.yml": accepting(first["findings"])})
    serve(fake, served(policy_agent()))
    code, report = scan_connected(run_cli, repo, on_merge_request(base), "--baseline", "own.yml")
    assert code == 1 and suppressed(report, "SW-A2A-020") == [False]
    message = notice(report, "reg_baseline_from_base")["message"]
    for words in ("SW-REG", "SW-A2A-020 to SW-A2A-023", "the organisation's delegation policy", "own.yml", ".spellwarden/baseline.yml"):
        assert words in message, words


def test_the_baseline_of_the_base_revision_accepts_it_whatever_file_is_named(run_cli, make_repo, tmp_path, api_double):
    fake, _ = api_double
    serve(fake, served(policy_agent()))
    repo = make_repo(tmp_path / "repo", {CONFIG: settings_of(OTHER, policy=None), "own.yml": "version: 1\naccepted: []\n"})
    code, first = scan_connected(run_cli, repo, env_of())
    base = commit(repo, {".spellwarden/baseline.yml": accepting(first["findings"])})
    commit(repo, {".spellwarden/baseline.yml": None})
    assert code == 1
    for options in ((), ("--baseline", "own.yml")):
        serve(fake, served(policy_agent()))
        code, report = scan_connected(run_cli, repo, on_merge_request(base), *options)
        assert code == 0 and suppressed(report, "SW-A2A-020") == [True], options


def test_a_finding_of_the_repositorys_own_policy_is_accepted_as_any_other(run_cli, make_repo, tmp_path, api_double):
    """The pack holds no policy, so the file that judges and the one that accepts are both the repository's."""
    fake, _ = api_double
    serve(fake, policy_answer_without_a_policy())
    repo, base = two_commits(make_repo, tmp_path, BASE, {CONFIG: settings_of(BILLING, OTHER)})
    _code, first = scan_connected(run_cli, repo, on_merge_request(base))
    commit(repo, {"own.yml": accepting(first["findings"])})
    serve(fake, policy_answer_without_a_policy())
    code, report = scan_connected(run_cli, repo, on_merge_request(base), "--baseline", "own.yml")
    assert code == 0 and suppressed(report, "SW-A2A-020") == [True]
    assert notice(report, "reg_baseline_from_base")["message"] == (
        "On a pull or merge request, the acceptances of the registry gate's findings (SW-REG) are read from the base revision's "
        ".spellwarden/baseline.yml, never from own.yml: the request cannot accept its own findings.")


# --- the row of a refused call ----------------------------------------------------------------------------------------

def test_the_markdown_report_says_which_call_was_refused(tmp_path):
    odd = "https://odd.example.com/a|b](https://evil.example/x)`c`/card.json"
    report = judge_here(tmp_path, BILLING, f"{OTHER}card.json?token=tok3n", odd, policy=ALLOWS_ARCHIVE, context=HERE)
    text = FORMATS["markdown"](report)
    rows = [line for line in text.splitlines() if line.startswith("| high |") and "SW-A2A-020" in line]
    assert len(rows) == len(set(rows)) == 3 and "tok3n" not in text
    assert [address for address in (f"`{BILLING}`", f"`{OTHER}card.json`") if not [row for row in rows if address in row]] == []
    [strange] = [row for row in rows if "odd.example.com" in row]
    assert strange.count("|") - strange.count("\\|") == 5  # the address opens no cell of its own
    assert "``https://odd.example.com/a\\|b](https://evil.example/x)`c`/card.json``" in strange


# --- what the texts say -----------------------------------------------------------------------------------------------

def test_the_settings_schema_names_what_is_read_from_a_request():
    schema = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "settings.schema.json").read_text(encoding="utf-8"))
    mapping = schema["properties"]["a2a"]
    for words in ("read from the base revision, even under --config", "Read from the request itself: the addresses in its a2a.agents",
                  "a delegation policy", "the registry gate", "never fetched"):
        assert words in mapping["description"], words
    policy = mapping["properties"]["policy"]["description"]
    assert "ignored in connected mode when the organisation's pack holds a delegation policy" in policy


def test_the_report_schema_takes_the_new_notice(run_cli, make_repo, tmp_path):
    pattern = {"code": "a2a_base_settings_unread", "path": CONFIG_PATH, "message": "x"}
    repo = make_repo(tmp_path / "repo", {"README.md": "x\n"})
    _code, report = scan(run_cli, repo, None)
    jsonschema.validate({**report, "notices": [pattern]}, SCHEMA)

"""Engine 1.34.0 (spec 12.2 E1 and E3, review M14 and M15, decisions D82, D83, D86, D87; claims C-H1 and C-H3): the dependency lookup
in a connected run takes Spellwarden's own copy of the OSV database when the policy answer says it can and no explicit choice says
otherwise; the order of the choices; the batches of 2,000 keys and their halving on `413`; every failure of the service a notice,
never an exit code. Every package and record is fictitious (`tests/osv_records.py`)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from conftest import POLICY_PATH, SCANS_PATH, admit_all, policy_answer, session_answer
from osv_records import LEFT
from test_connected_upload import SKILL, env_of, uploaded

from spellwarden_scan import osv
from test_dependency_phase import database  # noqa: F401  (the fixture: an offline database of LEFT and EVIL)

from spellwarden_cli import dependencies, osv_db, osv_hosted
from spellwarden_cli.api import ApiError
from spellwarden_cli.settings import Flags, load_settings

RECORDS_PATH = "/api/v1/orgs/acme/ci/osv-records"
LOCK = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "sw-fixture-app"},
                                                      "node_modules/sw-fixture-left": {"version": "1.2.0"}}}, indent=2) + "\n"
LEFT_STORED = osv.parse_record(LEFT).to_dict()  # the form the service answers, the one the offline database stores
AS_OF = {"npm": "2026-12-13T21:00:00Z"}


def answer_for(held=("npm",), records=None):
    """A `ci/osv-records` answer computed from the request body: the stored form of LEFT for `sw-fixture-left`."""
    def answer(body: dict) -> dict:
        keys = [f"{key['ecosystem']}/{key['name']}" for key in body["keys"]]
        rows = {key: ([LEFT_STORED] if key == "npm/sw-fixture-left" else []) for key in keys if key.split("/")[0] in held}
        return {"database": {eco: AS_OF[eco] for eco in held}, "records": records if records is not None else rows,
                "not_held": [eco for eco in ("npm", "PyPI") if eco not in held]}
    return answer


def connect(fake, *, lookup="spellwarden", dependencies_member=True):
    member = {"dependencies": {"lookup": lookup}, "dependency_findings": True} if dependencies_member else {}
    fake.script("POST", "/api/public/ci/token", 201, session_answer(run={
        "identity": "gitlab:gitlab.com/acme/tools", "event": "push", "sha": "1" * 40}))
    fake.script("GET", POLICY_PATH, 200, policy_answer([], ci_policy=member))
    fake.script("POST", "/api/v1/orgs/acme/ci/registry-check", 200, admit_all, times=5)
    fake.script("POST", SCANS_PATH, 201, uploaded())


def scan(make_repo, run_cli, tmp_path, *args, env=None):
    repo = make_repo(tmp_path / "repo", {"skills/deploy/SKILL.md": SKILL, "package-lock.json": LOCK})
    code, out, err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry", *args], env=env or env_of())
    return code, (json.loads(out) if out.startswith("{") else None), err


def posts(fake):
    return [request for request in fake.requests if request[1] == RECORDS_PATH]


# --- the revision of the policy answer (D86) ---------------------------------------------------------------------------------------

def test_c_h3_the_revision_is_capable_only_with_a_dependencies_member():
    assert osv_hosted.revision_1_34({"gate": {}}) == osv_hosted.Revision(False, "off", False)
    assert osv_hosted.revision_1_34({"dependencies": {"lookup": "spellwarden"}}) == osv_hosted.Revision(True, "spellwarden", False)
    assert osv_hosted.revision_1_34({"dependencies": {"lookup": "off"}, "dependency_findings": True}) == \
        osv_hosted.Revision(True, "off", True)
    assert osv_hosted.revision_1_34({"dependencies": {"lookup": "other"}}).lookup == "off"  # not understood: nothing is sent
    assert osv_hosted.revision_1_34({"dependencies": {}, "dependency_findings": "yes"}) == osv_hosted.Revision(True, "off", False)
    assert osv_hosted.revision_1_34(None) == osv_hosted.Revision()
    assert osv_hosted.Revision(True, "spellwarden").hosted_lookup and not osv_hosted.Revision(False, "spellwarden").hosted_lookup


# --- the order of the choices (D82, D87) -------------------------------------------------------------------------------------------

class Options:
    def __init__(self, tmp_path, flags=None, env=None, config=None):
        from conftest import write_tree

        if config is not None:
            write_tree(tmp_path, {".spellwarden/config.yml": config})
        self.settings = load_settings(str(tmp_path), config=None, flags=flags or Flags(), env=env or {})
        self.env = env or {}
        self.context = None


@pytest.mark.parametrize(("flags", "env", "config", "hosted", "wanted"), [
    (Flags(), {}, None, True, "hosted"),
    (Flags(), {}, None, False, None),
    (Flags(osv=False), {}, None, True, None),  # --no-osv
    (Flags(), {"SPELLWARDEN_OSV": "false"}, None, True, None),
    (Flags(osv=False, osv_db="db"), {}, None, True, None),  # --no-osv wins over --osv-db
    (Flags(osv_db="db"), {}, None, True, "database"),
    (Flags(osv=True, osv_db="db"), {}, None, True, "database"),
    (Flags(osv=True), {}, None, True, "online"),
    (Flags(), {}, "version: 1\nosv: false\n", True, None),  # D87: the repository's key opts out
    (Flags(), {}, "version: 1\nosv: true\n", True, "online"),
    (Flags(osv=True), {}, "version: 1\nosv: false\n", True, "online"),
    (Flags(), {"SPELLWARDEN_OSV": "true"}, "version: 1\nosv: false\n", True, "online"),
])
def test_c_h3_the_choice_goes_no_osv_then_the_database_then_osv_then_the_key_then_the_policy(tmp_path, flags, env, config, hosted,
                                                                                            wanted):
    assert dependencies.choice(Options(tmp_path, flags, env, config), hosted) == wanted
    assert dependencies.active(Options(tmp_path, flags, env, config), hosted) is (wanted is not None)


@pytest.mark.parametrize(("flags", "env"), [
    (Flags(osv=False), {}),
    (Flags(), {"SPELLWARDEN_OSV": "false"}),
    (Flags(osv=True), {"SPELLWARDEN_OSV": "false"}),  # --osv with the variable off
    (Flags(osv_db="db"), {"SPELLWARDEN_OSV": "false"}),  # --osv-db with the variable off
    (Flags(osv=True, osv_db="db"), {"SPELLWARDEN_OSV": "false"}),
    (Flags(osv=False), {"SPELLWARDEN_OSV": "true", "SPELLWARDEN_OSV_DB": "db"}),
    (Flags(osv=False, osv_db="db"), {"SPELLWARDEN_OSV": "true"}),
], ids=["no_osv", "env_false", "osv_and_env_false", "osv_db_and_env_false", "both_and_env_false", "no_osv_and_env_on",
        "no_osv_osv_db_and_env_on"])
@pytest.mark.parametrize("config", [None, "version: 1\nosv: true\n"])
def test_c_h3_r0_f10_an_explicit_off_always_wins(tmp_path, flags, env, config):
    """C-H3 (r0:F10, spec 24, D82 amended): privacy first: `--no-osv` or `SPELLWARDEN_OSV=false` beats `--osv`, `--osv-db`, the
    variables that turn them on, the repository's key and the policy, so no lookup runs at all."""
    options = Options(tmp_path, flags, env, config)
    assert options.settings.no_osv is True and options.settings.osv is not True
    assert dependencies.choice(options, True) is None and dependencies.active(options, True) is False


# --- the source (D83) --------------------------------------------------------------------------------------------------------------

class Service:
    """A client double: answers by `plan` (a list of answers or ApiErrors, in order), keeps the key counts it was asked."""

    def __init__(self, *plan):
        self.plan, self.asked = list(plan), []

    def post(self, _path, body, *, retry=True):  # noqa: ARG002
        self.asked.append(len(body["keys"]))
        step = self.plan.pop(0) if self.plan else answer_for()(body)
        if isinstance(step, Exception):
            raise step
        return step(body) if callable(step) else step


def keys(count):
    return {("npm", f"sw-fixture-{number:05d}") for number in range(count)}


def test_c_h3_5000_keys_go_in_batches_of_2000_and_sort_by_key():
    service = Service()
    source = osv_hosted.SpellwardenRecords(service, "acme")
    found = source.records_many(keys(5000))
    assert service.asked == [2000, 2000, 1000] and len(found) == 5000 and list(found) == sorted(found)
    assert source.sources == AS_OF and source.shortfalls == []


def test_c_h3_a_413_halves_the_batch_down_to_one_key_and_a_one_key_413_is_a_shortfall():
    too_large = ApiError("connected_unavailable", "too large", status=413)
    service = Service(too_large, too_large, too_large)
    source = osv_hosted.SpellwardenRecords(service, "acme")
    found = source.records_many(keys(4))
    assert service.asked[:3] == [4, 2, 1] and len(found) == 3  # 4 -> 2 + 2; the first 2 -> 1 + 1; then one key answered
    only = Service(ApiError("connected_unavailable", "too large", status=413))
    alone = osv_hosted.SpellwardenRecords(only, "acme")
    assert alone.records_many(keys(1)) == {} and alone.shortfalls == ["the records of one package are over the 4 MiB the service answers"]


@pytest.mark.parametrize("failure", [ApiError("connected_unavailable", "x", status=503), ApiError("connected_unavailable", "x"),
                                     ApiError("not_found", "x", status=404), ApiError("rate_limited", "x", status=429)])
def test_c_h3_a_failure_stops_the_lookup_and_leaves_the_keys_out(failure):
    service = Service(failure)
    source = osv_hosted.SpellwardenRecords(service, "acme")
    assert source.records_many(keys(3000)) == {} and service.asked == [2000] and len(source.shortfalls) == 1


@pytest.mark.parametrize("bad", [{"database": {}, "records": {}}, {"database": {"npm": 3}, "records": {}, "not_held": []},
                                 {"database": {"npm": "t"}, "records": {"npm/other": []}, "not_held": []},
                                 {"database": {"npm": "t"}, "records": {"npm/sw-fixture-00000": [{"id": "x"}]}, "not_held": []}])
def test_c_h3_an_answer_that_does_not_validate_is_a_shortfall_never_a_record(bad):
    source = osv_hosted.SpellwardenRecords(Service(bad), "acme")
    assert source.records_many(keys(1)) == {} and source.shortfalls == ["the service's answer was not in the documented shape"]


def test_c_h3_a_not_held_ecosystem_is_left_out_and_not_a_source():
    source = osv_hosted.SpellwardenRecords(Service(answer_for(held=())), "acme")
    assert source.records_many(keys(2)) == {} and source.sources == {}


# --- the run ------------------------------------------------------------------------------------------------------------------------

def test_c_h3_a_connected_run_with_no_choice_looks_up_at_the_service_and_reports_the_watermarks(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    connect(fake)
    fake.script("POST", RECORDS_PATH, 200, answer_for())
    code, report, err = scan(make_repo, run_cli, tmp_path)
    assert code == 1, err
    block = report["dependencies"]
    assert block["lookup"] == "spellwarden" and block["database"] == AS_OF and block["complete"] is True and block["checked"] == 1
    assert [(f["rule_id"], f["advisory"]["lookup"]) for f in report["findings"] if f["rule_id"].startswith("SW-DEP")] == [
        ("SW-DEP-001", "spellwarden")]  # 1.36.0: the scanner names the copy itself, `offline` is an --osv-db database only
    (request,) = posts(fake)
    assert request[3] == {"schema": 1, "keys": [{"ecosystem": "npm", "name": "sw-fixture-left"}]}
    assert request[2]["Authorization"].startswith("Bearer swt_")  # the run's own credential
    assert not [n for n in report["notices"] if n["code"] == "osv_db_age"]  # the age of the copy is the server's notice
    schema = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(report)


@pytest.mark.parametrize(("args", "lookup", "member"), [(("--no-osv",), "spellwarden", True), ((), "off", True),
                                                        ((), "spellwarden", False)])
def test_c_h3_no_request_is_sent_with_no_osv_a_policy_off_or_a_1_33_server(make_repo, run_cli, tmp_path, api_double, args, lookup,
                                                                          member):
    fake, _ = api_double
    connect(fake, lookup=lookup, dependencies_member=member)
    code, report, err = scan(make_repo, run_cli, tmp_path, *args)
    assert code == 0, err
    assert posts(fake) == [] and "dependencies" not in report


def test_c_h3_the_repository_key_osv_false_sends_no_request(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    connect(fake)
    repo = make_repo(tmp_path / "repo", {"skills/deploy/SKILL.md": SKILL, "package-lock.json": LOCK,
                                         ".spellwarden/config.yml": "version: 1\nosv: false\n"})
    code, out, err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry"], env=env_of())
    assert code == 0, err
    assert posts(fake) == [] and "dependencies" not in json.loads(out)


def test_c_h3_r1_f2_an_ambiguous_launch_word_is_never_sent_to_spellwardens_copy(make_repo, run_cli, tmp_path, api_double):
    """C-H3 (r1:F2): every remote record source, the hosted one included, is treated as the online lookup: a launch word that may
    be an option's value (possibly a secret) is never sent, and a notice says so."""
    fake, _ = api_double
    connect(fake)
    fake.script("POST", RECORDS_PATH, 200, answer_for())
    mcp = {"mcpServers": {"s": {"command": "npx", "args": ["--unknown-flag", "s3cr3tTokenValue", "sw-fixture-left@1.2.0"]}}}
    repo = make_repo(tmp_path / "repo", {"skills/deploy/SKILL.md": SKILL, "package-lock.json": LOCK,
                                         ".mcp.json": json.dumps(mcp, indent=2)})
    code, out, err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry"], env=env_of())
    report = json.loads(out)
    assert code == 1, err
    sent = json.dumps([request[3] for request in posts(fake)])
    assert posts(fake) and "s3cr3t" not in sent and "sw-fixture-left" in sent
    assert "2 words that may be an option's value were not sent to Spellwarden's copy of the OSV database" in [
        n["message"] for n in report["notices"] if n["code"] == "osv_not_looked_up"]
    assert report["dependencies"]["complete"] is False
    assert osv_hosted.SpellwardenRecords.remote is True and not getattr(osv_db.OsvDatabase, "remote", False)


def test_c_h3_a_failing_service_is_a_notice_and_never_a_different_exit_code(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    connect(fake)
    fake.script("POST", RECORDS_PATH, 503, {"error": "unavailable"}, times=3)
    code, report, err = scan(make_repo, run_cli, tmp_path)
    assert code == 0 and report["errors"] == [], err
    notice = next(n for n in report["notices"] if n["code"] == "osv_lookup_incomplete")
    assert "1 of 1 packages were not looked up" in notice["message"]
    assert report["dependencies"]["complete"] is False and report["dependencies"]["checked"] == 0


def test_c_h3_a_not_held_ecosystem_is_the_notice_osv_lookup_incomplete(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    connect(fake)
    fake.script("POST", RECORDS_PATH, 200, answer_for(held=()))
    code, report, _ = scan(make_repo, run_cli, tmp_path)
    assert code == 0 and report["dependencies"]["checked"] == 0 and report["dependencies"]["complete"] is False
    assert "osv_lookup_incomplete" in {n["code"] for n in report["notices"]}


@pytest.mark.parametrize("limit", ["packages", "manifests"])
def test_c_h3_r0_f8_under_the_hosted_default_a_lookup_limit_is_a_notice_and_the_exit_code_stays(make_repo, run_cli, tmp_path,
                                                                                                  api_double, monkeypatch, limit):
    """C-H3 (r0:F8, spec 24, D83 extended): the server chose the lookup (no option of the user's), so a dependency file past a
    lookup limit (here the packages a scan looks up, in the phase, or the manifests a scan reads, in discovery) is the notice
    `osv_lookup_incomplete` of the remote tier: the exit code is the one the findings give."""
    fake, _ = api_double
    connect(fake)
    fake.script("POST", RECORDS_PATH, 200, answer_for())
    if limit == "packages":
        monkeypatch.setattr(dependencies, "MAX_PACKAGES", 0)
    else:
        from spellwarden_cli import manifest_files

        monkeypatch.setattr(manifest_files, "MAX_MANIFESTS", 0)
    code, report, err = scan(make_repo, run_cli, tmp_path)
    assert code == 0 and report["errors"] == [], err
    (notice,) = [n for n in report["notices"] if n["code"] == "osv_lookup_incomplete"]
    assert "never an exit code" in notice["message"] and "so the scan is incomplete" not in notice["message"]


@pytest.mark.parametrize("limit", ["packages", "manifests"])
def test_c_h3_r0_f8_with_an_explicit_osv_db_a_lookup_limit_stays_an_error(make_repo, run_cli, tmp_path, api_double, monkeypatch,
                                                                           database, limit):  # noqa: F811
    """C-H3 (r0:F8): an explicit `--osv-db` (or `--osv`) is the user's own choice, so a lookup limit stays the error
    `dependencies_limit` (exit 2)."""
    fake, _ = api_double
    connect(fake)
    if limit == "packages":
        monkeypatch.setattr(dependencies, "MAX_PACKAGES", 0)
    else:
        from spellwarden_cli import manifest_files

        monkeypatch.setattr(manifest_files, "MAX_MANIFESTS", 0)
    code, report, _ = scan(make_repo, run_cli, tmp_path, "--osv-db", str(database))
    assert code == 2 and [e["code"] for e in report["errors"]] == ["dependencies_limit"]
    assert not [n for n in report["notices"] if n["code"] == "osv_lookup_incomplete"]


def test_c_h3_an_explicit_osv_db_beats_the_policy(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    connect(fake)
    code, report, _ = scan(make_repo, run_cli, tmp_path, "--osv-db", str(tmp_path / "missing"))
    assert posts(fake) == [] and "osv_db_unusable" in {e["code"] for e in report["errors"]} and code == 2


# --- the seam (C-H1) ---------------------------------------------------------------------------------------------------------------

def test_c_h1_the_offline_database_is_a_record_source_and_check_files_reports_packages_and_checked_files(tmp_path, run_cli, monkeypatch,
                                                                                                         database):  # noqa: F811
    from conftest import write_tree

    seen = []
    real = dependencies.check_found  # what `run_phase` calls with the discovery's answer, and `check_files` with a file set

    def spy(found, rules, source, **kwargs):
        check = real(found, rules, source, **kwargs)
        seen.append((type(source).__name__, check))
        return check

    monkeypatch.setattr(dependencies, "check_found", spy)
    root = write_tree(tmp_path / "repo", {"skills/deploy/SKILL.md": SKILL, "package-lock.json": LOCK})
    code, out, _ = run_cli(["scan", str(root), "--format", "json", "--no-telemetry", "--as-of", "2026-12-03",
                            "--osv-db", str(database)])
    report = json.loads(out)
    ((kind, check),) = seen
    assert kind == "OsvDatabase" and callable(osv_db.OsvDatabase.records_many) and code == 1
    assert check.packages == frozenset({("npm", "sw-fixture-left", "1.2.0")})
    assert check.checked_files == frozenset({"package-lock.json"})
    assert check.block == report["dependencies"] and check.block["lookup"] == "offline"
    assert [row.finding.rule_id for row in check.findings] == ["SW-DEP-001"]


def test_c_h1_check_files_over_a_file_set_answers_as_the_scan_of_the_same_files(tmp_path, run_cli, database):  # noqa: F811
    """C-H1 (spec 12.2 E1, hosted spec E1): the public `check_files(paths, read, too_large, rules, source, ...)`, the entry the
    hosted scan calls with its own files, gives the scan's `dependencies` block, findings, `packages` and `checked_files`."""
    from datetime import date

    from conftest import write_tree

    from spellwarden_scan import RuleSet

    files = {"skills/deploy/SKILL.md": SKILL, "package-lock.json": LOCK}
    root = write_tree(tmp_path / "repo", files)
    code, out, _ = run_cli(["scan", str(root), "--format", "json", "--no-telemetry", "--as-of", "2026-12-03",
                            "--osv-db", str(database)])
    report = json.loads(out)
    source = osv_db.OsvDatabase.open(database)
    try:
        check = dependencies.check_files(sorted(files), lambda path: (root / path).read_bytes(), (), RuleSet.baseline(), source,
                                         as_of=date(2026, 12, 3))
    finally:
        source.close()
    assert code == 1 and check.block == report["dependencies"] and check.errors == []
    assert check.packages == frozenset({("npm", "sw-fixture-left", "1.2.0")})
    assert check.checked_files == frozenset({"package-lock.json"})
    assert [row.finding.rule_id for row in check.findings] == [f["rule_id"] for f in report["findings"] if f["rule_id"].startswith("SW-DEP")]


@pytest.mark.parametrize(("name", "said"), [("spellwarden", "spellwarden"), ("offline", "offline"), ("osv.dev", "offline"),
                                            ("another", "offline"), (None, "offline")])
def test_1_36_0_a_source_names_itself_from_the_closed_list_only(database, name, said):  # noqa: F811
    """The report's `lookup` is a closed list: a host's own word is never written, nor `osv.dev`, which would say that the
    names went to OSV.dev."""
    from datetime import date

    from spellwarden_scan import RuleSet

    with_name = osv_db.OsvDatabase.open(database)
    with_name.lookup = name
    try:
        check = dependencies.check_files(["package-lock.json"], lambda _path: LOCK.encode(), (), RuleSet.baseline(), with_name,
                                         as_of=date(2026, 12, 3))
    finally:
        with_name.close()
    assert check.block["lookup"] == said and {row.finding.advisory.lookup for row in check.findings} == {said}


def test_c_h3_without_a_connected_run_or_an_option_no_socket_is_opened(make_repo, run_cli, tmp_path, monkeypatch):
    import socket

    def refuse(*_args, **_kwargs):
        raise AssertionError("a scan with no lookup option and no organisation opened a connection")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    repo = make_repo(tmp_path / "repo", {"skills/deploy/SKILL.md": SKILL, "package-lock.json": LOCK})
    code, out, err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry"])
    assert code == 0, err
    assert "dependencies" not in json.loads(out)

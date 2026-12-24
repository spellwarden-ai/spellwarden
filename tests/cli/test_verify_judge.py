"""What `spellwarden verify` says of one item given the statements that were read: which statement describes it, and whether it is
verified, failed, incomplete, stale, expired, changed, invalid or missing."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest
from attestation_support import SHA_A, SHA_B, TestKey, admission_facts, incomplete_item, item, key_list_bytes, scan_facts, signed_bundle
from reviewed_lines_helpers import LINE, use

from spellwarden_scan import attestation as att

from spellwarden_cli import keylist, verify_judge, verify_output, verify_statements
from spellwarden_cli.identities import Identified
from spellwarden_cli.verify_judge import Options, Row

NOW = datetime(2026, 12, 21, 12, tzinfo=UTC)
HOSTED_ID = "att_k7q2m4x5c3v6b2n5r6t2w3y4za"
SHA_C = "c" * 64


@pytest.fixture(scope="module")
def key() -> TestKey:
    return TestKey()


def identified(kind: str = "skill", subject: str = "skill:skills/deploy", digest: str = SHA_A, name: str = "deploy",
               form: str = "spellwarden-package-v1", **over) -> Identified:
    return Identified(kind, subject, name, digest, form, **over)


def made(key: TestKey, statement: dict, file: str = "s.sigstore.json") -> verify_statements.Statement:
    loaded = verify_statements.Loaded()
    keys = keylist.load_key_list(key_list_bytes(key.entry()))
    verify_statements.read_signed(file, signed_bundle(statement, key), keys, loaded, moment=NOW)
    assert loaded.problems == [], loaded.problems
    return loaded.statements[0]


def scan(key: TestKey, *items: att.ItemFacts, **over) -> verify_statements.Statement:
    """A statement Spellwarden signed for a hosted scan of `items`."""
    return made(key, att.scan_statement(scan_facts(list(items) or None, signer="spellwarden", statement_id=HOSTED_ID, **over)))


def judge(target: Identified, statements=(), problems=(), *, kind: str = "scan", advisory=None, outside=(), head=None,
          **options) -> Row:
    return verify_judge.judge(target, list(statements), list(problems), Options(now=NOW, **options), kind=kind,
                              advisory=advisory, outside=tuple(outside), head=head)


def test_a_clean_statement_for_the_digest_verifies_the_item(key):
    row = judge(identified(), [scan(key, item())])
    assert (row.status, row.reason, row.path, row.statement.signer) == ("verified", None, "skills/deploy", "spellwarden")
    assert verify_output.words(row, "high") == "Verified"


def test_an_item_no_statement_names_is_missing(key):
    assert judge(identified(), [scan(key, item(digest=SHA_B, subject="skill:skills/other", name="other"))]).status == "missing"
    assert judge(identified(), []).status == "missing"


def test_the_same_subject_with_another_digest_is_changed_and_the_suffix_of_a_clash_is_ignored(key):
    stale = scan(key, item(digest=SHA_B))
    assert judge(identified(), [stale]).status == "changed"
    suffixed = scan(key, item(subject="skill:skills/deploy@aaaaaaaaaaaa", digest=SHA_B))
    assert judge(identified(), [suffixed]).status == "changed"


def test_a_hosted_statement_of_another_version_of_a_skill_of_that_name_is_changed(key):
    hosted_other_version = scan(key, item(subject="skill:deploy", digest=SHA_B))  # a hosted subject names the skill, not a path
    assert judge(identified(), [hosted_other_version]).status == "changed"
    other_name = scan(key, item(subject="skill:release", digest=SHA_B, name="release"))
    assert judge(identified(), [other_name]).status == "missing"


def test_the_newest_matching_statement_is_the_one_judged(key):
    older = scan(key, item(), scanned_at="2026-12-10T10:00:00Z")
    newer = scan(key, item(open_counts={"critical": 0, "high": 2, "medium": 0, "low": 0}, result="findings",
                           rules=[("SW-SKL-001", "high", 2)]), scanned_at="2026-12-20T10:00:00Z")
    row = judge(identified(), [older, newer])
    assert row.status == "failed" and row.statement is newer


@pytest.mark.parametrize(("level", "status"), [("critical", "verified"), ("high", "failed"), ("medium", "failed"),
                                               ("low", "failed"), ("never", "verified")])
def test_findings_at_or_above_fail_on_fail_the_item(key, level, status):
    counts = {"critical": 0, "high": 1, "medium": 0, "low": 0}
    statement = scan(key, item(result="findings", open_counts=counts, rules=[("SW-SKL-001", "high", 1)]))
    row = judge(identified(), [statement], fail_on=level)
    assert row.status == status
    if status == "failed":
        assert verify_output.words(row, level) == f"Findings at or above {level}"


def test_accepted_findings_count_unless_they_are_trusted(key):
    counts = {"critical": 0, "high": 1, "medium": 0, "low": 0}
    statement = scan(key, item(result="findings", accepted_counts=counts, accepted_rules=[("SW-SKL-001", "high", 1)]))
    failed = judge(identified(), [statement])
    assert failed.status == "failed" and failed.including_accepted
    assert verify_output.words(failed, "high") == "Findings at or above high including findings a baseline accepts"
    assert judge(identified(), [statement], trust_accepted=True).status == "verified"


def test_reviewed_findings_the_scanner_does_not_list_are_counted_and_listed_ones_are_not(key, monkeypatch):
    counts = {"critical": 0, "high": 1, "medium": 0, "low": 0}
    reviewed = item(result="findings", reviewed_counts=counts, reviewed=[("RL-0001", "SW-SKL-001", "high", 1)])
    statement = scan(key, reviewed)
    use(monkeypatch, LINE)  # the scanner's list holds RL-0001 for SW-SKL-001
    assert judge(identified(), [statement]).status == "verified"
    use(monkeypatch)  # a list that does not
    row = judge(identified(), [statement])
    assert row.status == "failed"
    assert [code for code, _text in row.notices] == ["reviewed_not_known"]
    assert row.notices[0][1] == ("The attestation for skills/deploy accepts 1 finding on reviewed lines that this scanner does not "
                                 "list (RL-0001). It is counted.")


def test_an_incomplete_item_is_incomplete_whatever_else(key):
    statement = scan(key, incomplete_item("skill:skills/deploy", SHA_A))
    row = judge(identified(), [statement], fail_on="never")
    assert row.status == "incomplete" and verify_output.words(row, "high") == "Not read in full: not a pass"


def test_a_statement_older_than_the_age_or_made_with_older_rules_is_stale(key):
    old = scan(key, item(), scanned_at="2026-11-01T10:00:00Z")
    assert judge(identified(), [old]).status == "stale"
    assert judge(identified(), [old], max_age=90).status == "verified"
    current = scan(key, item())
    assert judge(identified(), [current], rules_floor=(2026, 12, 21)).status == "stale"
    assert judge(identified(), [current], rules_floor=(2026, 12, 20)).status == "verified"


def test_a_statement_that_was_refused_and_names_the_digest_makes_the_item_invalid():
    problem = verify_statements.Problem("bad.sigstore.json", "bad_signature", frozenset({SHA_A}))
    row = judge(identified(), [], [problem])
    assert (row.status, row.reason) == ("invalid", "bad_signature")
    assert verify_output.words(row, "high") == "Attestation not valid: the signature does not match"


def test_only_the_signer_asked_for_counts(key):
    statement = scan(key, item())
    assert judge(identified(), [statement], signer="ci").status == "missing"
    assert judge(identified(), [statement], signer="spellwarden").status == "verified"


def test_a_remote_server_without_a_probe_matches_the_statement_of_its_probed_tool_list(key):
    server = identified("mcp-server", "mcp-server:" + SHA_A, "tools", SHA_A, "spellwarden-server-v1", identity=SHA_A)
    probed = item("mcp-server:" + SHA_C, SHA_C, kind="mcp-server", name="tools", digest_form="spellwarden-tools-v1", identity=SHA_A)
    row = judge(server, [scan(key, probed)])
    assert row.status == "verified" and [code for code, _text in row.notices] == ["tools_not_compared"]


def test_a_probed_server_whose_tools_changed_is_changed_and_one_with_another_identity_is_missing(key):
    probed_now = identified("mcp-server", "mcp-server:" + SHA_A, "tools", SHA_B, "spellwarden-tools-v1", identity=SHA_A,
                            tools={"read": [], "complete": {}})
    before = item("mcp-server:" + SHA_A, SHA_C, kind="mcp-server", name="tools", digest_form="spellwarden-tools-v1", identity=SHA_A)
    assert judge(probed_now, [scan(key, before)]).status == "changed"
    elsewhere = item("mcp-server:" + SHA_B, SHA_C, kind="mcp-server", name="tools", digest_form="spellwarden-tools-v1", identity=SHA_B)
    unprobed = identified("mcp-server", "mcp-server:" + SHA_A, "tools", SHA_A, "spellwarden-server-v1", identity=SHA_A)
    assert judge(unprobed, [scan(key, elsewhere)]).status == "missing"


def test_content_the_scan_did_not_judge_is_noticed(key):
    statement = scan(key, item(notices=[("front_matter_limit", "content"), ("probe_skipped", "remote")]))
    assert judge(identified(), [statement]).notices == [
        ("content_not_judged", "The attestation says the scan did not judge 1 part of skills/deploy (front_matter_limit)."),
        ("attested_remote_not_read", "The attestation says 1 remote check of skills/deploy did not run to the end (probe_skipped).")]


def test_a_server_the_scan_judged_in_part_is_noticed(key):
    row = judge(identified(), [scan(key, item(notices=[("probe_not_judged", "remote")]))])
    assert (row.status, row.reason) == ("verified", None) and row.notices == [
        ("attested_remote_not_read", "The attestation says 1 remote check of skills/deploy did not run to the end (probe_not_judged).")]


def test_a_tool_list_the_server_sent_only_in_part_is_noticed_and_changes_no_status(key):
    """1.46.0: the statement says so (`tools.complete`), and `verify` printed `verified` without a word."""
    tools = {"read": ["prompts", "tools"], "complete": {"prompts": True, "tools": False}, "kind_hashes": {"prompts": SHA_B, "tools": SHA_C}}
    entry = item("mcp-server:" + SHA_A, SHA_C, kind="mcp-server", name="tools", digest_form="spellwarden-tools-v1", identity=SHA_A,
                 tools=tools, notices=[("probe_list_incomplete", "remote"), ("osv_not_looked_up", "remote")])
    server = identified("mcp-server", "mcp-server:" + SHA_A, SHA_C, "tools", "spellwarden-tools-v1", identity=SHA_A, tools=tools)
    row = judge(server, [scan(key, entry)])
    assert row.status == "verified" and row.notices == [
        ("attested_remote_not_read", f"The attestation says 2 remote checks of {row.path} did not run to the end (osv_not_looked_up, "
                                     "probe_list_incomplete)."),
        ("attested_tools_incomplete", f"The attestation covers lists the server of {row.path} sent only in part (tools).")]


@pytest.mark.parametrize("number, text", [(1, "holds 1 file the"), (2, "holds 2 files the")])
def test_files_beside_the_digest_are_counted_in_words(key, number, text):
    outside = tuple(f"x{i}.pyc" for i in range(number))
    row = verify_judge.judge(identified(), [scan(key, item())], [], verify_judge.Options(now=NOW), kind="scan", advisory=None,
                             outside=outside, head=None)
    assert row.status == "changed" and text in dict(row.notices)["files_outside_digest"]


@pytest.mark.parametrize("found, level, text, fails", [
    ([("A.md", "high", True)], "high", "1 open finding in content no attestation covers by digest, such as instruction files and hooks "
                                       "(A.md). It is at or above high, so the run fails.", True),
    ([("A.md", "high", True), ("A.md", "low", True)], "high", "2 open findings in content no attestation covers by digest, such as "
     "instruction files and hooks (A.md). 1 of them is at or above high, so the run fails.", True),
    ([("A.md", "high", True), ("B.md", "critical", True)], "high", "(A.md, B.md). 2 of them are at or above high, so the run fails.", True),
    ([("A.md", "medium", True)], "high", "hooks (A.md).", False),
    ([("A.md", "critical", True)], "never", "hooks (A.md).", False),
    ([("agent", "critical", False)], "low", "hooks (agent).", False),
    ([(f"{i}.md", "low", True) for i in range(7)], "high", "(0.md, 1.md, 2.md, 3.md, 4.md and 2 more).", False),
])
def test_findings_outside_every_item(found, level, text, fails):
    said, failing = verify_judge.outside_message(found, level)
    assert said.startswith("The scan also found ") and said.endswith(text) and failing is fails


@pytest.mark.parametrize("found, accepted, text, fails", [
    ([("A.md", "high", True)], 1, "1 finding in content no attestation covers by digest, such as instruction files and hooks (A.md). It "
     "is at or above high, so the run fails. It is accepted in the folder's own baseline, which counts only with --trust-accepted.", True),
    ([("A.md", "low", True), ("B.md", "low", True)], 1, "(A.md, B.md). 1 of them is accepted in the folder's own baseline, which counts "
     "only with --trust-accepted.", False),
    ([("A.md", "low", True), ("B.md", "low", True)], 2, "(A.md, B.md). 2 of them are accepted in the folder's own baseline, which counts "
     "only with --trust-accepted.", False),
])
def test_what_the_folders_own_baseline_accepts_is_said(found, accepted, text, fails):
    said, failing = verify_judge.outside_message(found, "high", accepted)
    assert said.startswith("The scan also found ") and said.endswith(text) and failing is fails


def test_a_statement_checked_outside_spellwarden_made_at_another_commit_is_still_accepted():
    run = {"where": "github", "repository": "github.com/acme/app", "commit": "a" * 40}
    loaded = verify_statements.Loaded()
    verify_statements.read_trusted("gh.json", __import__("json").dumps(
        [{"verificationResult": {"statement": att.scan_statement(scan_facts(run=run))}}]).encode(), loaded, moment=NOW)
    (statement,) = loaded.statements
    row = judge(identified(), [statement], head="b" * 40)
    assert row.status == "verified"
    assert [code for code, _text in row.notices] == ["attested_at_other_commit"]
    assert "aaaaaaaaaaaa" in row.notices[0][1]
    assert judge(identified(), [statement], head="a" * 40).notices == []


def test_an_advisory_that_lists_the_content_fails_it_at_any_level_but_never(key):
    statement = scan(key, item())
    row = judge(identified(), [statement], advisory="SPW-2026-0001")
    assert row.status == "failed" and [code for code, _text in row.notices] == ["advisory_lists_content"]
    assert "SPW-2026-0001" in row.notices[0][1]
    assert judge(identified(), [statement], advisory="SPW-2026-0001", fail_on="never").status == "verified"
    assert judge(identified(), [statement], advisory="SPW-2026-0001", fail_on="critical").status == "failed"


def test_files_the_digest_does_not_cover_make_a_verified_item_changed(key):
    names = [f"scripts/run{number}.py" for number in range(23)]
    row = judge(identified(folder="skills/deploy"), [scan(key, item())], outside=names)
    assert row.status == "changed" and row.files_outside == tuple(names)
    code, text = row.notices[0]
    assert code == "files_outside_digest" and "holds 23 files" in text and "and 3 more" in text and "scripts/run19.py" in text
    assert "scripts/run20.py" not in text


def test_files_outside_do_not_change_an_item_that_has_no_statement():
    assert judge(identified(folder="skills/deploy"), [], outside=["x.py"]).status == "missing"


def test_what_a_digest_does_not_count_is_not_a_file_beside_it(tmp_path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / ".DS_Store").write_bytes(b"\0")
    (tmp_path / "only-junk").mkdir()
    (tmp_path / "only-junk" / ".DS_Store").write_bytes(b"\0")
    (tmp_path / ".spellwarden").mkdir()
    (tmp_path / ".spellwarden" / "lock.json").write_text("{}")
    (tmp_path / "mixed").mkdir()
    (tmp_path / "mixed" / ".DS_Store").write_bytes(b"\0")
    (tmp_path / "mixed" / "run.sh").write_text("x")
    package = identified(folder="skills/deploy", nested=("skills/deploy/inner",))
    listed = [".DS_Store", "scripts/.DS_Store", "only-junk/", ".spellwarden/", "__MACOSX/", "inner/", "inner/x.md", "mixed/",
              "run.cpython.pyc", ".spellwarden/other.json"]
    assert verify_judge.outside_digest(listed, package, str(tmp_path)) == ("mixed/", "run.cpython.pyc", ".spellwarden/other.json")
    top = identified(folder=".", nested=("inner",))
    assert verify_judge.outside_digest(["inner/", "a.txt"], top, str(tmp_path)) == ("a.txt",)


def test_the_package_of_crlf_files_matches_the_statement_of_its_lf_form_only_as_changed(key):
    package = identified(digest=SHA_B, folder="skills/deploy", lf_digest=SHA_A)
    statement = scan(key, item())  # the statement holds SHA_A, the LF form
    row = judge(package, [statement])
    verify_judge.line_endings(row, package, [statement], Options(now=NOW))
    assert row.status == "changed" and [code for code, _text in row.notices] == ["line_endings_differ"]


def test_an_admission_for_the_organisation_verifies_until_it_ends_and_names_the_slug_and_id(key):
    admitted = made(key, att.admission_statement(admission_facts(subject="skill:deploy")))
    options = {"kind": "admission", "org": "acme", "require": "admission"}
    row = judge(identified(), [admitted], **options)
    assert row.status == "verified"
    line = verify_output.text(verify_output.Result("1", "2026-12-21", "admission", "acme", (), False, "high", [row]))
    assert "organisation acme (6dc89b734bdb798bbd33)" in line and "Acme" not in line
    later = Options(now=datetime(2026, 12, 28, tzinfo=UTC), org="acme", require="admission")
    assert verify_judge.judge(identified(), [admitted], [], later, kind="admission", advisory=None, outside=(), head=None
                              ).status == "expired"
    assert judge(identified(), [admitted], kind="admission", org="other", require="admission").status == "missing"


def test_an_admission_by_allow_entry_is_said_to_be_one(key):
    facts = admission_facts(basis="allow_entry", policy=None, allow={"until": "2026-12-27"}, subject="skill:deploy",
                            facts={"scan_statement_id": None, "open_counts": None})
    row = judge(identified(), [made(key, att.admission_statement(facts))], kind="admission", org="acme", require="admission")
    assert row.status == "verified" and [code for code, _text in row.notices] == ["admitted_by_allow_entry"]


def test_which_items_an_admission_covers():
    options = Options(require="admission", gate=("plugins",))
    assert [verify_judge.covered(identified(kind), options) for kind in (
        "skill", "mcp-server", "mcp-command", "plugin", "marketplace", "plugin-dir", "agent-card", "upload")] == [
        True, True, False, True, True, False, False, False]
    assert verify_judge.covered(identified("mcp-command"), Options(gate=("stdio",)))


def test_the_worse_of_two_kinds_decides():
    failed = Row("skill", "p", "n", SHA_A, "failed")
    missing = Row("skill", "p", "n", SHA_A, "missing")
    verified = Row("skill", "p", "n", SHA_A, "verified")
    assert verify_judge.worse(missing, failed) is failed and verify_judge.worse(verified, missing) is missing
    assert [verify_judge.EXIT[status] for status in ("incomplete", "invalid", "failed", "missing", "verified", "not_gated")] == [
        2, 2, 1, 3, 0, 0]


def test_the_exit_code_is_the_worst_by_two_over_one_over_three():
    def result(*statuses: str, errors=()) -> verify_output.Result:
        return verify_output.Result("1", "2026-12-21", "scan", None, (), False, "high",
                                    [Row("skill", "p", "n", SHA_A, status) for status in statuses], errors=list(errors))

    assert result("verified", "not_gated").exit_code() == 0
    assert result("verified", "missing", "changed").exit_code() == 3
    assert result("missing", "failed").exit_code() == 1
    assert result("missing", "failed", "invalid").exit_code() == 2
    assert result("verified", errors=[("x", "", "m")]).exit_code() == 2
    assert result("unidentified").exit_code() == 3

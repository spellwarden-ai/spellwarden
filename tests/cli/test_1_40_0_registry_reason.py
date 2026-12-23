"""Engine 1.40.0: the registry's reason for a server it does not admit. The check answer may carry `not_admitted_reason` on a
server; the one code the scanner knows is `unreachable` (Spellwarden's latest scan of the server could not reach it). Each such
server is named in one notice, and its item in the report's registry block carries the code. The SW-REG-002 finding, the exit
code and the request link are what they were; a value other than `unreachable`, or the member on any other list, is ignored."""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from conftest import CHECK_PATH, scan_json
from test_connected_gate import DASH, base_repo, block, check_answer, codes, env_of, mcp, regs, serve

from spellwarden_cli import connected
from spellwarden_cli.report import NOTICE_CODES

TEMPLATE = f"{DASH}/mcp-servers?add=1&url="
SCHEMA = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
FIVE = {f"srv{n}": {"url": f"https://mcp.example.com/{n}"} for n in range(1, 6)}


def with_reasons(answer: dict, *reasons) -> dict:
    """`answer` with `not_admitted_reason` set on its servers in order; `None` leaves the member out of that entry."""
    for entry, reason in zip(answer["servers"], reasons, strict=False):
        if reason is not None:
            entry["not_admitted_reason"] = reason
    return answer


def notice_of(report: dict) -> list[str]:
    return [entry["message"] for entry in report["notices"] if entry["code"] == "registry_server_unreachable"]


def run(make_repo, run_cli, tmp_path, fake, servers: dict, answer: dict):
    repo = base_repo(make_repo, tmp_path, {".mcp.json": mcp(servers)})
    serve(fake, answer)
    return scan_json(run_cli, repo, env_of())


def test_the_code_is_a_notice_code_and_the_text_is_plain():
    assert NOTICE_CODES[NOTICE_CODES.index("registry_server_unreachable") + 1] == "archive_not_read"
    for names in (["docs"], ["a", "b"]):
        text = connected.unreachable_notice([_server(name) for name in names]).message
        assert not any(mark in text for mark in "!\u2013\u2014") and text.startswith("The private registry does not admit ")


def _server(name: str, reason: str | None = "unreachable", admitted: bool = False) -> connected._Candidate:
    candidate = connected._Candidate("server", ".mcp.json", 1, name, f".mcp.json#{name}")
    candidate.admitted, candidate.not_admitted_reason = admitted, reason
    return candidate


def test_one_server_gets_the_singular_text():
    notice = connected.unreachable_notice([_server("docs")])
    assert notice.code == "registry_server_unreachable" and notice.path == ""
    assert notice.message == ("The private registry does not admit docs, because Spellwarden's latest scan could not reach it. "
                              "Scan it again in Spellwarden when it answers, or wait for the daily check.")


def test_several_servers_get_the_plural_text_with_at_most_three_names_and_a_count():
    two = connected.unreachable_notice([_server("a"), _server("b")]).message
    assert two == ("The private registry does not admit a, b, because Spellwarden's latest scans could not reach them. "
                   "Scan them again in Spellwarden when they answer, or wait for the daily check.")
    five = connected.unreachable_notice([_server(f"s{n}") for n in range(5)]).message
    assert "does not admit s0, s1, s2 and 2 more, because" in five and "s3" not in five
    four = connected.unreachable_notice([_server(f"s{n}") for n in range(4)]).message
    assert "does not admit s0, s1, s2 and 1 more, because" in four


def test_a_name_is_masked_and_cut_to_forty_characters():
    long = connected.unreachable_notice([_server("n" * 100)]).message
    assert f"admit {'n' * 40}, because" in long
    secret = "Bearer " + "Zq7Wv3Kp" * 4
    shown = connected.unreachable_notice([_server(secret)]).message
    assert "Zq7Wv3Kp" not in shown


def test_only_a_server_that_is_not_admitted_with_the_code_is_named():
    assert connected.unreachable_notice([_server("a", reason=None), _server("b", admitted=True), _server("c", reason="other")]) is None
    plain = connected._Candidate("stdio", ".mcp.json", 1, "x", "i")
    plain.admitted, plain.not_admitted_reason = False, "unreachable"
    assert connected.unreachable_notice([plain]) is None


def test_the_scan_names_the_unreachable_servers_once_and_the_items_carry_the_code(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    answer = with_reasons(check_answer(skills=[None, None], servers=[TEMPLATE, TEMPLATE, None], stdio=[], plugins=[None], marketplaces=[None]),
                          "unreachable", "unreachable")
    code, report, _, err = run(make_repo, run_cli, tmp_path, fake, {n: FIVE[n] for n in ("srv1", "srv2", "srv3")}, answer)
    assert code == 1, err
    (message,) = notice_of(report)
    assert "does not admit srv1, srv2, because Spellwarden's latest scans could not reach them" in message
    items = {item["name"]: item for item in block(report)["items"] if item["kind"] == "server"}
    assert items["srv1"]["not_admitted_reason"] == items["srv2"]["not_admitted_reason"] == "unreachable"
    assert "not_admitted_reason" not in items["srv3"] and items["srv3"]["admitted"] is True
    assert [f["rule_id"] for f in regs(report)] == ["SW-REG-002", "SW-REG-002"]  # the finding is what it was
    assert all(items[n]["request_url"] for n in ("srv1", "srv2"))
    jsonschema.validate(report, SCHEMA)


def test_five_servers_name_three_and_count_two(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    answer = with_reasons(check_answer(skills=[None, None], servers=[TEMPLATE] * 5, stdio=[], plugins=[None], marketplaces=[None]),
                          *["unreachable"] * 5)
    _, report, _, _ = run(make_repo, run_cli, tmp_path, fake, FIVE, answer)
    (message,) = notice_of(report)
    assert "does not admit srv1, srv2, srv3 and 2 more, because" in message and "srv4" not in message


@pytest.mark.parametrize("reason", ["other", "Unreachable", "", 3, None, ["unreachable"], {"x": 1}, "unreachable "])
def test_a_reason_the_scanner_does_not_know_is_ignored(reason, make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    answer = check_answer(skills=[None, None], servers=[TEMPLATE], stdio=[], plugins=[None], marketplaces=[None])
    answer["servers"][0]["not_admitted_reason"] = reason
    code, report, _, _ = run(make_repo, run_cli, tmp_path, fake, {"srv1": FIVE["srv1"]}, answer)
    assert code == 1 and notice_of(report) == []
    assert all("not_admitted_reason" not in item for item in block(report)["items"])
    assert [f["rule_id"] for f in regs(report)] == ["SW-REG-002"]


def test_the_member_on_an_admitted_server_or_another_list_is_ignored(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    answer = check_answer(skills=[None, None], servers=[None], stdio=[], plugins=[None], marketplaces=[None])
    answer["servers"][0]["not_admitted_reason"] = "unreachable"
    answer["skills"][0]["not_admitted_reason"] = "unreachable"
    code, report, _, _ = run(make_repo, run_cli, tmp_path, fake, {"srv1": FIVE["srv1"]}, answer)
    assert code == 0 and notice_of(report) == [] and "registry_server_unreachable" not in codes(report["notices"])
    assert all("not_admitted_reason" not in item for item in block(report)["items"])


def test_a_server_the_registry_does_not_admit_without_a_reason_is_what_it_was(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    answer = check_answer(skills=[None, None], servers=[TEMPLATE], stdio=[], plugins=[None], marketplaces=[None])
    code, report, _, _ = run(make_repo, run_cli, tmp_path, fake, {"srv1": FIVE["srv1"]}, answer)
    assert code == 1 and notice_of(report) == []
    assert [f["rule_id"] for f in regs(report)] == ["SW-REG-002"]
    assert len([r for r in fake.requests if r[1] == CHECK_PATH]) == 1


def test_the_report_schema_names_the_reason_and_the_upload_table_needs_no_row():
    item = SCHEMA["$defs"]["connected"]["properties"]["registry"]["oneOf"][1]["properties"]["items"]["items"] \
        if "connected" in SCHEMA.get("$defs", {}) else None
    text = json.dumps(SCHEMA)
    assert '"not_admitted_reason": {"const": "unreachable"' in text and (item is None or "not_admitted_reason" in item["properties"])

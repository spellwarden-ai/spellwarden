"""Engine 1.41.0, AWS AgentCore Policy export: the planner's `plan` and `check` commands, run on the generated source."""
from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
import sys

import cedarpy
import pytest
from agentcore_support import (
    ARN, MIXED_DENIED, MIXED_NAMES, OTHER_ARN, load_planner, pack_with, pack_without_gw_006, plan, planner_source, run, tools_file, written,
)

from spellwarden_scan.exports.hooks import MCP_VERBS

GATEWAY_HASH = hashlib.sha256(ARN.encode()).hexdigest()[:16]


@pytest.fixture(scope="module")
def planner():
    return load_planner()


def policies(folder) -> dict[str, str]:
    return {path.stem: path.read_text(encoding="ascii") for path in sorted((folder / "policies").glob("*.cedar"))}


def decisions(folder, names, permit: bool) -> dict[str, str]:
    text = "\n".join(policies(folder).values())
    if permit:
        text += "\npermit(principal, action, resource is AgentCore::Gateway);"
    answers = {}
    for name in names:
        request = {"principal": 'AgentCore::OAuthUser::"u"', "action": f'AgentCore::Action::{json.dumps(name)}',
                   "resource": f'AgentCore::Gateway::"{ARN}"', "context": {}}
        answers[name] = "deny" if cedarpy.is_authorized(request, text, "[]").decision == cedarpy.Decision.Deny else "allow"
    return answers


def test_every_placeholder_is_filled_and_the_source_is_python_3_8_standard_library_only():
    source = planner_source()
    assert not re.search(r"__(PACK|VERSION|BUILT|VERBS)__", source) and source.isascii()
    tree = ast.parse(source, feature_version=(3, 8))
    roots = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    roots |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
    assert roots <= set(sys.stdlib_module_names) and "spellwarden_scan" not in roots
    assert not any(isinstance(node, ast.Match) for node in ast.walk(tree)) and "removeprefix" not in source


def test_a_pack_named_like_a_placeholder_or_with_quotes_backslashes_and_astral_characters_gives_a_planner_that_runs(tmp_path):
    name = '__VERBS__ "q" \\ \U0001f600 \x1b[31m'
    source = planner_source(pack_with(name=name))
    path = tmp_path / "planner.py"
    path.write_text(source, encoding="ascii")
    done = subprocess.run([sys.executable, "-I", str(path), "--help"], capture_output=True, text=True, encoding="utf-8")
    assert done.returncode == 0 and "\x1b" not in done.stdout and "\\U0001f600" in done.stdout.replace("\n", "")
    assert source.count("VERBS = [") == 1 and ascii(name) in source


def test_the_planner_denies_exactly_the_names_the_verb_rule_reads_on_the_tool_part_in_any_case(planner, tmp_path):
    code, out, _err = plan(planner, tmp_path, MIXED_NAMES)
    assert code == 0
    assert written(tmp_path / "out")["denied"] == MIXED_DENIED
    assert "Docs___undeleted_items" not in out and "deny 'Docs___delete_page'" in out
    assert len(MCP_VERBS) == 10


def test_cedar_denies_each_denied_name_and_allows_every_other_with_the_permit_and_denies_all_without(planner, tmp_path):
    plan(planner, tmp_path, MIXED_NAMES)
    answers = decisions(tmp_path / "out", MIXED_NAMES, permit=True)
    assert [name for name, answer in answers.items() if answer == "deny"] == [n for n in MIXED_NAMES if n in MIXED_DENIED]
    assert set(decisions(tmp_path / "out", MIXED_NAMES, permit=False).values()) == {"deny"}


def test_statements_are_packed_first_fit_in_sorted_order_under_the_size_aws_takes(planner, tmp_path):
    names = [f"Big___delete_{n:05d}_" + "x" * 900 for n in range(40)] + ["Ok___read"]
    assert plan(planner, tmp_path, names)[0] == 0
    document = written(tmp_path / "out")
    assert document["denied"] == sorted(name for name in names if "delete" in name) and len(document["statements"]) > 1
    assert [action for group in document["statements"] for action in group] == document["denied"]
    texts = policies(tmp_path / "out")
    assert len(texts) == len(document["statements"])
    sizes = [planner.policy_size(ARN, group) for group in document["statements"]]
    assert max(sizes) <= 9500 < min(sizes[:-1]) + planner.action_size(names[0])
    assert all(re.fullmatch(rf"SwGw006{GATEWAY_HASH}P[0-9a-f]{{23}}", name) and len(name) <= 48 for name in texts)
    assert all(name.endswith("P" + hashlib.sha256(text.rstrip("\n").encode()).hexdigest()[:23]) for name, text in texts.items())
    assert all(text.startswith("forbid(principal, action in [AgentCore::Action::") for text in texts.values())


def test_a_policy_of_one_tool_names_it_with_equals_and_one_of_more_with_a_list(planner, tmp_path):
    plan(planner, tmp_path, ["A___delete_one"], out="one")
    plan(planner, tmp_path, ["A___delete_one", "A___delete_two"], out="two")
    [one], [two] = policies(tmp_path / "one").values(), policies(tmp_path / "two").values()
    assert ' action == AgentCore::Action::"A___delete_one"' in one and ' action in [AgentCore::Action::"A___delete_one", ' in two


def test_two_gateways_give_disjoint_names_one_gateway_the_same_and_a_plan_of_another_is_refused(planner, tmp_path):
    code, out, _ = plan(planner, tmp_path, MIXED_NAMES, out="one")
    plan(planner, tmp_path, MIXED_NAMES, arn=OTHER_ARN, out="two")
    plan(planner, tmp_path, MIXED_NAMES, out="again")
    one, two, again = (written(tmp_path / n) for n in ("one", "two", "again"))
    assert set(policies(tmp_path / "one")).isdisjoint(policies(tmp_path / "two")) and policies(tmp_path / "one") == policies(tmp_path / "again")
    assert one["stack_name"] == f"spellwarden-agentcore-{GATEWAY_HASH}" == again["stack_name"] != two["stack_name"]
    assert f"Stack name: spellwarden-agentcore-{GATEWAY_HASH}" in out and out.rstrip().endswith("(README steps 4 to 6).")
    code, _out, err = plan(planner, tmp_path, MIXED_NAMES, "--previous", str(tmp_path / "two" / "plan.json"), out="mixed")
    assert code == 2 and ARN in err and OTHER_ARN in err and not (tmp_path / "mixed").exists()


def test_previous_denials_are_kept_when_the_new_list_omits_them_and_the_plan_records_what_was_read(planner, tmp_path):
    plan(planner, tmp_path, ["A___delete_one", "A___read", "B___drop_two"], out="first")
    code, out, _err = plan(planner, tmp_path, ["A___read", "C___purge_three"], "--previous", str(tmp_path / "first" / "plan.json"),
                            "--accept-removed", out="second")
    document = written(tmp_path / "second")
    assert code == 0 and document["denied"] == ["A___delete_one", "B___drop_two", "C___purge_three"]
    assert "Nothing is denied yet" not in out and "its denials stay in force until you deploy this template" in out
    assert document["tools_seen"] == ["A___read", "C___purge_three"] and document["tools_read"] == 2
    assert document["tools_sha256"] == hashlib.sha256(json.dumps(["A___read", "C___purge_three"], separators=(",", ":")).encode()).hexdigest()
    assert document["accepted_removed"] == [] and document["schema"] == 1 and document["built"] == "2026-12-20T10:00:00Z"
    assert document["stack_name"].endswith(GATEWAY_HASH) and document["allow_empty"] is False and document["forgotten"] == []


def stack_policies(folder):
    resources = json.loads((folder / "template.yaml").read_text(encoding="ascii"))["Resources"]
    return {key: value for key, value in resources.items() if key.startswith("SwGw006P")}


def test_a_new_denial_goes_into_a_policy_of_its_own_and_no_deployed_policy_changes(planner, tmp_path):
    # AWS refuses any change to a policy that names a tool the gateway no longer has, and the failed update cannot be undone.
    names = [f"T___delete_{n:04d}_" + "y" * 700 for n in range(58)]
    plan(planner, tmp_path, names, out="first")
    first, older = written(tmp_path / "first"), stack_policies(tmp_path / "first")
    assert len(first["statements"]) >= 4
    extra = ["T___delete_0000b_" + "y" * 700, "U___delete_new"]  # the first sorts into the middle of the first statement
    code, _out, _err = plan(planner, tmp_path, extra, "--previous", str(tmp_path / "first" / "plan.json"), "--accept-removed", out="second")
    second, newer = written(tmp_path / "second"), stack_policies(tmp_path / "second")
    assert code == 0 and second["statements"] == [*first["statements"], extra]
    assert {key: newer[key] for key in older} == older and len(newer) == len(older) + 1
    assert second["denied"] == sorted([*names, *extra])


def test_a_lifted_denial_replaces_its_policy_under_another_name_and_leaves_the_others(planner, tmp_path):
    names = [f"T___delete_{n:04d}_" + "y" * 700 for n in range(30)]
    plan(planner, tmp_path, names, out="first")
    first, older = written(tmp_path / "first"), stack_policies(tmp_path / "first")
    plan(planner, tmp_path, ["T___read"], "--previous", str(tmp_path / "first" / "plan.json"), "--forget", names[0], "--accept-removed", out="second")
    second, newer = written(tmp_path / "second"), stack_policies(tmp_path / "second")
    assert second["statements"] == [first["statements"][0][1:], *first["statements"][1:]]
    gone, added = set(older) - set(newer), set(newer) - set(older)
    assert len(gone) == len(added) == 1 and all(newer[key] == older[key] for key in set(older) & set(newer))
    assert older[gone.pop()]["Properties"]["Name"] != newer[added.pop()]["Properties"]["Name"]


def test_the_list_refusals_exit_2_naming_the_limit_and_write_nothing(planner, tmp_path):
    def refused(message, *extra, tools=None):
        out = tmp_path / "refused"
        if tools is not None:
            (tmp_path / "t.json").write_bytes(tools if isinstance(tools, bytes) else json.dumps(tools).encode())
        code, _o, err = run(planner, "plan", "--gateway-arn", ARN, "--tools", str(tmp_path / "t.json"), "--out", str(out), *extra)
        assert code == 2 and message in err, err
        assert not out.exists()

    refused("is not JSON", tools=b"{not json")
    refused("no tools list", tools={"nothing": []})
    refused("tool without a name", tools={"tools": [{"description": "x"}]})
    refused("still has a nextCursor", tools={"result": {"tools": [], "nextCursor": "c"}})
    refused("is an error from the gateway", tools=[{"result": {"tools": []}}, {"error": {"code": -1, "message": "boom"}}])
    refused("while listing", tools={"result": {"tools": [{"name": "A___x"}], "_meta": {"skippedTargets": [
        {"name": "T1", "reason": "TIMEOUT", "message": "x"}]}}})
    # the form the service sent on 20 December 2026
    for target, name in (({"targetId": "EYXLERHPOE", "targetName": "Broken"}, "Broken"), ({"targetId": "EYXLERHPOE"}, "EYXLERHPOE"), ({}, "without a name")):
        refused(name, tools={"result": {"tools": [], "_meta": {"skippedTargets": [{**target, "reason": "TARGET_ERROR", "message": "HTTP 401"}]}}})
    refused("tool list is empty", tools={"tools": []})
    refused("tool name of 1025 characters", tools={"tools": [{"name": "A___" + "x" * 1021}]})
    refused("control, format or non-ASCII", tools={"tools": [{"name": "A___delete\x01"}]})
    code, _o, err = run(planner, "plan", "--gateway-arn", ARN + "\n", "--tools", str(tmp_path / "t.json"), "--out", str(tmp_path / "o"))
    assert code == 2 and "is not a gateway ARN" in err and not (tmp_path / "o").exists()
    big = tmp_path / "big.json"
    with big.open("wb") as handle:
        handle.truncate(64 * 1024 * 1024 + 1)
    code, _o, err = run(planner, "plan", "--gateway-arn", ARN, "--tools", str(big), "--out", str(tmp_path / "o"))
    assert code == 2 and "over the limit of 64 MiB" in err
    many = {"tools": [{"name": f"A___t{n}"} for n in range(100_001)]}
    refused("more than 100000 tools", tools=many)
    code, _o, err = run(planner, "plan", "--gateway-arn", ARN, "--tools", str(tmp_path / "missing.json"), "--out", str(tmp_path / "o"))
    assert code == 2 and "could not be read" in err


def test_an_empty_list_passes_with_allow_empty_and_the_plan_says_so(planner, tmp_path):
    assert plan(planner, tmp_path, [])[0] == 2
    assert plan(planner, tmp_path, [], "--allow-empty")[0] == 0
    assert written(tmp_path / "out")["allow_empty"] is True and written(tmp_path / "out")["denied"] == []


def test_a_tool_the_last_list_had_that_is_gone_and_not_denied_is_lost_until_accepted(planner, tmp_path):
    plan(planner, tmp_path, ["A___read", "A___write", "B___delete_x"], out="first")
    previous = str(tmp_path / "first" / "plan.json")
    code, _out, err = plan(planner, tmp_path, ["B___delete_x"], "--previous", previous, out="second")
    assert code == 2 and "were in the last list and are not in this one" in err and "2 tools" in err and not (tmp_path / "second").exists()
    assert plan(planner, tmp_path, ["B___delete_x"], "--previous", previous, "--accept-removed", out="third")[0] == 0
    assert written(tmp_path / "third")["accepted_removed"] == ["A___read", "A___write"]
    assert plan(planner, tmp_path, ["A___read", "A___write"], "--previous", previous, out="fourth")[0] == 0


def test_the_lost_tools_are_named_up_to_20_with_the_count(planner, tmp_path):
    plan(planner, tmp_path, [f"A___read_{n:02d}" for n in range(25)], out="first")
    code, _out, err = plan(planner, tmp_path, ["A___x"], "--previous", str(tmp_path / "first" / "plan.json"), out="second")
    assert code == 2 and "25 tools" in err and err.count("A___read_") == 20 and "..." in err


def test_a_previous_plan_that_is_not_whole_is_refused(planner, tmp_path):
    plan(planner, tmp_path, ["A___delete_one", "A___read"], out="first")
    good = written(tmp_path / "first")
    cases = {
        "no tools_seen": {k: v for k, v in good.items() if k != "tools_seen"},
        "no statements": {k: v for k, v in good.items() if k != "statements"},
        "control character": {**good, "denied": ["A___delete_one\x07"], "statements": [["A___delete_one\x07"]]},
        "disagree": {**good, "statements": [["A___other"]]},
        "twice": {**good, "statements": [["A___delete_one"], ["A___delete_one"]]},
        "not an arn": {**good, "gateway_arn": "arn:aws:bedrock-agentcore:eu-central-1:123456789012:gateway/x\n"},
        "schema": {**good, "schema": 2},
    }
    for label, document in cases.items():
        path = tmp_path / f"{label.replace(' ', '-')}.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        code, _out, err = plan(planner, tmp_path, ["A___delete_one"], "--previous", str(path), out="refused-" + label.replace(" ", "-"))
        assert code == 2 and "\x07" not in err and err.startswith("error: "), label
        assert not (tmp_path / ("refused-" + label.replace(" ", "-"))).exists(), label


def test_a_look_alike_letter_in_a_name_the_verb_rule_does_not_match_still_stops_the_run(planner, tmp_path):
    code, _out, err = plan(planner, tmp_path, ["A___read", "A___d\u0435lete"])
    assert code == 2 and "non-ASCII" in err and "\\u0435" in err and "\u0435" not in err and not (tmp_path / "out").exists()


def test_an_error_page_in_an_array_and_a_cursor_on_the_last_page_are_refused(planner, tmp_path):
    for label, document in (("error", [{"result": {"tools": [{"name": "A___x"}], "nextCursor": "c"}}, {"error": {"code": 1}}]),
                            ("cursor", [{"result": {"tools": [{"name": "A___x"}], "nextCursor": "c"}}, {"result": {"tools": [], "nextCursor": "d"}}])):
        (tmp_path / f"{label}.json").write_text(json.dumps(document), encoding="utf-8")
        code, *_ = run(planner, "plan", "--gateway-arn", ARN, "--tools", str(tmp_path / f"{label}.json"), "--out", str(tmp_path / label))
        assert code == 2 and not (tmp_path / label).exists()


REFERENCE = "{{resolve:secretsmanager:prod/key:SecretString}}"


@pytest.mark.parametrize("name", ["A___delete_" + REFERENCE, "A___read_" + REFERENCE, "A___delete_{{", "A___delete_{{{x"])
def test_a_tool_name_cloudformation_would_replace_at_deploy_stops_the_run_whether_the_verb_rule_matches_it_or_not(planner, tmp_path, name):
    code, _out, err = plan(planner, tmp_path, ["A___delete_one", name])
    assert code == 2 and "two opening braces" in err and "rename the tool" in err and not (tmp_path / "out").exists()
    plan(planner, tmp_path, ["A___delete_one"], out="first")
    good = written(tmp_path / "first")
    (tmp_path / "bad.json").write_text(json.dumps({**good, "denied": [name], "statements": [[name]]}), encoding="utf-8")
    code, _out, err = plan(planner, tmp_path, ["A___delete_one"], "--previous", str(tmp_path / "bad.json"), out="second")
    assert code == 2 and "two opening braces" in err and not (tmp_path / "second").exists()


def test_a_name_with_single_braces_is_written_and_a_pack_name_and_version_never_form_a_reference(tmp_path):
    module = load_planner(pack_with(name="{{{" + REFERENCE, version=REFERENCE))
    assert plan(module, tmp_path, ["A___delete_{x}{y}"])[0] == 0
    text = (tmp_path / "out" / "template.yaml").read_text(encoding="ascii")
    assert "{{" not in text and "A___delete_{x}{y}" in text and "{ { { { {resolve:" in text and written(tmp_path / "out")["pack"] == "{{{" + REFERENCE


def test_no_template_with_two_opening_braces_is_written_whatever_put_them_there(planner, tmp_path, monkeypatch):
    monkeypatch.setattr(planner, "forbid_statement", lambda *_args: "forbid " + REFERENCE)
    code, _out, err = plan(planner, tmp_path, ["A___delete_one"])
    assert code == 2 and "Nothing was written" in err and not (tmp_path / "out").exists()


def test_a_plan_is_never_written_over_unless_it_was_given_as_previous(planner, tmp_path):
    held = tmp_path / "out" / "plan.json"
    assert plan(planner, tmp_path, ["A___delete_x", "A___read"])[0] == 0
    before = {path: path.read_bytes() for path in (tmp_path / "out").rglob("*") if path.is_file()}
    code, _out, err = plan(planner, tmp_path, ["A___read"])
    assert code == 2 and "already holds the plan" in err and "--previous" in err
    other = tmp_path / "other.json"
    other.write_text(json.dumps({**written(tmp_path / "out"), "denied": [], "statements": []}), encoding="utf-8")
    assert plan(planner, tmp_path, ["A___read"], "--previous", str(other))[0] == 2
    assert {path: path.read_bytes() for path in (tmp_path / "out").rglob("*") if path.is_file()} == before
    copy = tmp_path / "copy.json"
    copy.write_bytes(held.read_bytes())
    assert plan(planner, tmp_path, ["A___read"], "--previous", str(copy))[0] == 0 and written(tmp_path / "out")["denied"] == ["A___delete_x"]
    assert plan(planner, tmp_path, ["A___read"], "--previous", str(held))[0] == 0 and written(tmp_path / "out")["denied"] == ["A___delete_x"]


def test_check_takes_an_empty_list_only_for_a_plan_that_read_no_tool_and_denies_none(planner, tmp_path):
    tools_file(tmp_path / "empty.json", [])
    for names, out, expected in (([], "none", 0), (["A___delete_x"], "some", 2), (["A___read"], "read", 2)):
        assert plan(planner, tmp_path, names, "--allow-empty", out=out)[0] == 0
        assert run(planner, "check", "--plan", str(tmp_path / out / "plan.json"), "--tools", str(tmp_path / "empty.json"), "--enforced")[0] == expected, out


def test_names_that_are_cedar_or_cloudformation_text_are_written_byte_for_byte_as_strings(planner, tmp_path):
    names = ['delete"); permit(principal, action, resource is AgentCore::Gateway); //', "a\\b___delete'#: ${AWS::AccountId} !Ref X", 'q"___drop',
             "T___delete_" + "p" * 1013, "T___purge_" + "~" * 1014]
    assert plan(planner, tmp_path, names)[0] == 0
    document = written(tmp_path / "out")
    assert document["denied"] == sorted(names) and sorted(len(n) for n in names)[-2:] == [1024, 1024]
    texts = policies(tmp_path / "out")
    for text in texts.values():
        cedarpy.format_policies(text)
        assert text.count("forbid(") == 1 and "\n" not in text.rstrip("\n")
    for action in document["denied"]:
        assert any(f"AgentCore::Action::{cedar(action)}" in text for text in texts.values())
    template = json.loads((tmp_path / "out" / "template.yaml").read_text(encoding="ascii"))
    statements = [r["Properties"]["Definition"]["Cedar"]["Statement"] for key, r in template["Resources"].items() if key.startswith("SwGw006P")]
    assert sorted(statements) == sorted(t.rstrip("\n") for t in texts.values())
    assert "Fn::Sub" not in json.dumps(template) and "Fn::Join" not in json.dumps(template)


def cedar(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def test_the_three_input_forms_give_the_same_plan(planner, tmp_path):
    names = ["A___delete_one", "A___read", "B___drop_two", "B___list"]
    tools_file(tmp_path / "fetch.json", names)
    one = {"result": {"tools": [{"name": n} for n in names]}}
    pages = [{"result": {"tools": [{"name": n} for n in names[:2]], "nextCursor": "c"}}, {"result": {"tools": [{"name": n} for n in names[2:]]}}]
    outs = []
    for label, document in (("answer", one), ("pages", pages)):
        (tmp_path / f"{label}.json").write_text(json.dumps(document), encoding="utf-8")
    for label in ("fetch", "answer", "pages"):
        assert run(planner, "plan", "--gateway-arn", ARN, "--tools", str(tmp_path / f"{label}.json"), "--out", str(tmp_path / f"o-{label}"))[0] == 0
        document = written(tmp_path / f"o-{label}")
        document.pop("planned_at")
        outs.append((document, (tmp_path / f"o-{label}" / "template.yaml").read_text(), policies(tmp_path / f"o-{label}")))
    assert outs[0] == outs[1] == outs[2]


def test_a_skipped_targets_message_with_escape_and_5000_characters_is_printed_escaped_and_cut(planner, tmp_path):
    page = {"result": {"tools": [], "_meta": {"skippedTargets": [{"name": "T\x1b[1", "reason": "TIMEOUT", "message": "m\n\x1b" + "z" * 5000}]}}}
    (tmp_path / "s.json").write_text(json.dumps(page), encoding="utf-8")
    code, _out, err = run(planner, "plan", "--gateway-arn", ARN, "--tools", str(tmp_path / "s.json"), "--out", str(tmp_path / "o"))
    assert code == 2 and "\x1b" not in err and err.count("\n") == 1 and len(err) < 3000 and "\\x1b" in err


def test_forget_drops_the_named_denials_and_never_lifts_a_listed_destructive_tool(planner, tmp_path):
    plan(planner, tmp_path, ["A___delete_one", "B___drop_two", "B___purge_three", "C___read"], out="first")
    previous = str(tmp_path / "first" / "plan.json")
    code, out, _err = plan(planner, tmp_path, ["C___read"], "--previous", previous, "--forget", "A___delete_one", "--forget-target", "B",
                           "--accept-removed", out="second")
    document = written(tmp_path / "second")
    assert code == 0 and document["denied"] == [] and document["forgotten"] == ["A___delete_one", "B___drop_two", "B___purge_three"]
    assert document["statements"] == [] and policies(tmp_path / "second") == {} and document["accepted_removed"] == []
    code, out, _err = plan(planner, tmp_path, ["A___delete_one", "C___read"], "--previous", previous, "--forget", "A___delete_one",
                           "--forget-target", "B", out="third")
    document = written(tmp_path / "third")
    assert code == 0 and document["denied"] == ["A___delete_one"] and "'A___delete_one' is in the list and matches the verb rule, so it is denied again." in out


def test_check_exits_0_1_or_2_and_always_says_what_it_does_not_read(planner, tmp_path):
    plan(planner, tmp_path, ["A___delete_one", "A___read"], out="first")
    planned = str(tmp_path / "first" / "plan.json")
    tools_file(tmp_path / "now.json", ["A___read", "A___read_two"])
    code, out, _ = run(planner, "check", "--plan", planned, "--tools", str(tmp_path / "now.json"))
    assert code == 0 and "No tool this plan denies is in the list." in out and out.rstrip().endswith("It does not read your AWS account.")
    tools_file(tmp_path / "new.json", ["A___read", "A___purge_new"])
    code, out, _ = run(planner, "check", "--plan", planned, "--tools", str(tmp_path / "new.json"))
    assert code == 1 and "missing 'A___purge_new'" in out
    tools_file(tmp_path / "back.json", ["A___read", "A___delete_one"])
    code, out, _ = run(planner, "check", "--plan", planned, "--tools", str(tmp_path / "back.json"))
    assert code == 0 and "1 tools this plan denies are in the list, so the gateway was not enforcing these policies when the list was read: 'A___delete_one'" in out
    assert run(planner, "check", "--plan", planned, "--tools", str(tmp_path / "back.json"), "--enforced")[0] == 1
    tools_file(tmp_path / "empty.json", [])
    assert run(planner, "check", "--plan", planned, "--tools", str(tmp_path / "empty.json"))[0] == 2
    tools_file(tmp_path / "lost.json", ["A___other"])
    code, _out, err = run(planner, "check", "--plan", planned, "--tools", str(tmp_path / "lost.json"))
    assert code == 2 and "A___read" in err
    (tmp_path / "bad.json").write_text("nope", encoding="utf-8")
    assert run(planner, "check", "--plan", planned, "--tools", str(tmp_path / "bad.json"))[0] == 2
    assert run(planner, "check", "--plan", str(tmp_path / "bad.json"), "--tools", str(tmp_path / "now.json"))[0] == 2


def test_check_refuses_a_skipped_target_and_an_error_page(planner, tmp_path):
    plan(planner, tmp_path, ["A___delete_one"], out="first")
    planned = str(tmp_path / "first" / "plan.json")
    (tmp_path / "skip.json").write_text(json.dumps({"result": {"tools": [{"name": "A___x"}], "_meta": {"skippedTargets": [{"name": "T"}]}}}), encoding="utf-8")
    assert run(planner, "check", "--plan", planned, "--tools", str(tmp_path / "skip.json"))[0] == 2
    (tmp_path / "err.json").write_text(json.dumps([{"error": {"code": 1}}]), encoding="utf-8")
    assert run(planner, "check", "--plan", planned, "--tools", str(tmp_path / "err.json"))[0] == 2


def test_with_sw_gw_006_off_nothing_is_denied_and_the_plan_says_so(tmp_path):
    module = load_planner(pack_without_gw_006())
    code, out, _ = plan(module, tmp_path, MIXED_NAMES)
    document = written(tmp_path / "out")
    assert code == 0 and "Nothing to deny: SW-GW-006 is off in this pack." in out
    assert document["denied"] == [] and document["statements"] == [] and policies(tmp_path / "out") == {} and "VERBS = []" in planner_source(pack_without_gw_006())
    template = json.loads((tmp_path / "out" / "template.yaml").read_text(encoding="ascii"))
    assert sorted(template["Resources"]) == ["SpellwardenPlan", "SwAllowRest"]
    assert plan(module, tmp_path, [], out="empty")[0] == 0


def test_sw_gw_006_off_with_a_previous_plan_that_denies_stops_unless_lift_all(tmp_path):
    plan(load_planner(), tmp_path, ["A___delete_one"], out="first")
    previous = str(tmp_path / "first" / "plan.json")
    module = load_planner(pack_without_gw_006())
    code, _out, err = plan(module, tmp_path, ["A___delete_one"], "--previous", previous, out="second")
    assert code == 2 and "the last plan denies 1 tools" in err and "--lift-all" in err and not (tmp_path / "second").exists()
    assert plan(module, tmp_path, ["A___delete_one"], "--previous", previous, "--lift-all", out="third")[0] == 0
    assert written(tmp_path / "third")["lift_all"] is True and written(tmp_path / "third")["denied"] == []


def in_policies_of_one(tmp_path, count):
    """The plan of a gateway whose tools came one at a time: a statement for each."""
    names = [f"T___delete_{n:03d}" for n in range(count)]
    document = {**written(tmp_path / "start"), "denied": names, "tools_seen": names, "statements": [[name] for name in names]}
    (tmp_path / "many.json").write_text(json.dumps(document), encoding="utf-8")
    return names, str(tmp_path / "many.json")


def test_a_list_with_far_too_many_denials_is_refused_before_they_are_packed(planner, tmp_path, monkeypatch):
    monkeypatch.setattr(planner, "pack_statements", lambda *_args: pytest.fail("the denials were packed"))
    code, _out, err = plan(planner, tmp_path, [f"Target___delete_{n}" for n in range(20_000)])
    assert code == 2 and "1000 policies or 190000 bytes" in err and not (tmp_path / "out").exists()


def test_the_template_never_holds_more_than_500_resources_and_a_large_one_is_said_to_need_a_bucket(planner, tmp_path):
    plan(planner, tmp_path, ["A___read"], out="start")
    names, many = in_policies_of_one(tmp_path, 498)
    code, out, _err = plan(planner, tmp_path, names, "--previous", many, out="most")
    size = (tmp_path / "most" / "template.yaml").stat().st_size
    assert code == 0 and size > 51200 and f"The template is {size} bytes" in out and "--s3-bucket" in out
    assert len(json.loads((tmp_path / "most" / "template.yaml").read_text(encoding="ascii"))["Resources"]) == 500
    code, _out, err = plan(planner, tmp_path, [*names, "T___delete_new"], "--previous", many, out="over")
    assert code == 2 and "499 policies are more than one CloudFormation template holds" in err and not (tmp_path / "over").exists()
    assert "run `plan` with --first-plan and another --out" in err and plan(planner, tmp_path, [*names, "T___delete_new"], out="afresh")[0] == 0
    assert "--s3-bucket" not in plan(planner, tmp_path, MIXED_NAMES)[1]


def test_a_second_plan_removes_the_policy_files_it_no_longer_writes(planner, tmp_path):
    plan(planner, tmp_path, ["A___delete_one"])
    plan(planner, tmp_path, ["A___delete_one", "A___delete_two"], "--previous", str(tmp_path / "out" / "plan.json"))
    before = policies(tmp_path / "out")
    assert len(before) == 2
    plan(planner, tmp_path, ["A___delete_two"], "--previous", str(tmp_path / "out" / "plan.json"), "--forget", "A___delete_one")
    [(name, text)] = policies(tmp_path / "out").items()
    assert name in before and before[name] == text and "A___delete_two" in text and written(tmp_path / "out")["statements"] == [["A___delete_two"]]


def test_old_and_new_policies_that_do_not_fit_a_gateway_together_are_said(planner, tmp_path):
    names = [f"Target___delete_{n:04d}" for n in range(1240)]
    code, out, _err = plan(planner, tmp_path, names, out="first")
    first = written(tmp_path / "first")
    assert code == 0 and "side by side" not in out and len(first["statements"]) > 15
    lifted = [flag for group in first["statements"] for flag in ("--forget", group[0])]
    code, out, _err = plan(planner, tmp_path, [], "--allow-empty", "--previous", str(tmp_path / "first" / "plan.json"), *lifted, out="many")
    assert code == 0 and "Old and new policies exist side by side" in out and "Lift fewer tools at a time" in out
    code, out, _err = plan(planner, tmp_path, [], "--allow-empty", "--previous", str(tmp_path / "first" / "plan.json"), *lifted[:2], out="one")
    assert code == 0 and "side by side" not in out


def test_a_statement_too_large_for_aws_in_a_plan_changed_by_hand_is_packed_afresh(planner, tmp_path):
    names = [f"Target___delete_item_{n:04d}" for n in range(200)]
    plan(planner, tmp_path, names, out="first")
    (tmp_path / "hand.json").write_text(json.dumps({**written(tmp_path / "first"), "statements": [names]}), encoding="utf-8")
    assert plan(planner, tmp_path, names, "--previous", str(tmp_path / "hand.json"), out="second")[0] == 0
    assert written(tmp_path / "second")["statements"] == written(tmp_path / "first")["statements"]


def test_a_damaged_plan_is_refused_with_a_way_out_the_planner_takes(planner, tmp_path):
    (tmp_path / "bad.json").write_text("{}", encoding="utf-8")
    code, _out, err = plan(planner, tmp_path, ["A___delete_one"], "--previous", str(tmp_path / "bad.json"))
    assert code == 2 and "Restore the last good plan.json" in err and "--first-plan and another --out" in err and "without --previous" not in err


def test_the_pack_name_and_version_change_no_policy(tmp_path):
    for name, version in (("first", "1.0"), ("second", "2.0")):
        module = load_planner()
        module.PACK, module.VERSION = name, version
        plan(module, tmp_path, ["A___delete_one"], out=name)
    first, second = (json.loads((tmp_path / name / "template.yaml").read_text(encoding="ascii")) for name in ("first", "second"))
    assert first["Resources"] == second["Resources"]
    assert [d["Outputs"]["Pack"]["Value"] for d in (first, second)] == ["first", "second"]


def test_a_link_left_in_the_output_folder_is_never_written_through(planner, tmp_path):
    assert plan(planner, tmp_path, ["A___delete_x"])[0] == 0
    (tmp_path / "kept.txt").write_text("kept", encoding="utf-8")
    try:
        (tmp_path / "out" / "plan.json.new").symlink_to(tmp_path / "kept.txt")
    except OSError:
        pytest.skip("this system makes no symbolic link")
    assert plan(planner, tmp_path, ["A___delete_x", "A___delete_y"], "--previous", str(tmp_path / "out" / "plan.json"))[0] == 0
    assert (tmp_path / "kept.txt").read_text(encoding="utf-8") == "kept" and (tmp_path / "out" / "plan.json.new").is_symlink()
    assert not [path for path in (tmp_path / "out").rglob("*.new") if path.name != "plan.json.new"]


def test_a_plan_needs_the_last_one_or_the_word_that_there_is_none(planner, tmp_path):
    tools_file(tmp_path / "t.json", ["A___delete_x", "A___read"])
    base = ["--gateway-arn", ARN, "--tools", str(tmp_path / "t.json"), "--out", str(tmp_path / "out")]
    assert planner.main(["plan", *base]) == 2 and not (tmp_path / "out").exists()
    code, out, _err = run(planner, "plan", *base, "--first-plan")
    assert code == 0 and "deploying this one lifts every denial it does not hold" in out
    held = str(tmp_path / "out" / "plan.json")
    assert planner.main(["plan", *base, "--first-plan", "--previous", held]) == 2
    tools_file(tmp_path / "t.json", ["A___read"])  # what a gateway that enforces the denial lists
    code, _out, err = run(planner, "plan", *base, "--first-plan")
    assert code == 2 and "--previous" in err and "another folder" not in err
    code, out, _err = run(planner, "plan", *base, "--previous", held)
    assert code == 0 and "first plan" not in out and written(tmp_path / "out")["denied"] == ["A___delete_x"]


def test_a_write_that_fails_leaves_the_last_plan_whole_and_no_half_written_file(planner, tmp_path, monkeypatch):
    assert plan(planner, tmp_path, ["A___delete_x"])[0] == 0
    before = {path.name: path.read_bytes() for path in (tmp_path / "out").rglob("*") if path.is_file()}
    real = open

    def full(path, *args, **kwargs):
        if "plan.json." in str(path):
            raise OSError(28, "No space left on device")
        return real(path, *args, **kwargs)

    monkeypatch.setitem(planner.__dict__, "open", full)
    code, _out, err = plan(planner, tmp_path, ["A___delete_x", "A___delete_y"], "--previous", str(tmp_path / "out" / "plan.json"))
    assert code == 2 and "No space left" in err
    assert {path.name: path.read_bytes() for path in (tmp_path / "out").rglob("*") if path.is_file()} == before


@pytest.mark.parametrize("text", [
    '{"tools":[{"name":"A___delete_new"}],"tools":[{"name":"A___read"}]}',
    '{"tools":[{"name":"A___delete_new","name":"A___read"}]}',
    '{"result":{"tools":[{"name":"A___read"}]},"tools":[{"name":"A___delete_new"}]}',
    '{"tools":[{"name":"A___read"}],"nextCursor":"c","nextCursor":null}',
    '{"tools":[{"name":"A___read"}],"nextCursor":""}',
], ids=["tools-twice", "name-twice", "both-forms", "cursor-twice", "empty-cursor"])
def test_a_list_that_can_be_read_in_two_ways_or_is_not_whole_is_refused_by_plan_and_check(planner, tmp_path, text):
    assert plan(planner, tmp_path, ["A___read"])[0] == 0
    (tmp_path / "two.json").write_text(text, encoding="utf-8")
    assert run(planner, "plan", "--gateway-arn", ARN, "--tools", str(tmp_path / "two.json"), "--out", str(tmp_path / "o"))[0] == 2
    assert run(planner, "check", "--plan", str(tmp_path / "out" / "plan.json"), "--tools", str(tmp_path / "two.json"))[0] == 2


@pytest.mark.parametrize("name", ["\U0001f680 Prod pack", "100%(prog)s %d", "bell\x07 del\x7f", "Pr\u00fcfung \u2713"])
def test_any_pack_name_gives_a_template_yaml_reads_and_a_planner_whose_help_prints(tmp_path, name):
    yaml = pytest.importorskip("yaml")
    module = load_planner(pack_with(name=name))
    assert plan(module, tmp_path, ["A___delete_x"])[0] == 0
    text = (tmp_path / "out" / "template.yaml").read_text(encoding="ascii")
    assert yaml.safe_load(text) == json.loads(text)
    code, out, _err = run(module, "--help")
    assert code == 0 and "Spellwarden planner" in out


def test_a_policy_holds_no_more_tools_than_agentcore_policy_took_on_20_december_2026(planner, tmp_path):
    # Measured on the real service: 70 names of 24 characters were taken in one policy and 71 refused ("exceeds the supported size
    # limit"), at 3,501 characters of text; 19 policies of 68 such names on one gateway were taken and the 20th refused.
    arn = "arn:aws:bedrock-agentcore:eu-central-1:123456789012:gateway/spellwarden-gate-20261220-a-abcdefghij"
    names = [f"Bulk___delete_record_{n:03d}" for n in range(1, 301)]
    assert planner.action_size(names[0]) == 147 and planner.action_size('A___delete_"x"') > planner.action_size("A___delete_xyz")
    taken, refused = planner.policy_size(arn, names[:70]), planner.policy_size(arn, names[:71])
    assert planner.STATEMENT_LIMIT < taken < refused and planner.TOTAL_LIMIT < 19 * planner.policy_size(arn, names[:68])
    assert plan(planner, tmp_path, names, arn=arn)[0] == 0
    assert [len(group) for group in written(tmp_path / "out")["statements"]] == [63, 63, 63, 63, 48]


def test_two_policies_with_one_name_are_refused_and_nothing_is_written(planner, tmp_path, monkeypatch):
    monkeypatch.setattr(planner, "policy_key", lambda _statement: "P0")
    code, _out, err = plan(planner, tmp_path, [f"T___delete_{n:03d}" for n in range(100)])
    assert code == 2 and "Two policies of this plan would carry one name" in err and not (tmp_path / "out").exists()


@pytest.mark.parametrize("command", ["fetch", "plan", "check"])
def test_every_option_of_the_planner_says_what_it_does(planner, command):
    """1.46.0: `plan --help` listed its options by name alone, the three that lift denials among them."""
    subcommands = next(action for action in planner.parser()._actions if hasattr(action, "choices") and action.choices)
    options = [action for action in subcommands.choices[command]._actions if action.option_strings]
    assert [action.option_strings[0] for action in options if not action.help] == []
    lifting = {action.option_strings[0] for action in options if "LIFTS" in (action.help or "")}
    assert lifting == ({"--forget", "--forget-target", "--lift-all"} if command == "plan" else set())
    code, out, _err = run(planner, command, "--help")
    assert code == 0 and "usage: spellwarden_agentcore.py" in out

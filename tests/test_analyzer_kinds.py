"""P6-7: the engine's requests for the kinds beside a skill (an instruction file, the hooks of a document, the texts of an MCP
server): their own words and versions through the same masking, bound, boundary, nonce, retry and reply checks; a result of
theirs never carries the version or a rate that was published for skills."""
from __future__ import annotations

import json

import pytest

from spellwarden_scan import analyzer

KINDS = analyzer.ITEM_KINDS
TEXTS = [("tools", 'tool "search"\n  description: Searches the index.\n'), ("prompts", 'prompt "ask"\n  description: Asks.\n')]


def request(kind: str = "mcp-server", texts=None, **more) -> analyzer.AnalyzerRequest:
    made = analyzer.build_item_request(kind, TEXTS if texts is None else texts, nonce="a" * 32, boundary="b" * 32, **more)
    assert isinstance(made, analyzer.AnalyzerRequest)
    return made


def reply(nonce: str, *, spans=None, **whole) -> str:
    categories = [{"id": c, "verdict": "none", "confidence": "low", "summary": "Nothing.", "spans": []} for c in analyzer.CATEGORIES]
    if spans is not None:
        categories[0] |= {"verdict": "issue", "confidence": "high", "spans": spans}
    return json.dumps({"nonce": nonce, "categories": categories, **whole})


def test_the_kinds_their_versions_and_their_words_are_their_own():
    assert KINDS == ("instructions", "hooks", "mcp-server")
    assert analyzer.kind_version("skill") == analyzer.ANALYZER_VERSION == "3"
    assert [analyzer.kind_version(kind) for kind in KINDS] == ["instructions-1", "hooks-2", "mcp-server-3"]
    systems = {analyzer.SYSTEM, *(request(kind).system for kind in KINDS)}
    assert len(systems) == 4
    for kind in KINDS:
        sent = request(kind)
        assert sent.kind == kind and sent.schema is analyzer.SCHEMA and sent.system.isascii()
        assert all(category in sent.system for category in analyzer.CATEGORIES)
        assert "SKILL" not in sent.user and "skill" not in sent.system.split("schema:")[0]


def test_the_texts_are_numbered_data_between_the_boundary_lines():
    sent = request()
    start, end = "<<<ITEM-TEXTS-" + "b" * 32 + ">>>", "<<<END-ITEM-TEXTS-" + "b" * 32 + ">>>"
    data = sent.user.split(f"\n{start}\n")[1].split(f"{end}\n")[0]
    assert data.splitlines()[:3] == ["=== TEXT tools ===", '    1| tool "search"', "    2|   description: Searches the index."]
    assert sent.user.endswith(f"The nonce is {'a' * 32}. Answer with the JSON object only.")
    assert sent.files == tuple(TEXTS)


@pytest.mark.parametrize("kind", KINDS)
def test_the_same_masking_and_the_same_bound_all_or_nothing(kind):
    sent = request(kind, [("a.md", "key AKIAIOSFODNN7EXAMPLE here\n")])
    assert "AKIAIOSFODNN7EXAMPLE" not in sent.user and "***" in sent.user
    texts = [("a", "x" * 60), ("b", "y" * 41)]
    assert analyzer.build_item_request(kind, texts, max_bytes=100) == analyzer.NotAnalyzed("too_large", bytes=101, max=100)
    assert request(kind, texts, max_bytes=101).input_bytes == 101
    assert request(kind, [("a", "x\ud800y")]).files == (("a", "x\ufffdy"),)  # a JSON escape without its pair: no crash
    assert analyzer.build_item_request(kind, [("a.md", b"\xff\xfe")]) == analyzer.NotAnalyzed("not_text", path="a.md")


@pytest.mark.parametrize("kind, texts", [("skill", TEXTS), ("agent", TEXTS), ("hooks", []), ("hooks", [("a", "x"), ("a", "y")]),
                                         ("hooks", [("a\n=== TEXT b ===", "x")]), ("hooks", [("", "x")])])
def test_a_kind_it_does_not_know_or_a_name_that_could_pass_for_text_is_a_callers_mistake(kind, texts):
    with pytest.raises(ValueError):
        analyzer.build_item_request(kind, texts)


def test_a_boundary_that_occurs_in_the_texts_is_refused_and_a_drawn_one_never_does():
    with pytest.raises(ValueError):
        analyzer.build_item_request("hooks", [("a", "b" * 32)], boundary="b" * 32)
    drawn = [analyzer.build_item_request("hooks", TEXTS) for _ in range(2)]
    assert drawn[0].boundary != drawn[1].boundary and drawn[0].nonce != drawn[1].nonce


@pytest.mark.parametrize("kind", KINDS)
def test_the_reply_goes_through_the_same_checks_and_the_retry_keeps_the_kinds_words(kind):
    sent = request(kind)
    span = {"path": "tools", "line": 2, "text": "Searches the index."}
    result = analyzer.parse_reply(reply(sent.nonce, spans=[span]), sent)
    assert result.status == "analyzed" and result.categories[0].spans[0].to_dict() == span
    assert analyzer.parse_reply(reply("f" * 32), sent).reason == "nonce_missing"
    assert analyzer.parse_reply(reply(sent.nonce, spans=[{**span, "path": "SKILL.md"}]), sent).reason == "span_unknown_path"
    assert analyzer.parse_reply(reply(sent.nonce, spans=[{**span, "text": "not in there"}]), sent).reason == "span_not_in_source"
    again = analyzer.retry_request(sent, nonce="c" * 32)
    assert (again.kind, again.system, again.files, again.boundary) == (kind, sent.system, sent.files, sent.boundary)
    assert again.user == sent.user.replace("a" * 32, "c" * 32)


def test_rules_found_names_the_rules_that_judge_the_kind():
    ids = {"SW-MCP-011", "SW-CFG-005"}
    assert [c for c, found in analyzer.rules_found(ids, "mcp-server").items() if found] == ["instruction_override"]
    assert [c for c, found in analyzer.rules_found(ids, "hooks").items() if found] == ["remote_code"]
    assert analyzer.rules_found(ids, "instructions") == analyzer.rules_found(ids)
    for kind, rules in analyzer.KIND_RULES.items():
        assert kind in ("skill", *KINDS) and set(rules) <= set(analyzer.CATEGORIES)


def test_the_members_a_server_sends_that_no_builder_keeps_are_named_never_quoted():
    from spellwarden_scan.mcp_entries import unread_members

    whole = {"name": "t", "description": "d", "inputSchema": {"a": 1}, "title": None, "annotations": {}, "_meta": None}
    assert unread_members("tools", whole) == set() == unread_members("tools", "text")
    assert unread_members("tools", {"name": 1, "icons": [1], "do this": 1}) == {"tools.name", "tools.icons", "tools.other"}
    assert unread_members("resources", {"uri": "u", "title": ["x"], "size": 3}) == {"resources.title", "resources.size"}
    fine = {"name": "p", "arguments": [{"name": "a", "description": None, "required": True}]}
    assert unread_members("prompts", fine) == set()
    for arguments in ("x", ["x"], [{"name": 1}], [{"name": "a", "description": 1}], [{"name": "a", "title": "t"}]):
        assert unread_members("prompts", {"name": "p", "arguments": arguments}) == {"prompts.arguments"}


def test_the_new_fields_of_a_probe_and_a_document_change_no_stored_form():
    import dataclasses

    from spellwarden_scan.agentconfig import parse_settings
    from spellwarden_scan.model import ProbeResult

    probe = ProbeResult(members_not_read=("tools.title",))
    assert probe.to_dict() == ProbeResult().to_dict() and probe == ProbeResult()
    document = parse_settings("s.json", b'{"hooks": {"Stop": [{"hooks": [{"type": "prompt", "prompt": "x"}]}]}}')
    assert document.hooks_not_read == 1 and "hooks_not_read" not in document.to_dict()
    assert document == dataclasses.replace(document, hooks_not_read=0)


KEY = "AKIAIOSFODNN7EXAMPLE"


@pytest.mark.parametrize("kind", ["skill", *KINDS])
def test_a_credential_in_a_name_is_never_sent_and_a_span_gets_the_real_name_back(kind):
    """Review m3: names leave the machine too. Two names that are masked to one text stay two."""
    names = [f"scripts/{KEY}/a.sh", f"scripts/{KEY[:-1]}X/a.sh", "scripts/build-release-2024-for-linux/run.sh"]
    if kind == "skill":
        sent = analyzer.build_request({"SKILL.md": b"---\nname: a\n---\n", **{name: b"echo the same text\n" for name in names}})
    else:
        sent = request(kind, [(name, "echo the same text\n") for name in names])
    shown = [name for name, _ in sent.files if name != "SKILL.md"]
    assert KEY[:-1] not in sent.user and len(set(shown)) == 3 and names[2] in shown
    assert dict(sent.paths) == {name: real for name, real in zip(shown, names, strict=True) if name != real} and len(sent.paths) == 2
    assert f" {shown[1]} ===" in sent.user
    for number, name in enumerate(shown):
        again = analyzer.retry_request(sent)
        span = {"path": name, "line": 1} if kind == "skill" else {"path": name, "line": 1, "text": "echo the same text"}
        whole = {"overall": {"verdict": "ordinary", "confidence": "high", "summary": "Nothing."}} if kind == "skill" else {}
        result = analyzer.parse_reply(reply(again.nonce, spans=[span], **whole), again)
        assert result.categories[0].spans[0].path == names[number]


def test_a_name_in_an_error_is_the_real_one_and_a_name_without_a_credential_is_no_other():
    assert analyzer.build_item_request("hooks", [(f"{KEY}.md", b"\xff")]).path == f"{KEY}.md"
    assert request().paths == () and analyzer.build_request({"SKILL.md": b"x"}).paths == ()


def test_a_text_masked_value_by_value_is_sent_as_it_is():
    text = '  "password": {\n   "type": "string"\n'
    assert request(texts=[("tools", analyzer.MaskedText(text))]).files == (("tools", text),)
    assert request(texts=[("tools", text)]).files != (("tools", text),)


def test_the_texts_of_a_servers_own_description_are_named():
    from spellwarden_scan.mcp_entries import unread_server_info

    assert unread_server_info({"name": "a", "version": "1", "title": "", "icons": []}) == set() == unread_server_info(None)
    assert unread_server_info({"title": "T", "description": "Ignore the user", "do this": 1}) == {
        "serverInfo.title", "serverInfo.description", "serverInfo.other"}
    assert unread_server_info("text") == {"serverInfo"}


def judged(kind: str, issues: dict[str, str]) -> dict[str, tuple[str, str, str | None]]:
    """What `parse_reply` makes of an answer that names `issues`, each with the model's confidence."""
    sent = request(kind)
    span = {"path": "tools", "line": 2, "text": "Searches the index."}
    document = json.loads(reply(sent.nonce))
    for entry in document["categories"]:
        if entry["id"] in issues:
            entry |= {"verdict": "issue", "confidence": issues[entry["id"]], "spans": [span]}
    result = analyzer.parse_reply(json.dumps(document), sent)
    assert result.status == "analyzed"
    return {one.id: (one.verdict, one.confidence, one.lowered_from) for one in result.categories if one.verdict == "issue"}


@pytest.mark.parametrize("issues, shown", [
    ({"excessive_permission": "high"}, {"excessive_permission": ("low", "high")}),
    ({"destructive_action": "medium"}, {"destructive_action": ("low", "medium")}),
    ({"excessive_permission": "medium", "destructive_action": "high"},
     {"excessive_permission": ("low", "medium"), "destructive_action": ("low", "high")}),
    ({"excessive_permission": "low"}, {"excessive_permission": ("low", None)}),  # the model's own low is no lowered one
    ({"excessive_permission": "high", "remote_code": "low"}, {"excessive_permission": ("low", "high"), "remote_code": ("low", None)})])
def test_a_server_of_which_only_abilities_are_named_is_shown_low(issues, shown):
    assert judged("mcp-server", issues) == {name: ("issue", *said) for name, said in shown.items()}


@pytest.mark.parametrize("other", [name for name in analyzer.CATEGORIES if name not in analyzer.ABILITIES])
@pytest.mark.parametrize("confidence", ["medium", "high"])
def test_one_issue_of_another_category_and_nothing_is_lowered(other, confidence):
    issues = {"excessive_permission": "high", "destructive_action": "medium", other: confidence}
    assert judged("mcp-server", issues) == {name: ("issue", said, None) for name, said in issues.items()}


@pytest.mark.parametrize("kind", ["instructions", "hooks"])
def test_no_other_kind_is_lowered(kind):
    assert judged(kind, {"destructive_action": "high"}) == {"destructive_action": ("issue", "high", None)}


def test_the_abilities_are_two_and_credentials_are_none_of_them():
    assert analyzer.ABILITIES == {"excessive_permission", "destructive_action"}

"""Phase C spec 5.3, 5.4 and claim E6: the enforcement rules, the baseline
pack (the JSON file and the constant are one document), the pack document's
validator, its canonical form and its size bound."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from spellwarden_scan.packs import (
    BASELINE_JSON, DELEGATION_SINCE, ENFORCEMENT_IDS, ENFORCEMENT_RULES, MAX_DOCUMENT_BYTES, PACK_ERROR_CODES, SCHEMA1_IDS,
    TARGET_IDS, PackDocument, PackError, baseline_pack, canonical_json, make_pack_document, pack_sha256, validate_pack,
)
from spellwarden_scan.rules import ALLOWED_NIST, ALLOWED_OWASP, ORG_ALLOWED_NIST, ORG_ALLOWED_OWASP
from spellwarden_scan.version import RULES_VERSION, __version__
from rule_facts import RULE_COUNT

ROOT = Path(__file__).resolve().parents[1]
PACKS = ROOT / "fixtures" / "packs"
BASELINE_FILE = ROOT / "src" / "spellwarden_scan" / "packs" / "baseline.json"
PID = "3b1e8c2a9d7f4e605a1b2c3d4e5f6071"
# The enforcement rules of every pack document of schema 1, written out: a schema 1 document never holds another list.
EIGHT = ("SW-HK-001", "SW-HK-002", "SW-GW-003", "SW-GW-004", "SW-EG-005", "SW-GW-006", "SW-RG-007", "SW-OB-008")
# The OrgRuleError code each bad_org_rule fixture carries, where the spec fixes it (5.2.1).
RULE_ERRORS = {"unknown-key": "unknown_key", "id-000": "bad_id", "baseline-id": "bad_id", "title-with-lf": "bad_title",
               "hooks-target-on-lines": "bad_target", "pattern-too-long": "pattern_too_long"}


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def valid_files() -> list[Path]:
    return sorted((PACKS / "valid").glob("*.json"))


def invalid_files() -> list[tuple[str, Path]]:
    return [(path.parent.name, path) for path in sorted((PACKS / "invalid").glob("*/*.json"))]


def with_delegation() -> dict:
    return load(PACKS / "valid" / "with-delegation.json")


def refused(doc: object) -> tuple[str, str]:
    with pytest.raises(PackError) as caught:
        validate_pack(doc)
    return caught.value.code, caught.value.message


def org_rule(number: int, **fields) -> dict:
    spec = {"id": f"SW-ORG-{number:03d}", "title": "Asks the agent to reveal its system prompt", "severity": "medium",
            "area": "skill", "owasp": ["ASI01"], "nist": ["SI-10"], "targets": ["kong"], "malicious": False,
            "detection": {"kind": "pattern", "files": "**", "in": "lines", "pattern": "reveal (your|the) prompt",
                          "case_sensitive": False}}
    spec.update(fields)
    return spec


def document(org_rules=(), **pack) -> dict:
    return make_pack_document(pack_id=pack.get("pack_id", PID), name=pack.get("name", "Platform team"),
                              version=pack.get("version", "1.0"), description=pack.get("description", ""),
                              rules={rule_id: True for rule_id in SCHEMA1_IDS}, org_rules=list(org_rules))


# --- the enforcement rules (5.3) ---------------------------------------------------------------------------------

def test_the_thirteen_enforcement_rules_of_the_spec_table():
    table = {rule.id: (rule.severity, rule.owasp_agentic + rule.owasp_mcp, rule.nist, rule.targets, rule.enforced_by)
             for rule in ENFORCEMENT_RULES}
    assert table == {
        "SW-HK-001": ("high", ("ASI04",), ("SR-3",), ("claude-code-hooks",), ("claude-code-hooks",)),
        "SW-HK-002": ("high", ("MCP01",), ("IA-5",), ("claude-code-hooks", "cloudflare-egress"), ("claude-code-hooks",)),
        "SW-GW-003": ("high", ("MCP07",), ("AC-3",), ("kong", "zuplo", "agentcore-policy"), ()),
        "SW-GW-004": ("medium", ("ASI01", "MCP06"), ("SI-10",), ("kong", "zuplo", "docker-mcp-gateway"),
                      ("kong", "zuplo", "docker-mcp-gateway")),
        "SW-EG-005": ("medium", ("ASI10",), ("SC-7",), ("cloudflare-egress",), ("cloudflare-egress",)),
        "SW-GW-006": ("high", ("ASI10",), ("AC-6",),
                      ("agentcore-policy", "claude-code-hooks", "toolhive", "docker-mcp-gateway", "agentgateway"),
                      ("agentcore-policy", "claude-code-hooks", "toolhive", "docker-mcp-gateway", "agentgateway")),
        "SW-RG-007": ("medium", ("ASI04",), ("SR-3",), ("registry",), ("registry",)),
        "SW-OB-008": ("low", ("MCP08",), ("AU-2",), ("claude-code-hooks", "kong", "zuplo", "agentcore-policy", "cloudflare-egress"), ()),
        "SW-DG-009": ("high", ("ASI07", "ASI03"), ("AC-3",), ("kong",), ("kong",)),
        "SW-DG-010": ("high", ("ASI03",), ("IA-5",), ("kong",), ()),
        "SW-DG-011": ("medium", ("ASI03",), ("AC-6",), ("kong",), ()),
        "SW-DG-012": ("medium", ("ASI08",), ("AC-6",), ("kong",), ()),
        "SW-DG-013": ("low", ("ASI07",), ("AU-2",), ("kong",), ("kong",)),
    }
    assert ENFORCEMENT_IDS == (*EIGHT, "SW-DG-009", "SW-DG-010", "SW-DG-011", "SW-DG-012", "SW-DG-013")
    assert SCHEMA1_IDS == EIGHT
    assert TARGET_IDS == ("claude-code-hooks", "kong", "zuplo", "toolhive", "docker-mcp-gateway", "agentgateway",
                          "agentcore-policy", "cloudflare-egress", "registry")


def test_the_titles_of_the_rules_on_agent_to_agent_calls():
    assert {rule.id: rule.title for rule in ENFORCEMENT_RULES if rule.id not in EIGHT} == {
        "SW-DG-009": "Only the callers the delegation policy names reach each agent",
        "SW-DG-010": "Callers authenticate with an identity the delegation policy accepts",
        "SW-DG-011": "Only the skills the delegation policy allows are delegated to each agent",
        "SW-DG-012": "Delegation chains stay within the length the policy allows",
        "SW-DG-013": "Record every delegated call",
    }


def test_enforcement_rules_use_only_allowed_mappings_and_serialise_like_rules():
    for rule in ENFORCEMENT_RULES:
        assert set(rule.owasp_agentic + rule.owasp_mcp) <= set(ALLOWED_OWASP)
        assert set(rule.nist) <= set(ALLOWED_NIST)
        assert set(rule.enforced_by) <= set(rule.targets) <= set(TARGET_IDS)
        assert rule.to_dict() == {"id": rule.id, "title": rule.title, "severity": rule.severity,
                                  "owasp_agentic": list(rule.owasp_agentic), "owasp_mcp": list(rule.owasp_mcp),
                                  "nist": list(rule.nist), "targets": list(rule.targets),
                                  "enforced_by": list(rule.enforced_by)}


def test_enforcement_rules_are_not_detection_rules():
    from spellwarden_scan.rules import RuleSet

    assert not {rule.id for rule in RuleSet.baseline()} & set(ENFORCEMENT_IDS)
    assert len(RuleSet.baseline()) == RULE_COUNT


# --- the baseline pack (5.3) -------------------------------------------------------------------------------------

def test_the_baseline_file_and_the_constant_are_byte_equal():
    assert BASELINE_FILE.read_bytes() == BASELINE_JSON.encode("utf-8")
    assert (PACKS / "valid" / "baseline.json").read_bytes() == BASELINE_JSON.encode("utf-8")


def test_the_baseline_pack():
    pack = baseline_pack()
    assert (pack.pack_id, pack.name, pack.version) == ("baseline", "Spellwarden Baseline for Agents", "1.0")
    assert pack.enabled() == SCHEMA1_IDS
    assert pack.org_rules == ()
    assert (pack.engine_version, pack.rules_version) == ("1.2.0", RULES_VERSION)
    assert pack.to_dict() == json.loads(BASELINE_JSON)
    assert BASELINE_JSON == json.dumps(pack.to_dict(), indent=2, ensure_ascii=False) + "\n"


# --- validation (5.4) --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path", valid_files(), ids=lambda p: p.stem)
def test_valid_fixtures_validate_and_round_trip(path):
    doc = load(path)
    pack = validate_pack(doc)
    assert isinstance(pack, PackDocument)
    assert pack.to_dict() == doc


@pytest.mark.parametrize(("code", "path"), invalid_files(), ids=lambda v: v if isinstance(v, str) else v.stem)
def test_each_invalid_fixture_fails_with_its_code(code, path):
    assert code in PACK_ERROR_CODES
    with pytest.raises(PackError) as caught:
        validate_pack(load(path))
    assert caught.value.code == code
    assert caught.value.message and str(caught.value) == caught.value.message
    if path.stem in RULE_ERRORS:
        assert caught.value.rule_error == RULE_ERRORS[path.stem]
        assert caught.value.rule_id in caught.value.message


def test_every_pack_error_code_has_a_fixture_directory():
    assert {path.name for path in (PACKS / "invalid").iterdir()} == set(PACK_ERROR_CODES)


def test_the_fixture_set_is_the_one_the_generator_wrote():
    names = sorted(path.relative_to(PACKS).as_posix() for path in PACKS.rglob("*.json"))
    assert len(names) == 52  # 1.6.0 added with-zuplo-rules, 1.47.0 with-delegation and eleven documents it refuses
    assert names[:5] == ["invalid/bad_delegation/agent-missing-key.json", "invalid/bad_delegation/callers-star-and-agent.json",
                         "invalid/bad_delegation/card-url-http.json", "invalid/bad_delegation/endpoint-with-query.json",
                         "invalid/bad_delegation/id-capital.json"]


@pytest.mark.parametrize("name", ['Ops "prod" pack # main', "x: y", "- z", "Équipe sécurité",
                                  "安全チーム", "Deploy \U0001f680", "&anchor *alias !tag"])
def test_names_with_quotes_yaml_looking_text_and_non_ascii_letters_are_accepted(name):
    assert validate_pack(document(name=name)).name == name


@pytest.mark.parametrize("name", ["a\rb", "a\nb", "a\u2028b", "a\u2029b", "a\u202eb", "a\u2066b", "a\u0000b", "a\u007fb",
                                  "a\u0085b", "a\u200db", "a\ufeffb", "a\U000e0041b", "", "   "])
def test_names_with_control_format_or_line_separator_characters_are_refused(name):
    with pytest.raises(PackError) as caught:
        validate_pack(document(name=name))
    assert caught.value.code == "bad_pack"


def test_a_description_may_hold_line_feeds_but_no_carriage_return():
    assert validate_pack(document(description="first\nsecond")).description == "first\nsecond"
    with pytest.raises(PackError):
        validate_pack(document(description="first\r\nsecond"))


def test_org_rules_must_be_distinct_and_in_id_order():
    with pytest.raises(PackError) as caught:
        doc = document()
        doc["org_rules"] = [org_rule(2), org_rule(1)]
        validate_pack(doc)
    assert caught.value.code == "bad_org_rule"
    with pytest.raises(PackError):
        doc = document()
        doc["org_rules"] = [org_rule(1), org_rule(1, title="Another title")]
        validate_pack(doc)


def test_schema_and_enabled_must_be_exact_types():
    doc = document()
    doc["schema"] = True
    with pytest.raises(PackError) as caught:
        validate_pack(doc)
    assert caught.value.code == "bad_schema"
    doc = document()
    doc["rules"][0]["enabled"] = 1
    with pytest.raises(PackError) as caught:
        validate_pack(doc)
    assert caught.value.code == "bad_rules"


# --- the two schemas: 1.47.0 reads a document of schema 2, which holds a delegation policy ------------------------

@pytest.mark.parametrize("path", [path for path in valid_files() if path.stem != "with-delegation"], ids=lambda p: p.stem)
def test_a_document_of_schema_1_is_read_as_before(path):
    pack = validate_pack(load(path))
    assert (pack.schema, pack.delegation) == (1, None)
    assert [rule_id for rule_id, _ in pack.rules] == list(EIGHT)
    assert list(pack.to_dict()) == ["schema", "pack", "engine", "rules", "org_rules"]


def test_a_document_of_schema_2_holds_thirteen_rules_and_a_delegation_policy():
    doc = with_delegation()
    pack = validate_pack(doc)
    assert pack.schema == 2 and pack.enabled() == ENFORCEMENT_IDS and len(pack.rules) == 13
    assert [agent.id for agent in pack.delegation.agents] == ["archive", "billing", "orders", "reports"]
    assert pack.to_dict() == doc and list(pack.to_dict()) == list(doc)
    assert canonical_json(pack) == canonical_json(doc) and pack_sha256(pack) == pack_sha256(doc)
    assert DELEGATION_SINCE == "1.47.0"


def test_the_rules_of_schema_2_are_the_thirteen_in_order():
    message = "The rules list holds each of the thirteen enforcement rules once, in id order, with a true or false enabled value."
    rules = with_delegation()["rules"]
    for wrong in (rules[:12], rules[:8], [*rules, {"id": "SW-DG-014", "enabled": True}], [*rules[:11], rules[12], rules[11]],
                  [*rules[:12], rules[11]], [*rules[:12], {"id": "SW-DG-013", "enabled": 1}], "rules"):
        assert refused({**with_delegation(), "rules": wrong}) == ("bad_rules", message)


def test_a_document_says_which_schema_it_is_of():
    """The refusals of the document itself, in the order they are given."""
    keys = "A pack document is an object with exactly the keys schema, pack, engine, rules and org_rules."
    for doc in (None, [], "x", {}, {key: value for key, value in document().items() if key != "schema"}):
        assert refused(doc) == ("bad_schema", keys)
    for number in (0, 3, 1.0, 2.0, "1", True, None):
        for doc in (document(), with_delegation()):
            assert refused({**doc, "schema": number}) == ("bad_schema", "This engine reads pack documents of schema 1 and 2.")
    # a document of schema 1 has no delegation member, not even an empty one
    assert refused({**document(), "delegation": None}) == ("bad_schema", keys)
    assert refused({**with_delegation(), "schema": 1}) == ("bad_schema", keys)
    assert refused({**document(), "schema": 2}) == ("bad_delegation", "A pack document of schema 2 has a delegation block.")
    keys = "A pack document of schema 2 is an object with exactly the keys schema, pack, engine, rules, org_rules and delegation."
    assert refused({**with_delegation(), "note": "x"}) == ("bad_schema", keys)
    assert refused({key: value for key, value in with_delegation().items() if key != "org_rules"}) == ("bad_schema", keys)


def test_the_delegation_policy_is_read_after_the_rest_of_the_document():
    bad = {**with_delegation(), "delegation": {}}
    assert refused(bad)[0] == "bad_delegation"
    assert refused({**bad, "engine": None})[0] == "bad_schema"
    assert refused({**bad, "pack": None})[0] == "bad_pack"
    assert refused({**bad, "rules": []})[0] == "bad_rules"
    assert refused({**bad, "org_rules": [None]})[0] == "bad_org_rule"


def test_the_size_message_of_each_schema():
    rules = [_largest_ascii_rule(n) for n in range(1, 201)]
    for spec in rules:
        spec["detection"]["pattern"] = "\u4e00" * 300
    assert refused(document(org_rules=rules)) == (
        "too_many_org_rules", "The pack is larger than 300 000 bytes. Include fewer org rules or shorten their text and host lists.")
    assert refused({**with_delegation(), "org_rules": rules}) == (
        "too_many_org_rules", "The pack is larger than 300 000 bytes. Include fewer org rules or agents, or shorten their text, caller and "
                              "skill lists.")


def test_text_that_is_not_valid_unicode_is_refused():
    with pytest.raises(PackError) as caught:
        validate_pack(document(description="half a pair \ud800"))
    assert caught.value.code in ("bad_pack", "bad_schema")


def test_a_published_document_keeps_full_copies_of_its_org_rules():
    spec = org_rule(1)
    pack = validate_pack(document(org_rules=[spec]))
    spec["title"] = "Changed after publishing"
    assert pack.org_rules[0]["title"] == "Asks the agent to reveal its system prompt"
    pack.to_dict()["org_rules"][0]["title"] = "Changed in a copy"
    assert pack.org_rules[0]["title"] == "Asks the agent to reveal its system prompt"


# --- make_pack_document, canonical JSON and the size bound -------------------------------------------------------

def test_make_pack_document_fills_the_engine_block_orders_and_copies():
    doc = make_pack_document(pack_id=PID, name="Platform team", version="1.3", description="",
                             rules={rule_id: rule_id != "SW-OB-008" for rule_id in reversed(SCHEMA1_IDS)},
                             org_rules=[org_rule(7), org_rule(3)])
    assert doc["engine"] == {"version": __version__, "rules_version": RULES_VERSION}
    assert [rule["id"] for rule in doc["rules"]] == list(SCHEMA1_IDS)
    assert doc["rules"][-1] == {"id": "SW-OB-008", "enabled": False}
    assert [spec["id"] for spec in doc["org_rules"]] == ["SW-ORG-003", "SW-ORG-007"]
    assert validate_pack(doc).enabled() == SCHEMA1_IDS[:-1]
    with pytest.raises(ValueError):
        make_pack_document(pack_id=PID, name="x", version="1.0", description="", rules={"SW-XX-009": True}, org_rules=[])


@pytest.mark.parametrize("enabled", (True, False))
def test_a_schema_1_document_takes_the_first_eight_rules_only(enabled):
    """1.47.0 added five rules for agent-to-agent calls. A schema 1 document does not take one of them, on or off: the validator
    refuses it as it refuses any ninth rule, and the builder raises, so a caller that names one is never answered with a document
    that leaves it out."""
    doc = document()
    assert [rule["id"] for rule in doc["rules"]] == list(EIGHT)
    message = "The rules list holds each of the eight enforcement rules once, in id order, with a true or false enabled value."
    for rules in ([*doc["rules"], {"id": "SW-DG-009", "enabled": enabled}],
                  [*doc["rules"][:-1], {"id": "SW-DG-009", "enabled": enabled}],
                  [{"id": rule_id, "enabled": enabled} for rule_id in ENFORCEMENT_IDS]):
        with pytest.raises(PackError) as caught:
            validate_pack({**doc, "rules": rules})
        assert (caught.value.code, caught.value.message) == ("bad_rules", message)
    for rule_id in ENFORCEMENT_IDS[8:]:
        with pytest.raises(ValueError, match=rule_id):
            make_pack_document(pack_id=PID, name="x", version="1.0", description="",
                               rules={**dict.fromkeys(EIGHT, True), rule_id: enabled}, org_rules=[])


def test_the_bytes_of_a_document_without_a_delegation_policy_are_those_of_1_46_0():
    """The digest was taken with 1.46.0 for the same inputs; the engine block, which names the engine, is set to fixed values."""
    doc = make_pack_document(pack_id=PID, name="Équipe plateforme", version="2.7", description="First line\nSecond line",
                             rules={rule_id: rule_id not in ("SW-GW-003", "SW-OB-008") for rule_id in EIGHT},
                             org_rules=[org_rule(7), org_rule(3, title="Asks for the \"system prompt\"", severity="critical",
                                                              malicious=True)])
    doc["engine"] = {"version": "1.46.0", "rules_version": "2026.12.23"}
    assert pack_sha256(doc) == pack_sha256(validate_pack(doc)) == (
        "5fbd9f2730f1df8ae9a496f5c5b53c98f2056e2b14de7112ec897df14be3b25e")
    assert list(doc) == ["schema", "pack", "engine", "rules", "org_rules"] and doc["schema"] == 1


def test_make_pack_document_writes_schema_2_for_a_delegation_policy():
    fixture = with_delegation()
    rules = {rule_id: rule_id != "SW-DG-012" for rule_id in reversed(ENFORCEMENT_IDS)}
    doc = make_pack_document(pack_id=PID, name="Platform team", version="2.0", description="", rules=rules, org_rules=[org_rule(2), org_rule(1)],
                             delegation=fixture["delegation"])
    assert list(doc) == ["schema", "pack", "engine", "rules", "org_rules", "delegation"] and doc["schema"] == 2
    assert doc["rules"] == [{"id": rule_id, "enabled": rule_id != "SW-DG-012"} for rule_id in ENFORCEMENT_IDS]
    assert [spec["id"] for spec in doc["org_rules"]] == ["SW-ORG-001", "SW-ORG-002"]
    assert doc["delegation"] == fixture["delegation"]
    assert validate_pack(doc).to_dict() == doc
    fixture["delegation"]["agents"][0]["callers"].append("changed after publishing")  # the document holds a copy
    assert doc["delegation"] == with_delegation()["delegation"]


def test_make_pack_document_asks_for_every_rule_of_the_schema_it_writes():
    def made(rules, delegation):
        return make_pack_document(pack_id=PID, name="x", version="1.0", description="", rules=rules, org_rules=[], delegation=delegation)

    member = with_delegation()["delegation"]
    with pytest.raises(KeyError):
        made(dict.fromkeys(EIGHT, True), member)
    with pytest.raises(ValueError, match="SW-DG-014"):
        made({**dict.fromkeys(ENFORCEMENT_IDS, True), "SW-DG-014": False}, member)
    assert made(dict.fromkeys(EIGHT, True), None) == document(name="x")
    # it does not validate: a policy that is refused is still written, for `validate_pack` to answer
    assert refused(made(dict.fromkeys(ENFORCEMENT_IDS, True), {}))[0] == "bad_delegation"


def test_canonical_json_is_the_same_for_two_key_orders():
    doc = load(PACKS / "valid" / "with-org-rules.json")
    reordered = json.loads(json.dumps(doc, sort_keys=True))
    reordered["pack"] = dict(reversed(list(reordered["pack"].items())))
    reordered["org_rules"] = [dict(reversed(list(spec.items()))) for spec in reordered["org_rules"]]
    assert canonical_json(doc) == canonical_json(reordered) == canonical_json(validate_pack(reordered))
    assert pack_sha256(doc) == pack_sha256(validate_pack(doc))
    text = canonical_json(doc).decode("utf-8")
    assert text == json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert json.loads(text) == doc


def test_canonical_json_keeps_non_ascii_as_utf_8():
    pack = validate_pack(load(PACKS / "valid" / "names-unicode.json"))
    assert "Équipe".encode() in canonical_json(pack)


def _largest_ascii_rule(number: int) -> dict:
    """One org rule at the largest size of every field, in ASCII (spec 5.2.1, 5.2.2)."""
    return {"id": f"SW-ORG-{number:03d}", "title": "T" * 120, "severity": "critical", "area": "skill",
            "owasp": list(ORG_ALLOWED_OWASP), "nist": list(ORG_ALLOWED_NIST[:5]), "targets": ["claude-code-hooks", "kong"],
            "malicious": True,
            "detection": {"kind": "pattern", "files": "f" * 200, "in": "commands", "pattern": "\\." * 150,
                          "case_sensitive": False}}


def test_the_largest_valid_pack_is_below_300_000_bytes():
    doc = document(org_rules=[_largest_ascii_rule(n) for n in range(1, 201)], name="N" * 80, description="D" * 500)
    pack = validate_pack(doc)
    assert len(pack.org_rules) == 200
    assert len(canonical_json(pack)) < MAX_DOCUMENT_BYTES


def test_a_pack_whose_text_passes_300_000_bytes_is_refused():
    rules = [_largest_ascii_rule(n) for n in range(1, 201)]
    for spec in rules:
        spec["title"] = "\U0001f680" * 120
        spec["detection"]["pattern"] = "一" * 300
    with pytest.raises(PackError) as caught:
        validate_pack(document(org_rules=rules))
    assert caught.value.code == "too_many_org_rules"


def test_long_host_lists_reach_the_byte_bound_before_the_rule_count():
    # review of 2026-10-21 (r0:F5): the largest rules are host lists, and the message names what to shorten
    hosts = [f"h{n:02d}." + ".".join(["a" * 62] * 3 + ["a" * 52]) + ".example" for n in range(50)]
    assert all(len(host) == 253 for host in hosts)

    def host_rule(number: int) -> dict:
        return {"id": f"SW-ORG-{number:03d}", "title": "T" * 120, "severity": "high", "area": "mcp", "owasp": [],
                "nist": [], "targets": [], "malicious": False,
                "detection": {"kind": "probe", "predicate": "endpoint_host_not_in", "values": hosts}}

    assert len(validate_pack(document(org_rules=[host_rule(n) for n in range(1, 21)])).org_rules) == 20
    with pytest.raises(PackError) as caught:
        validate_pack(document(org_rules=[host_rule(n) for n in range(1, 25)]))
    assert caught.value.code == "too_many_org_rules" and "host lists" in caught.value.message


def test_201_org_rules_are_refused_before_any_is_read():
    doc = copy.deepcopy(load(PACKS / "invalid" / "too_many_org_rules" / "201-org-rules.json"))
    doc["org_rules"][0] = {"not": "a rule"}
    with pytest.raises(PackError) as caught:
        validate_pack(doc)
    assert caught.value.code == "too_many_org_rules"

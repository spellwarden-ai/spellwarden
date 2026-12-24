"""Phase C spec 5.4 and claim E6 (the schema half): `schemas/pack.schema.json`
is valid draft 2020-12, its closed lists equal the engine's, it accepts and
refuses the same fixtures as `validate_pack`, and its character classes
refuse exactly the characters `text.valid_line` and `valid_block` refuse."""
from __future__ import annotations

import json
import re
import sys
import unicodedata
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from spellwarden_scan.orgrules import PROBE_PREDICATES, TARGETS
from spellwarden_scan.packs import ENFORCEMENT_IDS, SCHEMA1_IDS, PackError, validate_pack
from spellwarden_scan.rules import ORG_ALLOWED_NIST, ORG_ALLOWED_OWASP
from spellwarden_scan.text import valid_block, valid_line

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas" / "pack.schema.json").read_text(encoding="utf-8"))
PACKS = ROOT / "fixtures" / "packs"
VALIDATOR = Draft202012Validator(SCHEMA)


def branch(number: int) -> dict:
    """The part of the schema that describes a document of schema `number`: 1.47.0 has one for each."""
    (found,) = [part for part in SCHEMA["oneOf"] if part["properties"]["schema"] == {"const": number}]
    return found


def fixtures(kind: str) -> list[Path]:
    return sorted((PACKS / kind).rglob("*.json"))


def test_the_schema_is_valid_draft_2020_12():
    Draft202012Validator.check_schema(SCHEMA)
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"


def test_the_closed_lists_equal_the_engine():
    for number, ids in ((1, SCHEMA1_IDS), (2, ENFORCEMENT_IDS)):
        rules = branch(number)["properties"]["rules"]
        assert [item["properties"]["id"]["const"] for item in rules["prefixItems"]] == list(ids)
        assert (rules["minItems"], rules["maxItems"], rules["items"]) == (len(ids), len(ids), False)
    org = SCHEMA["$defs"]["orgRule"]["properties"]
    # an organisation rule maps to the tags of 1.2.x only: the tags added since are baseline-only (`BASELINE_ONLY_TAGS`)
    assert org["owasp"]["items"]["enum"] == list(ORG_ALLOWED_OWASP)
    assert org["nist"]["items"]["enum"] == list(ORG_ALLOWED_NIST)
    assert org["targets"]["items"]["enum"] == ["claude-code-hooks", "kong", "zuplo"]
    assert org["targets"]["maxItems"] == len(TARGETS)
    predicates = [branch["properties"]["predicate"]["const"] for branch in SCHEMA["$defs"]["probeDetection"]["oneOf"]]
    assert predicates == list(PROBE_PREDICATES)


@pytest.mark.parametrize("path", fixtures("valid"), ids=lambda p: p.stem)
def test_the_schema_accepts_every_valid_fixture(path):
    VALIDATOR.validate(json.loads(path.read_text(encoding="utf-8")))


@pytest.mark.parametrize("path", fixtures("invalid"), ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_the_schema_refuses_every_invalid_fixture_the_code_refuses(path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    with pytest.raises(PackError):
        validate_pack(doc)
    assert not VALIDATOR.is_valid(doc), path.name


def test_the_two_branches_differ_in_the_rules_and_the_delegation_member_only():
    """So a document of schema 1 is described as before, and one of schema 2 is the same document with thirteen rules and a policy."""
    assert len(SCHEMA["oneOf"]) == 2
    first, second = branch(1), branch(2)
    assert first["required"] == list(first["properties"]) == ["schema", "pack", "engine", "rules", "org_rules"]
    assert second["required"] == list(second["properties"]) == [*first["required"], "delegation"]
    for part in (first, second):
        assert part["type"] == "object" and part["additionalProperties"] is False
    for key in ("pack", "engine", "org_rules"):
        assert first["properties"][key] == second["properties"][key]
    assert second["properties"]["delegation"] == {"$ref": "#/$defs/delegation"}


@pytest.mark.parametrize("path", fixtures("invalid/bad_delegation"), ids=lambda p: p.stem)
def test_a_document_with_a_bad_delegation_policy_is_refused_for_the_policy_alone(path):
    """Each is the valid document of schema 2 with one fault in the policy, so nothing else in it can be what the schema refuses."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    good = json.loads((PACKS / "valid" / "with-delegation.json").read_text(encoding="utf-8"))
    if path.stem == "missing-member":
        assert "delegation" not in doc and doc["schema"] == 2
        return
    assert {**doc, "delegation": good["delegation"]} == good and doc["delegation"] != good["delegation"]
    errors = list(Draft202012Validator({"$ref": "#/$defs/delegation", "$defs": SCHEMA["$defs"]}).iter_errors(doc["delegation"]))
    assert len(errors) == 1


def _class(name: str) -> re.Pattern[str]:
    if name == "line":
        return re.compile(SCHEMA["$defs"]["line"]["not"]["pattern"])
    return re.compile(SCHEMA["$defs"]["pack"]["properties"]["description"]["anyOf"][1]["not"]["pattern"])


def test_one_character_class_for_every_line_of_text():
    line = SCHEMA["$defs"]["line"]
    assert SCHEMA["$defs"]["pack"]["properties"]["name"] == {"$ref": "#/$defs/line", "maxLength": 80}
    assert SCHEMA["$defs"]["orgRule"]["properties"]["title"] == {**line, "maxLength": 120}


def test_the_schema_character_classes_equal_the_text_rules():
    """Every assigned code point (and the tag block, refused whole): the schema refuses it exactly when the text
    rules do. Unassigned code points are skipped, since a newer Unicode may assign them."""
    line, block = _class("line"), _class("block")
    for cp in range(sys.maxunicode + 1):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        ch = chr(cp)
        if unicodedata.category(ch) == "Cn" and not 0xE0000 <= cp <= 0xE007F:
            continue
        assert (line.search(ch) is not None) == (not valid_line(f"a{ch}a", 80)), hex(cp)
        assert (block.search(ch) is not None) == (not valid_block(f"a{ch}a", 80)), hex(cp)

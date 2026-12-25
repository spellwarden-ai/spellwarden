"""1.47.0: the README and the CHANGELOG on the delegation policy. The example is a policy the scanner accepts, the messages and the
Kong limits are quoted as the code writes them, every rule, value, notice and field is named, and what is said of Kong's consumer
groups is what was seen."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from spellwarden_cli.report import NOTICE_CODES
from spellwarden_cli.settings import A2A_MAX_AGENTS, A2A_POLICY_MAX
from spellwarden_scan import RuleSet, build_export, coverage_items, validate_pack
from spellwarden_scan.a2a import CAPS
from spellwarden_scan.packs import (
    DELEGATION_SINCE, ENFORCEMENT_RULES, IDENTITY_KINDS, SCHEMA1_IDS, PackError, delegation_chain, validate_delegation,
)
from spellwarden_scan.packs import delegation as policy_module
from spellwarden_scan.rules.a2a import DELEGATION_MAX_PER_RULE, DELEGATION_RULE_IDS, DELEGATION_VALUES, TITLES

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")
NOTICES = ("a2a_caller_unknown", "a2a_policy_missing", "a2a_policy_ignored", "a2a_policy_agent_card_missing")
OLDER_SCANNERS = "a scanner older than 1.47.0 refuses a schema 2 document; the hosted product serves older scanners a schema 1 copy"
OWN_AGENT = ("A repository that lists the agent the policy says it builds is a caller of it like any other and gets SW-A2A-020: name "
             "the repository (`repo:...`) among that agent's callers, or accept the finding in the baseline.")
RAN = ("Spellwarden ran this configuration on Kong Gateway 3.16.0.5 and 3.17.0.0 with key-auth, ACL groups and consumer groups. It has "
       "not run it on a licensed production data plane.")
LICENCE = "Consumer groups need a Kong licence as well."


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def section(heading: str) -> str:
    """The text under a heading, to the next one of its level or above."""
    level = heading.index(" ")
    lines = README[README.index(f"\n{heading}\n") + 1:].splitlines(keepends=True)
    fenced = False
    for number, line in enumerate(lines[1:], start=1):
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced and re.match(rf"#{{1,{level}}} ", line):  # a `#` inside a code block is a comment of it
            return "".join(lines[:number])
    return "".join(lines)


def paragraph(start: str, text: str = README) -> str:
    assert text.count(start) == 1, start
    return flat(text[text.index(start):].split("\n\n", 1)[0])


def unreleased() -> str:
    """The entry of 1.47.0."""
    return CHANGELOG[CHANGELOG.index("## 1.47.0 ("):CHANGELOG.index("## 1.46.0 (2026-12-23)\n")]


def example() -> dict:
    marked = README.split("<!-- delegation-example:start -->\n", 1)[1].split("<!-- delegation-example:end -->", 1)[0]
    return json.loads(marked.removeprefix("```json\n").removesuffix("```\n"))


DELEGATION = section("### Delegation rules")


def test_the_section_follows_the_one_on_agent_cards():
    headings = re.findall(r"^### .*$", README, re.M)
    at = headings.index("### Delegation rules")
    assert headings[at - 1] == "### Checking A2A agent cards" and headings[at + 1] == "### Description lint"


def test_the_example_is_a_policy_the_scanner_accepts():
    policy = validate_delegation(example())
    chain = delegation_chain(policy)
    assert policy.max_chain is not None and not chain.loop and 1 < chain.longest <= policy.max_chain
    callers = [caller for agent in policy.agents for caller in agent.callers]
    assert "*" in callers and any(caller.startswith("agent:") for caller in callers)
    assert any(caller.startswith("repo:") for caller in callers) and any(agent.repository for agent in policy.agents)


def test_the_settings_beside_the_example_name_the_file():
    block = DELEGATION.split("```yaml\n", 1)[1].split("```", 1)[0]
    assert yaml.safe_load(block)["a2a"]["policy"] == ".spellwarden/delegation.json"


def test_each_field_has_one_line():
    policy = example()
    for name in (*policy, *policy["agents"][0]):
        assert len(re.findall(rf"^- `{name}`: .+$", DELEGATION, re.M)) == 1, name
    for kind in IDENTITY_KINDS:
        assert f"`{kind}`" in paragraph("- `accept_identities`: ", DELEGATION), kind


def test_the_limits_of_the_policy_are_the_codes():
    assert f"at most {policy_module.MAX_AGENTS} agents" in paragraph("- `agents`: ", DELEGATION)
    assert f"from 1 to {policy_module.MAX_CHAIN}" in paragraph("- `max_chain`: ", DELEGATION)
    assert f"at most {policy_module.MAX_CALLERS}" in paragraph("- `callers`: ", DELEGATION)
    assert f"at most {policy_module.MAX_SKILLS}" in paragraph("- `skills`: ", DELEGATION)
    assert f"At most {DELEGATION_MAX_PER_RULE} findings of a rule are kept for one agent" in flat(DELEGATION)
    assert f"over {A2A_MAX_AGENTS} entries" in paragraph("**On a pull or merge request.**", DELEGATION)


def test_the_text_on_a_local_run_names_both_calls_it_cannot_judge():
    text = paragraph("**Who the repository is.**", DELEGATION)
    assert "a call to an agent whose callers are named is not judged there (`a2a_caller_unknown`)" in text
    assert ("Nor is a call to an agent with the callers `*` when the policy says of any of its agents which repository builds it: that "
            "may be this repository, and `*` does not cover an agent of the policy.") in text


def test_the_text_on_signing_names_the_policy_file_among_the_files_that_count_although_ignored():
    counted = paragraph("**Signing on GitHub.**").partition("except the ones the scanner reads all the same: ")[2].partition(");")[0]
    assert "the key file `a2a.keys` names, the delegation policy file `a2a.policy` names (since 1.47.0), and compiled Python" in counted
    assert "A scan that read a policy file which is not in the commit is not signed, also when git ignores the file" in unreleased()


def test_the_rule_on_the_sign_in_names_the_open_skill():
    text = paragraph("- `SW-A2A-022` (high)", DELEGATION)
    assert ("A skill the policy allows that asks for nothing itself is reported too when the card asks for nothing either and another "
            "skill does ask.") in text
    assert "A card that declares no authentication at all is reported once for the whole card, beside SW-A2A-007" in text


def test_the_rule_on_the_signing_key_says_which_signatures_are_read():
    assert CAPS["signatures"] == 5
    assert ("The scanner reads the first five signatures of a card and judges by those, so the signature by the named key must be "
            "among them.") in paragraph("- `SW-A2A-023` (high)", DELEGATION)


def test_any_caller_is_one_from_outside_the_policy_and_stands_alone():
    assert "`*` is any caller outside the policy" in paragraph("- `callers`: ", DELEGATION)
    assert "`*` stands alone in the list" in paragraph("- `callers`: ", DELEGATION)


@pytest.mark.parametrize("limit, callers", [
    (3, {"billing": ["agent:ledger", "repo:github:github.com/example/shop"], "ledger": ["agent:billing"]}),
    (3, {"archive": ["agent:ledger"], "billing": ["agent:orders"], "ledger": ["agent:billing"], "orders": ["*"]}),
])
def test_the_chain_messages_are_the_scanners(limit, callers):
    agent = example()["agents"][0]
    agents = [{**agent, "id": name, "card_url": f"https://{name}.example.com/", "callers": callers[name]} for name in callers]
    with pytest.raises(PackError) as refused:
        validate_delegation({**example(), "max_chain": limit, "agents": agents})
    assert refused.value.message in flat(DELEGATION)


def test_each_rule_has_its_title_and_severity():
    severities = {rule.id: rule.severity_default for rule in RuleSet.baseline().by_area("a2a")}
    for rule_id in DELEGATION_RULE_IDS:
        assert f"- `{rule_id}` ({severities[rule_id]}), \"{TITLES[rule_id]}\": " in DELEGATION, rule_id


def test_the_section_names_every_value_and_every_notice():
    assert set(NOTICES) <= set(NOTICE_CODES)
    for name in (*DELEGATION_VALUES, *NOTICES):
        assert f"`{name}`" in DELEGATION, name


def test_a_repositorys_own_agent_is_said_in_one_sentence_and_the_chain_text_makes_no_exception():
    assert README.count(OWN_AGENT) == 1 and OWN_AGENT in DELEGATION
    chain = paragraph("**The chain check.**", DELEGATION)
    assert "SW-A2A-020" in chain and not re.search(r"except|own agent|itself", chain)
    assert "A caller `repo:...` counts as a call from outside, also when the policy says that this repository builds one of its agents" in chain


def test_the_other_texts_say_what_a_policy_changes_for_them():
    assert "`package_sources` and `a2a.keys`, and since 1.47.0 `a2a.policy`" in README  # what `verify` ignores
    assert "the agents in its `a2a.agents`, to judge them by a delegation policy" in paragraph("**On a pull or merge request, this file")


@pytest.mark.parametrize("needle", [
    "no field for the caller, the chain of calls or the skill",  # why the scanner reads declarations
    "never from an agent card", "A local run outside CI does not know the repository",
    "the policy, the keys and the agents that are fetched come from the base revision",
    "read for their addresses only", "A finding on an agent the request adds counts",
    "a finding on an agent that was there before is shown and counts on the next push",
    "`spellwarden baseline add --fingerprint FP --rule SW-A2A-020 --reason \"...\"`",
    "list the agents your repositories already call before you turn a policy on",
    "each call the policy leaves out fails the next push", "`key_thumbprint`",
    "at run time", "in code or in a prompt", "Repositories that are not scanned", "without a `repository`",
])
def test_the_section_says(needle):
    assert needle in flat(DELEGATION)


def test_the_setting_is_in_the_example_and_has_its_paragraph():
    settings = section("### Settings: `.spellwarden/config.yml`")
    assert yaml.safe_load(settings.split("```yaml\n", 1)[1].split("```", 1)[0])["a2a"]["policy"] == ".spellwarden/delegation.json"
    text = paragraph("Since 1.47.0 the key `policy` of the `a2a` mapping", settings)
    for needle in ("read from the base revision, also under `--config`", "`a2a_policy_ignored`", "(`settings_invalid`, unknown key)",
                   "A scanner older than 1.47.0 refuses a file with `a2a.policy`", "an older Action", "exit 2 until it updates"):
        assert needle in text, needle


def test_the_packs_section_has_schema_2_and_a_second_table():
    assert DELEGATION_SINCE == "1.47.0"
    packs = section("### Policy packs")
    for needle in ("schema 2", "`bad_delegation`", "`spellwarden_scan.packs.SCHEMA1_IDS`"):
        assert needle in packs, needle
    assert OLDER_SCANNERS in flat(packs).replace("A scanner older", "a scanner older")
    first, second = packs.index("| Id | Rule | Enforced by (1.41.0) |"), packs.index("| Id | Rule | Enforced by (1.47.0) |")
    assert first < second
    rows = {match[0]: match[1:] for match in re.findall(r"^\| `(SW-[A-Z]{2}-\d{3})` \| (.+?) \| (.+) \|$", packs[second:], re.M)}
    added = [rule for rule in ENFORCEMENT_RULES if rule.id not in SCHEMA1_IDS]
    assert list(rows) == [rule.id for rule in added]
    pack = validate_pack(json.loads((ROOT / "fixtures/packs/valid/with-delegation.json").read_text(encoding="utf-8")))
    items = coverage_items(pack, "kong")
    notes, reasons = dict(items.enforced), dict(items.not_enforced)
    for rule in added:
        title, enforced = rows[rule.id]
        assert title == rule.title
        assert enforced == (f"Kong, {notes[rule.id]}" if rule.enforced_by else f"Not enforced by an export: {reasons[rule.id]}")


def kong_export() -> str:
    exports = section("### Exports")
    return flat(exports[exports.index("**Kong, agent-to-agent calls.**"):exports.index("**Zuplo.**")])


@pytest.mark.parametrize("sentence", [
    "Kong limits only the calls that pass through it.",
    "Consumer groups need a Kong licence as well.",
    "This file does not load into Kong's open-source gateway, which ends at 3.9: the image kong:3.9.5 refuses it.",
    RAN,
    "consumer_group_consumers: [{consumer: orders, consumer_group: sw-agent-orders}]",
    "consumer_group_consumers: [{consumer: orders}]",
    "Never write groups inside a consumer, or consumers inside a group: such a gateway stops when it reads either.",
    "The address in the card and a call to that address were checked one after the other, not with one A2A client that does both.",
    "For A2A 1.0 agents use 3.14.0.16, 3.15.0.9, 3.16.0.1 or later; for agent cards read through the gateway use 3.16.0.5 or later.",
])
def test_the_kong_paragraph_says_what_the_exports_own_readme_says(sentence):
    pack = validate_pack(json.loads((ROOT / "fixtures/packs/valid/with-delegation.json").read_text(encoding="utf-8")))
    exported = build_export(pack, "kong", built_at="2026-12-01T00:00:00Z")["SPELLWARDEN-README.md"].decode("utf-8")
    assert sentence in flat(exported)
    assert sentence in kong_export().replace("`", "")


def test_the_kong_paragraph_names_the_file_the_acl_group_step_and_what_was_not_run():
    text = kong_export()
    for needle in ("`kong/spellwarden-<pack id>-<version>-a2a.yaml`", "`acls: [{group: sw-agent-orders}]`", "SW-DG-009", "SW-DG-013",
                   "SW-DG-010 to SW-DG-012", "`mtls-auth`", "Spellwarden has not run it with this file", "`deck file merge`",
                   "never sync it alone"):
        assert needle in text, needle


def test_what_is_said_of_a_consumer_group_is_what_was_seen():
    allowed = {LICENCE, RAN[:RAN.index(" It has")]}
    found = {sentence for text in (README, unreleased()) for sentence in re.split(r"(?<=[.:]) ", flat(text))
             if re.search(r"consumer group", sentence, re.I)}
    assert found == allowed


def test_the_limits_name_the_size_of_the_policy_file():
    assert A2A_POLICY_MAX == 262_144
    line = paragraph("Since 1.47.0 the delegation policy file", section("### Limits"))
    for needle in ("256 KiB (262,144 bytes)", "`settings_invalid`", "exit 2"):
        assert needle in line, needle


def test_what_is_sent_names_the_value_and_what_the_agents_list_does_not_carry():
    sent = flat(section("#### What is sent"))
    assert "each agent's `delegation` value" in sent and "no caller, no skill and no other text of the policy" in sent


def test_the_baseline_text_and_the_command_summary_name_the_four_rules():
    baseline = flat(section("### The baseline file: `.spellwarden/baseline.yml`"))
    assert "Since 1.47.0 `--rule` also takes `SW-A2A-020` to `SW-A2A-023`" in baseline
    [summary] = [line for line in README.splitlines() if line.startswith("spellwarden baseline add [PATH] --fingerprint FP --rule ")]
    assert "SW-ADV-NNN|SW-A2A-020|SW-A2A-021|SW-A2A-022|SW-A2A-023 " in summary


def test_the_compatibility_section_names_what_is_new():
    text = paragraph("Since 1.47.0 a run with a delegation policy", section("### Schemas and compatibility"))
    for needle in ("`delegation`", "`key_thumbprint`", "`connected.policy`", "`from_request`", *(f"`{code}`" for code in NOTICES),
                   *(f"`{rule_id}`" for rule_id in ("SW-A2A-020", "SW-A2A-023")), "`a2a.policy`", "schema 2"):
        assert needle in text, needle


def test_the_changelog_names_what_is_added_and_what_changes():
    entry = flat(unreleased())
    for needle in (*(f"{rule_id}, \"{TITLES[rule_id]}\"" for rule_id in DELEGATION_RULE_IDS), "SW-DG-009 to SW-DG-013", "`a2a.policy`",
                   "`bad_delegation`", *(f"`{code}`" for code in NOTICES), *(f"`{value}`" for value in DELEGATION_VALUES),
                   "`key_thumbprint`", "`from_request`", "schema 2", "`baseline add --rule`", "80+ rules", "`validate_delegation`",
                   "`resolved_card_url` and `agent_identity` in `spellwarden_scan.identity`", "A scanner older than 1.47.0 refuses", "gets the reports of 1.46.0", "can fail on its next push"):
        assert needle in entry, needle
    assert "### Added" in unreleased() and "### Changed" in unreleased()


def test_the_new_text_has_no_dash_character_and_no_exclamation_mark():
    texts = [re.sub(r"<!--.*?-->", "", DELEGATION), unreleased(), kong_export()]
    texts += [paragraph(start) for start in ("Since 1.47.0 the key `policy` of the `a2a` mapping", "Since 1.47.0 the delegation policy file",
                                             "Since 1.47.0 a pack can hold a delegation policy")]
    texts.append(paragraph("Since 1.47.0 a run with a delegation policy", section("### Schemas and compatibility")))
    for text in texts:
        assert not re.search("[\u2013\u2014!]", text), text[:80]

"""Engine 1.34.0 (spec 12.2 E6, claim C-H6, pure): the grammar of the guard's organisation mode. `--org-pins` and `--report` are
flags with no value, each at most once; `--item` is optional with `--org-pins`; `--report` needs `--org-pins`; `--lock` is refused
with it; the lines of 1.31.0 to 1.33.0 parse as they did; an `--org-pins` line is a guard line with the identity of the command
it starts."""
from __future__ import annotations

import pytest

from spellwarden_scan import guardline, identity

COMMAND = ("uvx", "mcp-server-fixture==1.0.0")


def parse(*words: str):
    return guardline.parse_guard_args(list(words))


def test_c_h6_the_lines_of_1_33_0_parse_unchanged_with_both_flags_false():
    parsed = parse("--item", ".mcp.json#a", "--lock", "l.json", "--", *COMMAND)
    assert parsed == guardline.GuardArgs(item=".mcp.json#a", lock="l.json", command=COMMAND, offset=5)
    assert parsed.org_pins is False and parsed.report is False


def test_c_h6_org_pins_needs_no_item_and_takes_no_value():
    parsed = parse("--org-pins", "--", *COMMAND)
    assert parsed == guardline.GuardArgs(item=None, lock=None, command=COMMAND, offset=2, org_pins=True, report=False)
    with_item = parse("--org-pins", "--report", "--item=.mcp.json#a", "--", *COMMAND)
    assert (with_item.item, with_item.org_pins, with_item.report) == (".mcp.json#a", True, True)
    assert parse("--report", "--org-pins", "--", *COMMAND).report is True  # the order is free


@pytest.mark.parametrize(("words", "message"), [
    (("--org-pins", "--org-pins", "--", *COMMAND), "--org-pins is given twice"),
    (("--org-pins", "--report", "--report", "--", *COMMAND), "--report is given twice"),
    (("--org-pins=1", "--", *COMMAND), "--org-pins takes no value"),
    (("--org-pins", "--report=yes", "--", *COMMAND), "--report takes no value"),
    (("--item", "a", "--report", "--", *COMMAND), "--report needs --org-pins"),
    (("--report", "--", *COMMAND), "--item ITEM is required"),
    (("--org-pins", "--lock", "l.json", "--", *COMMAND), "--lock cannot be used with --org-pins: the pins come from one place"),
    (("--org-pins", "--"), "a command to start is required after --"),
    (("--org-pins", "--item", "a"), "-- and the command to start are required"),
])
def test_c_h6_the_usage_errors(words, message):
    assert parse(*words) == guardline.GuardUsage(message)


def test_c_h6_the_usage_names_both_forms():
    assert guardline.USAGE.startswith("spellwarden guard --item ITEM [--lock PATH] -- COMMAND [ARG]...")
    assert "--org-pins [--report] [--item ITEM]" in guardline.USAGE


def test_c_h6_an_org_pins_guard_line_is_a_guard_line_with_the_identity_of_the_command_it_starts():
    line = guardline.guard_line("spellwarden", ["guard", "--org-pins", "--report", "--", *COMMAND])
    assert line is not None and line.command == COMMAND and line.org_pins and line.report and line.offset == 5
    inner = identity.command_identity(*COMMAND[:1], COMMAND[1:], {})
    guarded = identity.command_identity("spellwarden", ["guard", "--org-pins", "--", *COMMAND], {})
    assert inner.identity is not None and guarded == inner
    assert guardline.hidden_guard("spellwarden", ["guard", "--org-pins", "--", *COMMAND]) is False

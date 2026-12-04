"""Engine 1.31.1: the "Judged by" column of the README table under "What a scan reads" names the registry's configuration rules.
The landing review of 1.31.0 found SW-CFG-015 (since 1.25.0, read over the servers of `mcp`, `plugin` and `settings` documents)
missing from the MCP client configuration row and from the servers of the Codex and Gemini CLI row. A rule of the registry that
the table leaves out, or an id the table names that the registry lacks, fails here."""
from __future__ import annotations

import re
from pathlib import Path

from spellwarden_scan import RuleSet

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
SECTION = README[README.index("In that set the scanner finds:"):README.index("A plugin hosted elsewhere")]
CONFIG = {rule.id for rule in RuleSet.baseline() if rule.id.startswith("SW-CFG-")}
# The rules of the rows that judge no MCP server: the hook rules, SW-CFG-008 on Claude Code's settings and SW-CFG-009 on a
# marketplace. Every other configuration rule judges the servers of a configuration file.
NOT_SERVER = {"SW-CFG-005", "SW-CFG-006", "SW-CFG-007", "SW-CFG-008", "SW-CFG-009"}
_TOKEN = re.compile(r"`(?:SW-CFG-)?(\d{3})`|\bto\b")


def judged(row: str) -> dict[str, set[str]]:
    """The SW-CFG ids each part of a row's "Judged by" cell names, by the part's label ("servers", "hooks"; "" when the cell has
    one part): `SW-CFG-001` to `004`, `010` is 001, 002, 003, 004 and 010."""
    cell = row.rstrip().rstrip("|").rsplit("|", 1)[1]
    parts: dict[str, set[str]] = {}
    for part in cell.split(";"):
        label = part.split(":", 1)[0].strip() if ":" in part.split("`", 1)[0] else ""
        ids: set[str] = set()
        previous, ranged = None, False
        for match in _TOKEN.finditer(part):
            if match.group(1) is None:
                ranged = previous is not None
                continue
            number = int(match.group(1))
            ids.update(f"SW-CFG-{n:03}" for n in (range(previous + 1, number + 1) if ranged else (number,)))
            previous, ranged = number, False
        if ids:
            parts.setdefault(label, set()).update(ids)
    return parts


def rows() -> dict[str, dict[str, set[str]]]:
    found = {}
    for line in SECTION.splitlines():
        if line.startswith("| ") and not line.startswith(("| Item", "|---")):
            found[line.split("|")[1].strip()] = judged(line)
    return found


def test_the_parser_reads_a_range_and_a_list():
    assert judged("| x | y | `SW-CFG-001` to `004`, `010`; hooks: `SW-CFG-005` to `007` |") == {
        "": {"SW-CFG-001", "SW-CFG-002", "SW-CFG-003", "SW-CFG-004", "SW-CFG-010"},
        "hooks": {"SW-CFG-005", "SW-CFG-006", "SW-CFG-007"}}


def test_every_server_row_names_every_server_rule_of_the_registry():
    table = rows()
    servers = CONFIG - NOT_SERVER
    assert table["MCP client configuration"][""] == servers
    assert table["Codex and Gemini CLI configuration"]["servers"] == servers
    # engine 1.31.0 spec 6.4: SW-CFG-012 reads only its own keys of a configuration entry, which a code entry never holds
    assert table["MCP server in framework code"][""] == servers - {"SW-CFG-012"}


def test_the_table_names_exactly_the_registry_s_configuration_rules():
    named = set().union(*(ids for row in rows().values() for ids in row.values()))
    assert named == CONFIG

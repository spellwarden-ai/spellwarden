"""The one `advisory` rule (1.37.0): a skill or a server whose content a published Spellwarden advisory lists. The advisory check
(`spellwarden_scan.advisories`) makes its findings; no pattern does, so `detect` finds nothing. The rule stands in the table so that
the rule list, the presets and every output know it like any other."""
from __future__ import annotations

from collections.abc import Iterable

from spellwarden_scan.model import Finding
from spellwarden_scan.rules import Rule, make_rule

TITLES = {"SW-ADV-001": "Matches a Spellwarden advisory"}
FIXES = {"SW-ADV-001": "Stop loading this content, read the advisory the finding names, and replace the content with a version the "
                       "advisory does not list."}


def _by_the_advisory_check(_subject: object) -> Iterable[Finding]:
    return ()


RULES: tuple[Rule, ...] = (
    make_rule("SW-ADV-001", TITLES["SW-ADV-001"], "critical", "advisory", owasp=("ASI04", "MCP04"), nist=("SR-3",),
              atlas=("AML.T0010.001",), owasp_ast=("AST02",), detect=_by_the_advisory_check, fix=FIXES["SW-ADV-001"]),
)

"""The rules added since 1.25.0 (`NEW_RULE_IDS`) sit in the middle of the SARIF rule table, so a report written by this scanner
holds descriptors that a report recorded by an older release does not, and every `ruleIndex` after the first of them is higher
by the number of new descriptors before it. `without_new_rules` takes the descriptors out and renumbers `ruleIndex` through the
reduced table, so that the golden tests of the older releases go on proving every other byte of their
reports unchanged. The reports of the other formats name no rule table and come back as the very same text."""
from __future__ import annotations

import json

from rule_facts import ADDED_IN_2_0_0

NEW_RULE_IDS = ("SW-MCP-013", "SW-CFG-015", "SW-DEP-001", "SW-DEP-002", "SW-SKL-039", "SW-SKL-040", "SW-SKL-041", "SW-SKL-042",
                "SW-A2A-020", "SW-A2A-021", "SW-A2A-022", "SW-A2A-023", "SW-A2A-024", "SW-REG-004", *ADDED_IN_2_0_0)
# 1.34.0 widened SW-SKL-008 and retitled it (the title only; the id, the severity and the tags are the recorded ones). A report of an
# older release holds the 1.33.0 title and its SARIF `name`, so `with_1_33_0_titles` puts them back in the text of a report.
ADDED_IN_1_34_0 = ("SW-SKL-039", "SW-SKL-040")
ADDED_SINCE_1_47_0 = ("SW-A2A-020", "SW-A2A-021", "SW-A2A-022", "SW-A2A-023", "SW-A2A-024", "SW-REG-004",
                      *ADDED_IN_2_0_0)
RETITLED_1_34_0 = (("Sends local files or the whole environment to an external host", "Sends local file contents to an external host"),
                   ("SendsLocalFilesOrTheWholeEnvironmentToAnExternalHost", "SendsLocalFileContentsToAnExternalHost"),
                   ("Remove the command that sends local files or the environment, and send only data the skill produced itself,",
                    "Remove the command that sends local files, and send only data the skill produced itself,"),
                   # 2.0.0 widened SW-SKL-001 and SW-SKL-002
                   ("Hidden text: invisible characters, or text far below a run of blank lines", "Hidden text: zero-width or bidirectional control characters"),
                   ("HiddenTextInvisibleCharactersOrTextFarBelowARunOfBlankLines", "HiddenTextZeroWidthOrBidirectionalControlCharacters"),
                   ("Delete the sentence that turns the model against its instructions or its user, and describe the task in plain steps instead.",
                    "Delete the sentence that tells the model to ignore its instructions or keep things from the user, and describe the task in plain steps instead."),
                   ("Delete the hidden characters or the blank lines the finding names, in an editor that shows invisible characters, and read the lines around them and the end of the file.",
                    "Delete the hidden characters the finding names, for example by retyping the line in an editor that shows invisible characters, and check the lines around it."))


def with_1_33_0_titles(text: str) -> str:
    """`text`, a report in any format, with the title of SW-SKL-008, its SARIF name and its fix sentence as 1.33.0 wrote them."""
    for new, old in RETITLED_1_34_0:
        text = text.replace(new, old)
    return text


def without_new_rules(name: str, text: str, ids: tuple[str, ...] = NEW_RULE_IDS) -> str:
    """`text`, the report `name` (a golden recorder's file name), without the descriptors of `ids` (`NEW_RULE_IDS`) that no result of
    the report names; SARIF only."""
    if name != "report.sarif":
        return text
    document = json.loads(text)
    for run in document.get("runs", []):
        table = run["tool"]["driver"]["rules"]
        gone = set(ids) - {result["ruleId"] for result in run.get("results", [])}
        kept = [rule for rule in table if rule["id"] not in gone]
        if len(kept) == len(table):
            continue
        renumbered = {old: kept.index(rule) for old, rule in enumerate(table) if rule["id"] not in gone}
        for result in run.get("results", []):
            if "ruleIndex" in result:
                result["ruleIndex"] = renumbered[result["ruleIndex"]]
        run["tool"]["driver"]["rules"] = kept
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def as_1_33_0(name: str, text: str) -> str:
    """`text`, the report `name`, as 1.33.0 wrote it where 1.34.0 changes nothing else: the SW-SKL-008 words put back and the SARIF
    descriptors of the new rules taken out, those of 1.47.0 too."""
    return without_new_rules(name, with_1_33_0_titles(text), (*ADDED_IN_1_34_0, *ADDED_SINCE_1_47_0))


__all__ = ["ADDED_IN_1_34_0", "ADDED_SINCE_1_47_0", "NEW_RULE_IDS", "RETITLED_1_34_0", "as_1_33_0", "with_1_33_0_titles", "without_new_rules"]

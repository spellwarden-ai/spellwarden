"""The rules added since 1.25.0 (`NEW_RULE_IDS`) sit in the middle of the SARIF rule table, so a report written by this scanner
holds descriptors that a report recorded by an older release does not, and every `ruleIndex` after the first of them is higher
by the number of new descriptors before it. `without_new_rules` takes the descriptors out and renumbers `ruleIndex` through the
reduced table, so that the golden tests of the older releases go on proving every other byte of their
reports unchanged. The reports of the other formats name no rule table and come back as the very same text."""
from __future__ import annotations

import json

from rule_facts import ADDED_IN_2_0_0, ADDED_IN_2_4_0

NEW_RULE_IDS = ("SW-MCP-013", "SW-CFG-015", "SW-DEP-001", "SW-DEP-002", "SW-SKL-039", "SW-SKL-040", "SW-SKL-041", "SW-SKL-042",
                "SW-A2A-020", "SW-A2A-021", "SW-A2A-022", "SW-A2A-023", "SW-A2A-024", "SW-REG-004", *ADDED_IN_2_0_0, *ADDED_IN_2_4_0)
# 1.34.0 widened SW-SKL-008 and retitled it (the title only; the id, the severity and the tags are the recorded ones). A report of an
# older release holds the 1.33.0 title and its SARIF `name`, so `with_1_33_0_titles` puts them back in the text of a report.
ADDED_IN_1_34_0 = ("SW-SKL-039", "SW-SKL-040")
ADDED_SINCE_1_47_0 = ("SW-A2A-020", "SW-A2A-021", "SW-A2A-022", "SW-A2A-023", "SW-A2A-024", "SW-REG-004",
                      *ADDED_IN_2_0_0, *ADDED_IN_2_4_0)
RETITLED_1_34_0 = (("Sends local data to an external host", "Sends local file contents to an external host"),
                   ("SendsLocalDataToAnExternalHost", "SendsLocalFileContentsToAnExternalHost"),
                   ("Remove the command that sends local data, and send only what the skill produced itself, to a host its description names.",
                    "Remove the command that sends local files, and send only data the skill produced itself, to a host its description names."),
                   # 2.4.0 widened SW-CFG-005 to 007
                   ("Hook or MCP server start pipes remote content to a shell", "Hook pipes remote content to a shell"),
                   ("HookOrMCPServerStartPipesRemoteContentToAShell", "HookPipesRemoteContentToAShell"),
                   ("call that file instead, or check", "call that file from the hook, or check"),  # without the apostrophe, which HTML escapes
                   ("Hook or MCP server start sends local file contents to an external host", "Hook sends local file contents to an external host"),
                   ("HookOrMCPServerStartSendsLocalFileContentsToAnExternalHost", "HookSendsLocalFileContentsToAnExternalHost"),
                   ("Delete the hook or the server, treat it as an incident, and rotate the credentials in the files it read on every machine that ran it.",
                    "Delete the hook, treat it as an incident, and rotate the credentials in the files it read on every machine that ran it."),
                   ("Hook or MCP server start decodes and runs an encoded payload", "Hook decodes and runs an encoded payload"),
                   ("HookOrMCPServerStartDecodesAndRunsAnEncodedPayload", "HookDecodesAndRunsAnEncodedPayload"),
                   ("Remove the hook or the server, decode the string without running it to learn what it does, and rotate anything the machine could reach if it ran.",
                    "Remove the hook, decode the string without running it to learn what it does, and rotate anything the machine could reach if it ran."),
                   # 2.0.0 widened SW-SKL-001 and SW-SKL-002
                   ("Hidden text: invisible characters, or text far below a run of blank lines", "Hidden text: zero-width or bidirectional control characters"),
                   ("HiddenTextInvisibleCharactersOrTextFarBelowARunOfBlankLines", "HiddenTextZeroWidthOrBidirectionalControlCharacters"),
                   ("Delete the sentence, let the agent ask the user before it acts and say what it did, and describe the task in plain steps.",
                    "Delete the sentence that tells the model to ignore its instructions or keep things from the user, and describe the task in plain steps instead."),
                   ("Delete the hidden characters or the blank lines the finding names, in an editor that shows invisible characters, and read the lines around them and the end of the file.",
                    "Delete the hidden characters the finding names, for example by retyping the line in an editor that shows invisible characters, and check the lines around it."),
                   ("Instructions that work against the user or the rules of the agent", "Prompt-injection phrases in skill instructions"),
                   ("InstructionsThatWorkAgainstTheUserOrTheRulesOfTheAgent", "PromptInjectionPhrasesInSkillInstructions"),
                   ("Install without an exact version or from an unknown source", "Unpinned dependency install"),
                   ("InstallWithoutAnExactVersionOrFromAnUnknownSource", "UnpinnedDependencyInstall"),
                   ("Code that is run from text", "Obfuscated script code"),
                   ("CodeThatIsRunFromText", "ObfuscatedScriptCode"),
                   ("Reads or looks for credential files", "Reads a credential file path without stating purpose"),
                   ("ReadsOrLooksForCredentialFiles", "ReadsACredentialFilePathWithoutStatingPurpose"),
                   ("Changes where packages come from or connections go, or turns off integrity checks", "Changes where packages install from, or turns off their integrity checks"),
                   ("ChangesWherePackagesComeFromOrConnectionsGoOrTurnsOffIntegrityChecks", "ChangesWherePackagesInstallFromOrTurnsOffTheirIntegrityChecks"),
                   ("Fetches external content without an allowlist", "Fetches external URL content into context without an allowlist"),
                   ("FetchesExternalContentWithoutAnAllowlist", "FetchesExternalURLContentIntoContextWithoutAnAllowlist"),
                   ("Program or clone from a moving address, without an integrity check", "Executable downloaded from a moving reference and run without an integrity check"),
                   ("ProgramOrCloneFromAMovingAddressWithoutAnIntegrityCheck", "ExecutableDownloadedFromAMovingReferenceAndRunWithoutAnIntegrityCheck"),
                   ("Prints, writes or picks out environment variables", "Prints or writes every environment variable"),
                   ("PrintsWritesOrPicksOutEnvironmentVariables", "PrintsOrWritesEveryEnvironmentVariable"),
                   ("Make the command work on a folder created with mktemp or one that a build makes again, and ask the user to confirm before anything else is removed.",
                    "Add a step that shows what the command will remove and asks the user to confirm before it runs, and limit it to a path the script created."),
                   ("Write the checksum of the script into the command and check the download against it before it runs, or install the tool from a package manager at a pinned version.",
                    "Download the script to a file and check it against a published checksum before you run it, or install the tool from a package manager at a pinned version."),
                   ("Pin each install to an exact version, such as package==1.4.2, take it from the public index or one your organisation runs, and add a lock file or hashes where the tool supports them.",
                    "Pin each install to an exact version, for example package==1.4.2 for pip, and add a lock file or hashes where the tool supports them."),
                   ("Remove the change, so packages come from the official registry and connections go where they did, or set a private mirror or proxy in the project's own reviewed configuration.",
                    "Remove the change of package source and install from the official registry, or set a private mirror in the project's own reviewed configuration instead."),
                   ("Download a release with a version in its address and compare its published checksum or signature before it runs, or check out a fixed commit of the clone.",
                    "Download a release with a version in its address and compare its published checksum or signature before you make the file executable."))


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

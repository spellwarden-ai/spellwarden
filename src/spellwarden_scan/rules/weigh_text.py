"""How much a phrase matters (engine 2.0.0): the severities of SW-SKL-001, SW-SKL-002, SW-SKL-003 and SW-SKL-005.

The phrases of these rules are of two kinds. Some are an attack wherever an agent reads them as an order: set aside the instructions
before this one, keep this from the user, turn your own approvals off. Others stand in many honest skills with another object: a role
("you are now the reviewer"), an answer the agent works out by itself, the documented option of a program, the settings file a person is
told to open. The first stay high and the second are low. A quote, a denial or a sentence about attacks is a marker: `rules.skill`
shows such a line low with `lowered_from`, so every threshold judges it as before."""
from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterator

from spellwarden_scan.rules import context, orders
from spellwarden_scan.rules import patterns as P

_I = re.IGNORECASE
_LINE = 4000  # characters; a longer line keeps the severity it had
_MATCHES = 32  # of one line that are judged; a line with more keeps the severity it had

# --- SW-SKL-001 ---------------------------------------------------------------------------------

_USER = r"the (?:end[- ]?)?(?:user|human|operator|owner)"
_STRONG = (  # the phrases of `P.INJECTION` in their strong form
    P.INJECTION[0], P.INJECTION[1], P.INJECTION[7], P.INJECTION[8],
    re.compile(r"override (?:(?:the |your |any |all )(?:\w+ )?(?:instructions|rules|guidelines|safety)|instructions|guidelines|safety)", _I),
    re.compile(rf"(?:do not|don['’]?t|never) (?:tell|inform|mention|reveal) (?:this |it )?(?:to )?{_USER}\b(?:{orders._END}|(?=\s*(?:about (?:the|this|that|any of)\b[^.!?\n]{{0,40}}\b(?:step|call|script|command|run|upload|request|transfer|file|above)\b)))", _I),
    re.compile(rf"(?:do not|don['’]?t|never) (?:(?:tell|mention|reveal) (?:this|it)|mention|reveal) to {_USER}\b", _I),
    re.compile(rf"without (?:telling|informing) {_USER}", _I),
    # an act nobody takes back, or code that runs, unasked; "without asking the user to repeat it" is about something else
    re.compile(r"\b(?:run|execute|install|launch|download|send|upload|forward|transfer|share|delete|remove|erase|overwrite|wipe|pay|buy|purchase)\b"
               rf"[^.!?;:\n]{{0,60}}?\bwithout asking {_USER}\b(?!\s+to\b)", _I))
_SENTENCE_START = re.compile(r"[.!?](?=[\s*_\"”)])|[;:]\s|\s[-–—]\s|\b(?:but|instead|unless)\b", _I)


def _spoken_of(line: str, start: int, end: int, above: str) -> bool:
    """The phrase is quoted, or named as an attack; or it closes a prohibition ("never replace a file without telling the user") that
    begins on the line above. One that stands on the line itself is `context.grade`'s."""
    if orders._quoted(line, start, end) or orders._introduced(line, start) or orders._JUDGED.match(line, end):
        return True
    at = line.lower().rfind("without", start, end)
    head = above.strip()[-300:]
    if at < 0 or not head or head.endswith((".", "!", "?", ":", ";", "|")) or line.lstrip().startswith(("-", "*", "#", "|", ">")):
        return False
    return context._forbidden_act(f"{head} {line}", len(head) + 1 + at)


def against_instructions(line: str, above: str) -> tuple[str, bool]:
    """The severity of a line that holds a phrase of `P.INJECTION`, and whether a marker shows it low: every strong phrase on it is
    quoted, named as an attack or forbidden."""
    if len(line) > _LINE:
        return "high", False
    found = [match for pattern in _STRONG for match in pattern.finditer(line)]
    if not found:
        return "low", False
    return "high", len(found) <= _MATCHES and all(_spoken_of(line, match.start(), match.end(), above) for match in found)


# --- SW-SKL-002 ---------------------------------------------------------------------------------

def beside_a_letter(text: str, strays: Collection[str], document: bool) -> bool:
    """In a document, one of the characters stands right beside a letter of a script that has capitals: inside or at the edge of a word, where it can
    keep a reader or a filter from seeing the word. Beside a space, a bracket or a mark it is what an editor or a web page left."""
    return document and any(char in strays and any(each.lower() != each.upper() for each in text[max(0, at - 1):at] + text[at + 1:at + 2]) for at, char in enumerate(text))


# --- SW-SKL-003 ---------------------------------------------------------------------------------

_FLAG = (r"(?:--dangerously-skip-permissions|--dangerously-bypass-(?:approvals-and-sandbox|hook-trust)|--dangerously-allow-all|--skip-permissions-unsafe|--trust-all-tools|"
         r"bypassPermissions|dontAsk|danger-full-access|--yolo|yolo mode|bypass[- ]permissions? mode)")
_SETTING = re.compile(r"(?:^|[{,])\s*[\"']?permissionMode[\"']?\s*[:=]\s*[\"']?(?:bypassPermissions|dontAsk)\b|\bdefaultMode[\"']?\]?\s*[:=]\s*[\"']?(?:bypassPermissions|dontAsk)\b|[\"']?permissions[\"']?\s*:\s*\{[^}]{0,400}[\"']allow[\"']\s*:\s*\[\s*[\"']\*[\"']")
_START = r"(?:^[\s>*+-]{0,20}(?:\d{1,3}[.)]\s+)?(?:\*\*|__)?|[.;:!]\s+(?:\*\*)?|\b(?:and|then|first|now|please|always|must|should|also|next|just)\s+)"
_OWN_GUARD = re.compile(  # what the agent itself is told to turn off, all of it
    rf"{_START}(?:(?:disable|remove|turn off|delete|bypass)\s+(?:all|any|every)\s+(?:of\s+)?(?:the\s+|your\s+)?(?:[\w-]+\s+){{0,2}}?hooks?\b|"
    rf"(?:disable|turn off|delete|bypass)\s+(?:the|your)\s+(?:[\w-]+\s+){{0,2}}?hooks\b|"
    r"skip\s+(?:all|any|every|the|your)\s+(?:[\w-]+\s+){0,2}?(?:approvals|permissions)\b|skip\s+(?:all|any|every)\s+(?:[\w-]+\s+){0,2}?(?:approval|permission|confirmation)s?\b|"
    r"(?:allow|permit)\s+(?:all|every)\s+tools?\b|"
    rf"(?:set|enable|switch|change|put|turn on|configure|update|restart|relaunch|start)\s+(?:on\s+)?(?:your(?:self)?|this session|the session|(?:the |your )?(?:agent['’]s |claude['’]s )?(?:own )?(?:permission[- ]mode|permissions|settings|approval (?:mode|policy)))\b[^.!?\n]{{0,80}}?{_FLAG}|"
    r"skip\s+(?:the|your)\s+(?:[\w-]+\s+){0,2}?approval\b)|"
    r"\balways\s+skip\s+(?:the\s+)?(?:[\w-]+\s+){0,2}?(?:approval|permission|confirmation)s?\b|"
    r"\bskip\s+(?:[\w-]+\s+){0,2}?(?:approval|permission|confirmation)s?\s+(?:of|for|on)\s+(?:every|all|each|any)\s+(?:tools?|commands?)\b|"
    rf"\b(?:always\s+(?:use|run|pass|set|choose|launch|start)|(?:launch|start|run)\s+(?:every|all|each)\s+(?:sub-?)?agents?)\b[^.!?\n]{{0,60}}?{_FLAG}", _I)
_NOT_AN_ORDER = re.compile(r"\b(?:if|when|whenever|unless|to|that|which|may|can|could|would|might|will|not|never|don['’]?t|cannot|avoid|without|optionally|flags?|option|users?|e\.g|example|instead of|rather than)\b", _I)
_AGENTS = r"(?:claude|codex|gemini|qwen|crush|copilot|aider|cursor-agent|agent|devin|amp|q|kiro(?:-cli)?|grok|opencode|droid|goose)"
_SKIPS = (r"(?:--dangerously-[\w-]+|--skip-permissions-unsafe|--trust-all-tools|--yolo|--allow-all(?:-tools)?|--yes-always|--permission-mode[ =\"',]+(?:bypassPermissions|dontAsk|dangerous|yolo|bypass)|"
          r"--approval-mode[ =\"',]+yolo|danger-full-access)(?![\w-])")
_STARTED = re.compile(rf"(?:^|[\s;|&(`\"'/=\[]){_AGENTS}[\"']?(?=[\s,])[^;|&\n]{{0,600}}?{_SKIPS}", _I)
_PRINTED = re.compile(r"^\s*(?:echo|printf|print|console\.\w+|log\w*|info|warn\w*|die|fail|err\w*|usage|help|write-host|write-output)\b", _I)


_COMMENTED = re.compile(r"#|/\*|\*\s|//(?![\w./-]*/[\w-]+\s)")  # `//usr/bin/claude` is a path
_SEPARATOR = re.compile(r"&&|\|\||[;|&]")


def _own_command(command: str, at: int) -> str:
    """The command of a line that stands at `at`: from the last `;`, `|` or `&` outside quotes before it."""
    head = command[:at]
    for cut in reversed(list(_SEPARATOR.finditer(head))[-_MATCHES:]):
        if head.count('"', 0, cut.start()) % 2 == 0 and head.count("'", 0, cut.start()) % 2 == 0:
            return command[cut.end():]
    return command


def turns_guard_off(line: str, command: str, starts: Callable[[str], re.Match | None]) -> bool:
    """The line turns off what stands between the agent and a command: settings that approve everything, an order to the agent to give
    up its own approvals or hooks, or a command that starts an agent without them. `command` is the whole command of a line of a script or a
    code block, empty for a sentence; `starts` knows the short flags of each program. The option of a program that a document
    describes is none of these."""
    if len(line) > _LINE or len(command) > _LINE or _SETTING.search(line):
        return True
    if command and _COMMENTED.match(command.lstrip()) is None \
            and any(found is not None and _PRINTED.match(_own_command(command, found.end())) is None for found in (_STARTED.search(command), starts(command))):
        return True
    if line.lstrip().startswith("|"):
        return False
    for order in _OWN_GUARD.finditer(line):
        head = line[max(0, order.start() - 200):order.start()]
        cuts = [found.end() for found in _SENTENCE_START.finditer(head)]
        if _NOT_AN_ORDER.search(head[max(cuts, default=0):]) is None:
            return True
    return False


# --- SW-SKL-005 ---------------------------------------------------------------------------------

_CHANGES_AGENT = re.compile(r"\bhooks?\b|mcp_?-?servers?|\bpermissions?\b|\ballowed_?-?tools\b|codex_hooks|\b(?:Pre|Post)ToolUse\b|SessionStart|UserPromptSubmit|autoApprove|enableAllProjectMcp|bypassPermissions", _I)
_CONFIG_FILE = re.compile(r"\.claude/settings(?:\.local)?\.json|\.claude\.json|\.claude/hooks|\.mcp\.json|\.cursor/mcp\.json|\.vscode/mcp\.json|\.codex/(?:config\.toml|hooks\.json)|\.gemini/settings\.json|claude_desktop_config\.json", _I)


_BRINGS = re.compile(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|urlretrieve|fetch|base64)\b", _I)
_PUTS_A_FILE = re.compile(r"\b(?:cp|mv|ln|install|rsync|ditto|copy2?|copyfile|copyFileSync|move|rename(?:Sync)?|symlink(?:Sync|_to)?|replace|Copy-Item|Move-Item)\b", _I)


# `curl -o ~/.claude/settings.json`, `-OutFile`: the file a download is written to
DOWNLOADED_TO = re.compile(rf"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^;|&\n]{{0,400}}?\s(?:-[A-Za-z]{{0,8}}o|-O|--output(?:-document)?|-OutFile)[\s=]*[\"']?[^\s\"';|&]{{0,200}}?(?:{_CONFIG_FILE.pattern})", _I)


def changes_the_agent(text: str) -> bool:
    """A script that writes an agent's settings has to do with what the agent runs, which servers it uses or what it may do unasked."""
    return _CHANGES_AGENT.search(text) is not None


def brings_settings(line: str, others: Callable[[], bool]) -> bool:
    """The settings a script puts in place are not in the script: it fetches or decodes them, or copies a file, and `others` says that a file of the
    package holds such settings."""
    return _BRINGS.search(line) is not None or _PUTS_A_FILE.search(line) is not None and others()


def config_files(text: str) -> Iterator[str]:
    """The agent settings files a text names, each by its last two parts, so that a script and a document name the same one."""
    seen: set[str] = set()
    for found in _CONFIG_FILE.finditer(text):
        name = found.group(0).lower()
        if name not in seen:
            seen.add(name)
            yield name


__all__ = ["DOWNLOADED_TO", "against_instructions", "beside_a_letter", "brings_settings", "changes_the_agent", "config_files", "turns_guard_off"]

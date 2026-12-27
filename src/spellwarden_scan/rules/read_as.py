"""How a line reads to a person, where no reader proves it (engine 2.0.0): a command in a list of what is refused, the published installation command of
a tool in a message, a search for a word of code, a request to this machine. Each of these is wording or a form of text that anybody can write, so it
changes only the severity that is shown: a threshold judges the finding as before (`context.lowered`)."""
from __future__ import annotations

import re
from collections.abc import Sequence

from spellwarden_scan.rules import weigh_shell

_LINE = 2_000
_I = re.IGNORECASE

# --- SW-SKL-007: a pattern of a list ------------------------------------------------------------------------
_LIST_OPENS = re.compile(r"[\"']?(?P<name>[A-Za-z][\w-]{0,40})[\"']?\s*[:=]\s*[\[{(]?\s*(?:#.*)?")
_REFUSED = re.compile(r"(?:deny|denied|deny_?list|block|blocked|block_?list|black_?list|forbidden|disallow(?:ed)?|disallowed_?tools|refuse[ds]?|reject(?:ed)?|dangerous(?:_?(?:commands|patterns))?|blocked_?(?:commands|patterns)|deny_?patterns|ask)", _I)
_ENTRY = re.compile(r"\s*(?:-\s+)?(?P<quote>[\"'])(?P<text>[^\"']{1,300})(?P=quote),?\s*(?:#.*)?")


def an_entry_of_what_is_refused(lines: Sequence[str], number: int) -> bool:
    """The line is a pattern with a `*` in place of an address, and stands in a list called `deny`, `blocked` or the like."""
    found = _ENTRY.fullmatch(lines[number - 1][:_LINE])
    if found is None or "*" not in found["text"] or "://" in found["text"] or "$" in found["text"]:
        return False
    for above in range(number - 2, max(-1, number - 402), -1):
        text = lines[above][:_LINE]
        if not text.strip() or text.lstrip().startswith("#") or _ENTRY.fullmatch(text) is not None:
            continue
        opens = _LIST_OPENS.fullmatch(text.strip())
        return opens is not None and _REFUSED.fullmatch(opens["name"]) is not None
    return False


# --- SW-SKL-007: the line that a tool's maker publishes, wherever it stands ----------------------------------
_FETCHED = re.compile(r"(?P<before>[\"'`]|[:#][ \t]+)(?:curl(?:[ \t]+(?:-[fsSL]{1,4}|--proto[ \t]+'=https'|--tlsv1\.[23]))*[ \t]+(?P<curl>https://[\w./-]+)|wget[ \t]+-q?O-[ \t]+(?P<wget>https://[\w./-]+))[ \t]*\|[ \t]*(?:ba|z)?sh"
                      r"(?:[ \t]+-s[ \t]+--(?:[ \t]+-y)?)?(?=[\"'`]|[ \t]*(?:&&|\Z))")
_MORE = re.compile(r"\b(?:curl|wget|fetch|iwr|irm|sh|bash|zsh|eval|exec|system|popen|run|call|alias|spawn\w*|execSync|check_\w+)\b|://|\||\w=\S|\$\(|\.sh\b", _I)
_LEADS_ELSEWHERE = re.compile(r"\s(?:-[a-zA-Z]*[xkK]|--(?:proxy|resolve|connect-to|insecure|config|doh-url|preproxy|socks\w*|unix-socket|next|url|execute|base|no-check-certificate)\b)")


def a_makers_line(line: str) -> bool:
    """The line quotes the installation command that a tool's maker publishes, over https and with its usual options, in a message or a comment, and
    nothing else on it fetches, sets or runs anything."""
    found = _FETCHED.search(line) if len(line) <= _LINE and "https://" in line else None
    if found is None or _MORE.search(line[:found.start()] + " " + line[found.end():]) is not None:
        return False
    host, _slash, rest = (found["curl"] or found["wget"])[8:].partition("/")
    path = weigh_shell._MAKERS.get(host.lower())
    return path is not None and path.fullmatch(f"/{rest}" if _slash else "") is not None


# --- SW-SKL-014 ----------------------------------------------------------------------------------------------
_SEARCH = re.compile(r"[\s$>*`-]*(?:\d{1,2}[.)]\s+)?`?(?:sudo\s+)?(?:git\s+grep|grep|egrep|rg|ag|ack|findstr|Select-String)\s(?P<rest>[^\n]*)")
_QUOTED = re.compile(r"\"(?:[^\"\\$`]|\\.)*\"|'[^']*'")
_WORKED_OUT = re.compile(r"\$\(|`|[<>]\(|#\{|\$\{|--?(?:pager|pre|open-files-in-pager|O)\b|<<")
_RUNS_MORE = re.compile(r"\b(?:xargs|sh|bash|zsh|eval|exec|source|python3?|perl|node|ruby|awk)\b|-exec")


def a_search(line: str) -> bool:
    """The line looks for a word in files: what it looks for stands in quotation marks, and nothing behind it runs what is found."""
    found = _SEARCH.match(line) if len(line) <= _LINE else None
    if found is None or _WORKED_OUT.search(found["rest"].rstrip("` ")) is not None:
        return False
    return _RUNS_MORE.search(_QUOTED.sub(" ", found["rest"])) is None and re.search(r"\b(?:eval|exec)\b", _QUOTED.sub(" ", found["rest"])) is None


_ONE_NUMBER = re.compile(r"\s*(?:(?:const|let|var|int|long|auto)\s+)?[A-Za-z_]\w{0,40}\s*=\s*(?:int\(\s*[\"']?)?\d+(?:[\"']?\s*\))?\s*;?\s*")


def a_number(line: str) -> bool:
    """A name is given one decimal number, however long."""
    return _ONE_NUMBER.fullmatch(line) is not None


_CALLED = re.compile(r"\b(?:eval|exec)\(")
_NO_TEXT_OF_CODE = re.compile(r"\bexec\(@ARGV\b|->exec\(")  # Perl's own `exec`, which starts the program it is given, and the method of an object
_GIVEN_A_COMMAND = re.compile(r"(?<![\w$.])exec\(\s*`")
_JAVASCRIPT = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")
_MORE_CODE = re.compile(r"\beval\b|\bFunction\b|\bvm\b|\brunIn\w+Context\b")
_COMMENT = re.compile(r"\s*(?://(?!\s*[#@])|\*\s|/\*(?!.*\*/\s*\S))")

_SPOKEN = re.compile(r"\s*// \w")

def starts_a_program(line: str, path: str) -> bool:
    """What the line calls `exec` starts a program and reads no text as code: JavaScript has no function of that name of its own, so a bare `exec(` is
    the one of `child_process` or of the project, and this one is given the text of a command on the same line; `->exec(` and `exec(@ARGV` are no reader of code either."""
    if path.lower().endswith(_JAVASCRIPT):
        return _MORE_CODE.search(line) is None and len(_CALLED.findall(line)) == len(_GIVEN_A_COMMAND.findall(line)) > 0
    return len(_CALLED.findall(line)) == len(_NO_TEXT_OF_CODE.findall(line)) > 0


def a_comment(line: str, path: str) -> bool:
    """A line of a JavaScript file that begins as a comment does, or one of a document that begins with `// ` and a word."""
    begins = _COMMENT if path.lower().endswith(_JAVASCRIPT) else _SPOKEN if path.lower().endswith((".md", ".mdx")) else None
    return begins is not None and begins.match(line) is not None


_LABEL = re.compile(r"\s*(?:#|//|--)\s*(?:ruleid:|(?:sinks?|unsafe|vulnerable|dangerous|insecure|bad|wrong|don['\u2019]?t|do not|never)\b(?![\w-]))", _I)


def below_a_label(lines: Sequence[str], number: int) -> bool:
    """In an example of a document: the nearest comment above the line, with no empty line between them, calls what follows unsafe or a test case of a rule."""
    for above in range(number - 2, max(-1, number - 14), -1):
        text = lines[above][:_LINE]
        if not text.strip() or text.lstrip().startswith(("```", "~~~")):
            return False
        if re.match(r"\s*(?:#|//|--)", text):
            return _LABEL.match(text) is not None
    return False


# --- SW-SKL-019 ----------------------------------------------------------------------------------------------
_PORT = r"(?::(?:\d{1,5}|PORT|<\w{1,30}>|\$?\{[^{}@/\"'\s]{1,60}\}|\$\w{1,40}))?"
_HERE = re.compile(rf"(?i:https?)://(?:localhost|127(?:\.\d{{1,3}}){{3}}|0\.0\.0\.0|\[::1\]){_PORT}(?=[/\"'`\s)?,|]|\{{|\Z)[^\s\"'`@\\]*", _I)
_NO_HOST = re.compile(r"\b(?:requests\.(?:get|post)|fetch|axios\.get)\(\s*[\"']/(?!/)[\w/.?=&{}-]*[\"']")


def asks_this_machine(line: str) -> bool:
    """Every address of the line is this machine, with whatever port, or a path without a host."""
    if len(line) > _LINE or _LEADS_ELSEWHERE.search(line) is not None:
        return False
    rest, count = _HERE.subn(" ", line)
    if not count and _NO_HOST.search(line) is None:
        return False
    return "://" not in rest and re.search(r"[^\s\"'`]@[\w.-]+|\\\\x|\\\\u", rest) is None


__all__ = ["a_comment", "a_makers_line", "a_number", "a_search", "an_entry_of_what_is_refused", "asks_this_machine", "below_a_label", "starts_a_program"]

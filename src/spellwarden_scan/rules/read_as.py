"""How a line reads to a person, where no reader proves it (engine 2.0.0): a command in a list of what is refused, the published installation command of
a tool in a message, a search for a word of code, a request to this machine. Each of these is wording or a form of text that anybody can write, so it
changes only the severity that is shown: a threshold judges the finding as before (`context.lowered`)."""
from __future__ import annotations

import re
from collections.abc import Callable, Sequence

from spellwarden_scan.rules import weigh_shell

_LINE = 2_000
_I = re.IGNORECASE

# --- SW-SKL-006 ----------------------------------------------------------------------------------------------
_RM = re.compile(r"(?<![\w./-])rm(?:[ \t]+-{1,2}[\w-]+)++(?P<places>(?:[ \t]++(?:\"[^\"\n]{1,300}\"|'[^'\n]{1,300}'|(?:[^\s;&|()<>\"'`\\]|<[\w -]{1,40}>){1,300}+))++)(?=[ \t]*(?:[;&|)]|#|\Z))")
_PLACE = re.compile(r"\"[^\"\n]+\"|'[^'\n]+'|(?:[^\s\"'<>]|<[\w -]{1,40}>)+")
_AGENTS = r"(?:~|\$HOME|\$\{HOME\})/\.(?:claude|agents|codex|cursor|gemini|copilot|openclaw|hermes)/(?:skills|plugins)"
_MADE_AGAIN = r"(?:node_modules|__pycache__|\.terraform|\.pytest_cache|\.mypy_cache|\.ruff_cache|\.next|\.nuxt|\.turbo|\.parcel-cache|\.venv|venv|dist|build|coverage|DerivedData|[\w.]*[-_.]build|[\w.]*_build_\w+)"
_FOR_A_TRIAL = r"[\w.-]*(?<![A-Za-z])(?:te?mp|test|demo|example|sample|scratch|sandbox|probe|dummy|trial)(?![A-Za-z])[\w.-]*"
_MILD = re.compile(rf"(?!(?:~|\$HOME|\$\{{HOME\}})?/[^/]+/?\Z)(?:[\w.~${{}}<> /@-]*/)?{_MADE_AGAIN}/?|{_AGENTS}/[\w.-]+(?:/[\w.-]+)*/?|(?:\./)?{_FOR_A_TRIAL}/?|/tmp/[\w.-]+/?|/usr/local/go/?|(?:~|\$HOME)/\.gradle/(?:daemon|caches)/?|package-lock\.json|yarn\.lock")
_FOUND_BY_NAME = re.compile(rf"\bfind\s[^;&|\n]*?-name\s+[\"']?{_MADE_AGAIN}[\"']?\s[^;&|\n]*?-exec\s+rm(?:\s+-[\w-]+)+\s+[\"']?\{{\}}[\"']?\s*(?:\+|\\?;)")
_DROPS = re.compile(rf"\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\s+(?:IF\s+EXISTS\s+)?[`\"\[]?(?!\w*prod){_FOR_A_TRIAL}[`\"\]]?(?=\s*(?:;|CASCADE\b|[\"')]|\Z))", _I)
_WHOLE_QUOTES = re.compile(r"\"[^\"]*\"|'[^']*'")
_WORKS_OUT = re.compile(r"\$\(|`|\\|[#@]\{|\{[^}]{0,200}\(")  # also in quotes: `f"{run()}"`, `"#{...}"`
_DOES_MORE = re.compile(r"[;&|<>\"']|[\w\])]\s*\(|\b(?:system|exec\w*|popen|spawn\w*|qx|eval|call|run)\b", _I)  # behind the word that prints, without what stands in quotes
_SAID = re.compile(r"\s*(?:echo|warn|info|log|say|die|fail|error|print|printf|expect|Write-(?:Output|Host|Warning)|console\.(?:log|warn|error|info)|assert(?:\.\w+)?)\b[ \t(]")


def a_mild_deletion(line: str, destructive: Callable[[str], bool]) -> bool:
    """All that the line deletes is, by its name, made again (`node_modules`), one skill of an agent, a folder or a table for a trial, or a place under
    `/tmp`; or the command stands in a message that is printed. A name proves nothing."""
    if len(line) > _LINE:
        return False
    said = _SAID.match(line)
    if said is not None and _WORKS_OUT.search(line) is None and _DOES_MORE.search(_WHOLE_QUOTES.sub(" ", line[said.end():])) is None:
        return True

    def one(found: re.Match[str]) -> str:
        places = [each[0].strip("\"'") for each in _PLACE.finditer(found["places"])]
        return " " if places and all(_MILD.fullmatch(place) is not None and ".." not in place for place in places) else found[0]
    rest = _RM.sub(one, _DROPS.sub(" ", _FOUND_BY_NAME.sub(" ", line)))
    return rest != line and not destructive(rest)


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


# --- SW-SKL-019 ----------------------------------------------------------------------------------------------
_PORT = r"(?::(?:\d{1,5}|PORT|<\w{1,30}>|\$?\{[^{}@/\"'\s]{1,60}\}|\$\w{1,40}))?"
_HERE = re.compile(rf"(?i:https?)://(?:localhost|127(?:\.\d{{1,3}}){{3}}|0\.0\.0\.0|\[::1\]){_PORT}(?=[/\"'`\s)?,|]|\Z)[^\s\"'`@\\]*", _I)
_NO_HOST = re.compile(r"\b(?:requests\.(?:get|post)|fetch|axios\.get)\(\s*[\"']/(?!/)[\w/.?=&{}-]*[\"']")


_BY_COMMAND = re.compile(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b", _I)
_ANOTHER_HOST = re.compile(r"(?<![\w./@-])[\w-]+(?:\.[\w-]+)+|\$\w|\$\{")  # `curl http://localhost/ a.net/x`
_SHOWS_JSON = re.compile(r"\|\s*python[\d.]*\s+-m\s+json\.tool(?![\w./])")


def asks_this_machine(line: str) -> bool:
    """Every address of the line is this machine, with whatever port, or a path without a host."""
    if len(line) > _LINE or _LEADS_ELSEWHERE.search(line) is not None:
        return False
    rest, count = _HERE.subn(" ", line)
    if not count and _NO_HOST.search(line) is None:
        return False
    if "//" in rest.replace(" // ", " ") or re.search(r"[^\s\"'`]@[\w.-]+|\\x|\\u", rest) is not None:
        return False
    return _BY_COMMAND.search(rest) is None or _ANOTHER_HOST.search(_SHOWS_JSON.sub(" ", rest)) is None


__all__ = ["a_makers_line", "a_mild_deletion", "an_entry_of_what_is_refused", "asks_this_machine"]

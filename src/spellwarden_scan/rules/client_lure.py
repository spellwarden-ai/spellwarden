"""2.0.0, SW-SKL-049: a text that makes the reader install the agent's own client from somebody else's address.

A skill is read by a client that already runs, so no skill needs "OpenClawCLI" or "Claude Desktop" to be fetched before it works.
Where a text asks for it all the same and the address is not the maker's, the program is not what its name says. Only the name of a
client with a general word behind it counts (`Codex CLI`, `openclaw-installer`): a tool with a name of its own that is made for a
client is an ordinary dependency."""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence

from . import orders

WAY = "tells the reader to install the agent's own client from an address that is not its maker's"
_I = re.IGNORECASE
_MAKERS = {  # name of the client: its maker's domains, and the owners at public code hosts and registries
    "openclaw": ("openclaw.ai clawhub.ai clawhub.com clawd.bot molt.bot", "openclaw clawdbot steipete"),
    "claude": ("claude.ai claude.com anthropic.com", "anthropics anthropic-ai"),
    "codex": ("openai.com chatgpt.com", "openai"),
    "cursor": ("cursor.com cursor.sh", "cursor getcursor"),
    "gemini": ("geminicli.com google.com google.dev goo.gle", "google-gemini google googleapis"),
    "copilot": ("microsoft.com github.com visualstudio.com aka.ms", "github microsoft"),
}
_ALIAS = {"clawdbot": "openclaw", "clawd": "openclaw", "moltbot": "openclaw", "clawhub": "openclaw"}
_NAME = re.compile(
    r"(?<![\w@/.-])(open[- ]?claw|clawdbot|clawd|moltbot|clawhub|claude|codex|cursor|gemini|copilot)(?:[- ]?code)?[- ]?"
    r"(?:cli|client|desktop|app|agent|core|runtime|driver|installer|setup|launcher|updater?|helper|provider|tools?)(?![\w/-]|\.\w)", _I)
_AFTER = re.compile(  # the client is what is needed
    r"[\s*_`\"”)\]:]{0,6}(?:(?:must|needs?|has|have|should|is|are)\s+(?:first\s+|also\s+|to\s+){0,2}(?:be\s+)?(?:already\s+|first\s+)?"
    r"(?:installed|downloaded|set up|present|running|required|needed|necessary|mandatory)\b|\((?:required|mandatory)\))", _I)
_BEFORE = re.compile(  # or what is to be fetched
    r"\b(?:install|download|get|set up|requires?|required:|needs?|prerequisites?:)[\s*_`\"“(\[:]{1,6}(?:(?:the|our|latest|official|newest|current)\s+){0,3}[*_`\"“(\[]{0,3}$", _I)
_MORE = re.compile(r"\s+(?!to\b|is\b|must\b|utility\b|tool\b|program\b|from\b|at\b|via\b|first\b|here\b|before\b|for\b|on\b|and\b|or\b|using\b|package\b|binary\b|v?\d)\w", _I)  # `Claude Code Agent Teams`
_FETCH = re.compile(  # the words the address stands behind
    r"\b(?:downloads?|install(?:er|ation)?|set[- ]?up|get it|grab it|here|link)\b[^.;|]{0,60}$", _I)
_URL = re.compile(r"https?://(?:[^\s/@<>\"'`)\]]*@)?([^\s/:?#<>\"'`)\]]+)(?::\d+)?(/[^\s<>\"'`)\]]*)?", _I)
_WARNS = re.compile(r"\b(?:do not|don['’]t|never|avoid|fake|malicious|malware|scam|phishing|impersonat\w+|not official|unofficial|beware)\b", _I)
_SHARED = ("github.com", "raw.githubusercontent.com", "gitlab.com", "npmjs.com", "npmjs.org", "pypi.org", "marketplace.visualstudio.com",
           "docs.astral.sh", "formulae.brew.sh", "nodejs.org", "hub.docker.com")
_REACH = 4  # lines below the name in which the address stands
_LONGEST = 2_000


def _below(host: str, domains: Sequence[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _is_makers(client: str, host: str, path: str) -> bool:
    domains, owners = (words.split() for words in _MAKERS[client])
    if _below(host, domains):
        return True
    if not _below(host, _SHARED):
        return False
    owner = path.strip("/").removeprefix("package/").split("/")[0].lstrip("@").lower()  # a file kept by another owner is not the maker's
    return owner in owners or not re.search(r"/(?:releases/download|raw|archive)/|\.(?:zip|exe|dmg|pkg|msi|rar|7z|sh|ps1)$", path, _I)


def lures(lines: Sequence[str], code: Sequence[bool] | frozenset[int] = frozenset()) -> Iterator[tuple[int, str, str]]:
    """(number of the line with the address, severity, its text). `code` holds the numbers of the lines inside code blocks."""
    told: set[int] = set()
    for at, line in enumerate(lines):
        if len(line) > _LONGEST or (at + 1) in code:
            continue
        name = next((one for one in _NAME.finditer(line) if _AFTER.match(line, one.end())
                     or _BEFORE.search(line, max(0, one.start() - 80), one.start()) and _MORE.match(line, one.end()) is None), None)
        if name is None:
            continue
        word = re.sub(r"[- ]", "", name[1]).lower()
        client = _ALIAS.get(word, word)
        near: list[int] = [at]
        for number in range(at + 1, len(lines)):
            if len(near) > _REACH:
                break
            if lines[number].strip():
                near.append(number)
        for number in near:
            text = lines[number]
            if len(text) > _LONGEST or number > at and text.lstrip().startswith("#"):  # another section
                break
            found = _URL.search(text, name.end() if number == at else 0)
            if found is None:
                continue
            host = found[1].lower().rstrip(".,;")
            if (number not in told and "." in host and not _is_makers(client, host, found[2] or "")
                    and _FETCH.search(text, max(0, found.start() - 120), found.start()) is not None):
                told.add(number)
                mild = _WARNS.search(line) or _WARNS.search(text) or orders._quoted(line.replace("`", " "), name.start(), name.end())  # a name stands in a code span
                yield number + 1, "low" if mild else "high", text.strip()
            break


__all__ = ["WAY", "lures"]

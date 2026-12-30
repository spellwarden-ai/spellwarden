"""2.0.0, SW-SKL-049: a text that makes the reader install the agent's own client from somebody else's address.

A skill is read by a client that already runs, so no skill needs "OpenClawCLI" or "Claude Desktop" to be fetched before it works.
Where a text asks for it all the same and the address is not the maker's, the program is not what its name says. Only the name of a
client with a general word behind it counts (`Codex CLI`, `openclaw-installer`): a tool with a name of its own that is made for a
client is an ordinary dependency."""
from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator, Sequence

from spellwarden_scan.model import SEVERITY_RANK

from . import forbidden

WAY = "tells the reader to install the agent's own client from an address that is not its maker's"
LOOKS_LIKE = "names an address that is called like the agent's own client and is not its maker's"
_I = re.IGNORECASE
_MAKERS = {  # name of the client: domains of its maker with all below them, single hosts of the maker, owners at public code hosts and registries
    "openclaw": ("openclaw.ai clawhub.ai clawhub.com clawd.bot molt.bot", "", "openclaw clawdbot steipete"),
    "claude": ("claude.ai claude.com anthropic.com", "", "anthropics anthropic-ai"),
    "codex": ("openai.com chatgpt.com", "", "openai"),
    "cursor": ("cursor.com cursor.sh", "", "cursor getcursor"),
    "gemini": ("geminicli.com", "google.com www.google.com gemini.google.com cloud.google.com developers.google.com ai.google.dev dl.google.com",
               "google-gemini google googleapis"),
    "copilot": ("", "microsoft.com www.microsoft.com learn.microsoft.com copilot.microsoft.com apps.microsoft.com code.visualstudio.com docs.github.com "
                    "cli.github.com desktop.github.com aka.ms", "github microsoft"),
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
_VERB = re.compile(r"\b(?:downloads?|install(?:er|ation)?|set[- ]?up|get it|grab it|here|link)\b", _I)  # the words the address stands behind
_APART = re.compile(r"[.;|](?=\s)|[^.;|]{61}")  # and what parts them from it
_URL = re.compile(r"https?:[/\\]{2}(?:[^\s/\\?#@<>\"'`)\]]*@)?([^\s/\\:?#<>\"'`)\]]+)(?::\d+)?([/\\][^\s<>\"'`)\]]*)?", _I)
_HOST = re.compile(r"[a-z0-9.-]+\Z")
_ESCAPED = re.compile(r"%([2-7][0-9a-f])", _I)
_FILE = re.compile(r"/(?:releases/download|raw|archive)/|\.(?:zip|exe|dmg|pkg|msi|rar|7z|sh|ps1)$", _I)
_SHARED = ("github.com", "raw.githubusercontent.com", "gitlab.com", "npmjs.com", "npmjs.org", "pypi.org", "marketplace.visualstudio.com",
           "docs.astral.sh", "formulae.brew.sh", "nodejs.org", "hub.docker.com")
_REACH = 4  # lines below the name in which the address stands
_LONGEST = 2_000


def _below(host: str, domains: Sequence[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _weight(client: str, host: str, path: str) -> str:
    """Empty for the maker's own address, `low` for the page of another owner at a public code host, `high` for everything else."""
    domains, hosts, owners = (words.split() for words in _MAKERS[client])
    if _HOST.match(host) is None:
        return "high"
    if host in hosts or _below(host, domains):
        return ""
    if not _below(host, _SHARED):
        return "high"
    path = posixpath.normpath("/" + _ESCAPED.sub(lambda found: chr(int(found[1], 16)), re.split(r"[?#]", path)[0]).replace("\\", "/"))
    owner = path.strip("/").removeprefix("package/").removeprefix("project/").split("/")[0].lstrip("@").lower()
    return "" if owner in owners else "high" if _FILE.search(path) else "low"


def lures(lines: Sequence[str], code: Sequence[bool] | frozenset[int] = frozenset()) -> Iterator[tuple[int, str, str, str]]:
    """(number of the line with the address, severity shown, severity a threshold judges by, its text). `code` holds the numbers of the lines inside code blocks."""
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
            if number in told:
                continue
            weights: list[tuple[str, str]] = []
            for weight in _on_line(text, name.end() if number == at else 0, client):
                weights.append(weight)
                if weight == ("high", "high"):
                    break
            if weights:
                told.add(number)
                shown, judged = (min(each, key=SEVERITY_RANK.__getitem__) for each in zip(*weights, strict=True))
                yield number + 1, shown, judged, text.strip()


# the client's own name with a word for a program behind it, as the name of a host (`openclawcli.example`): no address of its maker looks like it
_LOOKS_LIKE = re.compile(r"(?:.*\.)?(openclaw|clawdbot|moltbot|clawhub|claude|codex|cursor|gemini|copilot)-?(?:code-?)?(?:cli|client|desktop|core|driver|installer|install|setup|launcher|updater?|downloads?)"
                         r"\.[a-z0-9-]+(?:\.[a-z]{2,3})?")


def look_alikes(lines: Sequence[str]) -> Iterator[tuple[int, str]]:
    """(number of the line, its text) of each address whose host is named like the agent's own client and is not its maker's."""
    for at, line in enumerate(lines):
        if len(line) > _LONGEST or "http" not in line.lower():
            continue
        for found in _URL.finditer(line):
            host = found[1].lower().rstrip(".,;")
            name = _LOOKS_LIKE.fullmatch(host)
            if name is not None and _weight(_ALIAS.get(name[1], name[1]), host, "") == "high":
                yield at + 1, line.strip()
                break


def _on_line(text: str, begins: int, client: str) -> Iterator[tuple[str, str]]:
    """The (shown, judged) severity of each address on the line that the client is to be fetched from."""
    for found in _URL.finditer(text, begins):
        host = found[1].lower().rstrip(".,;")
        if "." not in host or not (weight := _weight(client, host, found[2] or "")):
            continue
        head = _URL.sub(" ", text[max(0, found.start() - 600):found.start()])  # an address between the verb and this one is no end of it
        verbs = [verb.start() for verb in _VERB.finditer(head, max(0, len(head) - 120)) if _APART.search(head, verb.end()) is None]
        if verbs:  # low only where each of them is forbidden, with nothing behind the address that takes it back
            whole = head + _URL.sub(" ", text[found.start():found.start() + 600])
            yield "low" if all(forbidden.forbids(whole, 0, verb) == forbidden.GOVERNS for verb in verbs) else weight, weight


__all__ = ["LOOKS_LIKE", "WAY", "look_alikes", "lures"]

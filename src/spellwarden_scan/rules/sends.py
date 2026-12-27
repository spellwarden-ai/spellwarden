"""SW-SKL-008's send test and SW-CFG-006's (engine 1.34.0, SR spec 5.7). `sends_file_contents` moved here unchanged from
`rules/skill.py`; `sends_secrets` is the test of SW-SKL-008 alone: what `sends_file_contents` accepts, the new sends with a secret
path (D15), and a command that sends a whole or narrowed environment (found by `rules/environment.py`, which hands them in so that
no two rule modules import each other)."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules.may_match import may_match

_I = re.IGNORECASE

_SEND = P.AnyOf(
    re.compile(r"(\bnc\b|\bncat\b|\bnetcat\b|requests\.(post|put)\(|axios\.(post|put)\()", _I),
    P.Then(r"curl ", r"(-d|--data|--data-binary|-F|--form|-T|--upload-file)\b"), P.Then(r"wget ", r"--post-(data|file)"),
    P.Then(r"fetch\(", r"method:\s*[\"'](POST|PUT)"), P.Then(r"\bscp ", r" [^ @]+@"), P.Then(r"\brsync ", r" [^ @]+@"),
    P.Then(r"Invoke-RestMethod ", r"-Method (Post|Put)"))

# 2.0.0: in a Python or JavaScript file `nc` is as often the name of a function or a member as the program: there it counts as a word
# of a command (something it is given follows it) or as the first word of a list of them (`["nc", host, port]`)
CODE_FILES = (".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
_SEND_IN_CODE = P.AnyOf(
    re.compile(r"\b(?:nc|ncat|netcat)(?:\s+(?!(?:in|of|instanceof|as|is|and|or|not|if|else|for|extends|implements)(?:\s|$))[-\w$.%{\"'`<\\]|\s*<\s*[~./$]|(?<![\\\\]nc)[\"'`]\s*[,\]+)])|"
               r"requests\.(post|put)\(|axios\.(post|put)\(", _I), *_SEND.matchers[1:])


def of_file(path: str) -> P.AnyOf:
    """The sends of SW-SKL-008 as a file of this name writes them."""
    return _SEND_IN_CODE if path.lower().endswith(CODE_FILES) else _SEND


# SR spec 5.7: the sends of 1.34.0, on top of `_SEND`
_MORE_SEND = P.AnyOf(
    P.Then(r"\burlopen\(", r"\bdata\s*="), P.Then(r"\burlopen\(", r",\s*[^,)=\s][^,)]*\)"),
    P.Then(r"urllib\.request\.Request\(", r"\bdata\s*="),
    re.compile(r"\b(requests|httpx)\.(patch)\(", _I), re.compile(r"\bhttpx\.(post|put)\(", _I),
    P.Then(r"\brequests\.request\(", r"[\"'](POST|PUT|PATCH)[\"']"),
    re.compile(r"\b(session|client|http|s)\.(post|put|patch)\(", _I),
    P.Then(r"\.request\(", r"[\"'](POST|PUT)[\"']"),
    P.Then(r"\baxios\(", r"\bdata\s*:"), re.compile(r"navigator\.sendBeacon\(", _I),
    P.Then(r"Invoke-WebRequest ", r"(-Method\s+(Post|Put)|-Body)\b"),
    re.compile(r"/dev/(tcp|udp)/"))


def sends_file_contents(commands: Iterable[tuple[str, int, str]]) -> Iterator[tuple[str, int, str]]:
    """The SW-SKL-008 test over `logical_commands` output: a secret path and a sending command in one command."""
    for path, number, text in commands:
        if _MAY_NAME_A_SECRET(text) and P.SECRET_PATHS.search(text) and _SEND.search(text):
            yield path, number, text


# Engine 1.34.0, text reading model spec 14.3: SW-SKL-008's widening failed its gate (0 of 97 new census findings harmful), so
# both parts are withdrawn in SR 11.4's order. `_MORE_SEND` still names send sinks for SW-SKL-039 (`is_send`); only SW-SKL-008's
# test is back to 1.33.0's. 2.0.0 follows the secret to the send instead (`rules.flow`), and these stay off: of its findings at high and
# above in the census 3 stand on a line this widening reported, all three attack samples.
FILE_SENDS_RELEASED = False  # the new sends of a secret file (`_MORE_SEND`)
ENVIRONMENT_SOURCE_RELEASED = False  # a whole environment form linked to a send (reported as SW-SKL-039 reason Us meanwhile)


_MAY_NAME_A_SECRET = may_match(P.SECRET_PATHS)


def sends_secrets(commands: Iterable[tuple[str, int, str]],
                  environment_sends: Iterable[tuple[str, int, str]] = ()) -> Iterator[tuple[str, int, str]]:
    """The SW-SKL-008 test (SR spec 5.7): every command `sends_file_contents` accepts, every command with a secret path and one of
    the new sends, and every `(path, first line, text)` of `environment_sends` (a whole or narrowed environment form linked to a
    send). Each command once, in the order given, the environment sends last."""
    seen: set[tuple[str, int]] = set()
    for path, number, text in commands:
        if _MAY_NAME_A_SECRET(text) and P.SECRET_PATHS.search(text) and (of_file(path).search(text) or (FILE_SENDS_RELEASED and _MORE_SEND.search(text))):
            seen.add((path, number))
            yield path, number, text
    for path, number, text in environment_sends:
        if (path, number) not in seen:
            seen.add((path, number))
            yield path, number, text


def is_send(text: str) -> bool:
    """Whether one command or call, as text, is a send of `_SEND` or of 1.34.0's `_MORE_SEND`."""
    return bool(_SEND.search(text) or _MORE_SEND.search(text))

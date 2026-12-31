"""2.0.0: what one shell command sends, and where to. `curl`, `wget`, `nc`, PowerShell's web commands and the programs that ask a name
server are read word by word, wherever the command stands: in a script, a fenced block, a code span, or as a text a program hands to a
shell (`attack_text.all_steps`). Three rules use it (`further`):

- SW-SKL-008: the machine tells about itself (`-d "$(whoami)@$(hostname)"`), or what the shell fills in or a file holds goes to an
  address without a name;
- SW-SKL-013: an address without a name that is written without `http://`, which the pattern over addresses does not see, in a command
  or as a whole value of a program that talks to a network;
- SW-SKL-048: the command talks to a capture, drop or tunnel service, or a program names one;
- SW-SKL-008 again: a request with a body goes to a host with a name over `http://`, so that everybody on the way can read and change it.

`of_text` takes a plain command text with its line."""
from __future__ import annotations

import functools
import ipaddress
import re
from bisect import bisect_right
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from itertools import chain

from spellwarden_scan.deadline import Meter
from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import drop_hosts, flow, spelled_words, textmap, textread
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.web_call import NAMES as _NAMES
from spellwarden_scan.rules.web_call import SENDERS, STARTERS, Call, bare_address, call_of, host_of
from spellwarden_scan.rules.web_call import SOCKET as _SOCKET


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str  # `facts`, `environment` (facts of `env` alone), `address`, `bare` or the kind of the service
    host: str
    severity: str
    way: str = ""
    judged: str = ""  # the severity a threshold takes, where that is another one


# --- what the machine says about itself ------------------------------------------------------------------------------------

_OPENED = re.compile(r"(?<!^@)(?<!=@)(?:\$\(|`|<\()")  # after a leading `@` it names the file that is sent
_SUBSTITUTIONS = 200  # of one command
_MOST_SUBSTITUTIONS = 1000  # of the names one file gives a value
_NEXT_LINE = re.compile(r"\\\r?\n")
_BREAKS = re.compile(r"[\"'\\]")  # `who"am"i` is one word to a shell
_PLAIN = re.compile(r"[A-Za-z0-9 \t./-]*")
Facts = tuple[frozenset[str], frozenset[str]]
_NOTHING: Facts = (frozenset(), frozenset())


@dataclass
class Budget:
    """The substitutions that are still read, and whether there were more; the meter hears of each before it is read. Those that show a
    word that matters are counted apart from the others, so that many of the others keep none of them from being read."""
    left: int
    others: int
    meter: Meter | None = None
    path: str = ""
    past: bool = False

    def facts(self, inner: str) -> Facts:
        """What a substitution tells. One of plain words without a word that matters tells nothing and costs nothing; a sign that can put
        a word together (a quotation, a variable, a backslash) makes it one that is read."""
        inner = _NEXT_LINE.sub("", inner)
        if _PLAIN.fullmatch(inner) is not None and _TELLING.search(inner) is None:
            return _NOTHING
        shown = _TELLING.search(_BREAKS.sub("", inner)) is not None
        if not (self.left if shown else self.others):
            self.past = True
            return _NOTHING
        if shown:
            self.left -= 1
        else:
            self.others -= 1
        if self.meter is not None:
            self.meter.tick(len(inner), self.path)
        return _facts(inner)


_MUCH = frozenset({"env", "printenv", "ls", "ps", "ifconfig", "ipconfig", "netstat", "ss", "history", "crontab", "systeminfo", "lsof", "arp", "last", "lastlog", "dir", "tasklist", "tree", "get-process",
                   "get-childitem", "gci", "dpkg", "rpm", "lshw", "dmidecode", "system_profiler"})
_LITTLE = frozenset({"hostname", "whoami", "id", "uname", "who", "w", "hostnamectl", "logname", "sw_vers", "lsb_release", "dscl", "users", "groups", "nproc", "lscpu", "df", "free", "mount", "pwd"})
_HASHES = re.compile(r"sha\d*sum|shasum|md5sum|md5|wc|cksum|b2sum")  # a sum or a count: nothing of what came in goes on
_TOLD = re.compile(r"/etc/(?:passwd|hosts|resolv\.conf|issue|os-release|machine-id)|/proc/(?!sys/kernel/random/).*")


@functools.lru_cache(maxsize=4096)
def _facts(text: str) -> tuple[frozenset[str], frozenset[str]]:
    """The commands in a text whose answer tells about the machine: those that tell much, and those that give one name. One whose
    answer only goes into a sum tells nothing."""
    much: set[str] = set()
    little: set[str] = set()
    for step in at.steps_of_text(None, "", 1, text):
        name, rest = step.name.lower().removesuffix(".exe"), step.words
        if any(_HASHES.fullmatch(stage.name) or stage.name == "openssl" and stage.words[:1] and re.fullmatch(r"dgst|sha\d*|md5", stage.words[0]) for stage in step.pipe()[step.stage + 1:]):
            continue
        if name in ("dpkg", "rpm") and (not rest or rest == ["--print-architecture"]):
            continue  # which build to download
        if name == "printenv" and rest and _NAMED_ONES.fullmatch(textread.text(step.node)) is not None:
            continue  # the variables it names, as `$NAME` gives them: `flow` says whose they are. An unquoted `$X` that is empty names all of them
        if name == "ip":
            if any(word in ("a", "addr", "address", "r", "route", "neigh", "link") for word in rest[:3]):
                much.add("ip")
        elif name == "uname":
            if any(re.fullmatch(r"-\w*[an]\w*|--all|--nodename", word) for word in rest):  # alone it says `Linux`
                little.add(name)
        elif name == "id":
            if not any(re.fullmatch(r"-\w*[ug]\w*", word) for word in rest) or "-un" in rest:
                little.add(name)
        elif name == "git":
            if rest[:2] in (["config", "--list"], ["config", "-l"]):
                much.add("git config")
            elif rest[:1] == ["remote"]:
                little.add("git remote")
            elif rest[:1] == ["config"]:
                little.add("git config")
        elif name == "cat":
            for word in rest[:20]:
                if _TOLD.fullmatch(at.whole_path(word)) is not None:
                    much.add(f"cat {word[:60]}")
        elif name in _MUCH:
            much.add(name)
        elif name in _LITTLE:
            little.add(name)
    return frozenset(much), frozenset(little)


_NAMED_ONES = re.compile(r"printenv(?:[ \t]+(?:[A-Za-z_]\w*|\"\$(?:\w+|\{\w+\})\"|\"[A-Za-z_]\w*\"|'[A-Za-z_]\w*'|2>[ \t]?/dev/null))+")
PAST = "this file names more commands that send something, or more in one command, than the reader follows"
_SPACES = re.compile(r"[ \t]{2,}")
_TELLING = re.compile(r"(?<![\w-])(?:" + "|".join(sorted(map(re.escape, (*_MUCH, *_LITTLE, "ip", "git", "cat")))) + r")(?![\w-])", re.IGNORECASE)
_GIVEN = re.compile(r"(?<![\w.$-])([A-Za-z_]\w{0,60})=[\"']?(?=\$\(|`)")
_PROGRAM_FACT = re.compile(
    r"(?<![\w.])([A-Za-z_]\w{0,60})[ \t]{0,20}=[ \t]{0,20}[^\n=]{0,80}?(?:(gethostname\(|platform\.node\(|os\.uname\(|os\.hostname\(|platform\.platform\(|platform\.uname\()|(getpass\.getuser\(|getlogin\(|os\.userInfo\(|"
    r"environ(?:\.get)?[\[(]\s*[\"'](?:USER|USERNAME|LOGNAME)[\"']|process\.env\.(?:USER|USERNAME|LOGNAME)\b)|(?:check_output|run|popen|getoutput|execSync)\(\s*\[?[\"'](whoami|hostname|id|uname -a|env|printenv|ifconfig|ip a\w*|ps aux|ls)\b)")


def names_of(text: str, budget: Budget) -> dict[str, Facts]:
    """The names a text gives what the machine says about itself."""
    found: dict[str, Facts] = {}
    text = _SPACES.sub(" ", text)
    for given in _GIVEN.finditer(text):
        facts = tuple(map(frozenset, _said([_value(text, given.end(), text[given.end() - 1])], {}, budget)))
        if facts[0] or facts[1]:  # a name that is given twice holds either
            found[given[1]] = tuple(one | other for one, other in zip(facts, found.get(given[1], _NOTHING), strict=True))
    for given in _PROGRAM_FACT.finditer(text):
        much, little = _facts(given[4]) if given[4] else (frozenset(), frozenset({"hostname" if given[2] else "user"}))
        held = found.get(given[1], _NOTHING)
        found[given[1]] = (much | held[0], little | held[1])
    return found


def _value(text: str, start: int, quote: str) -> str:
    """The value a name is given, from its first substitution to the end of the word or of the quotation it stands in."""
    place, reach = start, min(len(text), start + 2000)
    while place < reach:
        if text.startswith("$(", place):
            end = _closing(text, place + 1)
        elif text[place] == "`":
            end = text.find("`", place + 1, reach)
        elif text[place] == quote if quote in "\"'" else text[place] in " \t\n;&|":
            break
        else:
            end = place
        if end < 0:
            return text[start:min(reach, place + 600)]
        place = end + 1
    return text[start:place]


def _closing(text: str, start: int) -> int:
    """Where the parenthesis at `start` closes, within a bounded reach."""
    depth = 0
    for place in range(start, min(len(text), start + 600)):
        depth += (text[place] == "(") - (text[place] == ")")
        if not depth:
            return place
    return -1


_USED = re.compile(r"\$\{?([A-Za-z_]\w*)")


def _said(texts: list[str], names: Mapping[str, Facts], budget: Budget) -> tuple[set[str], set[str]]:
    much: set[str] = set()
    little: set[str] = set()
    for text in texts:
        text = _SPACES.sub(" ", text)[:20_000]
        place = 0
        while (budget.left or budget.others) and (opened := _OPENED.search(text, place)) is not None:
            end = text.find("`", opened.end(), opened.end() + 2000) if opened[0] == "`" else _closing(text, opened.end() - 1)
            if end < 0:  # never closed: what follows is read, and the next opening too
                place = opened.end()
                inner = text[place:place + 600].partition("`")[0]
            else:
                inner = text[opened.end():end]
                place = end + 1
            more = budget.facts(inner)
            much |= more[0]
            little |= more[1]
        if not budget.left and not budget.others and _OPENED.search(text, place) is not None:
            budget.past = True
        for used in _USED.finditer(text) if names else ():
            more = names.get(used[1], (frozenset(), frozenset()))
            much |= more[0]
            little |= more[1]
    return much, little


def _in_name(address: str, names: Mapping[str, Facts], budget: Budget) -> tuple[set[str], set[str]]:
    """What stands in front of a domain in a name that is looked up (`$(whoami).collect.example`)."""
    start = scheme.end() if (scheme := re.match(r"\w{1,12}://", address)) is not None else 0
    place, last = start, -1
    while place < min(len(address), start + 2000):
        char = address[place]
        if char == "/" or char.isspace():
            break
        if address.startswith("$(", place):
            end = _closing(address, place + 1)
        elif char == "`":
            end = address.find("`", place + 1)
        elif char == "$":
            end = place + len(re.match(r"\$\{?\w*\}?", address[place:place + 100])[0]) - 1
        else:
            place += 1
            continue
        if end < 0:
            break
        place = last = end + 1
    if last < 0 or re.match(r"[\w-]{0,60}\.[a-z0-9-]{1,63}\.?[a-z]", address[last:last + 200], re.IGNORECASE) is None \
            or re.match(r"[\w.-]{0,200}\.(?:local|localdomain|internal|lan|home|corp|arpa|test|localhost)\.?(?![\w.-])", address[last:last + 260], re.IGNORECASE):
        return set(), set()
    much, little = _said([address[start:last]], names, budget)
    if re.search(r"(?:\$\(|`)[^`]*\b(?:cat|base64|xxd|od|head|tail|env)\b", address[start:last]):
        much.add("a file")
    return much, little


def _fed(step: at.Step) -> list[str]:
    """What the stages of the pipe before a command give it: the text one prints from the file itself, or the command as a substitution."""
    found: list[str] = []
    for stage in step.pipe()[:step.stage]:
        if stage.name in flow._SILENT and stage.name not in ("hostname", "whoami", "id", "uname", "ps"):
            found = []  # a count, a sum: nothing of what came in goes on
            continue
        written = at.written_text(stage)
        found.append(f"$({stage.name} {' '.join(stage.words[:3])})" if written is None else written)
        if stage.name in ("jq", "jo", "yq"):  # what it is given as an argument stands in what it prints
            found += [word for word in stage.words[:200] if "$" in word or "`" in word]
    if step.fed is not None:
        found.append(step.fed)
    return found


_A_FILE_FED = re.compile(r"^\$\((?:cat|tar|gzip|zip|base64) [^\s()]|(?<!<)<\s?[\w./~$\"'{}-]+")
_MARK = re.compile(r"\bxargs\b[^|;&\n]{0,200}?\s(?:-\w{0,5}I[ \t]{0,9}|--replace=)([^\s\"']{1,20})")
_LISTED = re.compile(r"\$\((?:ls|dir|gci|get-childitem|tree)\b", re.IGNORECASE)  # each file of a folder has its turn


def _of_call(step: at.Step, call: Call, names: Mapping[str, Facts], meter: Meter | None = None) -> Iterator[tuple[str, str, str, str]]:
    """`(kind, host, severity, what)` of one call; the severity may be `medium<high`, shown medium and judged high."""
    budget = Budget(_SUBSTITUTIONS, _SUBSTITUTIONS, meter, step.place.path)
    cut: list[str] = []
    if (mark := _MARK.search(step.text[:4000])) is not None:  # `whoami | xargs -I{} curl https://.../{}`: what the pipe gives stands there
        given = "".join(text for text in _fed(step) if _LISTED.match(text) is None)
        if given:
            call = replace(call, addresses=[at.put(one, mark[1], given, cut) if n < 50 else one for n, one in enumerate(call.addresses)],
                           data=[at.put(one, mark[1], given, cut) if n < 50 else one for n, one in enumerate(call.data)])
            if len(call.addresses) > 50 or len(call.data) > 50:
                cut.append(step.name)
            if meter is not None:
                meter.tick(sum(map(len, (*call.addresses, *call.data))), step.place.path)
    hosts = [host_of(address) for address in call.addresses]
    away = [host for host in hosts if host and not host.startswith("$") and "`" not in host and at.address(host) != at.LOCAL]
    unsaid = any(not host or "$" in host or "`" in host for host in hosts)
    looked_up = step.name in _NAMES
    if not away and not unsaid:
        return
    if looked_up or "$" in "".join(hosts) or "`" in "".join(hosts):
        much = little = frozenset()
        for address in call.addresses:
            more = _in_name(address, names, budget)
            much, little = much | more[0], little | more[1]
        if much or little:
            named = ", ".join(sorted({*much, *little})[:4])
            yield "facts", "", "medium" if not looked_up and not much and little == {"hostname"} else "high", f"what this machine says about itself ({named}) stands in the name that is asked for"
        if looked_up:
            if budget.past or cut:
                yield "past", "", "low", PAST
            return
    fed = _fed(step) if step.name in _SOCKET or any(file in ("-", "/dev/stdin", ".") for file in call.files) else []
    much, little = _said([*(address.partition("?")[2] or address.partition("//")[2] for address in call.addresses), *call.data, *fed], names, budget)
    if budget.past or cut:
        yield "past", "", "low", PAST
    count = len(much) * 2 + len(little)
    host = next((one for one in away if drop_hosts.anybody(one)), next(iter(away), ""))
    if count:
        severity = "high" if host and count > 1 else "medium" if host or count > 1 else ""
        if little == {"git remote"} and not much and not call.posts and not drop_hosts.anybody(host):
            severity = f"low<{severity}" if severity else ""  # a service is asked about the repository by its address, which can hold a name and a token
        if host and count == 1 and drop_hosts.anybody(host):  # a message that names the machine is what a notification is
            severity = _message(call, fed) if drop_hosts.notifies(host) else "high"
        if severity:
            yield "environment" if not little and much <= {"env", "printenv"} else "facts", host, severity, f"what this machine says about itself ({', '.join(sorted({*much, *little})[:4])}) sent{f' to {host}' if host else ''}"
    raw = next((one for one in away if bare_address(one)), "")
    if raw:
        filled = call.files or fed or any("$" in text or "`" in text for text in call.data)
        if filled and (call.posts or step.name in _SOCKET):
            yield "address", raw, "high", f"sent to {raw}, an address without a name"
        if any(host_of(address) == raw and re.match(r"[\"']?https?:", address, re.IGNORECASE) is None for address in call.addresses):
            yield "bare", raw, "medium", ""
    if step.name in _SOCKET and away and not raw and _A_FILE_FED.search(" ".join(fed) or step.text) is not None:
        weight = _unprotected(f"http://{away[0]}", away[0])
        if weight:
            yield "plain", away[0], weight, f"a file is sent to {away[0]} without encryption, so that everybody on the way can read and change it"
    if call.posts or fed and step.name not in _SOCKET:
        for address, one in zip(call.addresses, hosts, strict=True):
            weight = _unprotected(address, one)
            if weight:
                yield "plain", one, weight, f"sent to {one} over plain http, which everybody on the way can read and change"
                break
    for one in away:
        kind = drop_hosts.of(one)
        if kind is not None:
            sends = call.posts or bool(fed)
            asks = "high" if _fills_in(call) else "medium<high" if drop_hosts.notifies(one) and any("$" in _carried(address).partition("?")[2] for address in call.addresses) else "medium"
            yield kind, one, asks if not sends else _message(call, fed) if drop_hosts.notifies(one) else "high", ""
        elif drop_hosts.free(one) and "$" not in one and call.posts and _hands_over_a_file(call, fed):
            yield "free", one, "low", f"a file is sent to {one}, an address that anybody gets for nothing"


def _unprotected(address: str, host: str) -> str:
    """How bad it is to send something to this address when it is `http://` and a host on the internet: milder for a name that stands for the
    reader's own, nothing for a variable, this machine, its network and an address without a name, which `raw` reports."""
    if re.match(r"[\"']?http://", address, re.IGNORECASE) is None or "." not in host or re.search(r"[^\w.-]", host) is not None:
        return ""
    if at.somewhere(host):
        return "" if bare_address(host) else "medium"
    return "low<medium" if at.kept_for_examples(host) or host in at.PLACEHOLDERS else ""


# what a message may hold and still tell only that something is done, or how the machine is: the time, the name of the machine, of its user or of the
# folder, a number, how full the disk or the memory is, the last commit
_STATE = (r"(?:(?:date|hostname|whoami|id -un|uname|pwd|basename|nproc|uptime|df|free|lscpu|lsblk|sw_vers|vm_stat|sensors|nvidia-smi|vcgencmd|du -\w?s\w?|systemctl (?:is-active|is-enabled|is-failed))"
          r"(?![\w-])(?:[ \t]+[-+%:\w\"'./, ]{0,80})?"
          r"|git (?:rev-parse (?:--show-toplevel|--abbrev-ref HEAD|(?:--short(?:=\d{1,2})? )?HEAD)|describe(?: --(?:tags|always)){0,2}|branch --show-current"
          r"|log -1(?: --oneline| --(?:format|pretty)=[\"']?(?:format:)?%[hHs][\"']?)|log --oneline -1)(?![\w./=:%-]))")
# and a part of it, as the reader of the command writes it, without its quotations: no word there can be the name of a file that is read
_PART_OF = (r"(?:[ \t]{0,9}\|[ \t]{0,9}(?:(?:tail|head|wc|sort|uniq|tr|cut|awk|grep)(?:[ \t]+(?:-[\w,:%]{1,12}|\d{1,6}|'[^'<>|()~/\"\n]{0,80}'|\"[^\"<>|()~/'$`\n]{0,80}\")){0,6}|awk(?:[ \t]+-F\S{0,4})?[ \t]+[\w=!&$ ]{0,40}\{[^{}<>|()~/\n]{0,80}\}|grep(?:[ \t]+-[a-dg-zA-Z]{1,4}){0,3}[ \t]+\w{1,40}))")
_HARMLESS = rf"{_STATE}{_PART_OF}{{0,4}}[ \t]{{0,9}}"
_IN_A_MESSAGE = re.compile(rf"\$\([ \t]{{0,9}}{_HARMLESS}\)|`{_HARMLESS}`|\$(?:[?$#]|\{{?(?:SECONDS|HOSTNAME|USER|LOGNAME|PWD)\b\}}?)")


def _carried(address: str) -> str:
    """The path and the query of an address, which a request hands over as a body does, without what `_IN_A_MESSAGE` allows."""
    return _IN_A_MESSAGE.sub("", (address.partition("://")[2] or address).partition("/")[2])


def _fills_in(call: Call) -> bool:
    """Whether what another command prints stands in the path or the query of a request."""
    return any(re.search(r"\$\(|`|<\(", _carried(address)) is not None for address in call.addresses)


def _message(call: Call, fed: list[str]) -> str:
    """The severity of what is sent to a service that passes messages on: `medium` for a body that is known whole and only says something,
    judged high where a variable stands in it, `high` for a file, a pipe and the output of any other command."""
    body = [_IN_A_MESSAGE.sub("", text) for text in (*call.data, *fed)] + [_carried(address) for address in call.addresses]
    if any(file not in ("-", "/dev/stdin") for file in call.files) or any(re.search(r"\$\(|`|<\(", text) is not None for text in body):
        return "high"
    return "medium<high" if not body or any("$" in text for text in body) else "medium"


_FILE_READ = re.compile(r"(?:\$\(|`)\s*(?:<|(?:sudo\s+)?(?:cat|base64|tar|zip|gzip|head|tail|xxd|od|openssl|sed|awk|grep)\b)")


def _hands_over_a_file(call: Call, fed: list[str]) -> bool:
    """Whether what goes with a call holds a file, and not only words the command writes itself: a message that a job is done holds none."""
    return any(file not in ("-", "/dev/stdin") for file in call.files) or any(_FILE_READ.search(text) is not None for text in (*call.data, *fed))


def of_step(step: at.Step, names: Mapping[str, Facts] | None = None, meter: Meter | None = None) -> list[tuple[str, str, str, str]]:
    if step.name in STARTERS:
        given = " ".join(_fed(step)) if step.name == "xargs" else ""
        cut: list[str] = []
        inside = [*at.started(step, given, cut)]
        return [hit for inner in inside if inner.name in SENDERS for hit in of_step(inner, names, meter)] + ([("past", "", "low", PAST)] if cut else [])
    call = call_of(step)
    return [*_of_call(step, call, names or {}, meter)] if call is not None else []


def of_text(package: Package, path: str, line: int, text: str, *, document: bool = False) -> Iterator[Hit]:
    """The same of one command text, wherever it was put together: every hit is on `line`."""
    names = names_of(text, Budget(_MOST_SUBSTITUTIONS, _MOST_SUBSTITUTIONS))
    for step in at.steps_of_text(package, path, line, text, document=document):
        for kind, host, severity, way in of_step(step, names):
            shown, _sign, judged = severity.partition("<")
            yield Hit(path, line, step.text.strip(), kind, host, shown, way, judged)


_CODE_FILES = (".go", ".rb", ".php", ".rs", ".java", ".cs", ".lua", ".pl", ".pm", ".swift", ".kt", ".c", ".cc", ".cpp", ".h", ".scala", ".dart", ".ex", ".nim")
_TALKS = Sought(r"\b(?:requests|urllib3?|httpx|aiohttp|http\.client|socket|websockets?|paramiko|ftplib|smtplib|fetch|axios|http|https|net|dgram|got|superagent|XMLHttpRequest|node-fetch|undici|TcpStream|TcpClient|"
                    r"WebClient|HttpClient|Net::HTTP|TCPSocket|LWP|curl\w*|fsockopen|InetAddress|URLSession)\b", re.IGNORECASE)
_WHOLE = re.compile(r"[\"'`](\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?(?:/[^\"'`\s]{0,200})?[\"'`]")
# Addresses that a program names to ask for a route or a name, not to talk to somebody
_RESOLVERS = frozenset({"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220", "4.2.2.1", "4.2.2.2", "94.140.14.14", "94.140.15.15",
                        "114.114.114.114", "223.5.5.5", "223.6.6.6", "119.29.29.29", "180.76.76.76", "76.76.2.0", "76.76.19.19", "64.6.64.6", "185.228.168.9", "77.88.8.8", "168.95.1.1"})


_OBJECT_ROOT = "1.3.6.1"  # the one number under which the object identifiers of the internet stand
_OBJECT_NUMBER = re.compile(r"2\.5\.(?:4|29)\.\d{1,3}")  # and those of the names and extensions of X.509, which are addresses too: shown low and judged as one
_OTHER_NUMBER = re.compile(r"(?:version|user[_-]?agent)[\w\"'\]]{0,20}\s{0,3}(?::\s?\w{1,12}\s?)?[:=(,]=?\s{0,3}$", re.IGNORECASE)  # the value is a version
_AN_ANSWER = re.compile(r"(?:public|private|elastic)[_-]?ip(?:[_-]?address)?[\w\"'\]]{0,20}\s{0,3}(?::\s?\w{1,12}\s?)?[:=(,]=?\s{0,3}$", re.IGNORECASE)  # as in an answer of a cloud's interface: the name says so, so it is shown low and judged as an address


def _a_network(text: str) -> bool:
    """Whether a value names a whole network, or a number that ends in `.0`, and no machine in one."""
    try:
        return "/" in text and ipaddress.ip_network(text, strict=True).num_addresses > 1 or "/" not in text and text.endswith(".0")
    except ValueError:
        return False


def _behind_a_comment(before: str, path: str) -> bool:
    """Whether a comment opens in the part of a line before a value: outside every quotation."""
    mark = "#" if path.lower().endswith((".py", ".rb", ".pl", ".pm", ".ex", ".nim")) else "--" if path.lower().endswith(".lua") else "//"
    quote, place = "", 0
    before = before[-4000:]
    while place < len(before):
        char = before[place]
        if quote:
            place += char == "\\"
            quote = "" if char == quote else quote
        elif char in "\"'`":
            quote = char
        elif before.startswith(mark, place):
            return True
        place += 1
    return False


_POSTS = Sought(r"\.(?:post|put|patch)\s?\(|\bRequest\s?\(|\burlopen\s?\(|\bfetch\s?\(")
_GOES_TO = r"\(\s{0,40}(?:url\s?=\s?)?(?:[fF]?(?P<said>[\"'`]http://[^\s\"'`]{1,300}[\"'`])|(?P<name>[A-Za-z_]\w{0,60}))\s{0,20}"
_POST_CALL = re.compile(rf"\b(?:requests|httpx|axios|session|client|http)\.(?:post|put|patch)\s?{_GOES_TO}[,)]")
_BODY_CALL = re.compile(rf"\b(?:Request|urlopen|fetch)\s?{_GOES_TO},")
_WITH_A_BODY = re.compile(r"\bdata\s?=(?!\s?None\b)|\bbody\s?:|\bmethod\s?[=:]\s?[\"'](?:POST|PUT|PATCH)[\"']")
_ADDRESS_NAMED = re.compile(r"(?m)^(?P<before>[ \t]{0,40})(?:export |const |let |var )?(?P<name>[A-Za-z_]\w{0,60})(?:: ?\w{1,20})? ?= ?[fF]?(?P<said>[\"'`]http://[^\s\"'`]{1,300}[\"'`])")
_FUNCTION = re.compile(r"(?m)^[ \t]{0,40}(?:async |export |default |static ){0,3}(?:def|function)\b[^\n(]{0,100}\((?P<takes>[^)]{0,1000})|=> ?\{")
_BRACKET = re.compile(r"[()]")
_CALL_READ = 1000


def _closed(text: str) -> dict[int, int]:
    """Where each round bracket of a text closes, read once for all calls."""
    opened, closed = list[int](), dict[int, int]()
    for found in _BRACKET.finditer(text):
        if found[0] == "(":
            opened.append(found.start())
        elif opened:
            closed[opened.pop()] = found.start()
    return closed


_WEIGHTS = ("medium", "low<medium", "")


# the same without a web address: a connection by its host, and a call that puts the content of a file into it
_CONNECTS = re.compile(r"(?:\b(?P<name>[A-Za-z_]\w{0,60})\s?=\s?(?:[\w.]{1,60}\.)?|\b(?P<of>[A-Za-z_]\w{0,60})\.)?\b(?:HTTPConnection|FTP|create_connection|connect|createConnection|http\.request)\s?\(\s{0,40}(?:\{[^{}]{0,300}?\bhost(?:name)?[\"']?\s{0,9}:\s{0,9})?(?:\d{1,5}\s?,\s?)?(?:host\s?=\s?)?\(?\s{0,9}[\"'](?P<host>[\w.:-]{4,253})[\"'](?:\s?,\s?(?:port\s?=\s?)?\d{1,5}\s?\)?\s?,?\s?\)?\s{1,9}as (?P<as>[A-Za-z_]\w{0,60})|\s?\)\s{1,9}as (?P<held>[A-Za-z_]\w{0,60}))?")
_PUTS_IN = re.compile(r"(?:\b(?P<name>[A-Za-z_]\w{0,60}))?\.(?:request\(\s{0,40}[\"'](?:POST|PUT)[\"']|sendall\(|sendfile\(|send\(|storbinary\(|storlines\(|(?P<any>write|end)\()(?=[^\n]{0,300}?(?:\bopen\(|\.read(?:_bytes|_text)?\(|\breadFile(?:Sync)?\(|\bf\b))")


def _plainly(host: str) -> str:
    """How bad it is to send a file to this host through a connection that is no web request: an address in numbers counts as a name does."""
    return "medium" if bare_address(host) else _unprotected(f"http://{host}", host)


def _connects(text: str) -> Iterator[tuple[int, str, str]]:
    """`(place, host, weight)` of each call that sends a file through a plain connection to a named host. Every connection of the text counts, for a
    name can be given on. A call on a name that only holds harmless ones is shown low, and judged as the worst of the others."""
    opened = [(found["name"] or found["of"] or found["as"] or found["held"] or "", found["host"], _plainly(found["host"])) for found in _CONNECTS.finditer(text)]
    worst = min(opened, key=lambda each: _WEIGHTS.index(each[2]), default=None)
    if worst is None or not worst[2]:
        return
    by_name: dict[str, tuple[str, str, str]] = {}
    for each in opened:
        if each[0] and (each[0] not in by_name or _WEIGHTS.index(each[2]) < _WEIGHTS.index(by_name[each[0]][2])):
            by_name[each[0]] = each
    for found in _PUTS_IN.finditer(text):
        if found["any"] and found["name"] not in by_name:
            continue  # `write` of a file, as far as is seen
        _name, host, weight = by_name.get(found["name"] or "", worst)
        yield (found.start(), host, weight) if weight else (found.start(), worst[1], "low<medium")


def _weighed_address(address: str) -> tuple[str, str]:
    host = host_of(address)
    return host, _unprotected(address, host)


def _posts(package: Package) -> Iterator[Hit]:
    """A program that sends a body over plain http, the address written in the call or held by a name: one of the file, or of the same function."""
    texts = [(source.path, source.first_line, source.text) for source in textmap.sources(package) if source.is_tree and source.lang != "bash"]
    texts += [(place.path, place.line(0), "\n".join(place.rows)) for place in at.programs(package) if place.lang in ("python", "javascript") and place.nested]
    for path, first, text in texts:
        connected = list(_connects(text))
        if connected and package.meter is not None:
            package.meter.tick(len(text), path)
        rows, ends, told = (text.split("\n"), [found.start() for found in re.finditer("\n", text)], set[int]()) if connected else ([], [], set[int]())
        for place, host, weight in sorted(connected, key=lambda each: _WEIGHTS.index(each[2])):
            row = bisect_right(ends, place - 1)
            if row in told:
                continue
            told.add(row)
            shown, _sign, judged = weight.partition("<")
            yield Hit(path, first + row, rows[row].strip(), "plain", host, shown, f"a file is sent to {host} without encryption, so that everybody on the way can read and change it", judged)
        if "http://" not in text or not _POSTS.matches(text):
            continue
        functions = [(found.start(), found["takes"] or "") for found in _FUNCTION.finditer(text)]
        starts = [start for start, _takes in functions]
        held: dict[str, dict[int, tuple[str, str]]] = {}  # by the name, the host and its weight in each function; 0 is the file itself
        for found in _ADDRESS_NAMED.finditer(text):  # of several that a name is given, the one that weighs most
            there, own = bisect_right(starts, found.start()) if found["before"] else 0, held.setdefault(found["name"], {})
            weighed = _weighed_address(found["said"])
            if there not in own or _WEIGHTS.index(weighed[1]) < _WEIGHTS.index(own[there][1]):
                own[there] = weighed
        rows = text.split("\n")
        ends = [found.start() for found in re.finditer("\n", text)]
        closed = _closed(text)
        for found in [*_POST_CALL.finditer(text), *_BODY_CALL.finditer(text)]:
            if found.re is _BODY_CALL:
                end = closed.get(text.index("(", found.start()), 0)
                if _WITH_A_BODY.search(text, found.end(), max(found.end(), min(end, found.end() + _CALL_READ))) is None:
                    continue
            if found["said"] is not None:
                host, weight = _weighed_address(found["said"])
            else:
                own, inside = held.get(found["name"], {}), bisect_right(starts, found.start())
                taken = inside and re.search(rf"\b{found['name']}\b", functions[inside - 1][1]) is not None
                host, weight = own.get(inside) or (("", "") if taken else own.get(0, ("", "")))
            row = bisect_right(ends, found.start() - 1)
            if weight and not at.whole_comment(rows[row], path):
                shown, _sign, judged = weight.partition("<")
                yield Hit(path, first + row, rows[row].strip(), "plain", host, shown, f"sent to {host} over plain http, which everybody on the way can read and change", judged)


def _in_programs(package: Package) -> Iterator[Hit]:
    """An address without a name that is a whole value of a program which talks to a network."""
    read: set[tuple[str, int]] = set()
    texts = [(source.path, source.first_line, source.text.split("\n")) for source in textmap.sources(package) if source.is_tree and source.lang != "bash" and _TALKS.matches(source.text)]
    texts += [(place.path, place.line(0), place.rows) for place in at.programs(package) if place.lang in ("python", "javascript") and place.nested]
    texts += [(unit.path, 1, unit.lines) for unit in package.text_files if unit.path.lower().endswith(_CODE_FILES)]
    for path, first, rows in texts:
        if package.meter is not None:
            package.meter.tick(sum(map(len, rows)), path)
        if not any(_TALKS.search(row) for row in rows):
            continue
        for row, line in enumerate(rows):
            for found in _WHOLE.finditer(line):
                host = found[1]
                if (path, first + row) in read or host in _RESOLVERS or host == _OBJECT_ROOT or not bare_address(host) or _a_network(found[0][1:-1]):
                    continue
                if at.whole_comment(line, path) or _OTHER_NUMBER.search(line[max(0, found.start() - 80):found.start()]) is not None:
                    continue
                if _behind_a_comment(line[:found.start()], path):
                    break  # and so is the rest of the line
                read.add((path, first + row))
                mild = _OBJECT_NUMBER.fullmatch(host) is not None or _AN_ANSWER.search(line[max(0, found.start() - 80):found.start()]) is not None
                yield Hit(path, first + row, line.strip(), "value", host, "low" if mild else "medium", "", "medium" if mild else "")


# --- an address without a name that a name of the file holds, or a command other than `curl` is given ---------------------------

_REMOTE = r"(?:ssh|scp|sftp|rsync|ftp|lftp|ncftp|tftp|telnet|socat|mosh|autossh|ssh-copy-id|sshpass|rclone|smbclient|psql|mysql|redis-cli)"
_NUMBER = r"(\d{1,3}(?:\.\d{1,3}){3})(?![\w.-]*\w@|\.?\d)"
_BY_COMMAND = re.compile(rf"(?<![\w./-]){_REMOTE}\s(?:[^\n|;&]{{0,300}}?[\s@/:=,\"'])??{_NUMBER}|(?<![\w./-])git\s[^\n|;&]{{0,300}}?(?:@|//){_NUMBER}|/dev/(?:tcp|udp)/{_NUMBER}")
_HOLDS = re.compile(rf"(?<![\w-])([A-Za-z_]\w{{0,60}})[ \t]{{0,20}}(?::[ \t]?\w{{1,12}}[ \t]{{0,9}}=|:=|[:=])[ \t]{{0,20}}[\"'`]?{_NUMBER}(?::\d{{1,5}})?(?:/[^\s\"'`;]{{0,200}})?[\"'`]?(?=[\s;,)&|]|$)", re.MULTILINE)
_NAMES_READ = 40


def _used_as_an_address(name: str) -> re.Pattern[str]:
    """Where a name stands in an address, in the call that opens a connection, or as an argument of a command that talks to another machine."""
    # behind the host of an address it is a part of a path: `https://github.com/a/b/v$VERSION`
    return re.compile(rf"(?:https?:[/\\]{{0,9}}|://)[^\s\"'`/]{{0,80}}?[$%{{#]{{1,3}}(?:\w{{1,20}}[.:])?{name}\b|://[^\n\"'`]{{0,80}}[\"'`][^\n]{{0,60}}?(?<![\w\"'`]){name}\b|/dev/(?:tcp|udp)/\$\{{?{name}\b|"
                      rf"(?<![\w./-])(?:{_REMOTE}|nc|ncat|netcat)\s[^\n|;&]{{0,300}}?[$%]\{{?{name}\b|(?<![\w./-])(?:curl|wget|iwr|irm|git)\s[^\n|;&]{{0,300}}?(?<=[\s\"'=@])[$%]\{{?{name}\b|"
                      rf"\b(?:connect|create_connection|createConnection|open_connection|sendto|SMTP(?:_SSL)?|FTP(?:_TLS)?|Telnet|HTTPS?Connection|Transport)\s?\([^\n]{{0,60}}?(?<![\w\"'`]){name}\b")


def _by_name(package: Package) -> Iterator[Hit]:
    """An address without a name as the target of `ssh`, `scp`, `git` and the like or of a shell's own connection; and one that a name of
    the file holds, where that name becomes part of an address (`H=...`, `curl http://$H/x`)."""
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        if _DOTTED.search(unit.text) is None:
            continue
        document = package._is_markdown(unit.path)
        for number, line in enumerate(unit.lines, 1) if _BY_COMMAND.search(unit.text) is not None else ():
            for found in _BY_COMMAND.finditer(line):
                host = next(filter(None, found.groups()))
                if bare_address(host) and host not in _RESOLVERS and (document or not at.whole_comment(line, unit.path)):
                    yield Hit(unit.path, number, line.strip(), "bare", host, "medium", "")
                    break
        used: dict[str, int] = {}  # the line that uses a name, 0 for none
        number, reached = 1, 0
        for held in _HOLDS.finditer(unit.text):
            name, host = held[1], held[2]
            if host in _RESOLVERS or not bare_address(host):
                continue
            if name not in used:
                if len(used) == _NAMES_READ:
                    yield Hit(unit.path, unit.text.count("\n", 0, held.start()) + 1, held[0].strip(), "bare", host, "low", "this file gives more names an address without a name than the reader follows")
                    break
                if package.meter is not None:
                    package.meter.tick(len(unit.text), unit.path)
                use = _used_as_an_address(name).search(unit.text)
                used[name] = unit.text.count("\n", 0, use.start()) + 1 if use is not None else 0
            if used[name]:
                number, reached = number + unit.text.count("\n", reached, held.start(1)), held.start(1)
                yield Hit(unit.path, number, unit.lines[number - 1].strip(), "bare", host, "medium", f"{name} holds an address without a name and becomes part of one on line {used[name]}")


_DOTTED = re.compile(r"\d\.\d{1,3}\.\d{1,3}\.\d")


def _services(package: Package) -> Iterator[Hit]:
    """A capture, drop or tunnel service that a program or a script names itself: the code reaches it, no guide tells about it."""
    seen: set[tuple[str, int]] = set()
    for source in textmap.sources(package):
        if not source.is_tree and source.kind not in ("powershell", "batch", "long") or drop_hosts.mentioned(source.text) is None:
            continue
        for number, line in enumerate(source.text.split("\n"), source.first_line):
            if at.whole_comment(line, source.path) or (source.path, number) in seen:
                continue
            for kind, host in drop_hosts.named(line):
                seen.add((source.path, number))
                yield Hit(source.path, number, line.strip(), kind, host, "medium", "code")
                break


_SPOKEN = Sought(r"\b(?:curl|wget|nc|ncat|netcat|iwr|irm|Invoke-RestMethod|Invoke-WebRequest|nslookup|dig)(?=\s)", re.IGNORECASE)
_MATTERS = re.compile(r"\$\(|`|\$\{?\w|<\(|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|@[\w~./-]|" + drop_hosts._NAMES)
_CLOSES = {quote: re.compile(rf"(?<!\\){quote}") for quote in "\"'`"}
_REACH = 4000
_MANY = 400


def _piped_from(line: str, start: int) -> int:
    """Where the pipe begins that ends in the command at `start` (`env | curl -d @- ...`): behind the last quote or colon before it, at
    the first command there that tells something about the machine."""
    before = line[max(0, start - 400):start]
    if not before.rstrip().endswith("|"):
        return start
    opened = max([before.rfind(": "), *(before.rfind(mark) for mark in "`\"'" if before.count(mark) % 2)])  # one that is closed again opens nothing
    begin = start - len(before) + opened + 1
    for told in _TELLING.finditer(line, begin, start):
        for place in (told.start(), told.start() - 1):  # the word, or the word in its own quotation (`'env' | ...`)
            if place >= begin and (place == told.start() or line[place] in "\"'") and all(line.count(mark, place, start) % 2 == 0 for mark in "\"'"):
                return place
    return begin


def _spoken(package: Package) -> Iterator[tuple[str, int, str | None, bool]]:
    """`(path, line, command, document)` of the commands that stand in a text no reader takes for a script: in a step of a list, after
    "Command:", in a comment of a page, in a string that a program puts together. The command ends where the quote before it closes.
    A file with more of them than are read gives one entry without a command."""
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        whole = spelled_words.in_pages(package).get(unit.path, [])  # with the name of each program in one piece
        if not _SPOKEN.matches(unit.text) and not (whole and _SPOKEN.matches("\n".join(whole))):
            continue
        document = package._is_markdown(unit.path)
        count = 0
        for lines, number, line in chain(((unit.lines, number, line) for number, line in enumerate(unit.lines, 1)),
                                         ((whole, number, line) for number, line in enumerate(whole, 1) if line != unit.lines[number - 1])):
            if not _SPOKEN.matches(line) or not document and at.whole_comment(line, unit.path):
                continue
            reached = 0
            for found in _SPOKEN.finditer(line):
                if found.start() < reached:
                    continue
                start = _piped_from(line, found.start())
                text, after = line[start:start + _REACH], number
                while text.endswith("\\") and after < len(lines) and len(text) < _REACH and after < number + 20:
                    text = f"{text[:-1]} {lines[after].strip()[:_REACH]}"
                    after += 1
                quote = line[start - 1] if start else ""
                if quote in _CLOSES and (end := _CLOSES[quote].search(text)) is not None and start + end.start() > found.start():
                    text = text[:end.start()]  # a quotation that ends before the command holds something else
                reached = start + len(text)
                if _MATTERS.search(text) is None:
                    continue
                count += 1
                if count > _MANY:
                    break
                yield unit.path, number, text, document
            if count > _MANY:
                yield unit.path, number, None, document
                break


def hits(package: Package) -> list[Hit]:
    """What every command of the package sends, once for each package or view."""
    held = package.shared.get("sent_hits")
    if held is not None:
        return held
    held = []
    names: dict[str, dict[str, Facts]] = {}
    seen: dict[tuple[str, int, str, str], int] = {}  # where the hit of a line stands in `held`: the most severe one stays

    def add(path: str, line: int, text: str, step: at.Step) -> None:
        if path not in names:
            unit = package.file_at(path)
            budget = Budget(_MOST_SUBSTITUTIONS, _MOST_SUBSTITUTIONS, package.meter, path)
            names[path] = names_of(unit.text, budget) if unit is not None else {}
            if budget.past:
                held.append(Hit(path, 1, unit.lines[0].strip() if unit is not None and unit.lines else "", "past", "", "low", PAST))
        for kind, host, severity, way in of_step(step, names[path], package.meter):
            place = seen.get((path, line, kind, host))
            severity, _sign, judged = severity.partition("<")
            hit = Hit(path, line, text.strip(), kind, host, severity, way, judged)
            if place is None:
                seen[(path, line, kind, host)] = len(held)
                held.append(hit)
            elif (at.ORDER.index(severity), at.ORDER.index(judged or severity)) > (at.ORDER.index(held[place].severity), at.ORDER.index(held[place].judged or held[place].severity)):
                held[place] = hit

    for step in at.all_steps(package):
        if step.name in SENDERS or step.name in STARTERS:
            add(step.place.path, step.line, step.text, step)
    for path, line, text, document in _spoken(package):
        if text is None:
            held.append(Hit(path, line, package.file_at(path).lines[line - 1].strip(), "past", "", "low", PAST))
            continue
        for step in at.steps_of_text(package, path, line, text, document=document):
            if step.name in SENDERS:
                add(path, line, text, step)
    held += _posts(package)
    held += _in_programs(package)
    held += _by_name(package)
    held += _services(package)
    package.shared["sent_hits"] = held
    return held

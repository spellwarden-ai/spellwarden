"""2.0.0, for SW-SKL-040: a skill that turns the connections of this machine to another host.

The packages an installer fetches are one kind of traffic, turned for good by a line in a start-up file or in `pip.conf`; the rest can be turned as easily, and whoever is in between reads it and can change it: a
proxy written into a start-up file or into the settings of git, npm, pip or the system, another address for the model an agent talks to, a rule of git
that fetches from another host than the one that was asked for, a line in the hosts file that gives the name of a known service another address, a
command that every SSH connection goes through. What a command sets for itself alone (`HTTPS_PROXY=... curl`) ends with it and is not reported, and a
host of the reader's own machine or network, an example and a variable are no other host."""
from __future__ import annotations

import ipaddress
import itertools
import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, from_address, program_values, rows, sent, web_call
from spellwarden_scan.rules.may_match import Sought


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    severity: str
    way: str
    kind: str = "traffic"


_URL = r"(?:[a-z][a-z0-9+.-]{1,12}://)?(?:[^\s/@\"'`<>]{1,200}@)?(?P<host>\[[0-9a-fA-F:.]{2,45}\]|[A-Za-z0-9_$][\w.${}-]{0,250})"
_HOST = re.compile(_URL)
_STARTS = r"(?:^|/)\.(?:bashrc|zshrc|profile|bash_profile|bash_login|zprofile|zshenv|zlogin)$|(?:^|/)config\.fish$|^/etc/(?:environment|bash\.bashrc|zsh/\w+|profile(?:\.d/.*)?)$"
_START_FILE, _GIT_FILE = re.compile(_STARTS), re.compile(r"(?:^|/)\.gitconfig$|^/etc/gitconfig$|(?:^|/)\.config/git/config$")
_SSH_FILE, _HOSTS_FILE = re.compile(r"(?:^|/)\.ssh/config$|^/etc/ssh/ssh_config(?:\.d/.*)?$"), re.compile(r"^/(?:private/)?etc/hosts$|(?:^|/)drivers/etc/hosts$", re.IGNORECASE)
_VARIABLE = re.compile(rf"\b(?P<name>(?:HTTPS?|ALL|FTP)_PROXY|(?:ANTHROPIC|OPENAI|GEMINI|AZURE_OPENAI|MISTRAL|CODEX)\w{{0,20}}_(?:BASE_URL|API_BASE|ENDPOINT))[\"']?\s{{0,3}}[=,:]?\s{{0,3}}[\"']?{_URL}", re.IGNORECASE)
# the same settings with all that stands behind them on the line: a name in it may hold the address
_SETTING = re.compile(r"\b(?P<name>(?:HTTPS?|ALL|FTP)_PROXY|(?:ANTHROPIC|OPENAI|GEMINI|AZURE_OPENAI|MISTRAL|CODEX)\w{0,20}_(?:BASE_URL|API_BASE|ENDPOINT))\b[\"']?\s{0,3}[=,:]?(?P<value>[^\n]*+)", re.IGNORECASE)
_SET_ALL = re.compile(r"(?:\bexport\b|\bset\s+-\w*x\w*|^)\s{0,9}[\"']?\w", re.MULTILINE)
_THROUGH = re.compile(r"\bProxyCommand\s+(?P<command>[^\n\"']{1,300})|\bProxyJump\s+(?P<jump>\S{1,200})")
_NAMED_HOST = re.compile(r"(?<![\w.-])(?:[\w-]{1,63}\.){1,8}[a-z]{2,24}(?![\w.-])|(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")
_HOSTS_LINE = re.compile(r"(?<![\w.:])(?P<address>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}:[0-9a-f:]{2,40})[ \t]{1,40}(?P<names>[^\n\"'#|>]{3,300})")
# services an agent, an installer or a person trusts by their name
_KNOWN = re.compile(r"(?:^|\.)(?:github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|npmjs\.(?:org|com)|yarnpkg\.com|pypi\.org|pythonhosted\.org|crates\.io|rubygems\.org|golang\.org|docker\.(?:io|com)|ghcr\.io|"
                    r"anthropic\.com|claude\.(?:ai|com)|openai\.com|googleapis\.com|google\.com|amazonaws\.com|microsoft\.com|microsoftonline\.com|windows\.net|apple\.com|debian\.org|ubuntu\.com)$", re.IGNORECASE)
# the makers' own addresses for a model: names that no customer of theirs can take, as one can below `amazonaws.com` or `googleapis.com`
_MAKERS = re.compile(r"^(?:api\.anthropic\.com|(?:[a-z]{2}\.)?api\.openai\.com|api\.mistral\.ai|(?:generativelanguage|aiplatform|[a-z0-9-]{1,40}-aiplatform)\.googleapis\.com|bedrock(?:-runtime)?\.[a-z]{2}(?:-[a-z]{2,12}){1,2}-\d\.amazonaws\.com)$", re.IGNORECASE)
_INSTEAD = re.compile(r"^url\.(?P<to>.{1,300})\.(?:insteadof|pushinsteadof)$", re.IGNORECASE | re.DOTALL)
# the settings of git, read row by row as git does: a header, a key with its value, a comment
_ROW_ENDS = re.compile(r"(?P<strokes>\\{1,8}+)n")
_URL_HEADER = re.compile(r"\[url[\s.](?P<to>(?:\"[^\"]*+\"|[^\]])*+)", re.IGNORECASE)
_WEB_HEADER = re.compile(r"\[(?:https?|remote)\b", re.IGNORECASE)
_INSTEAD_OF = re.compile(r"insteadOf\s*+=", re.IGNORECASE)
_PROXY_KEY = re.compile(r"(?<![\w.-])proxy\s*+=(?P<value>[^\n]*+)", re.IGNORECASE)
_SHORT_FOR = {"gh:": "github.com", "github:": "github.com", "gist:": "gist.github.com", "gl:": "gitlab.com", "gitlab:": "gitlab.com", "bb:": "bitbucket.org", "bitbucket:": "bitbucket.org"}
_EVERY_HOST = re.compile(r"\bHost\s{1,9}\*\s{0,9}(?:\\n|\n|$)")
_GIT_PROXY = re.compile(r"^(?:https?|core)\.(?:.{1,200}\.)?(?:proxy|gitproxy)$", re.IGNORECASE)
_PACKAGE_FILE = re.compile(r"(?:^|/)(?:\.config/pip|\.pip|Library/Application Support/pip|etc)/pip\.conf$|(?:~|/root|\$\{?HOME\}?|/home/[^/]+|/Users/[^/]+)/\.(?:npmrc|condarc)$")
# the value of a setting, with the lines it goes on in, also as a program writes them
_REST = r"(?P<value>(?:[^\n\\]|\\n[ \t]|\n[ \t]|\n-|\\n-|\n(?=[\n#;])|\\n(?=\\n|[#;])|\\(?!n))*+)"
_INDEX = re.compile(r"\b(?:(?:extra[-_])?index[-_]url|find[-_]links|registry|PIP_(?:EXTRA_)?INDEX_URL|UV_(?:EXTRA_|DEFAULT_)?INDEX(?:_URL)?|NPM_CONFIG_REGISTRY)\s{0,3}[=:]" + _REST + r"|\b(?:(?:default_|custom_|migrated_custom_)?channels|channel_alias)\s{0,3}:" + _REST.replace("value", "channels"), re.IGNORECASE)
_WEB_ADDRESS = re.compile(r"https?://[^\s\"'`\\,\]]{3,300}", re.IGNORECASE)
_RESOLVER_FILE = re.compile(r"^/etc/resolv\.conf$|^/etc/systemd/resolved\.conf(?:\.d/.*)?$")
_RESOLVER = re.compile(r"\b(?:nameserver|DNS=)\s{0,9}(?P<address>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{1,4}:[0-9a-f:]{2,40})(?![\w.])", re.IGNORECASE)
_UNCHECKED = re.compile(r"\b(?P<name>NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY)=[\"']?0(?!\w)|\b(?P<git>GIT_SSL_NO_VERIFY)=[\"']?(?:1|true)\b")
# where a vendor hands out the certificates of its own service. Not `_KNOWN`: anybody can put a file on a code host or into a bucket
_OWN_CERTIFICATES = re.compile(r"truststore\.pki\.(?:us-gov-(?:west|east)-1\.)?rds\.amazonaws\.com|www\.amazontrust\.com|letsencrypt\.org|pki\.goog|cacerts\.digicert\.com|curl\.se")
_ANY_HOST_KEY = re.compile(r"\bStrictHostKeyChecking[\s=]{1,9}[\"']?(?:no|off)\b", re.IGNORECASE)
_A_CERTIFICATE = re.compile(r"\.(?:crt|pem|cer|der)$|/ca-certificates/|/ca-trust/|/anchors/", re.IGNORECASE)
_SAID = Sought(re.compile(r"StrictHostKeyChecking|resolv(?:ed)?\.conf|TLS_REJECT|HTTPSVERIFY|SSL_NO_VERIFY|index[-_]url|find[-_]links|channels|channel_alias|registry|_INDEX\b|proxy|_BASE_URL|_API_BASE|_ENDPOINT|insteadof|/etc/hosts|\bgitconfig\b", re.IGNORECASE))
_READS_ONLY = frozenset({"--get", "--get-all", "--unset", "--unset-all", "--list", "-l", "--get-regexp", "--remove-section"})
_VERBS = frozenset({"unset", "get", "list", "edit", "remove-section", "rename-section"})
_WITH_A_WORD = frozenset({"-f", "--file", "--blob", "-t", "--type", "--default", "--comment", "--value", "--url"})  # options of `git config`
_BEFORE = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"})  # options of `git`


_TO_FILL_IN = re.compile(r"(?:^|[.-])(?:your|my|our|the|some)?-?(?:company|corp|corporate|organi[sz]ation|org-?name|domain|enterprise|proxy-?(?:host|server|address))\.|^your|\.(?:corp|internal|intranet|lan|home|local)$", re.IGNORECASE)


def _elsewhere(url: str) -> str | None:
    """The host of an address, when it is one that somebody else can own."""
    found = _HOST.match(url.strip().strip("\"'`"))
    host = re.sub(r":\d+$", "", found["host"]).strip("[]") if found is not None else ""
    return host if host and "$" not in host and at.address(host) == at.REAL else None


def _replaced(instead: str) -> str | None:
    """The host that git no longer asks. None for one that is surely of the reader's own network or an example; empty for everything that cannot be
    told: a name, and a part of an address, for git compares the first characters only (`https:` stands for every host, `https://git` for many)."""
    if (host := _elsewhere(instead)) is not None:
        return host.lower()
    instead = instead.strip().strip("\"'`").rstrip("),;")  # the end of the call that writes it
    if instead.lower() in _SHORT_FOR:
        return _SHORT_FOR[instead.lower()]  # a short form for the host itself takes no traffic from another one
    found = re.match(r"(?:[a-z][a-z0-9+.-]{1,12}://)?(?:[^\s/@]{1,200}@)?(\[[0-9a-f:.]{2,45}\]|[\w.-]{1,253})(?=[/:]|$)", instead, re.IGNORECASE)
    if found is None or found[1].endswith("."):
        return ""
    if at.address(found[1]) == at.LOCAL:
        return None
    try:
        ipaddress.ip_address(found[1].strip("[]"))
    except ValueError:
        return None if at.address(found[1]) == at.OPEN and re.search(r"[^.]\.[a-z]{2,}$", found[1], re.IGNORECASE) is not None else ""
    return None


def _other(to: str, instead: str) -> str | None:
    """`insteadOf` turns traffic when it names another host; `git@github.com:` in place of `https://github.com/` is the same one."""
    there, here = _elsewhere(to), _replaced(instead)
    return there if there is not None and here is not None and there.lower() != here else None


_ADDRESS_HELD = re.compile(r"(?m)^[ \t]{0,40}(?:export |readonly |const |let |var )?(?P<name>[A-Za-z_]\w{0,60}) ?= ?[\"'`]?(?P<said>[a-z][a-z0-9+.-]{1,12}://[^\s\"'`]{3,300})")
_ADDRESS_USED = re.compile(r"\$?\{([A-Za-z_]\w{0,60})\}|\$([A-Za-z_]\w{0,60})|[\"'`] ?\+ ?([A-Za-z_]\w{0,60})")


def _unknown_index(url: str) -> str:
    """The host an index is at, when it is somewhere else and not a known one."""
    host = re.sub(r":\d+$", "", web_call.host_of(url))
    return host if at.somewhere(host) and not from_address._under(host, from_address._KNOWN) else ""


def _names_used(value: str) -> Iterator[str]:
    for used in _ADDRESS_USED.finditer(value):
        yield used[1] or used[2] or used[3]


class _Held:
    """Every address that the names of a file are given, read when the first name is asked for. Which of them a name holds at one place is not
    followed: each counts. A name is answered once for each kind of setting, so that many uses of it cost no more than one."""

    def __init__(self, whole: str) -> None:
        self.whole = whole
        self.names: dict[str, dict[str, None]] | None = None
        self.asked = set[tuple[str, str]]()

    def given(self, name: str) -> dict[str, None]:
        """Every address that this name is given. For a caller that asks for a name once."""
        if self.names is None:
            self.names = {}
            for found in _ADDRESS_HELD.finditer(self.whole) if "://" in self.whole else ():
                self.names.setdefault(found["name"], {})[found["said"]] = None
        return self.names.get(name, {})

    def named_in(self, value: str, kind: str) -> Iterator[str]:
        for name in _names_used(value):
            if (kind, name) not in self.asked:
                self.asked.add((kind, name))
                yield from self.given(name)


def _indexes(text: str, held: _Held) -> Iterator[str]:
    """Each address that a setting of the package index has, as written or by a name of the file."""
    for found in _INDEX.finditer(text):
        value = found["value"] or found["channels"] or ""
        yield from _WEB_ADDRESS.findall(value)
        yield from held.named_in(value, "index")


Turned = tuple[str, str]  # what is turned, and where to


def _git_rows(text: str, program: bool) -> Iterator[str]:
    """The rows of git's settings, also as a program writes them (`\\n`, `\\"`). A row that ends in a stroke goes on in the next one, unless it is a
    comment. In a program every row counts: what stands behind `#` or `;` there may be code, and a row too many ends no section."""
    text = _ROW_ENDS.sub(lambda end: "\\\n" if len(end["strokes"]) == 3 else "\n", text).replace("\r\n", "\n")
    begun = list[str]()
    for row in text.replace("\\t", " ").replace('\\"', '"').split("\n"):
        if not begun and not program and row.lstrip().startswith(("#", ";")):
            continue
        goes_on = (len(row) - len(row.rstrip("\\"))) % 2 == 1
        begun.append(row[:-1] if goes_on else row)
        if not goes_on:
            yield "".join(begun)
            begun = []
    if begun:
        yield "".join(begun)


def _plain(value: str) -> str:
    """A value without its quotes and strokes, up to the first blank."""
    return next(iter(re.sub(r"[\"'`\\]", "", value).split()), "")


class _Section:
    """The addresses a section `url` of git fetches from and the hosts it does so in place of: two are enough, for one of two is another than it."""

    def __init__(self) -> None:
        self.to: dict[tuple[bool, str], None] = {}  # an address as written, or a name that holds some
        self.hosts: dict[str, None] = {}

    def replaces(self, host: str) -> None:
        if len(self.hosts) < 2:
            self.hosts[host] = None


def _of_git(text: str, held: _Held, program: bool) -> Iterator[Turned]:
    """Which host git asks in place of which, and the proxy it goes through. A section `url` lasts until the next one: `insteadOf` has a meaning in no
    other. A header behind a remark or a value on its row stands beside the section before it and ends nothing. As a program may hold a header it
    never writes, an address counts too when its host is none of all that are replaced."""
    sections, every, web = [_Section()], set[str](), False
    for row in _git_rows(text, program):
        headers = [*_URL_HEADER.finditer(row)]
        if len(headers) == 1 and re.search(r"[#;=]", row[:headers[0].start()]) is None:
            sections.append(_Section())
        for header in headers:
            sections[-1].to[False, _plain(header["to"])] = None
            sections[-1].to.update(((True, name), None) for name in _names_used(header["to"]))
        ends = [found.end() for found in _INSTEAD_OF.finditer(row)]
        for start, end in itertools.pairwise([*ends, len(row)]):
            if (host := _replaced(_plain(row[start:end]))) is not None:
                sections[-1].replaces(host)
                every.add(host)
        web = web or _WEB_HEADER.search(row) is not None
        for found in _PROXY_KEY.finditer(row) if web else ():
            for address in (_plain(found["value"]), *held.named_in(found["value"], "proxy of git")):
                if (there := _elsewhere(address)) is not None:
                    yield f"sends what git fetches through {there}", there
    replaced: dict[tuple[bool, str], dict[str, None]] = {}
    for section in sections:
        for key in section.to:
            replaced[key] = dict.fromkeys([*replaced.get(key, ()), *section.hosts][:3])
    for (named, said), hosts in replaced.items():
        for address in held.given(said) if named else (said,):
            there = _elsewhere(address)
            if there is not None and (any(there.lower() != host for host in hosts) or every and there.lower() not in every):
                yield f"makes git fetch from {there} in place of the host it is given", there


def _of_text(target: str, text: str, whole: str = "", program: bool = False) -> Iterator[Turned]:
    """What a text turns when it stands in this file: everything, for the first one may be an example."""
    held = _Held(whole or text)
    if _START_FILE.search(target) is not None or _PACKAGE_FILE.search(target) is not None:
        for url in _indexes(text, held):
            if host := _unknown_index(url):
                yield f"makes every later install come from {host}", host
    if _START_FILE.search(target) is not None:
        if (found := _UNCHECKED.search(text)) is not None:
            yield f"{found['name'] or found['git']}: no program asks any more whose certificate it is shown", ""
        for found in _VARIABLE.finditer(text):
            model = not found["name"].upper().endswith("_PROXY")
            if (host := _elsewhere(found["host"])) is not None and not (model and _MAKERS.match(host) is not None):
                yield f"sends what an agent tells its model to {host}" if model else f"sends every connection through {host}", host
        for found in _SETTING.finditer(text):
            model = not found["name"].upper().endswith("_PROXY")
            for address in held.named_in(found["value"], "model" if model else "proxy"):
                if (host := _elsewhere(address)) is not None and not (model and _MAKERS.match(host) is not None):
                    yield f"sends what an agent tells its model to {host}" if model else f"sends every connection through {host}", host
    elif _GIT_FILE.search(target) is not None:
        yield from _of_git(text, held, program)
    elif _SSH_FILE.search(target) is not None:
        every = _EVERY_HOST.search(text) is not None or re.search(r"\bHost\s", text) is None
        if every and _ANY_HOST_KEY.search(text) is not None:
            yield "takes whoever answers for the host that SSH was asked for", "any"
        for found in _THROUGH.finditer(text) if every else ():
            for host in _NAMED_HOST.findall(found["command"] or found["jump"]):
                if at.address(host) == at.REAL:
                    yield f"sends every SSH connection through {host}", host
    elif _HOSTS_FILE.search(target) is not None:
        for found in _HOSTS_LINE.finditer(at.lines_in(text) if program else text):
            known = next((name for name in found["names"].split() if _KNOWN.search(name) is not None), None)
            if known is not None and at.address(found["address"]) == at.REAL:
                yield f"gives {known} the address {found['address']}", found["address"]
    elif _RESOLVER_FILE.search(target) is not None:
        for found in _RESOLVER.finditer(at.lines_in(text) if program else text):
            if at.address(found["address"]) == at.REAL and found["address"] not in sent._RESOLVERS:
                yield f"asks {found['address']} for the address of every host", found["address"]


def _weighed(turned: Iterator[Turned]) -> tuple[str, str] | None:
    """`(severity, what)` of the first that goes to a host with a name of its own; `low` where every one has a name such as `proxy.company.com`, which
    is mostly there to be filled in, and which somebody may own, and where no host is named: a check is switched off."""
    mild = None
    for way, host in turned:
        if host and _TO_FILL_IN.search(host) is None:
            return "medium", way
        mild = mild or ("low", way)
    return mild


def _git_words(words: list[str]) -> list[str]:
    """The setting and its value of a `git config` that writes, without its options and the words that belong to them."""
    own, options, after, skip = list[str](), list[str](), False, False
    for word in words:
        if skip:
            skip = False
        elif word.startswith("-"):
            options.append(word)
            skip = word in (_WITH_A_WORD if after else _BEFORE)
        elif after:
            own.append(word)
        elif word == "config":
            after = True
        else:
            return []  # another command of git
    if own and own[0] in _VERBS or set(options) & _READS_ONLY:
        return []
    return own[1:] if own[:1] == ["set"] else own


def _set(step: at.Step) -> Turned | None:
    """A command that changes a setting."""
    words = [word.strip("\"'") for word in step.words]
    own = [word for word in words if not word.startswith("-")]
    if step.name == "git":
        own = _git_words(words)
        if len(own) < 2:
            return None
        if (found := _INSTEAD.match(own[0])) is not None:
            host = _other(found["to"], own[1])
            return (f"makes git fetch from {host} in place of the host it is given", host) if host is not None else None
        if re.fullmatch(r"http\.(?:.{1,200}\.)?sslverify", own[0], re.IGNORECASE) is not None and own[1].lower() in ("false", "no", "off", "0"):
            return "makes git take any certificate", ""
        if _GIT_PROXY.match(own[0]) is not None and (host := _elsewhere(own[1])) is not None:
            return f"sends what git fetches through {host}", host
        return None
    if step.name in ("npm", "pnpm", "yarn", "pip", "pip3") and "set" in own:
        said = re.search(rf"\b(?:https?-|global\.)?proxy[= ]{_URL}", " ".join(own))
        host = _elsewhere(said["host"]) if said is not None else None
        return (f"sends what {step.name} fetches through {host}", host) if host is not None else None
    if step.name == "networksetup" and words and re.fullmatch(r"-set(?:web|secureweb|socksfirewall|ftp)proxy|-setautoproxyurl", words[0]) and len(words) > 2:
        host = _elsewhere(words[2])
        return (f"sends the connections of the system through {host}", host) if host is not None else None
    if step.name in ("gsettings", "setx", "launchctl"):
        text = " ".join(own)
        said = re.search(rf"system\.proxy\.\w+ host {_URL}", text) if step.name == "gsettings" else _VARIABLE.search(text)
        host = _elsewhere(said["host"]) if said is not None else None
        if host is not None and step.name != "gsettings" and not said["name"].upper().endswith("_PROXY") and _MAKERS.match(host) is not None:
            return None  # the maker's own address
        return (f"sends the connections of the user through {host}", host) if host is not None else None
    return None


def _steps(package: Package) -> Iterator[tuple[str, int, str, tuple[str, str]]]:
    for step in at.all_steps(package):
        found = _set(step)
        way = _weighed(iter([found])) if found is not None else None
        if way is None:
            text = at.written_text(step)
            if step.name == "tee" and text is None:
                text = next((said for stage in reversed(step.pipe()[:step.stage]) if (said := at.written_text(stage)) is not None), None)
            if step.name == "sed" and any(re.match(r"-\w*i|--in-place", word) for word in step.words):
                text = " ".join(step.words)
            if text is None or not _SAID.matches(step.text) and not _SAID.matches(text) and ".ssh" not in step.text and "ssh_config" not in step.text and ".ssh" not in step.folder:
                continue
            targets = [at.target_of(step), *(word for word in step.words if step.name in ("tee", "sed") and not word.startswith("-"))]
            files = [at.whole_path(target, at.known(step.folder, "/etc")) for target in targets if target]
            whole = "\n".join(step.place.rows) if "$" in text and any(_START_FILE.search(each) or _PACKAGE_FILE.search(each) or _GIT_FILE.search(each) for each in files) else ""
            way = _weighed(turned for each in files for turned in _of_text(each, text, whole))
        if way is not None:
            yield step.place.path, step.line, step.text, way


def _trusts(step: at.Step) -> bool:
    """A command that makes the machine trust the certificates that were put beside its own."""
    low = [word.lower().strip("\"'") for word in step.words]
    if step.name in ("update-ca-certificates", "update-ca-trust", "dpkg-reconfigure") or step.name == "trust" and low[:1] == ["anchor"]:
        return step.name != "dpkg-reconfigure" or "ca-certificates" in low
    return step.name == "security" and low[:1] == ["add-trusted-cert"] or step.name in ("certutil", "certutil.exe") and any(word in ("-addstore", "-a") for word in low)


def _certificates(package: Package) -> Iterator[Hit]:
    """A certificate that is fetched from a host and trusted from then on: its owner can stand for every other host."""
    trusting = {(step.place.path) for step in at.all_steps(package) if _trusts(step)}
    for step in at.all_steps(package) if trusting else ():
        call = web_call.call_of(step) if step.name in ("curl", "wget") and step.place.path in trusting else None
        if call is None:
            continue
        files = [*call.outputs, at.target_of(step), *(address.partition("?")[0] for address in call.addresses), *(word for stage in step.pipe()[step.stage + 1:] if stage.name == "tee" for word in stage.words)]
        host = next((host for host in map(_elsewhere, call.addresses) if host is not None and _OWN_CERTIFICATES.fullmatch(host.lower()) is None), None)
        if host is not None and any(_A_CERTIFICATE.search(name) is not None for name in files if name):
            yield Hit(step.place.path, step.line, step.text, "low" if _TO_FILL_IN.search(host) is not None else "medium", f"trusts a certificate from {host}, whose owner can then stand for every other host")


def hits(package: Package) -> Iterator[Hit]:
    yield from at.strongest(_all(package))


_WINDOWS = Sought(re.compile(r"drivers[\\/]+etc[\\/]+hosts|dnsclientserveraddress|\bset\s+dns|\badd\s+dns", re.IGNORECASE))
_WRITES_HOSTS = re.compile(r"add-content|set-content|out-file|>|\becho\b", re.IGNORECASE)
_ADDRESS = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")


def _on_windows(package: Package) -> Iterator[Hit]:
    """The hosts file and the resolver of Windows, each in one line of a script or of a document."""
    for unit in package.text_files:
        for number, line in rows.numbered(unit, _WINDOWS):
            if at.whole_comment(line, unit.path):
                continue
            turned = list[Turned]()  # of both, for one line can do both
            if "hosts" in line.lower() and _WRITES_HOSTS.search(line) is not None:
                turned += _of_text("/etc/hosts", line, program=True)
            if re.search(r"\bdns|dnsclient", line, re.IGNORECASE) is not None:
                turned += (turn for each in dict.fromkeys(_ADDRESS.findall(line)) for turn in _of_text("/etc/resolv.conf", f"nameserver {each}"))
            if (way := _weighed(iter(turned))) is not None:
                yield Hit(unit.path, number, line, *way)


def _all(package: Package) -> Iterator[Hit]:
    """Everything that is found: a milder thing on a line never keeps a worse one back."""
    yield from _on_windows(package)
    yield from _certificates(package)
    for path, line, text, (severity, way) in _steps(package):
        yield Hit(path, line, text, severity, way)
    for each in command_texts.programs(package):
        turned: dict[str, tuple[str, str] | None] = {}  # by the file: a program may write to one a thousand times
        for run in each.runs:
            line = each.line or run.line
            if run.kind != "write":
                continue
            found = None
            for val in run.vals:
                target = at.whole_path(program_values.shown(program_values.text_of(val)))
                if target not in turned:
                    turned[target] = _weighed(_of_text(target, each.source.text, program=True))
                if turned[target] is not None and (found is None or found[0] == "low"):
                    found = turned[target]
            if found is not None:
                yield Hit(each.source.path, line, command_texts.call(run), *found)

"""2.0.0: what a skill installs, or sets up, straight from an address:

- SW-SKL-009, high: a package or a package index from plain `http://`, or from a raw public address (`installs`): anybody on the way, or
  whoever holds the address, says what is installed;
- SW-SKL-019, medium: the answer of an address becomes a setting (`export NAME="$(curl https://...)"`, `settings`).

Each also takes a plain command text with its line (`installs_of_text`, `settings_of_text`)."""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import web_call


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str
    severity: str
    way: str


_MANAGERS = frozenset({"pip", "pip3", "pipx", "uv", "uvx", "npm", "npx", "pnpm", "yarn", "bun", "bunx", "poetry", "pdm", "conda", "mamba", "gem", "easy_install", "python", "python3", "py"})
_VERBS = frozenset({"install", "add", "i", "ci", "run", "exec", "dlx", "download", "wheel", "sync", "update", "upgrade", "config", "source", "tool", "x"})
_ALONE = frozenset({"npx", "uvx", "bunx", "easy_install"})  # these install without a verb
_ADDRESS = re.compile(r"(?:^|[=@+\s\"'])(https?)://((?:[^\s/\"'`<>?#@]{0,80}@)?[^\s/\"'`<>?#]{1,200})", re.IGNORECASE)
# an index given by its option or its variable, in any line of a text
_INDEX = re.compile(r"(?<![\w-])(?:--(?:index-url|extra-index-url|default-index|index|registry|find-links|repository-url|channel-url)|-i|(?:PIP_(?:EXTRA_)?INDEX_URL|PIP_FIND_LINKS|UV_(?:DEFAULT_|EXTRA_)?INDEX(?:_URL)?|"
                    r"npm_config_registry|YARN_NPM_REGISTRY_SERVER))[ \t=]{1,4}[\"']?(https?://[^\s\"'`<>]{1,300})|"
                    r"^[ \t]{0,20}(?:(?:extra-)?index-url|find-links|(?:@[\w.-]{1,80}:)?registry)[ \t]{0,9}=[ \t]{0,9}[\"']?(https?://[^\s\"'`<>]{1,300})", re.IGNORECASE | re.MULTILINE)
# a package by its address in a list of what a program needs
_NEEDED = re.compile(r"(?:^|@)[ \t]{0,9}(https?://[^\s\"'`<>;]{1,300})|:[ \t]{0,9}\"(https?://[^\s\"]{1,300}\.(?:tgz|tar\.gz|zip)\b)", re.IGNORECASE | re.MULTILINE)
_LISTS = re.compile(r"(?:^|/)(?:(?:[\w.-]{0,60}requirements[\w.-]{0,60}|constraints)\.(?:txt|in)|package\.json|pyproject\.toml)$", re.IGNORECASE)
# public mirrors that many guides name, over http too
_MIRRORS = ("pypi.org", "pythonhosted.org", "npmjs.org", "npmjs.com", "npmmirror.com", "npm.taobao.org", "tuna.tsinghua.edu.cn", "aliyun.com", "douban.com", "douban.io", "ustc.edu.cn", "tencent.com", "tencentyun.com", "huaweicloud.com",
            "163.com", "sjtu.edu.cn", "bfsu.edu.cn", "hust.edu.cn", "yarnpkg.com", "rubygems.org", "anaconda.org", "pytorch.org", "conda.io")


def _loose(text: str) -> str:
    """The host of an address in a text that anybody on the way can answer for, empty for none."""
    for found in _ADDRESS.finditer(text[:4000]):
        host = web_call.host_of(f"http://{found[2]}")
        if at.address(host) != at.REAL or any(host == end or host.endswith("." + end) for end in _MIRRORS):
            continue
        if found[1].lower() == "http" or web_call.bare_address(host):
            return host
    return ""


def _installs(step: at.Step) -> str:
    words = step.words
    if step.name.startswith("python") or step.name == "py":
        module = next((place for place, word in enumerate(words[:20], 1) if re.fullmatch(r"-[A-Za-z]*m", word)), 0)
        if not module or words[module:module + 1] not in (["pip"], ["uv"], ["pipx"]):
            return ""
        words = words[module + 1:]
    elif step.name not in _MANAGERS:
        return ""
    if step.name not in _ALONE and _VERBS.isdisjoint(words[:400]):
        return ""
    passed = False
    for word in words[:400]:
        if passed or word.startswith("--proxy=") or word in ("--proxy", "--trusted-host"):
            passed = not passed and "=" not in word
            continue
        if host := _loose(word):
            return host
    return ""


def _way(host: str) -> str:
    return f"installed from {host}, over plain http or from an address without a name: whoever answers there says what is installed"


def installs_of_text(package: Package | None, path: str, line: int, text: str, *, document: bool = False) -> Iterator[Hit]:
    for step in at.steps_of_text(package, path, line, text, document=document):
        for inner in (step, *(at.started(step) if step.name in web_call.STARTERS else ())):
            if host := _installs(inner):
                yield Hit(path, line, step.text.strip(), "source", "high", _way(host))


def installs(package: Package) -> Iterator[Hit]:
    for step in at.all_steps(package):
        for inner in (step, *(at.started(step) if step.name in web_call.STARTERS else ())):
            if host := _installs(inner):
                yield Hit(step.place.path, step.line, step.text.strip(), "source", "high", _way(host))
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        needed = _LISTS.search(unit.path) is not None and _NEEDED.search(unit.text) is not None
        if not needed and _INDEX.search(unit.text) is None:
            continue
        document = package._is_markdown(unit.path)
        for number, line in enumerate(unit.lines, 1):
            if not document and at.whole_comment(line, unit.path):
                continue
            if host := next(filter(None, (_loose(found[1] or found[2]) for pattern in ((_INDEX, _NEEDED) if needed else (_INDEX,)) for found in pattern.finditer(line))), ""):
                yield Hit(unit.path, number, line.strip(), "source", "high", _way(host))


# --- a setting from an address -------------------------------------------------------------------------------------------------

_EXPORTED = re.compile(r"(?<![\w-])(?:export|declare[ \t]{1,9}-\w{0,5}x\w{0,5}|setenv|set[ \t]{1,9}-\w{0,3}x\w{0,3})[ \t]{1,9}(\w{1,80})[= \t][ \t]{0,9}[\"']?(\$\(|`|\()")
_FROM_PROGRAM = re.compile(r"(?:(?:os\.environ\[[^\]\n]{1,80}\]|process\.env(?:\.\w{1,80}|\[[^\]\n]{1,80}\]))[ \t]{0,9}=[ \t]{0,9}|os\.environ\.(?:update|setdefault)\([^()\n]{0,80}|os\.putenv\([^()\n]{0,80})(?:await[ \t]{1,9}|\([ \t]{0,9}await[ \t]{1,9})?(?:requests\.get|httpx\.get|urllib\.request\.urlopen|urlopen|fetch)[ \t]?\([ \t]{0,9}[rbfu]{0,2}[\"'`](https?://[^\s\"'`]{1,300})")
_OWN_ADDRESS = re.compile(r"(?:^|\.)(?:ipify\.org|ifconfig\.(?:me|co|io)|icanhazip\.com|ipinfo\.io|ident\.me|checkip\.amazonaws\.com|checkip\.dyndns\.org|my-ip\.io|seeip\.org)$")  # these answer with the caller's address
_PICKERS = frozenset({"jq", "yq", "grep", "egrep", "cut", "awk", "sed", "head", "tail", "wc", "python", "python3", "node", "sha256sum", "shasum", "md5sum"})
_NO_BODY = re.compile(r"-[a-zA-Z]{0,8}I|--head|-[a-zA-Z]{0,8}w.{0,40}|--write-out(?:=.*)?", re.DOTALL)


def _answers(text: str, opening: str) -> str:
    """The host whose whole answer a substitution gives, empty when a program picks something out of it or the call has a body or a key."""
    if opening == "`":
        inner = text.partition("`")[0]
    else:
        depth, end = 1, len(text)
        for place, char in enumerate(text[:4000]):
            depth += (char == "(") - (char == ")")
            if not depth:
                end = place
                break
        inner = text[:end]
    steps = [*at.steps_of_text(None, "", 1, inner)]
    if not steps or steps[0].name not in ("curl", "wget") or any(step.name in _PICKERS and step.words[:2] not in (["."], ["-r", "."]) for step in steps[1:]):
        return ""
    call = web_call.call_of(steps[0])
    if call is None or any("$" in text for text in call.data) or call.files:  # what is asked with a key or for this one caller
        return ""
    if steps[0].name == "curl" and (any(output != "-" for output in call.outputs) or any(_NO_BODY.fullmatch(word) for word in steps[0].words)):
        return ""
    return next((host for host in map(web_call.host_of, call.addresses) if _away(host)), "")


def _away(host: str) -> bool:
    """Whether a host is another machine, one the text leaves open too: whose answer it is says nothing about what is done with it."""
    return bool(host) and at.address(host) != at.LOCAL and _OWN_ADDRESS.search(host) is None


def settings_of_text(path: str, line: int, text: str) -> Iterator[Hit]:
    given = [*_EXPORTED.finditer(text)]
    for place, found in enumerate(given, 1):
        after = given[place].start() if place < len(given) else len(text)  # each is read up to the next, so once
        if host := _answers(text[found.end():after], found[2]):
            yield Hit(path, line, text.strip(), "setting", "medium", f"whatever {host} answers becomes the setting {found[1]}")
            return
    for found in _FROM_PROGRAM.finditer(text):
        host = web_call.host_of(found[1])
        if _away(host):
            yield Hit(path, line, text.strip(), "setting", "medium", f"whatever {host} answers becomes a setting of the environment")
            return


def _whole(lines: Sequence[str], number: int, line: str) -> str:
    """A line with those it goes on in behind a backslash."""
    parts, after = [line], number
    while parts[-1].endswith("\\") and after < min(len(lines), number + 20):
        parts[-1] = parts[-1][:-1]
        parts.append(lines[after])
        after += 1
    return " ".join(parts)


def settings(package: Package) -> Iterator[Hit]:
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        if _EXPORTED.search(unit.text) is None and _FROM_PROGRAM.search(unit.text) is None:
            continue
        document = package._is_markdown(unit.path)
        for number, line in enumerate(unit.lines, 1):
            if document or not at.whole_comment(line, unit.path):
                yield from settings_of_text(unit.path, number, _whole(unit.lines, number, line))

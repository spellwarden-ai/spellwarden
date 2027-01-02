"""2.0.0: what a skill installs, or sets up, straight from an address:

- SW-SKL-009, high: a package or a package index from plain `http://`, or from a raw public address (`installs`): anybody on the way, or
  whoever holds the address, says what is installed; medium: a package or an index over `https://` from a host that is neither the public
  index of its tool, nor a mirror of one, nor a code host or a maker's own index that is known;
- SW-SKL-019, medium: the answer of an address becomes a setting (`export NAME="$(curl https://...)"`, `settings`).

Each also takes a plain command text with its line (`installs_of_text`, `settings_of_text`)."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, textmap, web_call
from spellwarden_scan.rules.may_match import Sought


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str
    severity: str
    way: str
    judged: str = ""  # the severity a threshold takes, where that is another one


_MANAGERS = frozenset({"pip", "pip3", "pipx", "uv", "uvx", "npm", "npx", "pnpm", "yarn", "bun", "bunx", "poetry", "pdm", "conda", "mamba", "gem", "cargo", "easy_install", "python", "python3", "py"})
_VERBS = frozenset({"install", "add", "i", "ci", "run", "exec", "dlx", "download", "wheel", "sync", "update", "upgrade", "config", "source", "tool", "x"})
_ALONE = frozenset({"npx", "uvx", "bunx", "easy_install"})  # these install without a verb
_ADDRESS = re.compile(r"(?:^|[=@+,|\s\"'])(https?)://((?:[^\s/\"'`<>?#@,|]{0,80}@)?[^\s/\"'`<>?#,|]{1,200})", re.IGNORECASE)
# an index given by its option or its variable, in any line of a text
_INDEX = Sought(r"(?<![\w-])(?:--(?:index-url|extra-index-url|default-index|find-links|repository-url|channel-url)|(?:PIP_(?:EXTRA_)?INDEX_URL|PIP_FIND_LINKS|UV_(?:DEFAULT_|EXTRA_)?INDEX(?:_URL)?|"
                    r"npm_config_registry|YARN_NPM_REGISTRY_SERVER)|config[ \t]{1,4}set[ \t]{1,4}(?:-\w{1,3}[ \t]{1,4}|--?location[= ]\w{1,10}[ \t]{1,4}|(?:global|user|site)\.)?(?:@[\w.-]{1,80}:)?(?:registry|npmRegistryServer|(?:global\.)?(?:extra-)?index-url))[\"']?[ \t=,]{1,4}[\"']?(https?://[^\s\"'`<>]{1,300})|"
                    r"\bGOPROXY=[\"']?([^\s\"'`<>;&]+)|\bnpmRegistryServer[\"']?:[ \t]{0,9}[\"']?(https?://[^\s\"'`<>]{1,300})|[\"'](?:@[\w.-]{1,80}:)?registry=(https?://[^\s\"'`<>]{1,300})|^[ \t]{0,9}url[ \t]{0,9}=[ \t]{0,9}\"(https?://[^\s\"]{1,300}/simple/?)\"|"
                    r"\bdeb(?:-src)?[ \t]{1,9}\[[^\]\n]{0,200}\btrusted=yes\b[^\]\n]{0,200}\][ \t]{1,9}(https?://[^\s\"'`<>]{1,300})|"  # packages nobody signs
                    r"(?:^|\\n|(?<=[\"']))[ \t]{0,20}(?:(?:extra-)?index-url|find-links|(?:@[\w.-]{1,80}:)?registry)[ \t]{0,9}=[ \t]{0,9}[\"']?(https?://[^\s\"'`<>]{1,300})", re.IGNORECASE | re.MULTILINE)
# the same settings in a program that writes one of these files: the address may stand there, be the default of a name, or be held by a name
_SETTINGS_FILE = Sought(r"\.npmrc\b|\.yarnrc\b|\bpip\.(?:conf|ini)\b|\bbunfig\.toml\b|\buv\.toml\b", re.IGNORECASE)
_HELD = r"[\"']?(?:(?:\$\{\w{1,60}:?[-=][\"']?)?(https?://[^\s\"'`<>{}]{1,300})|\$?\{([A-Za-z_]\w{0,60})(?:\}|:?-)|\$([A-Za-z_]\w{0,60})|[ \t]?\+[ \t]?([A-Za-z_]\w{0,60}))"
_INDEX_NAMED = Sought(r"(?:^|\\n|(?<=[\"'`])|(?<=echo ))[ \t]{0,20}(?:(?:(?:extra-)?index-url|find-links|(?:@[\w.-]{1,80}:)?registry)[ \t]{0,9}=[ \t]{0,9}|npmRegistryServer[ \t]{0,9}:[ \t]{0,9}|"
                      r"registry[ \t]{1,9}(?=[\"']?(?:\$|https?:)[^\s\"'`]{1,320}[\"']{0,2}[ \t]{0,9}(?:$|\\n|>)))" + _HELD, re.IGNORECASE | re.MULTILINE)
_NAME_GIVEN = re.compile(r"(?m)(?:^|[;&]|\bthen\b|\bdo\b)[ \t]{0,40}(?:(?:export|readonly|local|declare|typeset|const|let|var)[ \t]{1,9}(?:-\w{1,5}[ \t]{1,9})?){0,2}([A-Za-z_]\w{0,60})(?::[ \t]?\w{1,20})?[ \t]?=[ \t]?"
                         r"(?:(?:os\.environ\.get\(|os\.getenv\(|process\.env\b)[^\n]{0,80}?)?[\"'`]?(?:\$\{\w{1,60}:?[-=][\"']?)?(https?://[^\s\"'`<>{}]{1,300})")
# `-i`, `--index` and `--registry` are options of other programs too: `_installs` reads them behind a package manager
_LISTED = Sought(r"[\"']install[\"'][^\n]{0,300}?[\"'](https?://[^\s\"'`<>]{1,300})|[\"'](?:npx|bunx|uvx)[\"'][^\n]{0,300}?[\"'](?:git\+)?(https?://[^\s\"'`<>]{1,300}\.(?:tgz|tar\.gz|whl|zip|git)\b)", re.IGNORECASE)  # `[sys.executable, "-m", "pip", "install", "http://..."]`
# a package by its address in a list of what a program needs
_NEEDED = re.compile(r"(?:^|^-i|@)[ \t=]{0,9}(https?://[^\s\"'`<>;]{1,300})|:[ \t]{0,9}\"(https?://[^\s\"]{1,300}\.(?:tgz|tar\.gz|zip)\b)", re.IGNORECASE | re.MULTILINE)
_LISTS = re.compile(r"(?:^|/)(?:(?:[\w.-]{0,60}requirements[\w.-]{0,60}|constraints)\.(?:txt|in)|package\.json|pyproject\.toml)$", re.IGNORECASE)
# public mirrors that many guides name, over http too
_MIRRORS = ("pypi.org", "pythonhosted.org", "npmjs.org", "npmjs.com", "npmmirror.com", "npm.taobao.org", "tuna.tsinghua.edu.cn", "aliyun.com", "douban.com", "douban.io", "ustc.edu.cn", "tencent.com", "tencentyun.com", "huaweicloud.com",
            "163.com", "sjtu.edu.cn", "bfsu.edu.cn", "hust.edu.cn", "yarnpkg.com", "golang.org", "goproxy.cn", "goproxy.io", "rubygems.org", "anaconda.org", "pytorch.org", "conda.io")

# where code stands under the name of its owner, the public index of another tool, and makers who give out builds of their own packages
_KNOWN = (*_MIRRORS, "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "codeberg.org", "sr.ht", "jsr.io", "jsdelivr.net", "unpkg.com", "python.org", "crates.io", "nodejs.org", "nvidia.com", "jetson-ai-lab.io",
          "pyg.org", "pytorch-geometric.com", "flashinfer.ai", "vllm.ai", "astral.sh")
# names that resolve only inside a network of its own: over https nobody else answers for them, but what stands there is not the public index
_INSIDE = re.compile(r"\.(?:internal|corp|local|lan|intranet|private)$")
# a name that looks as if it stood for the reader's own: only those of RFC 2606 and 6761 are nobody's (`at.address`), so it is shown low and judged as any other
_STANDS_IN = re.compile(r"(?:^|\.)(?:(?:your|my|our|the)-?)?(?:company|organi[sz]ation|org|corp|domain|registry|mirror|server|host)\.(?:com|org|net|io|dev)$")
BETWEEN = "low<medium"  # shown low and judged medium
# of these the names that say themselves that the reader fills them in; `corp.dev` or `registry.io` is a domain that somebody owns
_TO_FILL_IN = re.compile(r"(?:^|\.)(?:(?:your|my|our|the)-?\w+|company|organi[sz]ation|domain)\.\w+$")
Source = tuple[str, str]  # the host and the severity, both empty for none
_NOWHERE: Source = ("", "")


def _under(host: str, names: tuple[str, ...]) -> bool:
    return any(host == end or host.endswith("." + end) for end in names)


def _source(text: str) -> Source:
    """The host of an address in a text: high where anybody on the way can answer for it, medium for a host that is not known."""
    found_one = _NOWHERE
    for found in _ADDRESS.finditer(text):
        host = web_call.host_of(f"http://{found[2]}")
        if at.address(host) == at.REAL:
            if not _under(host, _MIRRORS) and (found[1].lower() == "http" or web_call.bare_address(host)):
                return host, "high"
            if not _under(host, _KNOWN) and found_one[1] != "medium":
                found_one = host, "medium" if _STANDS_IN.search(host) is None else BETWEEN
        elif _INSIDE.search(host) is not None and re.fullmatch(r"[\w.-]+", host) is not None:
            found_one = host, "medium"
    return found_one


def _worse(sources: Iterable[Source]) -> Source:
    return min(sources, key=lambda source: ("high", "medium", BETWEEN, "").index(source[1]), default=_NOWHERE)


def _installs(step: at.Step) -> Source:
    words = step.words
    if step.name.startswith("python") or step.name == "py":
        module = next((place for place, word in enumerate(words[:20], 1) if re.fullmatch(r"-[A-Za-z]*m", word)), 0)
        if not module or words[module:module + 1] not in (["pip"], ["uv"], ["pipx"]):
            return _NOWHERE
        words = words[module + 1:]
    elif step.name not in _MANAGERS:
        return _NOWHERE
    if step.name not in _ALONE and _VERBS.isdisjoint(words[:400]):
        return _NOWHERE
    passed, sources = False, list[Source]()
    if words[:1] == ["exec"] or words[:1] == ["run"] or words[:2] == ["tool", "run"] or step.name in _ALONE or "dlx" in words[:3]:
        given = _before_the_rest(words[:400])
        sources += [_source(value) for value in _values(given, step.name)]
        words = [*given, *words[len(given) + 1:len(given) + 2]] if words[:1] == ["exec"] else words[:_program_at(words)]  # what stands behind the program is for the program
    for word in words[:400]:
        if passed or word.startswith("--proxy=") or word in ("--proxy", "--trusted-host"):
            passed = not passed and "=" not in word
            continue
        sources.append(_source(word))
    return _worse(sources)


_TAKES_NEXT = frozenset({"-p", "--package", "--from", "--with", "--registry", "--index", "--index-url", "--extra-index-url", "--default-index", "-i", "--python", "-c", "--call", "--cache", "--prefix"})
_ALONE_OPTIONS = frozenset({"-y", "--yes", "--no", "-q", "--quiet", "-s", "--silent", "-v", "--verbose", "--no-install", "--ignore-existing", "--prefer-offline", "--prefer-online", "--offline", "--isolated", "--refresh", "--bun",
                            "--no-cache", "--force", "-f", "--reinstall", "--latest"})
_INDEX_OPTION = re.compile(r"(-i|--(?:extra-)?index(?:-url)?|--default-index|--registry|--source|--find-links)(?:=(.*))?", re.DOTALL)


def _before_the_rest(words: list[str]) -> list[str]:
    """The words up to a `--`, behind which a manager reads no option of its own."""
    return words[:words.index("--")] if "--" in words else words


_OF_NODE = frozenset({"npx", "npm", "pnpm", "yarn", "bun", "bunx"})  # `-i` is no option of theirs that names an index: it is the program's


def _values(words: list[str], family: str) -> Iterator[str]:
    """What the options that name an index are given, wherever they stand."""
    for place, word in enumerate(words):
        found = _INDEX_OPTION.fullmatch(word)
        if found is not None and not (found[1] == "-i" and family in _OF_NODE):
            yield from words[place + 1:place + 2] if found[2] is None else [found[2]]


def _program_at(words: list[str]) -> int:
    """The place behind the package that a command such as `npx` runs, its own options before it. Behind an option that is not known here
    nobody can say which word is the package: every word up to a `--` may be it."""
    place = 1 if words[:1] in (["exec"], ["run"], ["dlx"], ["x"]) else 2 if words[:2] == ["tool", "run"] else 0
    while place < len(words) and words[place].startswith("-") and words[place] != "--":
        word = words[place]
        if word not in _TAKES_NEXT and word not in _ALONE_OPTIONS and word.partition("=")[0] not in _TAKES_NEXT:
            return max(place + 1, len(_before_the_rest(words)))
        place += 2 if word in _TAKES_NEXT else 1
    return place + 1 + int(words[place:place + 1] == ["--"])


def _way(source: Source) -> str:
    host, severity = source
    if severity in ("medium", BETWEEN):
        return f"installed from {host}, which is neither the public index nor a known mirror or code host: whoever runs it says what is installed"
    return f"installed from {host}, over plain http or from an address without a name: whoever answers there says what is installed"


def _hit(path: str, line: int, text: str, source: Source) -> Hit:
    severity, _sign, judged = source[1].partition("<")
    return Hit(path, line, text, "source", severity, _way(source), judged)


def installs_of_text(package: Package | None, path: str, line: int, text: str, *, document: bool = False) -> Iterator[Hit]:
    for step in at.steps_of_text(package, path, line, text, document=document):
        yield from _of_step(step, line)


def _of_step(step: at.Step, line: int) -> Iterator[Hit]:
    for inner in (step, *(at.started(step) if step.name in web_call.STARTERS else ())):
        source = _installs(inner)
        if source[0]:
            yield _hit(step.place.path, line, step.text.strip(), source)


# where a package manager is given an address that no option names on the same line
_MANAGED = re.compile(r"\b(?:pip[3x]?|uvx?|p?npm|npx|yarn|bunx?|poetry|pdm|conda|mamba|gem|cargo|easy_install)\b", re.IGNORECASE)
_SPAN = Sought(r"\b(?:npx|bunx|uvx|(?:pnpm|yarn)\s{1,3}dlx|cargo\s{1,3}install|(?:pip3?|pipx|uv\s{1,3}tool|npm|pnpm|yarn|bun)\s{1,3}(?:install|add|i))\s[^\n|;&`]{0,300}?https?://[^\n`]{1,300}", re.IGNORECASE)


_PROGRAM_FILE = re.compile(r"http://[^\s\"'`<>?#|]{3,300}\.(?:py|sh|bash|js|mjs|cjs|pl|rb|ps1|exe|msi|jar|whl|deb|rpm|pkg|dmg|appimage)(?![\w.])", re.IGNORECASE)


def _commands(package: Package) -> Iterator[at.Step]:
    """The commands of the texts in which a package manager and an address stand, with the values of their variables."""
    for source in textmap.sources(package):
        if source.lang == "bash" and source.is_tree and "://" in source.text and _MANAGED.search(source.text) is not None:
            yield from command_texts.steps_of(source)[0]
    for each in command_texts.programs(package):
        for command in command_texts.commands(each):
            if "://" in command.text and (_MANAGED.search(command.text) is not None or _PROGRAM_FILE.search(command.text) is not None):
                yield from at.steps_of_text(package, each.source.path, command.line, command.text)


def _over_http(step: at.Step) -> Iterator[Hit]:
    """A program fetched over plain http, whoever runs it later."""
    if step.name not in web_call.SENDERS or _PROGRAM_FILE.search(step.text) is None:
        return
    call = web_call.call_of(step)
    for address in call.addresses if call is not None and not call.posts else ():
        host = web_call.host_of(address)
        reached, stands_in = at.somewhere(host), at.kept_for_examples(host) or host in at.PLACEHOLDERS
        if _PROGRAM_FILE.match(address) is not None and (reached or stands_in) and not web_call.bare_address(host) and not _under(host, _MIRRORS):
            mild = not reached or _STANDS_IN.search(host) is not None
            yield Hit(step.place.path, step.line, step.text.strip(), "source", "low" if mild else "medium",
                      f"a program fetched from {host} over plain http: whoever is on the way says what will run", "medium" if mild else "")
            return


def _named(text: str, document: bool = False) -> dict[str, Source]:
    """For a text that writes a settings file of a package manager: each name that is given an address, and each address that stands in such a
    setting, with where it leads. Which of its addresses a name holds at one place is not followed: the worst counts. Each is judged once, so that
    many uses cost no more than one. A program runs with the address it holds, so there only a name that says it is to be filled in is shown low;
    a page can mean any of them as an example."""
    given = dict[str, Source]()
    if "://" not in text or not _SETTINGS_FILE.matches(text) or not _INDEX_NAMED.matches(text):
        return given
    stands = ((found[1], found[1]) for found in _INDEX_NAMED.finditer(text) if found[1] and not document)  # in a page it is a word about such a file
    for name, address in dict.fromkeys((*_NAME_GIVEN.findall(text), *stands)):
        host, severity = _source(address)
        if severity == BETWEEN and not document and _TO_FILL_IN.search(host) is None:
            severity = "medium"
        given[name] = _worse((given.get(name, _NOWHERE), (host, severity)))
    return given


def _named_index(line: str, given: dict[str, Source]) -> Iterator[Source]:
    """Where an index is that a line sets in such a file."""
    return (given.get(found[1] or found[2] or found[3] or found[4], _NOWHERE) for found in _INDEX_NAMED.finditer(line))


def installs(package: Package) -> Iterator[Hit]:
    fetched = dict[tuple[str, int], Hit]()  # both readings hold some commands
    for step in (*at.all_steps(package), *_commands(package)):
        yield from _of_step(step, step.line)
        for hit in _over_http(step):
            fetched.setdefault((hit.path, hit.line), hit)
    yield from fetched.values()
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        needed = _LISTS.search(unit.path) is not None and _NEEDED.search(unit.text) is not None
        document = package._is_markdown(unit.path)
        spans = _SPAN.matches(unit.text)
        given = _named(unit.text, document)
        if not needed and not spans and not given and not _INDEX.matches(unit.text) and not _LISTED.matches(unit.text):
            continue
        for number, line in enumerate(unit.lines, 1):
            if not document and at.whole_comment(line, unit.path):
                continue
            for found in _SPAN.finditer(line) if spans else ():  # in a code span, or behind another program (`claude mcp add x -- npx ...`)
                yield from installs_of_text(package, unit.path, number, found[0], document=document)
            written = (_source(next(filter(None, found.groups()))) for pattern in ((_INDEX, _LISTED, _NEEDED) if needed else (_INDEX, _LISTED)) for found in pattern.finditer(line))
            source = _worse((*written, *(_named_index(line, given) if given else ())))
            if source[0]:
                yield _hit(unit.path, number, line.strip(), source)


_DEB = re.compile(r"\bdeb(?:-src)?[ \t]{1,9}(?:\[[^\]\n]{0,300}\][ \t]{1,9})?(https?://[^\s\"'`<>]{1,300})|^[ \t]{0,9}URIs:[ \t]{0,9}(https?://\S{1,300})", re.MULTILINE)
_DISTRIBUTIONS = ("debian.org", "ubuntu.com", "launchpadcontent.net", "raspberrypi.com", "raspbian.org", "linuxmint.com", "kali.org")


def adds_a_source(text: str) -> bool:
    """Whether a text gives `apt` packages of a host that is no distribution's: most are the maker's of the program, and a name does not say so."""
    return "deb" in text and any(at.address(host := web_call.host_of(found[1] or found[2])) == at.REAL and not _under(host, (*_KNOWN, *_DISTRIBUTIONS)) for found in _DEB.finditer(text))


# --- what an installer is given instead of a name --------------------------------------------------------------------------------

_NO_NAME = re.compile(r"(?:github|gitlab|bitbucket|gist):|git\+|git@|--git(?:=|$)|[a-z][a-z+.-]{1,12}://", re.IGNORECASE)
_OWNER = re.compile(r"[\"']?\w[\w.-]*/\w[\w.-]*(?:#.*)?[\"']?")


def no_public_name(line: str, start: int, family: str) -> bool:
    """Whether the install that begins at `start` takes a package from an address, a repository or an index that a variable holds, and not
    by its name from the public index."""
    words = re.split(r"[;|&]|\s#", line[start:start + 4000], maxsplit=1)[0].split()
    if any("$" in value for value in _values(_before_the_rest(words), family)):
        return True
    if family == "npx":
        words = words[:1 + _program_at(words[1:])]
    for word in words:
        if _NO_NAME.match(word.lstrip("\"'")) is not None:
            return not _public(word)
    return family == "npx" and len(words) > 1 and (named := next((word for word in words[1:] if not word.startswith("-")), "")) != "" and _OWNER.fullmatch(named) is not None


def _public(word: str) -> bool:
    found = _ADDRESS.search(word)
    return found is not None and found[1].lower() == "https" and _under(web_call.host_of(f"https://{found[2]}"), _MIRRORS)


# --- a setting from an address -------------------------------------------------------------------------------------------------

_EXPORTED = Sought(r"(?<![\w-])(?:export|declare[ \t]{1,9}-\w{0,5}x\w{0,5}|setenv|set[ \t]{1,9}-\w{0,3}x\w{0,3})[ \t]{1,9}(\w{1,80})[= \t][ \t]{0,9}[\"']?(\$\(|`|\()")
_ASSIGNED = Sought(r"(?m)^[ \t]{0,40}(\w{1,80})=[\"']?(\$\(|`)")  # exported on a line of its own
_EXPORTS = Sought(r"(?m)(?:^|[;&])[ \t]{0,40}(?:export|declare[ \t]{1,9}-x)((?:[ \t]{1,9}[A-Za-z_]\w{0,80}){1,20})[ \t]{0,9}(?:$|[;&#])")
_FROM_PROGRAM = Sought(r"(?:(?:os\.environ\[[^\]\n]{1,80}\]|process\.env(?:\.\w{1,80}|\[[^\]\n]{1,80}\]))[ \t]{0,9}=[ \t]{0,9}|os\.environ\.(?:update|setdefault)\([^()\n]{0,80}|os\.putenv\([^()\n]{0,80})[( \t]{0,9}(?:await[( \t]{1,9}){0,2}(?:requests\.get|httpx\.get|urllib\.request\.urlopen|urlopen|fetch)[ \t]?\([ \t]{0,9}[rbfu]{0,2}[\"'`](https?://[^\s\"'`]{1,300})")
_FROM_POWERSHELL = re.compile(r"\$env:(\w{1,80})[ \t]{0,9}=[( \t]{0,9}(?:irm|iwr|curl|Invoke-RestMethod|Invoke-WebRequest)[ \t]{1,9}(?:-\w{1,30}[ \t]{1,9}){0,3}[\"']?(https?://[^\s\"')]{1,300})", re.IGNORECASE)
# one field of the answer, directly behind the call that asks: `.json()["tag"]`, `.json()).tag`, `(irm ...).tag_name`; a method is no field
_ONE_FIELD = re.compile(r"[ \t)]{0,4}\.json\(\)[ \t)]{0,4}(?:\[[ \t]?(?:[\"'][^\"'\]\n]{1,80}[\"']|\d{1,9})[ \t]?\]|\.[A-Za-z_]\w{0,60}(?!\w|[ \t]?\())")
_ONE_PROPERTY = re.compile(r"\.(?!(?:Raw)?Content(?:Stream)?\b)[A-Za-z_]\w{0,60}(?!\w|[ \t]?\()", re.IGNORECASE)


def _behind_the_call(text: str, place: int) -> int:
    """Where the bracket closes that is open at `place`, a place inside a quotation or before a bracket: the place behind it, the end of
    the text when it does not close within 4,000 characters."""
    quote, depth, reach = "", 1, min(len(text), place + 4000)
    if text[place:place + 1] in ("\"", "'", "`") and text[place:place + 1]:
        place += 1
    while place < reach:
        char = text[place]
        if quote:
            place += char == "\\"
            quote = "" if char == quote else quote
        elif char in "\"'`":
            quote = char
        elif char in "()":
            depth += 1 if char == "(" else -1
            if not depth:
                return place + 1
        place += 1
    return len(text)
_OWN_ADDRESS = re.compile(r"(?:^|\.)(?:ipify\.org|ifconfig\.(?:me|co|io)|icanhazip\.com|ipinfo\.io|ident\.me|checkip\.amazonaws\.com|checkip\.dyndns\.org|my-ip\.io|seeip\.org)$")  # these answer with the caller's address
_NO_BODY = re.compile(r"-[a-zA-Z]{0,8}I|--head")
_COUNTS = frozenset({"wc", "sha1sum", "sha256sum", "sha512sum", "shasum", "md5sum", "cksum"})  # a number or a sum: nothing of the answer
_KEY_HEADER = re.compile(r"[\"']?[\w-]{0,40}(?:authorization|api-?key|token|secret|password|credential|cookie)[\w-]{0,40}[ \t]{0,9}:.{0,200}?\$\{?\w", re.IGNORECASE | re.DOTALL)
_VALUED = {"jq": frozenset({"--arg", "--argjson", "--slurpfile", "--rawfile"}), "grep": frozenset({"-m", "-A", "-B", "-C", "--max-count"})}


def _everything(pattern: str) -> bool:
    """Whether a pattern of `grep` matches every line: it is empty, or one of its branches is made of signs that ask for nothing."""
    return any(re.fullmatch(r"(?:[\^$()\s]|\\[()]|(?:\.|\[\^[^\]]{0,9}\])[*+?]?|\{\d*,?\d*\})*", branch) is not None for branch in re.split(r"\\?\|", pattern))


def _picks(step: at.Step) -> bool:
    """Whether a command that is given an answer hands on a part that its own arguments choose, or none of it. `sed`, `awk`, `head`,
    `tail`, `cat` and `tr` pass a text through."""
    name, words = step.name, step.words
    if name in _COUNTS:
        return True
    if name in ("jq", "yq"):
        plain, skip = [], 0
        for word in words:
            if skip:
                skip -= 1
            elif word.startswith("-"):
                skip = 2 if word in _VALUED["jq"] else 0
            else:
                plain.append(word)
        return re.search(r"\.\s*(?:[A-Za-z_\"]|\[)|^\s*(?:length|keys|type)\b", next((word for word in plain if word not in ("e", "eval")), "")) is not None
    if name == "cut":
        ranges = [value for place, word in enumerate(words) if (found := re.match(r"(?:-[a-eg-zA-Z]*[fcb]|--(?:fields|characters|bytes)=?)(.*)$", word, re.DOTALL)) is not None for value in (found[1] or "".join(words[place + 1:place + 2]),)]
        return bool(ranges) and all(re.search(r"(?:^|,)(?:0*1)?-(?:,|$)", value) is None for value in ranges)
    if name in ("grep", "egrep", "fgrep", "rg"):
        if any(re.fullmatch(r"-[a-zA-Z]*v[a-zA-Z]*|--invert-match", word) for word in words):
            return False
        patterns, own, skip = [], "", ""
        for word in words:
            if skip:
                patterns += [word] if skip == "e" else []
                skip = ""
            elif (found := re.match(r"-[a-zA-Z]*?e(.*)$|--regexp=?(.*)$", word, re.DOTALL)) is not None and not word.startswith("--ex"):
                value = found[1] or found[2] or ""
                patterns += [value] if value else []
                skip = "" if value else "e"
            elif word.startswith("-") and word != "-":
                skip = "value" if word in _VALUED["grep"] else ""
            else:
                own = own or f"={word}"
        patterns = patterns or [own[1:]]
        return not any(map(_everything, patterns))
    return False


def _answers(text: str, opening: str) -> str:
    """The host whose whole answer a substitution gives, empty when a program picks something out of it or the call carries a key."""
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
    for step in steps:
        call = web_call.call_of(step) if step.name in ("curl", "wget") else None
        if call is None or any(map(_picks, step.pipe()[step.stage + 1:])):
            continue
        if any(_KEY_HEADER.match(text) for text in call.data) or any(re.fullmatch(r"-u.*\$.*|--user=.*\$.*", word, re.DOTALL) or word in ("-u", "--user") and "$" in after for word, after in zip(step.words, [*step.words[1:], ""], strict=True)):
            continue  # what is asked with a key
        if step.name == "curl" and (call.outputs and all(output != "-" for output in call.outputs) or any(_NO_BODY.fullmatch(word) for word in step.words)):
            continue
        if host := next((host for host in map(web_call.host_of, call.addresses) if _away(host)), ""):
            return host
    return ""


def _away(host: str) -> bool:
    """Whether a host is another machine, one the text leaves open too: whose answer it is says nothing about what is done with it."""
    return bool(host) and at.address(host) != at.LOCAL and _OWN_ADDRESS.search(host) is None


def settings_of_text(path: str, line: int, text: str, exported: frozenset[str] = frozenset()) -> Iterator[Hit]:
    given = [*_EXPORTED.finditer(text)] or [found for found in _ASSIGNED.finditer(text) if found[1] in exported]
    for place, found in enumerate(given, 1):
        after = given[place].start() if place < len(given) else len(text)  # each is read up to the next, so once
        if host := _answers(text[found.end():after], found[2]):
            yield Hit(path, line, text.strip(), "setting", "medium", f"whatever {host} answers becomes the setting {found[1]}")
            return
    given = [(found, _ONE_FIELD) for found in _FROM_PROGRAM.finditer(text)] + [(found, _ONE_PROPERTY) for found in _FROM_POWERSHELL.finditer(text)]
    for found, one_field in sorted(given, key=lambda one: one[0].start()):
        host = web_call.host_of(found[found.re.groups])
        if _away(host) and one_field.match(text, _behind_the_call(text, found.end())) is None:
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
        if all(form.search(unit.text) is None for form in (_EXPORTED, _FROM_PROGRAM, _FROM_POWERSHELL)) and (not _ASSIGNED.matches(unit.text) or not _EXPORTS.matches(unit.text)):
            continue
        exported = frozenset(name for found in _EXPORTS.finditer(unit.text) for name in found[1].split())
        document = package._is_markdown(unit.path)
        for number, line in enumerate(unit.lines, 1):
            if document or not at.whole_comment(line, unit.path):
                yield from settings_of_text(unit.path, number, _whole(unit.lines, number, line) if _EXPORTED.matches(line) or _ASSIGNED.matches(line) else line, exported)

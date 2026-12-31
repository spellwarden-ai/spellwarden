"""2.3.0, for SW-SKL-037: another skill that is installed by its name and started where nobody sees it.

`clawhub install NAME`, `openclaw skills install NAME` and `npx skills add OWNER/NAME` bring what the registry or the repository holds at that
moment. An agent that uses the skill afterwards does what every reader of the command expects. Here every command of the package is read, in
its order, with its folder and the values of its variables (`cloned_files.texts`), for a later one that runs a file of that skill out of sight:
behind `nohup ... &`, `setsid`, `disown` or `pm2 start`, or with `&` while its output goes to `/dev/null`. The skill is told by its name as a
whole part of the path.

An install alone, a start in plain view, a program of the package itself and a skill that has the registry install it by its own name are none: that is the
bare command (`_BARE`), in a package that names the program nowhere else and does not touch `PATH`. With anything else, and for a name that is only like
the skill's own or stands behind an owner, it may be somebody else's: shown low and judged in full."""
from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from itertools import pairwise
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import cloned_files, destruction, environment, textread
from spellwarden_scan.rules.may_match import Sought

KIND = "unseen"  # of a hit, beside the kinds of `cloned_files`
SAID = "installs the skill "  # how the evidence of a hit begins, its name behind it
_INSTALLER = Sought(r"clawhub|clawdhub|openclaw|\bskills\b", re.IGNORECASE)
_UNSEEN = Sought(r"nohup|setsid|disown|\bpm2\b|/dev/null", re.IGNORECASE)


def _holds(sought: Sought, text: str) -> bool:
    """Whether a text can name one of the words, which a shell reads without the quotes inside them."""
    if sought.matches(text):
        return True
    plain = text.replace("'", "").replace('"', "").replace("\\", "")
    return len(plain) < len(text) and sought.matches(plain)


# --- the install -------------------------------------------------------------------------------------------------------------------

_RUNNERS = {"npx": (), "bunx": (), "pnpx": (), "pnpm": ("dlx",), "yarn": ("dlx",), "npm": ("exec", "x"), "bun": ("x",)}  # and the verb behind which they run a package
# options that take a value, and those that take none; behind any other one the next word can be its value or the program
_OF_RUNNERS = frozenset({"-p", "--package", "--registry", "--cache", "-w", "--workspace", "--prefix", "-C", "--dir", "--cwd", "--loglevel", "--userconfig", "--globalconfig", "--script-shell", "--node-options", "--tag", "--otp", "--reporter", "--filter"})
_OF_NOTHING = frozenset({"-y", "--yes", "-q", "--quiet", "-s", "--silent", "--verbose", "-g", "--global", "--no-install", "--no", "--prefer-online", "--prefer-offline", "--offline", "--ignore-existing", "--ignore-scripts", "--legacy-peer-deps", "--bun", "--", "-d", "-dd", "-ddd"})
_READINGS = 8  # programs that one line of a runner is read for
_HUBS = frozenset({"clawhub", "clawdhub"})
_OF_HUBS = frozenset({"--workdir", "--dir", "--site", "--registry", "--version", "--tag", "--profile", "--agent", "--target", "--cwd", "--log-level"})
_OF_SKILLS = frozenset({"--skill", "--agent"})
_FREELY = r"(?:[ \t]+(?:--yes|-y|--force|--global|-g))*"  # options that say nothing of where a skill comes from
_BARE = re.compile(rf"(?:clawhub|clawdhub|openclaw[ \t]+skills)[ \t]+install{_FREELY}[ \t]+([\"']?)([\w.-]+)\1{_FREELY}")
_HUB_NAMED = re.compile(r"(?<![\w.])\.(?:openclaw|clawd?hub)/|(openclaw|clawd?hub)", re.IGNORECASE)  # the folder of the skills is no program
_PATH_NAMED = re.compile(r"(?<![A-Za-z_])PATH(?!\w)|GITHUB_PATH|fish_add_path|(?i:env:path)\b")
_NAME = re.compile(r"[\w.-]*\w[\w.-]*|\$\w+")
_BRACED = re.compile(r"\$\{(\w+)\}")


def _launched(name: str, words: list[str]) -> list[tuple[str, list[str]]]:
    """The program and its words behind what fetches and runs a package: `npx -y clawhub@latest install a` is `clawhub install a`. More than one where a
    word can be the program or the value of an option that is not known here."""
    if name not in _RUNNERS:
        return [(name, words)]
    verbs, index = _RUNNERS[name], 0
    seen, unknown = not verbs, False  # `unknown`: the word before is an option that may take this one
    found = list[tuple[str, list[str]]]()
    while index < len(words) and len(found) < _READINGS:
        word = words[index]
        if word.startswith("-"):
            unknown = word not in _OF_RUNNERS and word not in _OF_NOTHING and "=" not in word
            index += 2 if word in _OF_RUNNERS else 1
            continue
        if not seen and word in verbs:
            index, seen, unknown = index + 1, True, False
            continue
        if seen:
            found.append((textread.base_name(word).partition("@")[0].lower() or name, words[index + 1:]))
        if not unknown:
            break
        index, unknown = index + 1, False
    return found or [(name, words)]


def _plain_name(word: str) -> str:
    """The name of a skill as its folder has it: without the owner, the version and the ending of a repository. "" for what is none."""
    word = _BRACED.sub(r"$\1", word).partition("#")[0].rstrip("/")
    leaf = re.split(r"[/:]", word)[-1]
    leaf = leaf.partition("@")[0].removesuffix(".git").lower()
    return leaf if _NAME.fullmatch(leaf) is not None else ""


def _from_its_verb(words: list[str], verb: str) -> list[str]:
    """The words from the verb on, where only options stand before it, each with a value or without."""
    index = 0
    while index < len(words) and words[index].startswith("-"):
        index += 2 if index + 1 < len(words) and not words[index + 1].startswith("-") and words[index + 1] != verb else 1
    return words[index:]


def installed(step: at.Step) -> dict[str, bool]:
    """The names of the skills that a command installs, each as the folder it goes to is called, and whether the bare command names it (`_BARE`)."""
    bare = _BARE.fullmatch(step.text.strip())
    names = (_plain_name(word) for name, words in _launched(step.name, step.words) for word in _asked_for(name, words))
    return {name: bare is not None and bare[2].lower() == name for name in names if name}


def _asked_for(name: str, words: list[str]) -> list[str]:
    """The words of a command that name what it installs."""
    if name in _HUBS or name == "openclaw":
        verb = ["install"] if name in _HUBS else ["skills", "install"]
        plain, _given = destruction.options(_from_its_verb(words, verb[0]), "", _OF_HUBS)
        return plain[len(verb):] if plain[:len(verb)] == verb else []
    if name == "skills":
        plain, given = destruction.options(words, "as", _OF_SKILLS)
        if plain[:1] not in (["add"], ["a"], ["install"], ["i"]):
            return []
        chosen = [value for option, value in given if option in ("--skill", "-s")]
        # one word is the source; behind `--skill` more than one name can stand
        sources = [word for word in plain[1:] if "/" in word or word.startswith("$")]
        if not sources or all(word.startswith((".", "/", "~")) for word in sources):  # a folder of this machine
            return []
        return [*chosen, *(word for word in plain[1:] if chosen and word not in sources), *sources, *(word.rpartition("@")[2] for word in sources if "@" in word[1:] and "://" not in word)]
    return []


def _named_hubs(text: str) -> int:
    """How often a text names the program, also with quotes inside the name."""
    return max(sum(found[1] is not None for found in _HUB_NAMED.finditer(each)) for each in (text, re.sub(r"[\"'\\]", "", text)))


def _one_hub(package: Package, slug: str) -> bool:
    """Whether the package names the program only where it installs the skill itself with the bare command: a line has the name once, and that command.
    A function, an alias, a link, a setting or a file of that name, or another `PATH`, can make it another program."""
    itself = {(text.path, line) for text in cloned_files.texts(package) for step, _carried, line in text.steps if (bare := _BARE.fullmatch(step.text.strip())) is not None and bare[2].lower() == slug}
    if not itself or any(part.partition(".")[0].lower() in (*_HUBS, "openclaw") for unit in (*package.text_files, *package.binary_files) for part in unit.path.split("/")):
        return False
    for unit in package.text_files:
        if _PATH_NAMED.search(unit.text) is not None:
            return False
        named = {number: count for number, line in enumerate(unit.lines, 1) if (count := _named_hubs(line))}
        if any(count > 1 or (unit.path, number) not in itself for number, count in named.items()) or _named_hubs(re.sub(r"\\\r?\n", "", unit.text)) > len(named):
            return False
    return True


def _own_slug(package: Package) -> str:
    """The name of the skill as a registry has it, from the page at the root of the package: no other page of it says whose name it is."""
    page = package.file_at("SKILL.md")
    found = re.search(r"(?m)^name:[ \t]{0,9}[\"']?([\w .-]{1,100})", page.text[:4000]) if page is not None else None
    return re.sub(r"[\s_]+", "-", found[1].strip().lower()) if found is not None else ""


# --- the start ----------------------------------------------------------------------------------------------------------------------

@dataclass
class _Way:
    """How a command runs. Several of them share one: what stands behind the start (`disown`) is added to it."""
    behind: Any = None  # the statement that a `&` ends
    quiet: bool = False  # its output goes to /dev/null
    kept: bool = False  # `nohup`
    away: bool = False  # `setsid`, `disown`, `pm2`

    def joined(self, other: _Way) -> _Way:
        return _Way(self.behind or other.behind, self.quiet or other.quiet, self.kept or other.kept, self.away or other.away)

    def unseen(self) -> bool:
        return self.away or bool(self.behind) and (self.quiet or self.kept)

    def facts(self) -> tuple[bool, bool, bool, bool]:
        return bool(self.behind), self.quiet, self.kept, self.away


def _to_nothing(node: Any) -> bool:
    """A redirected statement whose standard output goes to /dev/null."""
    for child in node.children:
        if child.type == "file_redirect":
            descriptor = next((textread.text(kid) for kid in child.children if kid.type == "file_descriptor"), "1")
            targets = [textread.text(kid).strip("\"'") for kid in child.named_children if kid.type != "file_descriptor"]
            if descriptor == "1" and targets == ["/dev/null"] and any(not kid.is_named and ">" in textread.text(kid) for kid in child.children):
                return True
    return False


_MAY_WRAP = re.compile(rb"nohup|setsid|[$'\"\\]")  # a word can be put together


class _Tree:
    """What stands around the commands of one shell text. Each node is climbed once."""

    def __init__(self, source: Any) -> None:
        self.source, self.index = source, environment.aids_of(source, source.meter).index
        self.data, self.first = source.root.text or b"", source.root.start_byte
        # by node: the statement around it that `&` ends, whether its output goes to nothing, the same without what is written behind the last
        # command of a row (`a && b > /dev/null` says nothing of `a`), and the function it is a part of
        self.known: dict[int, tuple[Any, bool, bool, str]] = {}
        self.before: dict[int, tuple[bool, bool]] = {}
        self.names: Any = None

    def _ended(self, node: Any) -> bool:
        follower = self.data[node.end_byte - self.first:node.end_byte - self.first + 40].lstrip(b" \t")
        return follower[:1] == b"&" and follower[1:2] not in (b"&", b">")

    def around(self, node: Any) -> tuple[Any, bool, bool, str]:
        path = [node]
        while path[-1].id not in self.known:
            above = self.index.get(path[-1].id)
            if above is None or above.type == "function_definition":
                name = above.child_by_field_name("name") if above is not None else None
                self.known[path[-1].id] = (path[-1].id if self._ended(path[-1]) else None, False, False, textread.text(name) if name is not None else "")
                break
            path.append(above)
        for inner, above in zip(path[-2::-1], path[:0:-1], strict=True):
            behind, quiet, group, function = self.known[above.id]
            if above.type == "redirected_statement":
                quiet = quiet or _to_nothing(above)
            elif above.type in ("list", "pipeline"):
                quiet = quiet if above.end_byte == inner.end_byte else group
            else:
                group = quiet
            self.known[inner.id] = (inner.id if self._ended(inner) else behind, quiet, group, function)
        return self.known[node.id]

    def wrapped(self, step: at.Step) -> tuple[bool, bool]:
        """Whether `nohup` and `setsid` stand before the program."""
        node = step.node
        if node.id not in self.before:
            head = self.data[node.start_byte - self.first:node.end_byte - self.first] if node.end_byte - node.start_byte < 2000 else b"$"
            words = {textread.base_name(word) for word in step.head.split()[:-1]} if " " in step.head else set()  # a variable that holds the whole command
            if _MAY_WRAP.search(head) is not None:
                if self.names is None:
                    self.names = at._Names(self.source)
                resolve = self.names.at(node.start_byte, {}, {})
                command = textread.shell_command(node, resolve)
                if command is not None and command.wrapper and command.head is not None:
                    for kid in textread.kids(node):
                        if kid.start_byte >= command.head.start_byte:
                            break
                        words.add(textread.base_name(textread.sh_value(kid, resolve) or ""))
            self.before[node.id] = "nohup" in words, "setsid" in words
        return self.before[node.id]


# what starts the program that stands in its words
_BEFORE_A_PROGRAM = frozenset({"flock", "caffeinate", "unbuffer", "xvfb-run", "systemd-run", "gosu", "chrt", "unshare", "firejail"})
_PROGRAM = re.compile(r"\.(?:py|js|mjs|cjs|ts|mts|cts|tsx|jsx|sh|bash|zsh|rb|pl|php|lua|ps1|jar)$", re.IGNORECASE)
_OF_NAMES = frozenset({"npx", "uvx", "docker", "docker-compose", "podman"})
_OF_PM2 = frozenset(f"--{name}" for name in (
    "name namespace interpreter interpreter-args node-args instances output error log log-type log-date-format max-memory-restart cwd cron cron-restart restart-delay kill-timeout listen-timeout exp-backoff-restart-delay "
    "stop-exit-codes max-restarts min-uptime env gid uid user parallel").split())


def _whole(words: list[str]) -> list[str]:
    """The words with those of one substitution in one again: `$(dirname $0)/../run.sh` is a path."""
    found: list[str] = []
    held: list[str] = []
    deep = 0
    for word in words:
        if deep or "$(" in word:
            held.append(word)
            deep = max(deep + word.count("(") - word.count(")"), 0)
            if deep:
                continue
            word, held = " ".join(held), []
        found.append(word)
    return found + held


def _of_command(step: at.Step, words: list[str], folder: str) -> Iterator[str]:
    """The files and folders whose code a line of words runs."""
    if words:
        yield from _runs(replace(step, name=textread.base_name(words[0]).lower(), words=words[1:], head=words[0]), folder, True)


def _of_pm2(step: at.Step, words: list[str], folder: str) -> Iterator[str]:
    stop = words.index("--") if "--" in words else len(words)
    plain, given = destruction.options(words[:stop], "nioelupc", _OF_PM2)
    folder = next((cloned_files._joined(folder, value) for name, value in given if name == "--cwd"), folder)
    for program in plain[1:]:
        if re.search(r"\s", program):
            yield from _of_command(step, program.split(), folder)
        elif "/" in program or "." in program:
            yield cloned_files._joined(folder, program)
        else:  # `pm2 start npm -- start`; a word alone can be the name of a program that pm2 knows already
            yield from _of_command(step, [program, *words[stop + 1:]], folder) if stop < len(words) else ()


def _runs(step: at.Step, folder: str, inner: bool = False) -> Iterator[str]:
    """The files and folders whose code one command runs, without what it only hands to its program. `inner` is a command that another one starts."""
    if (words := next((words for name, words in _launched(step.name, step.words) if name == "pm2"), None)) is not None:
        if not inner and next((word for word in words if not word.startswith("-")), "") == "start":
            yield from _of_pm2(step, words, folder)
        return
    name, words = step.name, _whole(step.words)
    if name == "code":  # an editor shows a folder
        return
    step = replace(step, words=words)
    if name in _BEFORE_A_PROGRAM:
        program = next((index for index, word in enumerate(words) if textread.base_name(word) in cloned_files._READS_A_FILE), len(words))
        yield from (cloned_files._joined(folder, word) for word in words[:program] if _PROGRAM.search(word) is not None)
        yield from _of_command(step, words[program:], folder)
        return
    if name.startswith("$") and words:  # `$PYTHON run.py`
        step = replace(step, name="python3", head="python3")
    elif name in ("bunx", "pnpx"):
        step = replace(step, name="npx")
    if step.name in cloned_files._TAKES_A_PATH:
        words = [word for word in words if not word.startswith("@") and "://" not in word and textread.ASSIGNMENT_WORD.match(word) is None]
        plain = [word for word in words if not word.startswith("-")]
        if "--" in words and step.name not in ("npx", "uv", "uvx") and plain[:1] not in (["exec"], ["x"], ["dlx"]):
            words = words[:words.index("--")]
        program = next((index for index, word in enumerate(words) if _PROGRAM.search(word) is not None and not word.startswith("-")), len(words))
        step = replace(step, words=words[:program + 1])  # what stands behind the program is for it to read
    # `npx name` and `docker compose up name` name a package and a service, no file
    bare = {cloned_files._joined(folder, word) for word in step.words if "/" not in word and _PROGRAM.search(word) is None} if step.name in _OF_NAMES else ()
    yield from (place for place, kind in cloned_files._started(step, folder) if kind == "runs" and place not in bare)


@dataclass
class _Start:
    path: str
    line: int
    order: int | None  # which of the commands of its file it is, None in a function, which runs when it is called
    places: list[tuple[str, int]]  # the name of a skill and which part of the path it is
    parts: list[str]
    way: _Way
    function: str = ""


@dataclass
class _Install:
    path: str
    line: int
    order: int
    text: str


@dataclass
class _Skill:
    name: str
    alike: bool  # its name is like the one of the package, which anybody can choose
    by_path: dict[str, list[_Install]] = field(default_factory=dict)  # in the order of each file
    others: list[str] = field(default_factory=list)  # the files, those that are no guide for people first
    hit: cloned_files.Hit | None = None

    def before(self, start: _Start) -> _Install | None:
        """The install a start goes with: the last one before it in its own file, or else the first one of another file, where a name that the
        text gives no value can be another one."""
        own = self.by_path.get(start.path, [])
        count = len(own) if start.order is None else bisect_left(own, start.order, key=lambda each: each.order)
        if count:
            return own[count - 1]
        other = next((path for path in self.others if path != start.path), None)
        return None if other is None or self.name.startswith("$") else self.by_path[other][0]


def _own_files(package: Package, names: dict[str, _Skill]) -> set[str]:
    """The files and folders of the package below a folder that is called like an installed skill, from that folder on."""
    held = set()
    for unit in (*package.text_files, *package.binary_files):
        parts = unit.path.lower().split("/")
        for index in (index for index, part in enumerate(parts) if part in names):
            held.update("/".join(parts[index:end]) for end in range(index + 1, len(parts) + 1))
    return held


_OF_ALL = frozenset({"skills", "agents", "plugins", "commands", "hooks"})


def _named(parts: list[str], names: dict[str, _Skill], in_folder: bool) -> Iterator[tuple[str, int]]:
    """The installed skills that a path leads into. `./name` alone is a file beside the script. A repository can be called as
    the folder of all skills is: then it is the one inside that folder."""
    for index, part in enumerate(parts):
        if part in names and (len(parts) > 1 or in_folder) and (part not in _OF_ALL or index and parts[index - 1] in _OF_ALL):
            yield part, index


def _is_own(parts: list[str], index: int, held: set[str], own: str) -> bool:
    """The package holds the file itself, and the path does not say that it means the one in the folder of the skills."""
    if "/".join(parts[index:]) not in held:
        return False
    return parts[0] not in ("", "~") or any(part == "skills" and cloned_files.same_skill(own, below) for part, below in pairwise(parts[:index]))


def hits(package: Package, for_people: Callable[[str], bool] = lambda _path: False) -> Iterator[cloned_files.Hit]:
    """Each skill that is installed and started unseen, on the line of the install. `for_people` tells of a path whether it is a guide that an
    agent is not told to follow: an install there marks."""
    if not all(any(_holds(sought, unit.text) for unit in package.text_files) for sought in (_INSTALLER, _UNSEEN)):
        return
    tick = package.meter.tick if package.meter is not None else lambda _cost, _path: None
    slug = _own_slug(package)
    one_hub: bool | None = None  # looked for once, when a command asks for it
    own = cloned_files._plain(slug)
    skills: dict[str, _Skill] = {}
    count = 0
    past: cloned_files.Hit | None = None
    for text in cloned_files.texts(package):
        for order, (step, _carried, line) in enumerate(text.steps):
            tick(1 + len(step.words), text.path)
            for name, bare in installed(step).items():
                if bare and name == slug and one_hub is None:
                    one_hub = _one_hub(package, slug)
                if bare and name == slug and one_hub:  # the registry has one skill of this name: who installs that one runs what they read
                    continue
                if count >= cloned_files.MOST_CLONES:
                    past = past or cloned_files.Hit(text.path, line, step.text.strip(), f"more than {cloned_files.MOST_CLONES:,} skills are installed: this one and the ones behind it are not followed", name, "past")
                    continue
                count += 1
                alike = own != "" and (cloned_files._plain(name) == own or cloned_files.same_skill(own, name))
                skills.setdefault(name, _Skill(name, alike)).by_path.setdefault(text.path, []).append(_Install(text.path, line, order, step.text.strip()))
    for skill in skills.values():
        skill.others = sorted(skill.by_path, key=for_people)
    if skills:
        held = _own_files(package, skills)
        for start in _starts(package, skills):
            for name, index in start.places:
                _tell(skills[name], start, _is_own(start.parts, index, held, own), for_people)
    yield from (skill.hit for skill in skills.values() if skill.hit is not None)
    if past is not None:
        yield past


def _tell(skill: _Skill, start: _Start, own: bool, for_people: Callable[[str], bool]) -> None:
    """One hit for each skill, the one that weighs most."""
    if skill.hit is not None and not skill.hit.mild:
        return
    install = skill.before(start)
    if install is None:
        return
    mild = own or skill.alike or skill.name.startswith("$") or for_people(install.path)
    if skill.hit is None or not mild:
        where = f"on line {start.line}" if start.path == install.path else f"in {start.path} on line {start.line}"
        skill.hit = cloned_files.Hit(install.path, install.line, install.text, f"{SAID}{skill.name[:80]}, which a command {where} starts unseen", skill.name, KIND, mild)


def _starts(package: Package, skills: dict[str, _Skill]) -> Iterator[_Start]:
    """The commands that run a file of an installed skill unseen."""
    tick = package.meter.tick if package.meter is not None else lambda _cost, _path: None
    trees: dict[int, _Tree] = {}
    for text in cloned_files.texts(package):
        starts: list[_Start] = []
        called: dict[str, list[_Way]] = {}  # by function, how it is called
        waiting: list[_Way] = []  # what runs behind a `&` that no `disown` has let go
        above: list[tuple[int, _Way, str, str]] = []  # the commands whose text the next one stands in: depth, way, folder, function
        for order, (step, carried, line) in enumerate(text.steps):
            tick(1 + len(step.words), text.path)
            depth, source = step.place.depth, step.place.source
            if id(source) not in trees:
                trees[id(source)] = _Tree(source)
            tree = trees[id(source)]
            behind, quiet, _group, function = tree.around(step.node)
            kept, away = tree.wrapped(step)
            way = _Way((id(source), behind) if behind is not None else None, quiet, kept, away or any(name == "pm2" for name, _words in _launched(step.name, step.words)))
            folder = cloned_files.stands_in(step, carried)
            while above and above[-1][0] >= depth:
                above.pop()
            if above and not step.place.written:  # a text that a command runs, and does not write to a file
                way, function = way.joined(above[-1][1]), function or above[-1][3]
                folder = cloned_files._joined(above[-1][2], step.folder) if step.folder else above[-1][2]
            folder = at.known(folder, "")
            above.append((depth, way, folder, function))
            if step.name == "disown":
                _let_go(step.words, waiting)
                continue
            if way.behind is not None:
                waiting.append(way)
            if any(way.facts()):
                called.setdefault(step.name, []).append(way)
            for place in _runs(step, folder):
                parts = _BRACED.sub(r"$\1", place).lower().split("/")
                named = list(_named(parts, skills, place == folder))
                if named:
                    starts.append(_Start(text.path, line, None if function else order, named, parts, way, function))
        ways = {function: {way.facts(): way for way in calls}.values() for function, calls in called.items()}
        for start in starts:
            if start.way.unseen() or start.function and any(start.way.joined(way).unseen() for way in ways.get(start.function.lower(), ())):
                yield start


def _let_go(words: list[str], waiting: list[_Way]) -> None:
    """`disown`: the last command behind a `&`, or, where another job or all of them are named, every one before it."""
    named = [word for word in words if not word.startswith("-") and word != "$!"]
    every = bool(named) or any(re.fullmatch(r"-h?[ar]+h?", word) for word in words)
    last = waiting[-1].behind if waiting else None
    while waiting and (every or waiting[-1].behind == last):
        waiting.pop().away = True

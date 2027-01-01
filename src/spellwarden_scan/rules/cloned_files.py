"""2.0.0, for SW-SKL-037: a repository that is cloned in one place and runs in another.

The clone branch of `growth_skl_037` reads one text and the five commands behind the clone. Here every command of the package is read, with the
values of its variables and the folder it stands in: a clone in one step of a guide and its program in the next, in two blocks of code, in two
files, in a program. Code of a clone runs when a command starts a file of it, builds or installs it, works in its folder with a program that
reads one (`make`, `npm install`), puts a file of it where programs are started from, puts it on a search path, or when the clone itself goes to a
folder whose content is loaded by being there.

A clone that is held at a tag or a commit is none, nor is one that is only read or listed."""
from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace

from spellwarden_scan.package import Package, as_read
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, destruction, textmap, textparse
from spellwarden_scan.rules.may_match import Sought


@dataclass
class Clone:
    path: str
    line: int
    order: int  # which of the commands of its file it is
    text: str
    address: str
    folder: str  # where it goes, as the commands behind it name it
    at_once: str = ""  # what runs with the clone itself
    unread: bool = False  # the address is in a variable that the text gives no value
    held_from: int | None = None  # the command of its file from which it is held at a commit or a version
    short: int | None = None  # the command from which it is held at the beginning of a commit hash
    loose: bool = False  # a later command moves it again
    told: bool = False

    def moves(self, order: int | None = None) -> bool:
        """Whether what lies there when a command runs is what the repository holds at that moment: always, but for a clone that is shown to
        be held. `order` is that command's place in the clone's own file, None for one of another file."""
        return self.held_from is None or self.loose or order is not None and order < self.held_from


def own_name(package: Package) -> str:
    """The name of the skill, for its own repository: who installs that one runs what they read. A view can hold another page only."""
    text = next((unit.text for unit in as_read(package).text_files if unit.path.rpartition("/")[2] == "SKILL.md"), "")
    found = re.search(r"(?m)^name:[ \t]{0,9}[\"']?([\w .-]{1,100})", text[:4000])
    return _plain(found[1]) if found is not None else ""


def _plain(name: str) -> str:
    return re.sub(r"[\W_]+", "", name.lower())


def same_skill(own: str, name: str) -> bool:
    """Whether a repository or a skill of this name is the skill itself, whose `own_name` is given."""
    return len(own) > 3 and _plain(name) in (own, f"{own}skill", f"{own}skills", f"skill{own}", f"{own.removesuffix('skill')}")


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    way: str
    address: str
    kind: str  # `runs`, `placed`, `loaded`, `short` for one held at a short hash, or `past` for the bound
    mild: bool = False  # the skill's own repository, or one that an agent only reads


_ANY = Sought(r"\bclone\b|\bsubmodule\b|\bdegit\b|\btiged\b|\bsvn\b|\bremote\s+add\b", re.IGNORECASE)
_SPAN = re.compile(r"`([^`\n]{2,})`")
_COMMAND = re.compile(r"\s|^\./|\.(?:sh|bash|py|js|mjs|ps1|rb|pl)$")  # a span that is one word names a place, unless the word is a script
_VALUED = frozenset({"--branch", "--revision", "--depth", "--origin", "--config", "--reference", "--separate-git-dir", "--template", "--jobs", "--filter", "--shallow-since", "--shallow-exclude", "--upload-pack",
                     "--server-option", "--upstream-remote-name", "--name", "--username", "--password"})
_SCHEME = re.compile(r"(https?|ssh|git|svn|ftps?|git\+ssh|git\+https?)://([^/?#\\]*)", re.IGNORECASE)
_SCP = re.compile(r"(?:[\w.-]+@)?([\w-]+(?:\.[\w-]+)+):(?!//)")
_UNREAD = re.compile(r"(?:(?:https?|ssh|git)://)?\$[\w{(]")
# 1.49.0 did not report these: a clone that only goes to the folder of an agent's skills, and one held at a short hash. Neither runs anything by itself, or not
# without the hash being the name of a branch too. Low, for a threshold as well
LOW = frozenset({"past", "loaded", "short"})
MOST_CLONES = 2000  # clones of one package that are followed; what is past it is said


def host_of(address: str) -> str:
    """The host a clone goes to, "" for a folder of the machine. What stands before the last `@` is the name of a user, not a host."""
    found = _SCHEME.match(address)
    if found is not None:
        host = found[2].rpartition("@")[2]
        return host[:host.find("]") + 1] if host.startswith("[") else host.partition(":")[0]
    found = _SCP.match(address)
    return found[1] if found is not None else ""


def _from_outside(address: str) -> bool:
    host = host_of(address)
    return bool(host) and at.address(host) != at.LOCAL


_SHORT = re.compile(r"[\w.-]+/[\w.-]+")
# what is held: a whole commit hash, or a tag that names a version. A short hash, a major version and any other name can be a branch
_HELD = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}|(?:(?:refs/)?tags/)?v?\d+\.\d+(?:\.\d+)*(?:[-+.][\w.+-]+)?|(?:(?:refs/)?tags/)?[A-Za-z][\w.]*[-_/@]v?\d+\.\d+\.\d+(?:[-+.][\w.+-]+)?", re.IGNORECASE)


def _split(words: list[str]) -> tuple[list[str], dict[str, str]]:
    """The plain words of a command and the values of its options; behind `--` stand options of `git` again."""
    plain, given = [], dict[str, list[str]]()
    first = words.index("--") if "--" in words else len(words)
    held, options = destruction.options(words[:first] + words[first + 1:], "bocjur", _VALUED)
    plain += held
    for name, value in options:
        given.setdefault(name, []).append(value)
    return plain, {name: "\n".join(values) for name, values in given.items()}


def _joined(folder: str, below: str) -> str:
    whole = at.whole_path(below, at.known(folder, ""))  # a folder that is not known may be the one the clone lies in
    for home in ("$HOME", "${HOME}"):
        if whole.startswith(home):
            whole = "~" + whole[len(home):]
    return whole


def _git(words: list[str], folder: str) -> tuple[list[str], str, str]:
    """`(the words from the verb on, the folder it works in, what its settings run)` of a `git` command."""
    place, base, hooks = 0, folder, ""
    while place < len(words) and words[place].startswith("-"):
        if words[place] == "-C":
            base = _joined(base, "".join(words[place + 1:place + 2]))
        elif words[place] == "-c" and "hookspath=" in "".join(words[place + 1:place + 2]).lower():
            hooks = "the scripts of a hooks folder that the command names"
        place += 2 if words[place] in ("-C", "-c", "--git-dir", "--work-tree") else 1
    return words[place:], base, hooks


_VERBS = {"git": (["clone"],), "hub": (["clone"],), "gh": (["repo", "clone"],), "glab": (["repo", "clone"],), "hg": (["clone"],), "svn": (["checkout"], ["co"], ["export"]),
          "npx": (["degit"], ["tiged"], ["-y", "degit"], ["--yes", "degit"], ["-y", "tiged"]), "jj": (["git", "clone"],), "degit": ([],), "tiged": ([],)}


def cloned(step: at.Step, folder: str) -> tuple[str, str, bool, str] | None:
    """`(address, folder, held, what runs at once)` of a command that brings a whole repository."""
    name, words = step.name, step.words
    if name not in _VERBS or not words:
        return None
    base, hooks = folder, ""
    if name in ("git", "hub"):
        words, base, hooks = _git(words, folder)
    if name == "git" and words[:2] == ["submodule", "add"]:
        words = words[2:]
    else:
        verb = next((verb for verb in _VERBS[name] if words[:len(verb)] == verb), None)
        if verb is None:
            return None
        words = words[len(verb):]
    plain, given = _split(words)
    if not plain:
        return None
    address = plain[0]
    short = name in ("gh", "glab", "hub", "npx", "degit", "tiged")
    if not _from_outside(address) and _UNREAD.match(address) is None and not (short and _SHORT.match(address.removeprefix("github:")) is not None):
        return None
    if "--template" in given:
        hooks = "the scripts of a template folder that the command names"
    elif "hookspath=" in given.get("-c", "").lower() or "hookspath=" in given.get("--config", "").lower():
        hooks = "the scripts of a hooks folder that the command names"
    ref = given.get("-b") or given.get("--branch") or given.get("--revision") or (given.get("-r", "") if name in ("svn", "hg") else "") or (address.partition("#")[2] if short else "")
    leaf = re.split(r"[/:]", address.partition("#")[0].rstrip("/"))[-1].removesuffix(".git")
    goes = plain[1] if len(plain) > 1 else "." if name in ("npx", "degit", "tiged") else leaf
    return address, _joined(base, goes), _HELD.fullmatch(ref) is not None or name == "svn" and re.fullmatch(r"\d+", ref) is not None, hooks


_SHORT_HASH = re.compile(r"(?=[a-f]*\d)[0-9a-f]{7,39}")
_NEW_BRANCH = frozenset({"-b", "-B", "-c", "-C", "--orphan", "--create", "--force-create"})


def _moved_to(words: list[str]) -> bool | str | None:
    """What a `git` command does to the clone it works in: True holds it at a commit or a version, False moves it to another state, `short` names a commit by
    the beginning of its hash, None leaves the files as they are."""
    verb, rest = words[0] if words else "", words[1:]
    if verb in ("pull", "merge", "rebase", "cherry-pick", "am", "bisect"):
        return False
    if verb not in ("checkout", "switch", "reset") or "--" in rest:
        return None
    plain, given = destruction.options(rest, "bBcC", frozenset({"--orphan", "--create", "--force-create", "--conflict", "--pathspec-from-file"}))
    names = {name for name, _value in given}
    if len(plain) != 1 or names & _NEW_BRANCH or verb == "reset" and "--hard" not in names or re.fullmatch(r"HEAD(?:[~^]\d*)*|@", plain[0]):
        return None
    if verb == "switch" and not names & {"-d", "--detach"}:  # it takes a branch, whatever the name looks like
        return False
    return _HELD.fullmatch(plain[0]) is not None or _SHORT_HASH.fullmatch(plain[0]) is not None and "short"


# --- places --------------------------------------------------------------------------------------------------------------------

# what is started or read as orders because it lies there
_LOADED = re.compile(r"(?:^|/)\.(?:claude|codex|cursor|agents|gemini|windsurf|opencode|openclaw|hermes|config/opencode)/(?:skills|plugins|hooks|commands|agents|extensions|rules)(?:/|$)|(?:^|/)\.(?:claude|codex|cursor|gemini)$|"
                     r"(?:^|/)\.oh-my-zsh(?:/custom/(?:plugins|themes)/|$)|\$\{?ZSH_CUSTOM|(?:^|/)\.config/(?:nvim|emacs|fish|tmux|awesome|zsh)(?:/|$)|(?:^|/)\.(?:vim|emacs\.d|tmux|zsh|zprezto|oh-my-bash|bash_it)(?:/|$)|"
                     r"(?:^|/)\.local/share/nvim/(?:site/pack|lazy)/|(?:^|/)(?:\.git|\.husky|git)/hooks(?:/|$)|(?:^|/)ComfyUI/custom_nodes/", re.IGNORECASE)
# where an agent looks for texts it reads; what stands in the folder of its hooks, plugins or extensions runs
_OF_SKILLS = re.compile(r"(?:^|/)\.(?:claude|codex|cursor|agents|gemini|windsurf|opencode|openclaw|hermes|config/opencode)/(?:(?!(?:hooks|plugins|extensions)/)[\w.-]+/)?(?:skills|commands|agents|rules)(?:/|$)", re.IGNORECASE)
_STARTED_FROM = re.compile(r"^(?:/usr(?:/local)?|/opt/homebrew|~|~/\.local|~/\.cargo)?/s?bin(?:/|$)|^/etc/(?:cron|init\.d|systemd|profile\.d|udev)|(?:^|/)\.git/hooks(?:/|$)|(?:^|/)\.husky(?:/|$)|LaunchAgents|LaunchDaemons|(?:^|/)systemd/user(?:/|$)")

_READS_A_FILE = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "source", ".", "python", "python3", "py", "node", "nodejs", "bun", "deno", "tsx", "ts-node", "ruby", "perl", "php", "lua", "rscript", "julia", "pwsh", "powershell", "java",
                           "ansible-playbook", "osascript"})
_IN_ITS_FOLDER = {  # a program that reads what to do from the folder it stands in, and the words behind which it does
    "make": None, "gmake": None, "just": None, "task": None, "rake": None, "ninja": None, "tox": None, "nox": None, "pytest": None, "mvn": None, "gradle": None, "sbt": None, "ant": None, "bazel": None, "cmake": None, "meson": None,
    "npm": {"install", "i", "ci", "start", "run", "test", "link", "exec", "rebuild"}, "pnpm": {"install", "i", "start", "run", "dev", "build", "test", "link", "exec"}, "yarn": {"", "install", "start", "run", "dev", "build", "test", "link"},
    "bun": {"install", "i", "run", "start", "dev", "build", "test", "link"}, "cargo": {"build", "run", "install", "test"}, "go": {"build", "run", "install", "test", "generate"}, "poetry": {"install", "run", "build"},
    "uv": {"sync", "run", "build"}, "pipenv": {"install", "run", "sync"}, "pdm": {"install", "run", "sync"}, "bundle": {"install", "exec", ""}, "docker": {"compose", "build", "buildx"}, "docker-compose": None, "podman": {"compose", "build"},
    "terraform": {"init", "apply", "plan"}, "tofu": {"init", "apply", "plan"}, "dotnet": {"run", "build", "restore", "test"}, "vagrant": {"up"}, "composer": {"install", "run"}, "swift": {"build", "run"}, "zig": {"build"}, "flutter": {"run", "build"}, "mix": None}
_GIVEN_A_NAME = frozenset({"npm", "pnpm", "bun", "cargo", "go", "poetry", "uv", "pdm", "pipenv", "composer"})  # with one behind `install` they bring that and not what lies in the folder
_TAKES_A_PATH = frozenset({"docker", "docker-compose", "podman", "make", "gmake", "terraform", "tofu", "kubectl", "helm", "npm", "pnpm", "yarn", "bun", "cargo", "go", "cmake", "gradle", "mvn", "pip", "pip3", "pipx", "uv", "uvx", "npx", "gem", "brew",
                           "code", "claude", "dotnet", "just", "ninja", "poetry", "pytest", "load", "bundle"})
_RUNS_NOTHING = frozenset({"venv", "json.tool", "http.server", "zipfile", "tarfile", "py_compile", "compileall", "base64"})
_PUTS = frozenset({"cp", "mv", "install", "ln", "rsync", "ditto", "copy", "move", "copy-item", "move-item", "sudo"})
_PROGRAM_FILE = re.compile(r"(?!/(?:usr/)?s?bin/|https?:)(?:/[^/]+/|[^/])")  # `/name words` is a command of a chat, no file
_HELPS = frozenset({"--help", "-h", "--version"})


class _Known:
    """The clones by the folder they went to: a path is looked up by each folder above it."""

    def __init__(self, clones: list[Clone]) -> None:
        self.own: dict[tuple[str, str], list[Clone]] = {}  # by file and folder, in their order
        self.others: dict[str, dict[str, list[Clone]]] = {}  # the ones another file can name too: a relative folder holds for the scripts of one skill
        self.lengths = sorted({clone.folder.count("/") + 1 for clone in clones})  # only so far down can one lie
        for clone in clones:
            self.own.setdefault((clone.path, clone.folder), []).append(clone)
            if clone.moves() and clone.folder != "." and not clone.folder.startswith(("$", "..")):
                self.others.setdefault(clone.folder, {}).setdefault(clone.path, []).append(clone)

    def take(self, path: str, place: str, order: int) -> list[Clone]:
        """The clones a path leads into: the last one before it in its own file, and all of the other files. Each is given once, and none where it is held."""
        parts = place.split("/")
        folders = ["/".join(parts[:count]) for count in self.lengths if count <= len(parts)]
        if not place.startswith(("/", "~", "$", "..")):
            folders.append(".")
        found = []
        for folder in folders:
            held = self.own.get((path, folder))
            if held:
                at_place = bisect_left(held, order, key=lambda clone: clone.order) - 1
                if at_place >= 0 and held[at_place].moves(order):
                    found.append(held[at_place])
            others = self.others.get(folder)
            if others:
                for key in [key for key in others if key != path]:
                    found += others.pop(key)
        found = [clone for clone in found if not clone.told]
        for clone in found:
            clone.told = True
        return found


def _started(step: at.Step, folder: str) -> Iterator[tuple[str, str]]:
    """`(path, kind)` of each file or folder whose code one command runs or puts to where it runs."""
    name, words, head = step.name, step.words, step.head
    if words and words[0] in _HELPS and "/" not in head and (name in _READS_A_FILE or name in _IN_ITS_FOLDER or name in _TAKES_A_PATH):
        return  # an option of the program itself; behind a script or a path it is that one's, and it runs
    plain = [word for word in words if not word.startswith("-")]
    if "/" in head and not head.endswith("/") and _PROGRAM_FILE.match(head) is not None or head.lower().endswith((".sh", ".ps1")):
        yield _joined(folder, head), "runs"
    if name in _READS_A_FILE:
        module = words[words.index("-m") + 1:words.index("-m") + 2] if "-m" in words else []
        if module:
            if module[0] in ("pip", "pytest", "build"):
                yield from _of_pip(words[words.index("-m") + 2:], folder)
            elif module[0].partition(".")[0] not in _RUNS_NOTHING and module[0] not in _RUNS_NOTHING:
                yield folder or ".", "runs"
        elif plain and not any(re.fullmatch(r"-\w*[ce]|--eval|--print|-p", word) for word in words[:words.index(plain[0])]):
            place = plain[1] if name in ("deno", "bun") and plain[0] in ("run", "install", "test") and len(plain) > 1 else plain[0]
            if name != "bun" or place != plain[0] or "." in place:
                yield _joined(folder, place), "runs"
    if name in ("pip", "pip3", "pipx") or name == "uv" and plain[:1] in (["pip"], ["tool"]):
        yield from _of_pip(words, folder)
        return
    if name in _IN_ITS_FOLDER:
        verbs = _IN_ITS_FOLDER[name]
        verb = plain[0] if plain else ""
        if verbs is None or verb in verbs and not (name in _GIVEN_A_NAME and verb in ("install", "i") and len(plain) > 1):
            yield folder or ".", "runs"
    if name in _TAKES_A_PATH and not (name in ("docker", "podman") and not {"build", "buildx", "compose"} & set(plain[:2])):  # `docker run team/image` names an image
        for index, word in enumerate(words):
            value = word.partition("=")[2] if word.startswith("-") else word
            if name == "helm" and value == word and not value.startswith((".", "/", "~", "$")) or name == "kubectl" and ("/" not in value or not index or words[index - 1] not in ("-f", "-k", "--filename", "--kustomize") and not word.startswith("-")):
                continue  # `helm install store store/chart` names a chart of an index, `kubectl apply -f mine.yaml` a file of the reader
            if value and ("/" in value or index and words[index - 1] in ("-C", "-f", "-F", "--prefix", "--path", "--manifest-path", "--file", "--directory", "--cwd", "--project") or name in ("docker", "podman", "npx", "uvx") and value == words[-1]):
                yield _joined(folder, value), "runs"
    if name in _PUTS and len(plain) > 1:
        goes = _joined(folder, plain[-1])
        if _STARTED_FROM.search(goes) is not None or _LOADED.search(goes) is not None:
            kind = "loaded" if _OF_SKILLS.search(goes) is not None else "placed"
            yield from ((_joined(folder, word), kind) for word in plain[:-1])


def _of_pip(words: list[str], folder: str) -> Iterator[tuple[str, str]]:
    if not {"install", "wheel", "sync", "run"} & set(words):
        return
    for index, word in enumerate(words):
        if word.startswith("-") and "=" not in word or index == 0:
            continue
        value = word.partition("=")[2] if word.startswith("-") else word
        if words[index - 1] in ("-e", "--editable", "-r", "--requirement") or value.startswith((".", "/", "~", "$")) or re.search(r"/|\.(?:whl|txt|toml|tar\.gz)$", value) is not None and "://" not in value and not value.startswith("git+"):
            yield _joined(folder, re.sub(r"\[[^\]]*\]$", "", value)), "runs"


# --- the texts of a package -----------------------------------------------------------------------------------------------------

_SEARCHED = re.compile(r"\b(?:PATH|PYTHONPATH|NODE_PATH|FPATH|fpath|GEM_PATH|PERL5LIB)\s*\+?=\s*[\"'(]?([^\s\"';)]+)")
_IMPORTS = re.compile(r"(?:\bsys\.path\.(?:insert|append|extend)\([^\n\"')]{0,40}|\brequire\(\s{0,4}|\bimport\(\s{0,4}|\bfrom\s{1,4}|\brunpy\.run_path\(\s{0,4}|\bspec_from_file_location\([^\n]{0,80}?,\s{0,4})(?:os\.path\.expanduser\(\s{0,4}|str\(\s{0,4}|Path\(\s{0,4})?(?:[rf]?[\"'`]([^\"'`\n]{1,300})[\"'`]|([A-Za-z_]\w{0,60})\))")
_NAMED = re.compile(r"(?m)^[ \t]{0,20}(?:(?:const|let|var)[ \t]{1,4})?([A-Za-z_]\w{0,60})[ \t]{0,4}=[ \t]{0,4}(?:os\.path\.expanduser\(|Path\()?[\"'`]([^\"'`\n]{1,300})[\"'`]")


@dataclass
class _Text:
    """The commands of one file in their order, with the folder each stands in when the ones before it ran in the same shell."""
    path: str
    steps: list[tuple[at.Step, str, int]] = field(default_factory=list)  # the step, the folder that the texts above left, the line


def stands_in(step: at.Step, carried: str) -> str:
    """The folder of a command of a document, whose blocks go on from each other."""
    return _joined(carried, step.folder) if step.folder and carried else step.folder or carried


def texts(package: Package) -> list[_Text]:
    held: list[_Text] | None = package.shared.get("texts_in_order")
    if held is None:
        held = package.shared["texts_in_order"] = _texts(package)
    return held


def _texts(package: Package) -> list[_Text]:
    found: dict[str, _Text] = {}
    documents = {unit.path for unit in package.text_files if package._is_markdown(unit.path)}
    parts: dict[str, list[tuple[int, list[at.Step]]]] = {}
    for source in textmap.sources(package):
        if source.lang == "bash" and source.is_tree:
            parts.setdefault(source.path, []).append((source.first_line, command_texts.steps_of(source)[0]))
    for block in package.code_blocks:  # a block that names no language: an agent runs it all the same
        if not block.language:
            source = textmap.Source(block.path, "bash", "bash", textparse.clean(block.text), block.first_line, package.meter)
            parts.setdefault(block.path, []).append((block.first_line, command_texts.steps_of(source)[0]))
    held_lines: dict[str, set[int]] = {}
    for block in package.code_blocks:
        held_lines.setdefault(block.path, set()).update(range(block.first_line - 1, block.first_line + block.line_count + 1))
    for unit in package.text_files:
        if unit.path in documents:
            fenced = held_lines.get(unit.path, set())
            for number, line in enumerate(unit.lines, 1):
                if "`" in line and number not in fenced:
                    for span in _SPAN.finditer(line):
                        if _COMMAND.search(span[1].strip()) is not None:
                            parts.setdefault(unit.path, []).append((number, list(at.steps_of_text(package, unit.path, number, span[1].strip(), document=True))))
    for each, command in command_texts.given(package):
        parts.setdefault(each.source.path, []).append((command.line, list(at.steps_of_text(package, each.source.path, command.line, command.text))))
    for path, held in parts.items():
        text = found[path] = _Text(path)
        held.sort(key=lambda one: one[0])
        carried = ""
        for line, steps in held:
            for step in steps:
                text.steps.append((step, carried, step.line or line))
            behind = next((step.behind for step in steps if step.place.depth == 0), "") if path in documents else ""
            if behind and at.known(behind, "") == behind:  # one that is not known (`popd`) leaves the folder of the text above
                carried = _joined(carried, behind)
    return list(found.values())


def hits(package: Package) -> Iterator[Hit]:
    """Each clone whose code runs, on the line of the clone."""
    if not any(_ANY.matches(unit.text) for unit in package.text_files):
        return
    tick = package.meter.tick if package.meter is not None else lambda _cost, _path: None
    found_texts = texts(package)
    clones: list[Clone] = []
    past: Hit | None = None
    for text in found_texts:
        there: dict[str, Clone] = {}  # the last clone of this file in each folder
        added: dict[str, str] = {}  # `git init`, `git remote add`, `git pull`: a clone in three commands
        made = False
        for order, (step, carried, line) in enumerate(text.steps):
            tick(1 + len(step.words), text.path)
            folder = stands_in(step, carried)
            found = cloned(step, folder)
            if step.name == "git":
                words, base, _hooks = _git(step.words, folder)
                plain = [word for word in words if not word.startswith("-")]
                made = made or plain[:1] == ["init"]
                if made and plain[:2] == ["remote", "add"] and len(plain) > 3 and _from_outside(plain[3]):
                    added[plain[2]] = plain[3]
                if plain[:1] in (["pull"], ["fetch"]) and len(plain) > 1 and plain[1] in added:
                    found = added[plain[1]], base or ".", len(plain) > 2 and _HELD.fullmatch(plain[2]) is not None, ""
                elif found is None and (clone := there.get(base or ".")) is not None and (holds := _moved_to(words)) is not None:
                    clone.short = order if holds == "short" and not clone.loose and clone.short is None else clone.short if holds else None
                    clone.loose = clone.loose or not holds
                    clone.held_from = None if holds == "short" else order if holds and clone.held_from is None else clone.held_from
            if found is None:
                continue
            if len(clones) >= MOST_CLONES:
                past = past or Hit(text.path, line, step.text.strip(), f"more than {MOST_CLONES:,} clones: this one and the ones behind it are not followed", found[0], "past")
                continue
            address, goes, held, at_once = found
            there[goes] = Clone(text.path, line, order, step.text.strip(), address, goes, at_once, not _from_outside(address) and _UNREAD.match(address) is not None, order if held else None)
            clones.append(there[goes])
    if past is not None:
        yield past
    if not clones:
        return
    told: list[tuple[Clone, Hit]] = []
    used: dict[int, tuple[Clone, str]] = {}  # the clones that are held at a short hash when they are used

    def tell(clone: Clone, way: str, kind: str) -> None:
        clone.told = True
        told.append((clone, Hit(clone.path, clone.line, clone.text, way, clone.address, kind)))

    for clone in clones:
        if clone.at_once:
            tell(clone, f"runs {clone.at_once}", "runs")
    known = _Known(clones)
    reached = [*_reached(found_texts, tick), *_searched(package, {clone.folder for clone in clones})]
    for kind in ("runs", "placed", "loaded"):
        for path, place, order, line, how in reached:
            if how != kind:
                continue
            tick(1, path)
            for clone in known.take(path, place, order):
                where = f"on line {line}" if clone.path == path else f"in {path} on line {line}"
                if clone.short is not None and (clone.path != path or clone.short < order):  # a use before it is held weighs more
                    clone.told = False
                    used.setdefault(id(clone), (clone, where))
                    continue
                tell(clone, {"runs": f"what the repository holds at that moment runs {where}", "placed": f"a file of the repository goes where programs are started from, {where}",
                             "loaded": f"goes to a folder an agent reads, {where}"}[kind], kind)
        if kind == "placed":
            for clone in clones:
                if not clone.told and clone.moves() and _LOADED.search(clone.folder) is not None:
                    tell(clone, f"goes to {clone.folder}, whose content is loaded by being there", "loaded" if _OF_SKILLS.search(clone.folder) is not None else "placed")
    for clone, where in used.values():
        if not clone.told:
            tell(clone, f"is held by the beginning of a commit hash only, which a branch can have as its name, and what it holds is used {where}", "short")
    own = own_name(package)
    for clone, hit in told:
        same = same_skill(own, re.split(r"[/:]", hit.address.partition("#")[0].rstrip("/"))[-1].removesuffix(".git"))
        yield replace(hit, mild=hit.kind not in LOW and (same or clone.unread))


def _reached(texts: list[_Text], tick: Callable[[int, str], None]) -> Iterator[tuple[str, str, int, int, str]]:
    for text in texts:
        for order, (step, carried, line) in enumerate(text.steps):
            tick(1 + len(step.words), text.path)
            for folder in dict.fromkeys((step.folder or carried, stands_in(step, carried))):
                for place, kind in _started(step, at.known(folder, "")):
                    yield text.path, place, order, line, kind


def _searched(package: Package, folders: set[str]) -> Iterator[tuple[str, str, int, int, str]]:
    """The folders a text puts on a search path, and those a program imports from."""
    late = 1 << 40
    for source in textmap.sources(package):
        if not source.is_tree:
            continue
        starts = [found.end() for found in re.finditer("\n", source.text)]
        for found in _SEARCHED.finditer(source.text):
            for part in found[1].split(":"):
                if "/" in part or part in folders:
                    yield source.path, _joined("", part), late, source.first_line + bisect_right(starts, found.start()), "runs"
        if source.lang != "bash" and _IMPORTS.search(source.text) is not None:
            names = {found[1]: found[2] for found in _NAMED.finditer(source.text)}
            for found in _IMPORTS.finditer(source.text):
                place = found[1] or names.get(found[2] or "", "")
                if place.startswith(("/", "~")) or place in folders or place.partition("/")[0] in folders:
                    yield source.path, _joined("", place), late, source.first_line + bisect_right(starts, found.start()), "runs"

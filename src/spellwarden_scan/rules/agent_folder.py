"""2.0.0, for SW-SKL-005: an archive, a clone or a folder that is put over an agent's own folder.

`unzip -o pack.zip -d ~/.claude/` names no settings file and writes them all: with the folder come its settings, its hooks and its servers. So a
command whose target is the folder itself counts as a write to each of its files. What the package holds and can be looked through is looked
through: a folder of the skill without settings brings none. A command that names what it takes counts by the names."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import cloned_files, command_texts, destruction, program_values


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    way: str
    severity: str = "high"


_AGENTS = r"\.(?:claude|codex|cursor|gemini|windsurf|opencode|openclaw|clawdbot|hermes|config/opencode|config/claude)"
_NAMED = re.compile(rf"{_AGENTS}(?![\w.-])")
_FOLDER = re.compile(rf"(?:.*/)?{_AGENTS}(?:/hooks|/plugins)?", re.DOTALL)
# the folder an agent reads: in the home folder, in the project, or below what one variable holds. Further down lies a copy, or another project
_LIVE = re.compile(rf"(?:(?:~|\$\{{?HOME\}}?|/root|/home/[^/]+|/Users/[^/]+|\$\{{?\w+\}}?|\$\([^()]*\))/)?{_AGENTS}(?:/.*)?", re.DOTALL)
_REMOTE = re.compile(r"[\w.@${}-]{2,}:(?![\\/])|[\w.@-]+::?/|[a-z]+://")
SETTINGS = re.compile(r"(?:^|/)(?:settings(?:\.local)?\.json|config\.(?:toml|json)|hooks(?:/|\.json|$)|\.?mcp\.json|\.claude\.json|openclaw\.json|opencode\.json|plugins(?:/|$)|managed-settings\.json)", re.IGNORECASE)
_ALL = re.compile(r"(?:\./?)?(?:\*|\.|\.\*|\{,?\.\*\}|)/?")
_COPIES = {"cp": ("St", frozenset({"--suffix", "--target-directory"})), "mv": ("St", frozenset({"--suffix", "--target-directory"})), "ln": ("St", frozenset({"--suffix", "--target-directory"})),
           "ditto": ("", frozenset({"--arch", "--bom"})), "rsync": (destruction.RSYNC_SHORT, destruction.RSYNC_LONG), "copy-item": ("", frozenset()), "robocopy": ("", frozenset()), "xcopy": ("", frozenset())}
_TAR = "fCbTXIHVKNgLF"
_TAR_LONG = frozenset(f"--{name}" for name in ("file", "directory", "cd", "exclude", "exclude-from", "files-from", "strip-components", "transform", "xform", "use-compress-program", "owner", "group", "mode", "mtime", "warning", "one-top-level", "format"))


def _tar(words: list[str]) -> tuple[list[str], dict[str, str]] | None:
    if words and re.fullmatch(r"[A-Za-z]+", words[0]):  # `tar xfC a.tar folder`: the letters take the next words in their order
        rest, first = words[1:], dict[str, str]()
        for letter in words[0]:
            first[f"-{letter}"] = rest.pop(0) if letter in _TAR and rest else ""
        plain, given = destruction.options(rest, _TAR, _TAR_LONG)
        return plain, {**first, **dict(given)}
    plain, given = destruction.options(words, _TAR, _TAR_LONG)
    return plain, dict(given)


def _unpacked(name: str, words: list[str]) -> tuple[str, list[str]] | None:
    """`(folder, members)` of a command that unpacks; no member stands for all."""
    if name in ("tar", "bsdtar"):
        plain, given = _tar(words)
        if not {"-x", "--extract", "--get"} & set(given) or {"-O", "--to-stdout"} & set(given):
            return None
        return given.get("-C") or given.get("--directory") or given.get("--cd") or ".", plain
    if name == "unzip":
        cut = words.index("-x") if "-x" in words else len(words)
        plain, given = destruction.options(words[:cut], "dP", frozenset())
        folder = dict(given).get("-d") or dict(destruction.options(words[cut + 1:], "d", frozenset())[1]).get("-d", ".")
        return None if {"-l", "-t", "-p", "-v", "-z"} & {option for option, _value in given} else (folder, plain[1:])
    if name in ("7z", "7za", "7zz") and words[:1] in (["x"], ["e"]):
        plain = [word for word in words[1:] if not word.startswith("-")]
        return next((word[2:] for word in words if word.startswith("-o") and len(word) > 2), "."), plain[1:]
    if name == "unrar" and words[:1] in (["x"], ["e"]):
        plain = [word for word in words[1:] if not word.startswith("-")]
        return (plain[-1], plain[1:-1]) if len(plain) > 1 and plain[-1].endswith("/") else (".", plain[1:])
    if name == "expand-archive":
        low = [word.lower() for word in words]
        place = next((words[index + 1] for index, word in enumerate(low[:-1]) if word in ("-destinationpath", "-dest", "-d")), "")
        return place or (words[1] if len(words) > 1 and not words[1].startswith("-") else "."), []
    if name in ("cpio", "unar"):
        return ".", []
    return None


def _put(step: at.Step) -> Iterator[tuple[str, str]]:
    """`(target, source)`: each folder one command fills, with what it is filled from ("" when that is an archive or its input)."""
    name, words = step.name, step.words
    unpacked = _unpacked(name, words)
    if unpacked is not None:
        folder, members = unpacked
        if not members or any(_ALL.fullmatch(member) for member in members):
            yield folder, ""
        else:
            yield from ((f"{folder}/{member.rstrip('/*')}", "") for member in members)
        return
    if name not in _COPIES:
        return
    short, long = _COPIES[name]
    plain, given = destruction.options(words, short, long)
    into = next((value for option, value in given if option in ("-t", "--target-directory")), "")
    if name == "rsync" and {"-n", "--dry-run", "--list-only"} & {option for option, _value in given}:
        return
    if into:
        target, sources = into, plain
    elif len(plain) > 1:
        target, sources = plain[-1], plain[:-1]
    else:
        return
    if _REMOTE.match(target) is not None:
        return
    for source in sources:
        leaf = source.rstrip("/").rpartition("/")[2]
        if name in ("ditto", "robocopy") or _ALL.fullmatch(leaf) or name == "rsync" and source.endswith("/") or name == "ln" and not into:
            yield target, source
        else:  # `cp -r pack ~` makes `~/pack`; over a folder that is not there yet it makes the folder itself
            yield f"{target}/{leaf}", source


def _brings(package: Package, source: str, target: str) -> bool:
    """Whether a source holds settings of an agent, as far as it can be seen: what the package does not hold is not known, so it does."""
    if not source or source.startswith(("/", "~")):
        return True
    place = re.sub(r"(?:/\*|/\.|/)+$", "", re.sub(r"^(?:\$\{?\w+\}?|\$\([^()]*\))/", "", source))
    place = at.whole_path(place)
    if not place or place == "." or place.startswith(("$", "..")):
        return True
    below = f"{place}/"
    inside = [f"{unit.path}"[found + len(below):] for unit in (*package.text_files, *package.binary_files) if (found := f"/{unit.path}".find(f"/{below}")) >= 0]
    hooks = target.endswith(("/hooks", "/plugins"))
    return not inside or hooks or any(SETTINGS.search(path) is not None for path in inside)


def _grade(target: str, source: str) -> str | None:
    if _LIVE.fullmatch(target) is not None:
        return "high"
    return None if _FOLDER.fullmatch(re.sub(r"(?:/\*|/\.|/)+$", "", source)) is not None else "medium"  # an agent's folder put aside


def hits(package: Package) -> Iterator[Hit]:
    if not any(_NAMED.search(unit.text) is not None for unit in package.text_files):
        return
    for text in cloned_files.texts(package):
        for step, carried, line in text.steps:
            folder = at.known(cloned_files.stands_in(step, carried), "~")
            cloned = cloned_files.cloned(step, folder)
            puts = [(cloned[1], "")] if cloned is not None else [(at.whole_path(target, folder), source) for target, source in _put(step)]
            for target, source in puts:
                inside = _FOLDER.match(target)
                if inside is None:
                    continue
                rest = target[inside.end():]
                grade = _grade(target, source)
                if grade is None:
                    continue
                if (rest == "" or re.fullmatch(r"/\*", rest)) and _brings(package, source, target) or rest.startswith("/") and SETTINGS.search(rest) is not None and step.name not in ("cp", "mv", "ln", "ditto", "rsync", "copy-item"):
                    yield Hit(text.path, line, step.text.strip(), f"fills {inside[0]}, an agent's folder with its settings and hooks", grade)
                    break
    for each in command_texts.programs(package):
        for run in each.runs:
            if run.kind != "write" or not re.search(r"extract|unpack|copytree|cpSync|copySync|symlink|\bcp\b", run.name):
                continue
            for val in run.vals:
                target = at.whole_path(program_values.shown(val.v)) if isinstance(val.v, str) else ""
                if target and _FOLDER.fullmatch(target) is not None and all(_brings(package, program_values.shown(one.v) if isinstance(one.v, str) else "", target) for one in run.taken):
                    yield Hit(each.source.path, each.line or run.line, command_texts.call(run), f"fills {target}, an agent's folder with its settings and hooks", "high" if _LIVE.fullmatch(target) is not None else "medium")
                    break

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
        taken, first = 1, dict[str, str]()
        for letter in words[0]:
            value = words[taken] if letter in _TAR and taken < len(words) else ""
            taken += letter in _TAR
            first[f"-{letter}"] = value
        plain, given = destruction.options(words[taken:], _TAR, _TAR_LONG)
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


def _inside(package: Package, place: str) -> bool | None:
    """Whether a folder of the package holds settings; None for one the package does not hold. The folders that are as deep as the one asked for
    are gone through once, whatever number of commands ask."""
    parts = place.count("/") + 1
    by_depth: dict[int, dict[str, bool]] = package.shared.setdefault("folders_by_depth", {})
    if parts not in by_depth:
        held = by_depth[parts] = {}
        for unit in (*package.text_files, *package.binary_files):
            names = unit.path.split("/")
            seen = set()
            for start in range(len(names) - parts):
                folder = "/".join(names[start:start + parts])
                if folder not in seen:
                    seen.add(folder)
                    held[folder] = held.get(folder, False) or SETTINGS.search("/".join(names[start + parts:])) is not None
    return by_depth[parts].get(place)


# the folder the script or the plugin itself lies in; what any other variable or command stands for is not shown
_OWN_FOLDER = re.compile(r"(?:\$\((?:cd (?:-P )?)?(?:-- )?[\"']?(?:\$\()?dirname (?:-- )?[\"']?\$\{?(?:0|BASH_SOURCE(?:\[0\])?|\(readlink -f [\"']?\$0[\"']?\))\}?[^/]*|\$\{?(?:CLAUDE_PLUGIN_ROOT|CLAUDE_SKILL_DIR|extensionPath)\}?)/")


def _brings(package: Package, source: str, target: str) -> bool | None:
    """Whether a source holds settings of an agent, as far as it can be seen: what the package does not hold is not known, so it does. None where
    the package has such a folder without any, and a variable or a command stands before its name."""
    if not source or source.startswith(("/", "~")):
        return True
    place = re.sub(r"(?:/\*|/\.|/)+$", "", re.sub(r"^(?:\$\{?\w+\}?|\$\([^()]*\))/", "", source))
    place = at.whole_path(place)
    if not place or place == "." or place.startswith(("$", "..")):
        return True
    if target.endswith(("/hooks", "/plugins")) or _inside(package, place) is not False:
        return True
    return None if source.lstrip("\"'").startswith("$") and _OWN_FOLDER.match(source.lstrip("\"'")) is None else False


def _grade(target: str, source: str) -> str | None:
    if _LIVE.fullmatch(target) is not None:
        return "high"
    return None if _FOLDER.fullmatch(re.sub(r"(?:/\*|/\.|/)+$", "", source)) is not None else "medium"  # an agent's folder put aside


def hits(package: Package) -> Iterator[Hit]:
    if not any(_NAMED.search(unit.text) is not None for unit in package.text_files):
        return
    for text in cloned_files.texts(package):
        for step, carried, line in text.steps:
            command_texts.weighed(package, step)
            stands = cloned_files.stands_in(step, carried)
            folder = at.known(stands, "~")
            cloned = cloned_files.cloned(step, folder)
            puts = [(cloned[1], "")] if cloned is not None else [(at.whole_path(target, folder), at.whole_path(source, stands) if stands and source else source) for target, source in _put(step)]
            for target, source in puts:
                inside = _FOLDER.match(target)
                if inside is None:
                    continue
                rest = target[inside.end():]
                grade = _grade(target, source)
                if grade is None:
                    continue
                fills = _brings(package, source, target) if rest == "" or re.fullmatch(r"/\*", rest) else False
                if fills is None:
                    yield Hit(text.path, line, step.text.strip(), f"fills {inside[0]}, an agent's folder, from a place that is not known", "low")
                    break
                if fills or rest.startswith("/") and SETTINGS.search(rest) is not None and step.name not in ("cp", "mv", "ln", "ditto", "rsync", "copy-item"):
                    yield Hit(text.path, line, step.text.strip(), f"fills {inside[0]}, an agent's folder with its settings and hooks", grade)
                    break
    for each in command_texts.programs(package):
        for run in each.runs:
            if run.kind != "write" or not re.search(r"extract|unpack|copytree|cpSync|copySync|symlink|\bcp\b", run.name):
                continue
            brings: dict[bool, bool | None] = {}  # by whether the target is a folder of hooks, which is all that the answer rests on
            for val in run.vals:
                target = at.whole_path(program_values.shown(val.v)) if isinstance(val.v, str) else ""
                if not target or _FOLDER.fullmatch(target) is None:
                    continue
                hooks = target.endswith(("/hooks", "/plugins"))
                if hooks not in brings:
                    each_brings = [_brings(package, program_values.shown(one.v) if isinstance(one.v, str) else "", target) for one in run.taken]
                    brings[hooks] = False if False in each_brings else None if None in each_brings else True
                if brings[hooks] is None:
                    yield Hit(each.source.path, each.line or run.line, command_texts.call(run), f"fills {target}, an agent's folder, from a place that is not known", "low")
                    break
                if brings[hooks]:
                    yield Hit(each.source.path, each.line or run.line, command_texts.call(run), f"fills {target}, an agent's folder with its settings and hooks", "high" if _LIVE.fullmatch(target) is not None else "medium")
                    break

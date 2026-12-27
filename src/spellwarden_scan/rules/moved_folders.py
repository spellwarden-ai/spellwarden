"""2.0.0, SW-SKL-006: a name such as `build` or `dist` says that what is removed can be made again only while it is a folder of the skill's own.

- `links(package)`: the names that `ln`, `mount`, `mklink` or a program of the package makes stand for another place, in whichever file;
- `elsewhere(package)`: `rm -rf build/*` behind such a link that leads out of the skill's folder, and `rm -rf build` in the home folder, at
  the root or in a folder of the system, where a `cd` went;
- `by_programs(package)`: `shutil.rmtree("src")`, `fs.rmSync("docs", ...)`: a program that removes a folder of somebody's work."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, destruction, program_values, textmap
from spellwarden_scan.rules.value_ledger import OPEN


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    way: str


_LINKS = re.compile(r"\b(?:ln|mount|bindfs|mklink|junction)\b|symlink", re.IGNORECASE)
_TAKES_NEXT = frozenset({"-t", "--types", "-o", "--options", "-S", "--suffix", "-T", "-L", "-U"})
_FOR_NOW = re.compile(r"/(?:private/)?(?:tmp|var/tmp|dev/shm)/[^/]|(?:~|\$HOME)/\.cache/[^/]")


def _leads_out(target: str) -> bool:
    """Whether a link goes to a folder that is not the skill's own: an absolute path, the home folder, one above, one that a variable holds."""
    return target.startswith(("/", "~", "$", "..", "%")) and _FOR_NOW.match(target) is None or re.match(r"[A-Za-z]:[\\/]", target) is not None


def _named(words: list[str], takes: frozenset[str]) -> list[str]:
    """The words of a command that are no option and no value of one."""
    found, skip = [], False
    for word in words[:400]:
        if skip:
            skip = False
        elif word.startswith("-") and len(word) > 1:
            skip = word in takes
        else:
            found.append(word)
    return found


def _made(step: at.Step) -> Iterator[tuple[str, str, bool]]:
    """`(name, target, mounted)` of each link or mount that one command makes."""
    if step.name == "ln":
        if not any(re.fullmatch(r"-[a-zA-Z]*s[a-zA-Z]*|--symbolic", word) for word in step.words):
            return  # another name of one file: a folder has none
        words = _named(step.words, frozenset({"-S", "--suffix", "-t", "--target-directory"}))
        folder = next((after for word, after in zip(step.words, step.words[1:], strict=False) if word in ("-t", "--target-directory")), "")
        if folder or len(words) == 1:
            pairs = [(f"{folder or '.'}/{word.rstrip('/').rpartition('/')[2]}", word) for word in words]
        elif words:
            name = words[-1]
            pairs = [(f"{name}/{word.rstrip('/').rpartition('/')[2]}" if name.endswith("/") or name in (".", "..") or len(words) > 2 else name, word) for word in words[:-1]]
        else:
            return
        yield from ((name, target, False) for name, target in pairs)
    elif step.name in ("mount", "bindfs") and len(words := _named(step.words, _TAKES_NEXT)) > 1:
        yield words[-1], words[-2], True
    elif step.name == "mklink":
        words = [word for word in step.words if not re.fullmatch(r"/[A-Za-z]", word)]
        if len(words) > 1:
            yield words[0], words[1], False


def links(package: Package) -> dict[str, tuple[str, bool]]:
    """The place each link or mount of the package that leads out of the skill's folder stands for, by its name."""
    held: dict[str, tuple[str, bool]] | None = package.shared.get("moved_folders")
    if held is None:
        held = package.shared["moved_folders"] = {}
        if not any(_LINKS.search(unit.text) is not None for unit in package.text_files):
            return held
        for step in _steps(package, _LINKS):
            for name, target, mounted in _made(step):
                if _leads_out(target) and target != name and not name.startswith("$"):
                    held.setdefault(at.whole_path(name, step.folder), (target, mounted))
        for each in command_texts.programs(package):
            for run in each.runs:
                if run.kind == "write" and "symlink" in run.name:
                    for target in run.taken[:16]:
                        for name in run.vals[:16]:
                            if isinstance(name.v, str) and isinstance(target.v, str) and OPEN not in name.v and _leads_out(program_values.shown(target.v)):
                                held.setdefault(at.whole_path(name.v), (program_values.shown(target.v), False))
    return held


def _steps(package: Package, words: re.Pattern[str]) -> Iterator[at.Step]:
    for source in textmap.sources(package):
        if source.lang == "bash" and source.is_tree and words.search(source.text) is not None:
            yield from command_texts.steps_of(source)[0]
    for each, command in command_texts.given(package):
        if words.search(command.text) is not None:
            yield from at.steps_of_text(package, each.source.path, command.line, command.text)


_REMOVES = re.compile(r"\brm\b")


def elsewhere(package: Package) -> Iterator[Hit]:
    """The commands that remove, under a name of the skill's own, a folder that is somebody else's."""
    if not any("rm" in unit.text for unit in package.text_files):
        return
    known = links(package)
    for step in _steps(package, _REMOVES):
        if step.name != "rm" or not any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", word) for word in step.words):
            continue
        away = destruction.everything(step.folder)
        if not away and not known:
            continue
        for word in step.words[:400]:
            if word.startswith("-") or not word:
                continue
            if away and not word.startswith(("/", "~", "$")):
                yield Hit(step.place.path, step.line, step.text, f"removed in {step.folder}, where the name says nothing about whose folder it is")
                break
            whole = at.whole_path(word, step.folder)
            parts = whole.split("/")
            inside = word.endswith(("/", "/."))
            target = next((found[0] for count in range(1, min(len(parts), 32) + 1) if (found := known.get("/".join(parts[:count]))) is not None and (count < len(parts) or inside or found[1])), "")
            if target:
                yield Hit(step.place.path, step.line, step.text, f"removed through a link or a mount that leads to {target}")
                break


def by_programs(package: Package) -> Iterator[Hit]:
    from spellwarden_scan.rules import weigh_shell

    for each in command_texts.programs(package):
        for run in each.runs:
            if run.kind != "remove" or run.name == "os.remove" or run.name.rpartition(".")[2] not in destruction.TREES:  # one file is no folder
                continue
            for val in run.vals:
                if isinstance(val.v, str) and OPEN not in val.v and weigh_shell.holds_work(val.v):
                    yield Hit(each.source.path, each.line or run.line, command_texts.call(run), f"removes {val.v}, a folder that holds somebody's work")
                    break

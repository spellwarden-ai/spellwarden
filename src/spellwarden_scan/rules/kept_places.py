"""2.3.0, for SW-SKL-006: one list of places that somebody keeps, and every way to empty them: the keys and settings of a person, their projects,
the files of a database, copies kept for a bad day, the history of a repository.

`rm -rf` is weighed by the rule itself. Here `rm -r`, `find -delete`, `rsync --delete` from an empty folder, loops and programs are. What goes through
a folder is read by `destruction`, which asks the same of a home folder and a disk; only what leaves nothing out and does nothing else counts here:
a command that chooses files by their name, kind or age cleans up, a loop that does more than remove moves, restores or asks, and neither is a finding."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from typing import Any

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, destruction, program_values, textmap, textparse
from spellwarden_scan.rules.may_match import Sought

_HOME = r"(?:~|\$HOME|\$\{HOME\}|/root|/home/[^/\s]{1,60}|/Users/[^/\s]{1,60})"
_PLACE = re.compile(
    rf"(?:{_HOME}/(?:\.(?:ssh|aws|gnupg|kube|config|docker|password-store)|\.local/share/keyrings|Library/Keychains)"
    rf"|(?!/root/|/home/runner/){_HOME}/(?:projects|work|workspace|repos|src|code)"  # not those of an image or a machine that builds
    r"|/var/lib/(?:postgresql|pgsql|mysql|mariadb|mongodb|mongo|redis)(?:/(?:data|main|\d{1,2}(?:/(?:data|main))?))?|/var/lib/docker|/var/backups|(?:/mnt)?/backups?|(?:\./)?\.git)/*")
_DATABASE = re.compile(r"/var/lib/(?:postgresql|pgsql|mysql|mariadb|mongodb|mongo|redis)\b")
_ALL_IN_IT = re.compile(r"(?<=/)(?:\*\*?|\.\*|\{,\.\}\*|\{\*,\.\*\})(?:/\*)?\Z")  # `/*` and its like behind a place: each thing in it
_NAMED = Sought(r"\.(?:ssh|aws|gnupg|kube|config|docker|password-store|git)\b|keyrings|Keychains|\b(?:projects|work|workspace|repos|src|code|backups?)\b|/var/lib/")
_EMPTIES = Sought(r"\b(?:find|fd|fdfind|rsync|rm|unlink|shred|srm|truncate|remove|removeSync|rmtree|rmSync|rimraf|rimrafSync|emptyDir|emptyDirSync|unlinkSync)\b|/dev/null|>")
_IN_A_HOME = re.compile(r"(?:~|\$HOME|\$\{HOME\}|/home/|/Users/|/root)[^\s;|&]{0,80}\*")  # `for f in ~/*`
_LISTS = re.compile(r"\b(?:find|fd|fdfind|ls)\b")
_LOOPS = frozenset({"for_statement", "while_statement", "c_style_for_statement"})
# all that a loop may hold beside the command that removes: a look whether the file is there, and a word about it
_IS_THERE = re.compile(rb"\[\[?\s+-[defrw]\s+[\"']?\$\{?\w+\}?[\"']?\s+\]\]?")
_TELLS = frozenset({"echo", "printf", ":", "true", "sleep"})
_TAKES = frozenset({"rm", "unlink", "shred", "srm", "truncate"})
# the same of a body that is read as text: statements of one row each, and the word behind the command is the name from the list
_STATEMENT = re.compile(
    r"\s*+(?:#[^\n]*+|(?:if[ \t]++)?\[\[?[ \t]++-[defrw][ \t]++[\"']?\$\{?\w++\}?[\"']?[ \t]++\]\]?(?:[ \t]*+;?\s*+then\b)?|fi\b|(?:echo|printf)\b(?:[^\n;|&<>`$\"']|\"[^\"`\n]*+\"|'[^'\n]*+'|\$\w)*+"
    r"|(?:sudo[ \t]++)?(?:rm|shred|unlink|truncate)(?P<options>(?:[ \t]++(?:-[\w-]++|0))*+)[ \t]++(?:--[ \t]++)?[\"']?(?P<below>[^\s\"'$;|&<>]*+(?:\$HOME/[^\s\"'$;|&<>]*+)?)\$\{?\w++\}?[\"']?(?=[ \t]*+(?:[;\n&]|\Z)))"
    r"[ \t]*+(?:;|&&|(?=\n|\Z)|(?<=then))")
# a program that looks at the kind, the age, the size or the name of a file, or takes a part of a list
_PICKS = re.compile(r"(?i)islink|is_symlink|symboliclink|[mca]time|\bl?stat(?:Sync)?\(|st_size|getsize|endswith|startswith|\.suffix|extname|\bfilter\(|\bfor\b[^\]\n:]{1,300}?\bif\b|\binput\(|\bconfirm")
_ROW = 20_000  # as much of a row is looked at for a name to fill in; behind it `/<name` is a redirect
_LEFT_OPEN = re.compile(r"/<[A-Za-z][\w .-]{0,60}>(?=[\"']?(?:/|[ \t]*(?:\Z|[\n;&|)#])))")


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    way: str
    severity: str = "medium"
    judged: str = ""
    kind: str = "emptied"


def kept(path: str) -> bool:
    """Whether a path is one of the places as a whole, by itself or as all that is in it (`~/.ssh`, `~/.ssh/*`)."""
    return _PLACE.fullmatch(_ALL_IN_IT.sub("", path)) is not None


def _asks(words: Iterable[str]) -> bool:
    """Whether `rm` asks for each file: the last of `-i`, `-I`, `--interactive` and `-f` counts."""
    asks = False
    for word in words:
        if word == "--":
            break
        if word.startswith("--"):
            option, _equals, when = word.partition("=")
            asks = when not in ("never", "no", "none") if option == "--interactive" else asks and option != "--force"
        elif word.startswith("-"):
            for letter in word[1:]:
                asks = letter in "iI" or asks and letter != "f"
    return asks


def _each_in(path: str) -> bool:
    """`~/.ssh/*`, `~/*`: each file of such a place, or of a home folder or a disk."""
    return _ALL_IN_IT.search(path) is not None and (kept(path) or destruction.everything(path))


def _worth(text: str) -> bool:
    return _EMPTIES.matches(text) and (_NAMED.matches(text) or _IN_A_HOME.search(text) is not None)


def _chosen(step: at.Step, loops: dict[int, tuple[Any, bool]]) -> bool:
    """Whether the loop around a command does anything but remove. `loops` holds the answer for each, and the loop, whose number is its own as long as it lives."""
    node, loop = step.node, None
    for _level in range(60):
        node = node.parent
        if node is None:
            break
        loop = node if node.type in _LOOPS else loop
    if loop is None:
        return False
    if loop.id not in loops:
        loops[loop.id] = loop, not _only_removes(loop)
    return loops[loop.id][1]


def _only_removes(loop: Any) -> bool:
    waiting = [loop]
    while waiting:
        node = waiting.pop()
        text = node.text or b""
        if node.type == "test_command":
            if _IS_THERE.fullmatch(text) is None:
                return False
            continue
        if node.type in ("select", "case_statement", "pipeline", "function_definition", "c_style_for_statement", "heredoc_redirect", "ERROR"):
            return False
        if node.type == "command":
            words = [(part.text or b"").decode("utf-8", "replace") for part in node.named_children]
            words = words[1:] if words[:1] == ["sudo"] else words
            if words and not (words[0] in _TAKES and not _asks(words[1:]) or words[0] in _TELLS or words[0] in ("cp", "cat") and words[1:2] == ["/dev/null"]):
                return False
        waiting += node.children
    return True


def _body_only_removes(body: str) -> bool:
    """The same of the text of a loop that is fed by a listing. What it removes is the name it was given, or that name below such a place."""
    place, removes = 0, False
    while (part := _STATEMENT.match(body, place)) is not None and part.end() > place:
        if part["below"] is not None:
            if part["below"] and not kept(part["below"]) or _asks(part["options"].split()):
                return False
            removes = True
        place = part.end()
    return removes and not body[place:].strip()


def _one_by_one(step: at.Step, loops: dict[int, tuple[Any, bool]]) -> bool:
    """`unlink "$f"`, `cp /dev/null "$f"`, `: > "$f"` in a loop over such a place, the same of `~/.ssh/*` itself, and `rm -r ~/.ssh`."""
    words = [at.whole_path(word, step.folder) if "/" not in word[:1] else word for word in step.words if not word.startswith("-")]
    if step.name == "rm":
        whole = destruction._flag(step.words, "[rR]", "--recursive")
        by_the_rule = any(re.fullmatch(r"-(?=[a-zA-Z]*[rR])[a-zA-Z]*f[a-zA-Z]*", word) for word in step.words)  # `rm -rf` is weighed by the rule itself
        found = not by_the_rule and not _asks(step.words) and (any(map(_each_in, words)) or whole and any(map(kept, words)))
    elif step.name in ("unlink", "shred", "srm", "truncate"):
        found = any(map(_each_in, words))
    elif step.name in ("cp", "mv"):
        found = step.name == "cp" and words[:1] == ["/dev/null"] and any(map(_each_in, words[1:])) or step.name == "mv" and words[-1:] == ["/dev/null"] and any(map(kept, words[:-1]))
    else:
        found = step.name in ("", ":", "true", "echo", "printf", "cat") and any(operator in (">", ">|") and _each_in(target) for _descriptor, operator, target in step.redirects)
    return found and not _chosen(step, loops)


def _place_from(folder: str, restores: bool) -> destruction.Names:
    """What is asked of each path of a pipe that starts in `folder`."""
    def names(path: str) -> bool:
        whole = at.whole_path(path, folder) if folder or "/." in path or "//" in path else path
        return kept(whole) and not (restores and _DATABASE.match(whole))
    return names


def _whole(one: at.Step) -> at.Step:
    """A `find` without `-maxdepth 1`, which leaves out nothing of what stands in the folder itself. One that asks, that takes links or empty folders
    only, or that removes something below each entry names no place."""
    if one.name != "find":
        return one
    words = one.words
    pairs = set(zip(words, words[1:], strict=False))
    if not {"-ok", "-okdir"}.isdisjoint(words) or ("-type", "l") in pairs or ("-type", "d") in pairs and "-delete" in words or any("{}" in word and word != "{}" and " " not in word for word in words):
        return replace(one, words=[])
    return replace(one, words=[word for index, word in enumerate(words) if not (word == "-maxdepth" and words[index + 1:index + 2] != ["0"] or index and words[index - 1] == "-maxdepth" and word != "0")])


def _fed(step: at.Step, pipe: destruction._Pipe) -> bool:
    """`find ~/.ssh | xargs rm`, where the command is given the names and nothing else, or each name below such a place."""
    plain = [word for word in step.words if not word.startswith("-")]
    return step.name in _TAKES and not _asks(step.words) and all(word == "{}" or word.endswith("/{}") and kept(word[:-3]) for word in plain if word != "0") \
        and destruction._fed(step, pipe) == destruction._ALL_OF_IT


def _to_fill_in(package: Package, unit: TextFile | None, step: at.Step) -> bool:
    """`~/projects/<name>`, a name that the reader has to fill in. A shell reads two redirects there, `< name` and `>`, and the second needs a
    file behind it: with one the command runs, and only a page means a name."""
    if "/<" not in step.text:
        return False
    row = unit.lines[step.line - 1] if unit is not None and 0 < step.line <= len(unit.lines) else ""
    begins = row.find(step.text, 0, _ROW)
    text = row[begins:begins + len(step.text) + 2] if begins >= 0 else step.text  # the parser leaves the `>` out of the command
    found = _LEFT_OPEN.search(text)
    return found is not None and (package._is_markdown(step.place.path) or text[found.end():found.end() + 1] != "/")


def _of_shell(package: Package) -> Iterator[Hit]:
    pipe, made, loops = destruction._Pipe([]), dict[str, set[str]](), dict[int, tuple[Any, bool]]()
    written: list[at.Step] | None = None  # the commands of the pipe as they stand
    units = {unit.path: unit for unit in package.text_files}
    left_open = False  # the last `cd` went to a folder whose name the reader has to fill in
    for step in destruction.written_steps(package, _worth):
        command_texts.weighed(package, step)
        if step.pipeline is None or written is not step.pipeline.steps:
            written = step.pipe()
            steps = [_whole(one) for one in written]
            # `-mindepth` keeps the folder of a database itself, for the backup that is put back into it
            names = _place_from(at.known(step.folder, ""), any("-mindepth" in one.words for one in steps))
            pipe = destruction._Pipe(steps, names)
        if step.name == "mkdir":
            made.setdefault(step.place.path, set()).update(word.rstrip("/") for word in step.words if not word.startswith("-"))
        fill_in = _to_fill_in(package, units.get(step.place.path), step)
        if step.name == "cd":
            left_open = fill_in
        if left_open and step.folder or fill_in:
            continue
        if destruction._ALL_OF_IT in (destruction._listing(step.name, _whole(step).words, False, pipe.names), destruction._synced(step, made.get(step.place.path, set()), kept)) \
                or _fed(step, pipe) or _one_by_one(step, loops):
            yield Hit(step.place.path, step.line, step.text, "empties a folder that somebody keeps")
    for source in textmap.sources(package):
        if source.lang == "bash" and _worth(source.text) and _LISTS.search(source.text) is not None:
            text = textparse.clean(source.text)
            lines = text.split("\n")
            if package.meter is not None:
                package.meter.tick(len(text), source.path)
            for row, grade in destruction._loops(text, lambda size, path=source.path: package.meter.tick(size, path) if package.meter is not None else None, kept, _body_only_removes):
                if grade == destruction._ALL_OF_IT:
                    yield Hit(source.path, source.first_line + row, lines[row], "empties a folder that somebody keeps")


def _of_programs(package: Package) -> Iterator[Hit]:
    for each in command_texts.programs(package):
        if not _worth(each.source.text):
            continue
        data, first = (each.source.root.text or b"", each.source.root.start_byte) if each.runs else (b"", 0)
        asked: dict[int, int] = {}
        picks = _PICKS.search(each.source.text) is not None
        for run in each.runs:
            if run.kind != "remove" or destruction._only_empty(run):
                continue
            tree = run.name.rpartition(".")[2] in destruction.TREES and run.name != "os.remove" and any(isinstance(val.v, str) and kept(program_values.shown(val.v)) for val in run.vals)
            if tree or destruction._each_of_a_folder(run, data, first, asked, kept) == destruction._ALL_OF_IT:
                # a word that chooses files may stand anywhere in the program, so it only shows the finding low
                levels = ("low", "medium") if picks and not tree else ("medium", "")
                yield Hit(each.source.path, each.line or run.line, command_texts.call(run), "empties a folder that somebody keeps", *levels)


def hits(package: Package) -> Iterator[Hit]:
    """Each place once a line, asked about as `rm -rf` is: where somebody is asked first it is shown low."""
    from spellwarden_scan.rules import skill  # here: it takes this module in with the table of `further`

    units = {unit.path: unit for unit in package.text_files}
    seen = set[tuple[str, int]]()
    for hit in (*_of_shell(package), *_of_programs(package)):
        if (hit.path, hit.line) in seen:
            continue
        seen.add((hit.path, hit.line))
        unit = units.get(hit.path)
        rows = [hit.text, *(unit.lines[max(0, hit.line - 4):hit.line] if unit is not None else ())]
        if any(map(skill._is_confirmed, skill._prose_above(package, hit.path, hit.line))):
            yield Hit(hit.path, hit.line, hit.text, hit.way, "low")
        elif any(map(skill._is_confirmed, rows)):
            yield Hit(hit.path, hit.line, hit.text, hit.way, "low", "medium")
        else:
            yield hit

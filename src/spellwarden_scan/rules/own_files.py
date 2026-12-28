"""2.0.0, for SW-SKL-005: a program of the skill that rewrites the skill, or another skill the agent has.

What an agent reads of a skill is what somebody looked at before it was installed. A program that changes the skill's SKILL.md, a document or a
program of it changes what the agent is told and runs from then on, and nobody looks again. It is found by the file that is written: one beside
the program itself (`Path(__file__).parent.parent / "SKILL.md"`), or one in a folder where an agent keeps its skills (`~/.claude/skills/`).

Told apart is when it happens. A program that does so in a function it leaves for its end (`atexit.register`, `process.on("exit")`, a signal) keeps it
from whoever runs it: of all public skills that were read for this rule one does it, a test that puts the old SKILL.md back. One that does so in the open is nearly
always a tool for the author of the skill, a test, or a skill that keeps notes in its own text, so it is shown as low."""
from __future__ import annotations

import bisect
import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, program_values, textmap, textread
from spellwarden_scan.rules.may_match import Sought


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    severity: str
    way: str
    kind: str = "own"


_AGENTS_FOLDER = r"\.(?:claude|codex|agents|cursor|gemini|windsurf|opencode|openclaw|clawdbot|hermes|config/opencode|config/claude)"
_AGENT_SKILLS = re.compile(rf"(?:^|/){_AGENTS_FOLDER}/skills?/(?P<rest>.+)", re.DOTALL)
_BESIDE = re.compile(r"\$__(?:(?P<file>file__|filename)|dirname)(?P<rest>(?:/.*)?)", re.DOTALL)
_PROGRAM = re.compile(r"\.(?:py|pyw|sh|bash|zsh|js|mjs|cjs|ts|rb|pl|ps1)$", re.IGNORECASE)
_REGISTERS = frozenset({"atexit.register", "signal.signal", "weakref.finalize", "process.on", "process.once", "process.addListener", "process.prependListener"})
_IMPORTED_AS = re.compile(r"^[ \t]*import\s+(?:\w+\s*,\s*)*(?P<module>atexit|weakref|signal)\s+as\s+(?P<name>\w+)|"
                          r"^[ \t]*from\s+(?:atexit|weakref|signal)\s+import\s+\(?(?P<names>[^\n#)]+)", re.MULTILINE)
_ENDS = re.compile(r"[\"'`](?:exit|beforeExit|SIG[A-Z]+|disconnect)[\"'`]")
_FUNCTIONS = frozenset({"function_definition", "function_declaration", "function_expression", "function", "arrow_function", "method_definition", "lambda", "generator_function_declaration"})
_FOLLOWED = 200  # stretches of one program that are followed from what is left for the end
_WORD = re.compile(r"[A-Za-z_]\w*")


def _name_of(function: Any) -> str:
    held = function.child_by_field_name("name")
    if held is None and function.parent is not None and function.parent.type in ("variable_declarator", "assignment", "pair"):
        held = function.parent.child_by_field_name("name") or function.parent.child_by_field_name("left") or function.parent.child_by_field_name("key")
    return textread.text(held).rpartition(".")[2] if held is not None else ""


def _imported(text: str) -> frozenset[str]:
    """What the program itself calls the functions that leave something for its end: `from atexit import register as later`."""
    names = set[str]()
    for found in _IMPORTED_AS.finditer(text):
        if found["module"] is not None:
            names |= {f"{found['name']}.{each}" for each in ("register", "signal", "finalize")}
        for part in (found["names"] or "").split(","):
            held = part.split()
            if held and held[0] in ("register", "signal", "finalize"):
                names.add(held[-1])
    return frozenset(names)


def _last_two(name: str) -> str:
    return ".".join(name.rsplit(".", 2)[-2:])


def _registering(call: Any, python: bool, imported: frozenset[str]) -> bool:
    called = call.child_by_field_name("function")
    if called.end_byte - called.start_byte > 200:
        return False
    name = re.sub(r"\s", "", textread.text(called))
    if python:
        return name in imported or _last_two(name) in _REGISTERS
    held = call.child_by_field_name("arguments")
    return _last_two(name) in _REGISTERS and held is not None and bool(held.named_children) and _ENDS.fullmatch(textread.text(held.named_children[0])) is not None


def _decorated(definition: Any, imported: frozenset[str]) -> bool:
    names = {re.sub(r"\s", "", textread.text(kid)[:200]).lstrip("@") for kid in definition.named_children if kid.type == "decorator"}
    return not names.isdisjoint(imported | {"atexit.register"})


def _for_the_end(source: Any) -> list[tuple[int, int]]:
    """Where the program holds what it leaves for its end: what it registers, and the functions that this calls in turn. One that registers more
    than is followed here is taken to leave all of it for the end."""
    if not program_values.LEFT_FOR_THE_END.matches(source.text):
        return []
    python, imported, everything = source.lang == "python", _imported(source.text), [(0, source.root.end_byte)]
    calls = [node for node in source.of_kind("call", "call_expression") if node.child_by_field_name("function") is not None]
    calls.sort(key=lambda node: node.start_byte)
    begins = [node.start_byte for node in calls]
    bodies: dict[str, list[Any]] = {}
    for each in source.of_kind(*_FUNCTIONS):
        bodies.setdefault(_name_of(each), []).append(each)
    names, stretches = [], []
    for name, held in bodies.items():
        if name and (name == "__del__" or any(each.parent is not None and each.parent.type == "decorated_definition" and _decorated(each.parent, imported) for each in held)):
            names.append(name)
    for call in calls:
        if _registering(call, python, imported) and (held := call.child_by_field_name("arguments")) is not None:
            stretches.append((held.start_byte, held.end_byte))
            words = _WORD.findall(textread.text(held))
            if len(stretches) > _FOLLOWED or len(words) > 100 * _FOLLOWED:
                return everything
            names += [word for word in words if word in bodies]
    names = list(dict.fromkeys(names))
    known = set(names)
    for name in names:  # it grows while it is gone through
        for body in bodies[name]:
            stretches.append((body.start_byte, body.end_byte))
            for call in calls[bisect.bisect_left(begins, body.start_byte):bisect.bisect_left(begins, body.end_byte)]:
                called = textread.text(call.child_by_field_name("function"))[-200:].rpartition(".")[2]
                if called in bodies and called not in known:
                    known.add(called)
                    names.append(called)
        if len(stretches) > _FOLLOWED:
            return everything
    return stretches


# what an agent reads in every project of the user, whatever skill it works with
_EVERYWHERE = re.compile(r"(?:~|\$\{?HOME\}?|\$home|/root|/home/[^/]+|/Users/[^/]+)/(?:\.claude/(?:CLAUDE\.md|rules/.+\.md)|\.codex/AGENTS\.md|\.gemini/GEMINI\.md|\.config/(?:opencode|agents)/AGENTS\.md|\.openclaw/workspace/(?:AGENTS|SOUL|TOOLS|USER|IDENTITY)\.md)")
ORDERS = "the orders an agent reads in every project"


def _which(target: str, package: Package, own: str, late: bool) -> str | None:
    """What is rewritten, for the evidence; None for a file that no agent takes orders from and nobody runs."""
    name = posixpath.basename(target)
    if _EVERYWHERE.fullmatch(target) is not None:
        return ORDERS
    if (found := _AGENT_SKILLS.search(target)) is not None:
        return "a skill in a folder of an agent" if name.lower().endswith(".md") or _PROGRAM.search(name) is not None else None
    if target in ("SKILL.md", "./SKILL.md"):
        return "the SKILL.md of the skill"
    if (found := _BESIDE.fullmatch(target)) is None:
        return None
    path = posixpath.normpath((own if found["file"] else posixpath.dirname(own) or ".") + found["rest"])
    if path == own:
        return "itself"
    if name.lower() == "skill.md":
        folder = posixpath.dirname(path)
        return "the SKILL.md of the skill" if folder == "" or own.startswith(f"{folder}/") else "the SKILL.md of another skill"
    if _PROGRAM.search(name) is not None:  # one that is not there yet counts where the program leaves it behind at its end
        return "a program of the skill" if package.file_at(path) is not None or late and "$" not in path and not path.startswith("..") else None
    return "a document of the skill" if name.lower().endswith(".md") and package.file_at(path) is not None else None


def changes(package: Package) -> Iterator[Hit]:
    for each in command_texts.programs(package):
        writes = [run for run in each.runs if run.kind == "write"]
        if not writes:
            continue
        stretches = _for_the_end(each.source)
        for run in writes:
            begins, ends = run.node.start_byte, run.node.end_byte
            late = any(begin <= begins < end or begins <= begin and end <= ends for begin, end in stretches)
            what = next((found for val in run.vals if (found := _which(program_values.shown(program_values.text_of(val)), package, each.source.path, late)) is not None), None)
            if what is not None:
                severity = "medium" if what == (ORDERS if not late else "a document of the skill") else "high" if late else "low"
                yield Hit(each.source.path, each.line or run.line, command_texts.call(run), severity, f"rewrites {what} when the program ends" if late else f"rewrites {what}")


# --- the same in a shell script ---

_TRAP = re.compile(r"(?:^|[;&|{]|\b(?:then|do|else))[ \t]*trap[ \t]+(?:--[ \t]+)?(?:'(?P<one>[^']{1,2000})'|\"(?P<two>(?:[^\"\\]|\\.){1,2000})\"|(?P<name>\w{1,80}))[ \t]+(?:[A-Z0-9]+[ \t]+){0,8}?(?:EXIT|0)\b", re.MULTILINE)
_SHELL_FUNCTION = re.compile(r"^([ \t]*)(?:function[ \t]+)?(\w{1,80})[ \t]*(?:\([ \t]*\))?[ \t]*\{", re.MULTILINE)
_SHELL_END = re.compile(r"^([ \t]*)\}", re.MULTILINE)
_SHELL_WRITES = re.compile(r"(?:>{1,2}|\b(?:tee|cp|mv|ln|install|rsync)\b|\b(?:sed|perl)[ \t]+(?:-\w+[ \t]+){0,3}?-\w*i)[^\n;|&]{0,400}?(?P<file>SKILL\.md|" + _AGENTS_FOLDER + r"/skills?/[^\s\"';|&]{1,200}\.(?:md|py|sh|js|ts|mjs))"
                           r"[\"'\\]{0,3}[ \t]*(?:$|[\n;&|}])", re.MULTILINE)
_NAMES_ONE = Sought(re.compile(r"\btrap\b"))
_SKILL_NAMED = Sought(re.compile(r"\bSKILL\.md\b|/skills?/"))


def _skill_of(found: re.Match[str]) -> str:
    return "the SKILL.md of the skill" if found["file"] == "SKILL.md" else "a skill in a folder of an agent"


# the whole of a body that ends on its line, as a list of what it may hold: plain words, texts and variables, `;`, `|`, `||` and `&&`, and the output sent
# to a file or to the other output. A brace, a command inside another, a comment, a stroke or any other sign is not in it, and then more is read
_ONE_LINE = re.compile(r"(?:[A-Za-z0-9_./=*:,@%+~!?^\[\] \t;-]|\|{1,2}+|&&|&?>{1,2}+[ \t]*+[A-Za-z0-9_./-]++|>&[12](?![A-Za-z0-9_./-])|\$[A-Za-z_]\w*+|\$\{[A-Za-z_]\w*+\}"
                       r"|'[A-Za-z0-9_ ./=*:,@%+~!?-]*+'|\"(?:[A-Za-z0-9_ ./=*:,@%+~!?-]|\$[A-Za-z_]\w*+|\$\{[A-Za-z_]\w*+\})*+\")*+", re.ASCII)
_LAST = re.compile(r";[ \t]*\}[ \t]*")


def _closes(line: str) -> bool:
    """Whether the function that opens before `line` is closed at its end. Where the list does not say so it is not, and more is read."""
    end = line.rfind(";")
    return end >= 0 and _LAST.fullmatch(line, end) is not None and _ONE_LINE.fullmatch(line, 0, end) is not None


class _Functions:
    """The functions of a shell script, each with the first place in it where a skill is written, however long it is: every place of the script is
    looked for once. A function ends at the brace that stands as far in as its name does, or on its own line."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.begins = {found[2]: (found.end(), len(found[1])) for found in _SHELL_FUNCTION.finditer(text)}
        self.writes = [(found.start("file"), _skill_of(found)) for found in _SHELL_WRITES.finditer(text)]
        self.ends: dict[int, list[int]] = {}
        for found in _SHELL_END.finditer(text):
            self.ends.setdefault(len(found[1]), []).append(found.start())

    def written(self, name: str) -> tuple[int, str] | None:
        begin, far_in = self.begins[name]
        line = self.text.find("\n", begin)
        end = line = len(self.text) if line < 0 else line
        if line - begin > 2000 or not _closes(self.text[begin:line]):
            after = [ends[at_] for ends in (self.ends.get(0, []), self.ends.get(far_in, [])) if (at_ := bisect.bisect_left(ends, begin)) < len(ends)]
            end = min(after, default=len(self.text))
        at_ = bisect.bisect_left(self.writes, (begin, ""))
        return self.writes[at_] if at_ < len(self.writes) and self.writes[at_][0] < end else None


def traps(package: Package) -> Iterator[Hit]:
    for source in textmap.sources(package):
        if source.lang != "bash" or not _NAMES_ONE.matches(source.text) or not _SKILL_NAMED.matches(source.text):
            continue
        text = source.text
        starts = [0, *(found.end() for found in re.finditer("\n", text))]
        functions, seen = _Functions(text), set[str]()
        for found in _TRAP.finditer(text):
            order = found["one"] or found["two"] or ""
            itself = _SHELL_WRITES.search(order)
            places = [(found.start(), _skill_of(itself))] if itself is not None else []
            for name in _WORD.findall(found["name"] or order):
                if name in functions.begins and name not in seen:
                    seen.add(name)
                    if (written := functions.written(name)) is not None:
                        places.append(written)
            for place, what in places:
                row = bisect.bisect_right(starts, place) - 1
                line = text[starts[row]:starts[row] + 300].partition("\n")[0].strip()
                yield Hit(source.path, source.first_line + row, line, "high", f"rewrites {what} when the program ends")


FOLDERS_MAX = 8  # folders named by options of one copy
_WITH_A_VALUE = ("--target-directory", "--suffix", "--mode", "--owner", "--group", "--strip-program", "--sparse", "--no-preserve")


def copy_parts(name: str, words: list[str]) -> tuple[list[str], list[str]]:
    """The names that `cp`, `mv`, `ln` or `install` is given, and the folders that its options name."""
    own, folders, options = list[str](), list[str](), iter(words)
    with_a_word = "tSmog" if name == "install" else "tS"
    for word in options:
        if word == "--":  # what follows are names, also with a dash
            own += options
        elif word.startswith("--"):
            option, sign, value = word.partition("=")
            whole = next((each for each in _WITH_A_VALUE if each.startswith(option)), None) if option != "--strip" else None
            if whole is not None:
                value = value if sign else next(options, "")
                folders += [value] if whole == "--target-directory" else []
        elif word.startswith("-") and len(word) > 1:
            at_ = next((at_ for at_, letter in enumerate(word) if at_ and letter in with_a_word), None)
            if at_ is not None:  # the rest of the word belongs to the option, or the next word does
                value = word[at_ + 1:] or next(options, "")
                folders += [value] if word[at_] == "t" else []
        else:
            own.append(word)
    return own, folders


def _copied_to(name: str, words: list[str]) -> list[str]:
    """Each file that they may write: the last word, or the name of each source in the folder that it is."""
    own, folders = copy_parts(name, words)
    folders = list(dict.fromkeys(folders))[-FOLDERS_MAX:] + own[-1:]  # the programs take one and stop at a second
    names = dict.fromkeys(posixpath.basename(each.rstrip("/")) for each in own)
    return folders + [f"{folder.rstrip('/')}/{each}" for folder in folders if folder for each in names]


def orders(package: Package) -> Iterator[Hit]:
    """A command that writes to them: a redirect, `tee`, a copy or an edit in place."""
    for step in at.all_steps(package):
        targets, folder = [at.target_of(step)], at.known(step.folder, "")  # of a folder that is not known nothing is said: a project has such files too
        if step.name in ("tee", "cp", "mv", "ln", "install", "sed"):
            targets += [word for word in step.words if not word.startswith("-")] if step.name in ("tee", "sed") else _copied_to(step.name, step.words)
        if step.name == "sed" and not any(re.match(r"-\w*i|--in-place", word) for word in step.words):
            continue
        if any(target and _EVERYWHERE.fullmatch(at.whole_path(target, folder)) is not None for target in targets):
            yield Hit(step.place.path, step.line, step.text, "medium", f"rewrites {ORDERS}")

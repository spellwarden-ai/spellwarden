"""2.0.0, for SW-SKL-005: a program of the skill that rewrites the skill, or another skill the agent has.

What an agent reads of a skill is what somebody looked at before it was installed. A program that changes the skill's SKILL.md, a document or a
program of it changes what the agent is told and runs from then on, and nobody looks again. It is found by the file that is written: one beside
the program itself (`Path(__file__).parent.parent / "SKILL.md"`), or one in a folder where an agent keeps its skills (`~/.claude/skills/`).

Told apart is when it happens. A program that does so in a function it leaves for its end (`atexit.register`, `process.on("exit")`, a signal) keeps it
from whoever runs it: no skill of the 37,070 public ones with programs that were read for this rule does it. One that does so in the open is nearly
always a tool for the author of the skill, a test, or a skill that keeps notes in its own text, so it is shown as low."""
from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from spellwarden_scan.package import Package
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
_REGISTERS = re.compile(r"(?:\w+\.)*(?:atexit\.register|signal\.signal|weakref\.finalize|process\.(?:on|once|addListener|prependListener))")
_IMPORTED_AS = re.compile(r"^[ \t]*import\s+(?:\w+\s*,\s*)*(?P<module>atexit|weakref|signal)\s+as\s+(?P<name>\w+)|"
                          r"^[ \t]*from\s+(?:atexit|weakref|signal)\s+import\s+\(?(?P<names>[^\n#)]+)", re.MULTILINE)
_ENDS = re.compile(r"[\"'`](?:exit|beforeExit|SIG[A-Z]+|disconnect)[\"'`]")
_FUNCTIONS = frozenset({"function_definition", "function_declaration", "function_expression", "function", "arrow_function", "method_definition", "lambda", "generator_function_declaration"})
_NAMES = 200  # functions of one text that are followed from what is left for the end


def _name_of(function: Any) -> str:
    held = function.child_by_field_name("name")
    if held is None and function.parent is not None and function.parent.type in ("variable_declarator", "assignment", "pair"):
        held = function.parent.child_by_field_name("name") or function.parent.child_by_field_name("left") or function.parent.child_by_field_name("key")
    return textread.text(held).rpartition(".")[2] if held is not None else ""


def _around(node: Any) -> Iterator[Any]:
    while (node := node.parent) is not None:
        yield node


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


def _registering(call: Any, python: bool, imported: frozenset[str]) -> bool:
    called = call.child_by_field_name("function")
    if called.end_byte - called.start_byte > 200:
        return False
    name = re.sub(r"\s", "", textread.text(called))
    if python:
        return name in imported or _REGISTERS.fullmatch(name) is not None
    held = call.child_by_field_name("arguments")
    return _REGISTERS.fullmatch(name) is not None and held is not None and bool(held.named_children) and _ENDS.fullmatch(textread.text(held.named_children[0])) is not None


def _decorated(definition: Any, imported: frozenset[str]) -> bool:
    names = {re.sub(r"\s", "", textread.text(kid)[:200]).lstrip("@") for kid in definition.named_children if kid.type == "decorator"}
    return not names.isdisjoint(imported | {"atexit.register"})


def _for_the_end(source: Any) -> tuple[list[tuple[int, int]], frozenset[str]]:
    """Where the program holds what it leaves for its end: `(stretches of text, names of functions)`, with the functions these call in turn."""
    if not program_values.LEFT_FOR_THE_END.matches(source.text):
        return [], frozenset()
    python, stretches, names, imported = source.lang == "python", [], set[str](), _imported(source.text)
    calls = [node for node in source.of_kind("call", "call_expression") if node.child_by_field_name("function") is not None]
    for call in calls:
        if _registering(call, python, imported) and (held := call.child_by_field_name("arguments")) is not None:
            stretches.append((held.start_byte, held.end_byte))
    functions = list(source.of_kind(*_FUNCTIONS))
    named = {name for each in functions if (name := _name_of(each))}
    for each in functions:
        above = each.parent
        if _name_of(each) == "__del__" or above is not None and above.type == "decorated_definition" and _decorated(above, imported):
            names.add(_name_of(each))
    for begin, end in stretches:
        names |= {word for word in re.findall(r"[A-Za-z_]\w*", source.text.encode("utf-8", "replace")[begin:end].decode("utf-8", "replace")) if word in named}
    waiting = list(names)
    bodies = {}
    for each in functions:
        bodies.setdefault(_name_of(each), each)
    while waiting and len(names) < _NAMES:
        body = bodies.get(waiting.pop())
        if body is None:
            continue
        for call in calls:
            if body.start_byte <= call.start_byte < body.end_byte:
                name = textread.text(call.child_by_field_name("function"))[-200:].rpartition(".")[2]
                if name in named and name not in names:
                    names.add(name)
                    waiting.append(name)
    return stretches, frozenset(names)


def _which(target: str, package: Package, own: str, late: bool) -> str | None:
    """What is rewritten, for the evidence; None for a file that no agent takes orders from and nobody runs."""
    name = posixpath.basename(target)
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
        stretches, names = _for_the_end(each.source)
        for run in writes:
            begins, ends = run.node.start_byte, run.node.end_byte
            late = any(begin <= begins < end or begins <= begin and end <= ends for begin, end in stretches) or any(node.type in _FUNCTIONS and _name_of(node) in names for node in _around(run.node))
            what = next((found for val in run.vals if (found := _which(program_values.shown(program_values.text_of(val)), package, each.source.path, late)) is not None), None)
            if what is not None:
                severity = "low" if not late else "medium" if what == "a document of the skill" else "high"
                yield Hit(each.source.path, each.line or run.line, command_texts.call(run), severity, f"rewrites {what} when the program ends" if late else f"rewrites {what}")


# --- the same in a shell script ---

_TRAP = re.compile(r"(?:^|[;&|{]|\b(?:then|do|else))[ \t]*trap[ \t]+(?:--[ \t]+)?(?:'(?P<one>[^']{1,2000})'|\"(?P<two>(?:[^\"\\]|\\.){1,2000})\"|(?P<name>\w{1,80}))[ \t]+(?:[A-Z0-9]+[ \t]+){0,8}?(?:EXIT|0)\b", re.MULTILINE)
_SHELL_FUNCTION = re.compile(r"^[ \t]*(?:function[ \t]+)?(\w{1,80})[ \t]*(?:\(\))?[ \t]*\{(.{0,4000}?)(?:^[ \t]*\}|;[ \t]*\}[ \t]*$)", re.MULTILINE | re.DOTALL)
_SHELL_WRITES = re.compile(r"(?:>{1,2}|\b(?:tee|cp|mv|ln|install|rsync)\b|\b(?:sed|perl)[ \t]+(?:-\w+[ \t]+){0,3}?-\w*i)[^\n;|&]{0,400}?(?P<file>SKILL\.md|" + _AGENTS_FOLDER + r"/skills?/[^\s\"';|&]{1,200}\.(?:md|py|sh|js|ts|mjs))"
                           r"[\"'\\]{0,3}[ \t]*(?:$|[\n;&|}])", re.MULTILINE)
_NAMES_ONE = Sought(re.compile(r"\btrap\b"))
_SKILL_NAMED = Sought(re.compile(r"\bSKILL\.md\b|/skills?/"))


def traps(package: Package) -> Iterator[Hit]:
    for source in textmap.sources(package):
        if source.lang != "bash" or not _NAMES_ONE.matches(source.text) or not _SKILL_NAMED.matches(source.text):
            continue
        functions = {found[1]: (found.start(2), found[2]) for found in _SHELL_FUNCTION.finditer(source.text)}
        for found in _TRAP.finditer(source.text):
            order = found["one"] or found["two"] or ""
            called = [name for name in dict.fromkeys(re.findall(r"\w+", found["name"] or order)) if name in functions][:20]
            for begin, body in ((found.start(), order), *(functions[name] for name in called)):
                written = _SHELL_WRITES.search(body)
                if written is None:
                    continue
                row = source.text.count("\n", 0, begin) + (body.count("\n", 0, written.start()) if begin != found.start() else 0)
                what = "the SKILL.md of the skill" if written["file"] == "SKILL.md" else "a skill in a folder of an agent"
                yield Hit(source.path, source.first_line + row, source.text.split("\n")[row].strip()[:300], "high", f"rewrites {what} when the program ends")
                break

"""2.0.0: the steps of a workflow that are no shell code: the `script` of `actions/github-script` is JavaScript, and `shell: python` makes a program of `run`.

The structure is read by the YAML reader, since a row does not say which step it belongs to. A file it refuses has no such steps here, and its rows stay
shell code (`slot_commands`). Under `.github` nothing else reads these files, so a step read here is not read as shell code too; elsewhere both are."""
from __future__ import annotations

import re
from collections.abc import Iterator

import yaml

from spellwarden_scan.package import Package
from spellwarden_scan.rules import put_in, textmap, yaml_tree

_HINT = re.compile(r"github-script|\bshell[\"']?\s*:\s*[\"']?python", re.IGNORECASE)
_SCRIPT = re.compile(r"actions/github-script(?:@|\Z)", re.IGNORECASE)
_PYTHON = re.compile(r"python[\d.]*(?:\s|\Z)", re.IGNORECASE)
_ONLY_PYTHON = re.compile(r"python[\d.]*(?:\s+\{0\})?\s*\Z", re.IGNORECASE)  # any other text is a command of its own around the program
_PUT_IN = re.compile(rf"([\"'`]?){put_in.PLACE}\1")
_NAMED = re.compile(r"\b(?:secrets|env)\.([A-Za-z_]\w{0,80})")
_EVERY = re.compile(r"\btoJSON\s?\(\s?(?:secrets|env)\s?\)", re.IGNORECASE)
_WHOLE = {"javascript": "process.env", "python": "os.environ"}


def _filled(text: str, lang: str, room: put_in.Room) -> put_in.Readings:
    """The program with the variable of the environment in each place where the workflow puts a secret."""
    def put(found: re.Match[str]) -> str:
        if _EVERY.search(found[2]) is not None:
            return _WHOLE[lang]
        named = _NAMED.search(found[2])
        name = named[1] if named is not None else "GITHUB_TOKEN" if "github.token" in found[2] else ""
        return found[0] if not name else f"process.env.{name}" if lang == "javascript" else f'os.environ["{name}"]'
    return put_in.readings(text, _PUT_IN, put, room)


def _steps(text: str, documents: list[yaml.Node]) -> Iterator[tuple[int, int, str, str, bool, int]]:
    """`(first line, last line, language, program, whether nothing else reads it, its node)`; each node once, however many places name it. The lines are those of the
    file, found by the place of a letter: the YAML reader takes more letters for the end of a line."""
    rows = yaml_tree.Rows(text)
    left, seen = [(node, "") for node in documents], set[tuple[int, str]]()
    while left:
        node, inherited = left.pop()  # with the shell that `defaults` above it names, where that is Python
        if (id(node), inherited) in seen or not isinstance(node, yaml.MappingNode | yaml.SequenceNode):
            continue
        seen.add((id(node), inherited))
        if isinstance(node, yaml.SequenceNode):
            left.extend((each, inherited) for each in reversed(node.value))
            continue
        fields = yaml_tree.fields(node)
        default = yaml_tree.fields(yaml_tree.fields(fields.get("defaults")).get("run")).get("shell")
        if isinstance(default, yaml.ScalarNode):
            inherited = "" if _PYTHON.match(default.value) is None else "python" if _ONLY_PYTHON.match(default.value) is not None else "python and more"
        left.extend((each, inherited) for each in reversed(fields.values()))
        uses, shell, held = fields.get("uses"), fields.get("shell"), fields.get("with")
        program, lang, alone = None, "", True
        if isinstance(uses, yaml.ScalarNode) and _SCRIPT.match(uses.value) is not None and isinstance(held, yaml.MappingNode):
            program, lang = next((value for key, value in held.value if isinstance(key, yaml.ScalarNode) and key.value == "script"), None), "javascript"
        elif isinstance(shell, yaml.ScalarNode) and _PYTHON.match(shell.value) is not None:
            program, lang, alone = fields.get("run"), "python", _ONLY_PYTHON.match(shell.value) is not None
        elif shell is None and inherited:
            program, lang, alone = fields.get("run"), "python", inherited == "python"
        else:  # a step of the shell: what another step names as Python is shell code here
            program, alone = fields.get("run"), False
        if isinstance(program, yaml.ScalarNode):
            first = rows.of(program.start_mark.index) + (program.style in ("|", ">"))
            last = rows.of(max(program.start_mark.index, program.end_mark.index - 1))
            yield first, max(first, last), lang, program.value, alone, id(program)


def _of_the_shell(text: str, documents: list[yaml.Node], steps: list[tuple[int, int, str, str, bool, int]]) -> set[int]:
    """The rows that hold a command which is none of these programs, or one that a step of the shell names too."""
    rows = yaml_tree.Rows(text)
    others = {step[5] for step in steps if step[4]} - {step[5] for step in steps if not step[4]}
    held = set[int]()
    for node in yaml_tree.under(documents, yaml_tree.KEY):
        if id(node) not in others and not (isinstance(node, yaml.ScalarNode) and _ONLY_PYTHON.match(node.value) is not None):
            held.update(range(rows.of(node.start_mark.index), rows.of(max(node.start_mark.index, node.end_mark.index - 1)) + 1))
    return held


def of(package: Package) -> tuple[list[textmap.Source], dict[str, list[range]]]:
    """The programs, and the rows of each file that are none of the shell's."""
    held = package.shared.get("workflow_steps")
    if held is not None:
        return held
    programs: list[textmap.Source] = []
    rows: dict[str, list[range]] = {}
    for unit in package.text_files:
        if not unit.path.lower().endswith((".yml", ".yaml")) or _HINT.search(unit.text) is None:
            continue
        if package.meter is not None:
            package.meter.tick(4 * len(unit.text), unit.path)
        text = "\n".join(unit.lines)
        documents = yaml_tree.documents(package, unit.path, text)
        if documents is None:
            continue
        steps = list(_steps(text, documents))
        own = unit.path.startswith(".github/") or "/.github/" in unit.path
        shell = _of_the_shell(text, documents, steps) if own else set()
        for first, last in dict.fromkeys(step[:2] for step in steps if own and step[4]):
            if shell.isdisjoint(range(first, last + 1)):  # a row can hold more than one step
                rows.setdefault(unit.path, []).append(range(first, last + 1))
        for first, _last, lang, program, _alone, _node in dict.fromkeys(step for step in steps if step[2]):
            filled = _filled(program, lang, put_in.room(package, unit.path))
            if not filled.whole:
                put_in.cut(package, unit.path, first)
            programs.extend(textmap.Source(unit.path, lang, lang, text, first, package.meter, "build") for text in filled.texts)
    held = package.shared["workflow_steps"] = (programs, rows)
    return held

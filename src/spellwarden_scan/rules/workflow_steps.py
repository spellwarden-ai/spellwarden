"""2.0.0: the steps of a workflow that are no shell code: the `script` of `actions/github-script` is JavaScript, and `shell: python` makes a program of `run`.

The structure is read by the YAML reader, since a row does not say which step it belongs to. A file it refuses has no such steps here, and its rows stay
shell code (`slot_commands`). Under `.github` nothing else reads these files, so a step read here is not read as shell code too; elsewhere both are."""
from __future__ import annotations

import re
from collections.abc import Iterator

import yaml

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap

_MOST = 400_000  # characters of a file whose structure is read
_HINT = re.compile(r"github-script|\bshell[\"']?\s*:\s*[\"']?python", re.IGNORECASE)
_SCRIPT = re.compile(r"actions/github-script(?:@|\Z)", re.IGNORECASE)
_PYTHON = re.compile(r"python[\d.]*(?:\s|\Z)", re.IGNORECASE)
_PUT_IN = re.compile(r"([\"'`]?)\$\{\{([^{}\n]{0,300})\}\}\1")
_NAMED = re.compile(r"\b(?:secrets|env)\.([A-Za-z_]\w{0,80})")
_EVERY = re.compile(r"\btoJSON\s?\(\s?(?:secrets|env)\s?\)", re.IGNORECASE)
_WHOLE = {"javascript": "process.env", "python": "os.environ"}


def _filled(text: str, lang: str) -> str:
    """The program with the variable of the environment in each place where the workflow puts a secret."""
    def put(found: re.Match[str]) -> str:
        if _EVERY.search(found[2]) is not None:
            return _WHOLE[lang]
        named = _NAMED.search(found[2])
        name = named[1] if named is not None else "GITHUB_TOKEN" if "github.token" in found[2] else ""
        return found[0] if not name else f"process.env.{name}" if lang == "javascript" else f'os.environ["{name}"]'
    return _PUT_IN.sub(put, text) if "${{" in text else text


def _steps(text: str) -> Iterator[tuple[int, int, str, str]]:
    """`(first line, last line, language, program)`; each node once, however many places name it."""
    left, seen = [yaml.compose(text, Loader=yaml.SafeLoader)], set[int]()
    while left:
        node = left.pop()
        if id(node) in seen or not isinstance(node, yaml.MappingNode | yaml.SequenceNode):
            continue
        seen.add(id(node))
        if isinstance(node, yaml.SequenceNode):
            left.extend(reversed(node.value))
            continue
        fields = {key.value: value for key, value in node.value if isinstance(key, yaml.ScalarNode)}
        left.extend(reversed(fields.values()))
        uses, shell, held = fields.get("uses"), fields.get("shell"), fields.get("with")
        program, lang = None, ""
        if isinstance(uses, yaml.ScalarNode) and _SCRIPT.match(uses.value) is not None and isinstance(held, yaml.MappingNode):
            program, lang = next((value for key, value in held.value if isinstance(key, yaml.ScalarNode) and key.value == "script"), None), "javascript"
        elif isinstance(shell, yaml.ScalarNode) and _PYTHON.match(shell.value) is not None:
            program, lang = fields.get("run"), "python"
        if isinstance(program, yaml.ScalarNode):
            first = program.start_mark.line + 1 + (program.style in ("|", ">"))
            yield first, max(first, program.end_mark.line + (program.end_mark.column > 0)), lang, program.value


def of(package: Package) -> tuple[list[textmap.Source], dict[str, list[range]]]:
    """The programs, and the rows of each file that are none of the shell's."""
    held = package.shared.get("workflow_steps")
    if held is not None:
        return held
    programs: list[textmap.Source] = []
    rows: dict[str, list[range]] = {}
    for unit in package.text_files:
        if not unit.path.lower().endswith((".yml", ".yaml")) or len(unit.text) > _MOST or _HINT.search(unit.text) is None:
            continue
        if package.meter is not None:
            package.meter.tick(4 * len(unit.text), unit.path)
        try:
            steps = list(_steps(unit.text))
        except (yaml.YAMLError, RecursionError, ValueError):
            continue
        for first, last, lang, program in steps:
            programs.append(textmap.Source(unit.path, lang, lang, _filled(program, lang), first, package.meter, "build"))
            if unit.path.startswith(".github/") or "/.github/" in unit.path:
                rows.setdefault(unit.path, []).append(range(first, last + 1))
    held = package.shared["workflow_steps"] = (programs, rows)
    return held

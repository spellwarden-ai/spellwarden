"""2.0.0: the steps of a workflow that are no shell code: the `script` of `actions/github-script` is JavaScript, and `shell: python` makes a program of `run`.

The structure is read by the YAML reader, since a row does not say which step it belongs to. A file it refuses has no such steps here, and its rows stay
shell code (`slot_commands`). Under `.github` nothing else reads these files, so a step read here is not read as shell code too; elsewhere both are."""
from __future__ import annotations

import bisect
import itertools
import re
from collections.abc import Callable, Iterator, Sequence

import yaml

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap

_MOST = 400_000  # characters of a file whose structure is read
_HINT = re.compile(r"github-script|\bshell[\"']?\s*:\s*[\"']?python", re.IGNORECASE)
_SCRIPT = re.compile(r"actions/github-script(?:@|\Z)", re.IGNORECASE)
_PYTHON = re.compile(r"python[\d.]*(?:\s|\Z)", re.IGNORECASE)
_ONLY_PYTHON = re.compile(r"python[\d.]*(?:\s+\{0\})?\s*\Z", re.IGNORECASE)  # any other text is a command of its own around the program
PLACE = r"\$\{\{((?:[^{}\n']|'(?:[^'\n]|'')*+')*+)\}\}"  # `${{ ... }}`, in whose texts a brace may stand
_PUT_IN = re.compile(rf"([\"'`]?){PLACE}\1")
_TEXTS = re.compile(r"'((?:[^'\n]|'')*+)'")
_READINGS = 4  # texts of one place that are each put into the program
_NAMED = re.compile(r"\b(?:secrets|env)\.([A-Za-z_]\w{0,80})")
_EVERY = re.compile(r"\btoJSON\s?\(\s?(?:secrets|env)\s?\)", re.IGNORECASE)
_WHOLE = {"javascript": "process.env", "python": "os.environ"}


def _texts(place: str) -> list[str]:
    """What a place can put into the program by its own texts: `x && 'a' || 'b'`, `format('{0} {1}', 'a', 'b')`."""
    held = [found.replace("''", "'") for found in _TEXTS.findall(place)]
    if held and re.search(r"\bformat\s?\(", place, re.IGNORECASE) is not None:
        given = held[1:]
        return [re.sub(r"\{(\d)\}", lambda at: given[int(at[1])] if int(at[1]) < len(given) else at[0], held[0]), *given][:_READINGS]
    return held if len(held) <= _READINGS else [*held[:_READINGS - 1], " ".join(held)]


def readings(text: str, pattern: re.Pattern[str], put: Callable[[re.Match[str]], str]) -> list[str]:
    """The program with `put` in each place, and once more for each text that stands in a place: the last group of `pattern` is what the place holds."""
    if "${{" not in text:
        return [text]
    most = max((len(_texts(found[found.re.groups])) for found in pattern.finditer(text)), default=0)
    found_all = [pattern.sub(put, text)]
    for number in range(most):
        def put_text(found: re.Match[str], number: int = number) -> str:
            held = _texts(found[found.re.groups])
            around = found[1] if found.re.groups > 1 else ""
            return around + held[min(number, len(held) - 1)] + around if held else put(found)
        found_all.append(pattern.sub(put_text, text))
    return list(dict.fromkeys(found_all))


def _filled(text: str, lang: str) -> list[str]:
    """The program with the variable of the environment in each place where the workflow puts a secret."""
    def put(found: re.Match[str]) -> str:
        if _EVERY.search(found[2]) is not None:
            return _WHOLE[lang]
        named = _NAMED.search(found[2])
        name = named[1] if named is not None else "GITHUB_TOKEN" if "github.token" in found[2] else ""
        return found[0] if not name else f"process.env.{name}" if lang == "javascript" else f'os.environ["{name}"]'
    return readings(text, _PUT_IN, put)


def _steps(lines: Sequence[str]) -> Iterator[tuple[int, int, str, str, bool]]:
    """`(first line, last line, language, program, whether nothing else reads it)`; each node once, however many places name it. The lines are those of the
    file, found by the place of a letter: the YAML reader takes more letters for the end of a line."""
    starts = [0, *itertools.accumulate(len(line) + 1 for line in lines)]
    text = "\n".join(lines)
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
        program, lang, alone = None, "", True
        if isinstance(uses, yaml.ScalarNode) and _SCRIPT.match(uses.value) is not None and isinstance(held, yaml.MappingNode):
            program, lang = next((value for key, value in held.value if isinstance(key, yaml.ScalarNode) and key.value == "script"), None), "javascript"
        elif isinstance(shell, yaml.ScalarNode) and _PYTHON.match(shell.value) is not None:
            program, lang, alone = fields.get("run"), "python", _ONLY_PYTHON.match(shell.value) is not None
        if isinstance(program, yaml.ScalarNode):
            first = bisect.bisect_right(starts, program.start_mark.index) + (program.style in ("|", ">"))
            last = bisect.bisect_right(starts, max(program.start_mark.index, program.end_mark.index - 1))
            yield first, max(first, last), lang, program.value, alone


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
            steps = list(_steps(unit.lines))
        except (yaml.YAMLError, RecursionError, ValueError):
            continue
        for first, last, lang, program, alone in steps:
            programs.extend(textmap.Source(unit.path, lang, lang, text, first, package.meter, "build") for text in _filled(program, lang))
            if alone and (unit.path.startswith(".github/") or "/.github/" in unit.path):
                rows.setdefault(unit.path, []).append(range(first, last + 1))
    held = package.shared["workflow_steps"] = (programs, rows)
    return held

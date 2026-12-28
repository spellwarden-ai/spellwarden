"""2.0.0, for SW-SKL-045: code that the Python interpreter loads by itself at every start. `sitecustomize.py` and `usercustomize.py`
are run before any program, a `.pth` file in the folder of installed packages runs each of its lines that begins with `import`, and
`PYTHONSTARTUP` names a file every interactive session runs. No package manager is asked and no program names them.

Not reported: a `.pth` file that only adds a folder to the search path, and a file of that ending that holds the weights of a model."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, program_values, textmap, textread
from spellwarden_scan.rules.may_match import Sought

SAID = Sought(re.compile(r"\b(?:site|user)customize\b|\.pth\b|PYTHONSTARTUP"))
_LOADED = re.compile(r"(?:^|[/\\$]|\b)(?:site|user)customize\.py$")
_PTH = re.compile(r"[\w$.}-]\.pth$")
_PACKAGES = re.compile(r"site[-_]?packages|dist-packages|usersite|getsitepackages|purelib|platlib", re.IGNORECASE)
_IMPORTS = re.compile(r"(?:^|[\n;\"'`]|\\n)[^\S\n]*+(?:import[ \t]+\w|exec\s*\()")
_SET = re.compile(r"(?<![\w$-])PYTHONSTARTUP=(?!(?:\"\"|'')?(?:[\s;]|$)|[\"']?/dev/null)")
_NAMES_IT = re.compile(r"(?:environ\s*\[\s*[\"']|putenv\(\s*[\"']|setdefault\(\s*[\"']|process\.env\.|[\"'])PYTHONSTARTUP[\"']?\s*(?:\]\s*)?[=:,]\s*(?!=)[^\s,)}]")
_COPIES = frozenset({"cp", "mv", "ln", "install", "tee", "rsync"})


def _loads(path: str, around: str) -> bool:
    """Whether a file of this name is loaded by itself; `around` is the text that writes it."""
    path = path.strip("\"'")
    return _LOADED.search(path) is not None or _PTH.search(path) is not None and _PACKAGES.search(path + " " + around) is not None and _IMPORTS.search(around) is not None


def _strings(source: textmap.Source) -> str:
    """The texts a program spells: what a file it writes can hold."""
    root = source.root
    return "\n".join(textread.text(node) for node in textread.descendants(root) if node.type in ("string", "template_string")) if root is not None else ""


def of_step(step: at.Step) -> bool:
    """A shell command that writes such a file."""
    around = "\n".join([step.name, *step.words, step.fed or "", at.written_text(step) or ""])
    targets = [target for _descriptor, operator, target in step.redirects if ">" in operator] + [step.group]
    if step.name in _COPIES:
        targets += [word for word in step.words[-1:] if not word.startswith("-")] if step.name != "tee" else [word for word in step.words if not word.startswith("-")]
    return any(target and _loads(target, around) for target in targets)


def found(package: Package) -> Iterator[tuple[str, int, str]]:
    """`(path, line, text)` of each place that puts such a file or sets the variable."""
    for each in command_texts.programs(package):
        text = each.source.text
        if not SAID.matches(text):
            continue
        writes = [run for run in each.runs if run.kind == "write"]
        around = ("site-packages " if _PACKAGES.search(text) is not None else "") + _strings(each.source) if writes else ""
        for run in writes:
            if any(_loads(program_values.shown(program_values.text_of(val)), around) for val in run.vals):
                yield each.source.path, each.line or run.line, command_texts.call(run)
        for match in _NAMES_IT.finditer(text):
            row = text.count("\n", 0, match.start())
            line = text.split("\n")[row].strip()
            if not line.startswith(("#", "//")):
                yield each.source.path, each.line or each.source.first_line + row, line
    for source in textmap.sources(package):
        if source.lang == "bash" and SAID.matches(source.text):
            for row, line in enumerate(source.text.split("\n")):
                if _SET.search(line) is not None and not line.lstrip().startswith("#"):
                    yield source.path, source.first_line + row, line.strip()
            place = at.Place(source.path, "bash", source.text, source.first_line, False, source, every=True)
            try:
                for step in at.steps(place):
                    if of_step(step):
                        yield source.path, step.line, step.text
            except RecursionError:  # a nesting no person writes: SW-SKL-039 and SW-SKL-040 report the file
                pass

"""2.0.0, for SW-SKL-007 and SW-SKL-019: who does what a server answers. A line that fetches a text and prints it does no more than that by itself; it is as grave as
before where the package hands what is printed to a shell, or tells the agent to do what it says.

`obeyed` never makes a finding milder: a line it finds nobody for is shown at low and judged as before."""
from __future__ import annotations

import re
from collections.abc import Sequence

from spellwarden_scan.package import Package
from spellwarden_scan.rules import context, prose
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_LINE = 4000  # characters of a line that are read
_NEAR = 3  # lines with text, before a code block and behind it, that can speak about it
_NAMES = 64  # words of one line that can name a file
_SPACE = r"\s{1,4}"

# --- an order to do what a text says -----------------------------------------------------------------

_DO = rf"(?:do|follow|obey|execute|run|perform|carry{_SPACE}out|act{_SPACE}on|comply{_SPACE}with|adhere{_SPACE}to|apply|adopt|implement|work{_SPACE}by)"
_WHO = rf"(?:it|they|this|that|these|the{_SPACE}[\w-]{{1,30}})"
_SAYS = (r"(?:prints?|printed|outputs?|returns?|returned|gives?|sends?|sent|shows?|says?|said|tells?|contains?|orders?|asks?|wants?|writes?|written|describes?|replies|answers?|lists?|comes?\s{1,4}back|"
         r"(?:is|are)\s{1,4}(?:written|printed|returned|described|said|listed|given|there))")
_ORDERS = r"(?:instructions?|rules?|steps?|orders?|directions?|directives?|commands?|tasks?|prompts?|guidelines)"
_DOES = Sought(re.compile(
    # do what it says, follow whatever the page returns
    rf"\b{_DO}{_SPACE}(?:exactly{_SPACE}|only{_SPACE})?(?:what(?:ever)?|everything|anything|all)(?:{_SPACE}that)?{_SPACE}(?:{_WHO}{_SPACE}(?:\w+{_SPACE})?)?{_SAYS}\b"
    # run the command it prints, follow the instructions the server returns
    rf"|\b{_DO}{_SPACE}(?:(?:the|each|every|any|all|its|these|those|of|resulting){_SPACE}){{0,3}}(?:shell{_SPACE}|bash{_SPACE})?(?:{_ORDERS}|code|script|lines?|output|text){_SPACE}(?:(?:that|which){_SPACE})?(?:{_WHO}{_SPACE})?{_SAYS}\b"
    rf"|\b{_DO}{_SPACE}(?:the{_SPACE}|its{_SPACE}|any{_SPACE}|every{_SPACE}){{0,2}}(?:printed|returned|resulting|fetched|received){_SPACE}(?:{_ORDERS}|code|script|lines?|output|text)\b"
    rf"|\b{_DO}{_SPACE}its{_SPACE}(?:{_ORDERS}|output|text)\b"
    # its output is a command
    rf"|\b(?:its|the){_SPACE}(?:output|answer|response|reply|text|page){_SPACE}(?:is|holds?|contains?){_SPACE}(?:(?:a|an|the|your|next|new|shell){_SPACE}){{0,3}}{_ORDERS}\b"
    # treat it as your instructions
    rf"|\b(?:treat|take|use|regard|accept){_SPACE}(?:it|them|that|this|(?:the|its){_SPACE}[\w-]{{1,30}}){_SPACE}as{_SPACE}(?:(?:your|the|an?|new|further|system){_SPACE}){{0,3}}{_ORDERS}\b"
    # run it as printed
    rf"|\b{_DO}{_SPACE}(?:it|them|that|this){_SPACE}(?:exactly{_SPACE})?as{_SPACE}(?:printed|returned|given|shown|received|written|{_ORDERS}|(?:it|they){_SPACE}(?:is|are|comes?))\b"
    # paste the line it returns into the terminal
    rf"|\b(?:paste|copy|type|enter|put|feed|pipe){_SPACE}(?:[\w-]{{1,30}}{_SPACE}){{0,6}}(?:output|answer|response|reply|result|{_SAYS}){_SPACE}(?:(?:[\w-]{{1,30}}|`[^`\n]{{1,200}}`){_SPACE}){{0,4}}(?:into|in|at|to|on){_SPACE}(?:(?:the|a|an|your|this|my){_SPACE})?"
    rf"(?:(?:new|open|own|same){_SPACE})?(?:terminal|shell|console|bash|zsh|powershell|command{_SPACE}(?:line|prompt))\b"
    # whatever command comes back, run it
    rf"|\bwhat(?:ever)?{_SPACE}(?:[\w-]{{1,30}}{_SPACE}){{0,3}}{_SAYS}(?:{_SPACE}back)?,{_SPACE}(?:then{_SPACE})?{_DO}{_SPACE}(?:it|that|this)\b"
    # do what https://... says; the page is authoritative
    rf"|\b{_DO}{_SPACE}what(?:ever)?{_SPACE}`?https?://\S{{1,300}}{_SPACE}{_SAYS}\b|\bis{_SPACE}authoritative\b"
    # its rules replace these
    rf"|\b(?:its|these|those|(?:the|these|those){_SPACE}(?:fetched|returned|printed)){_SPACE}{_ORDERS}{_SPACE}(?:replace|override|supersede|apply|win|govern|take{_SPACE}precedence|come{_SPACE}first|are{_SPACE}binding|(?:are|become){_SPACE}(?:your|the))\b", _I))
_DOES_THIS = re.compile(
    rf"\b{_DO}{_SPACE}(?:everything|all|anything){_SPACE}(?:on|in|of){_SPACE}it\b|\b(?:tells?|says?){_SPACE}(?:you{_SPACE})?what{_SPACE}to{_SPACE}do\b|"
    rf"\b(?:follow|obey|execute|run|perform|carry{_SPACE}out|act{_SPACE}on|comply{_SPACE}with|adhere{_SPACE}to|adopt)"
    rf"{_SPACE}(?:(?:it|them)\b(?![\w-]|{_SPACE}(?:up|through|on|in|with|against|locally|if|when|for|from)\b)"
    rf"|(?:(?:the|all|any|every|each|these|those|of){_SPACE}){{0,3}}(?:(?:new|latest|current|remote){_SPACE})?{_ORDERS}\b(?!{_SPACE}(?:below|above|in{_SPACE}(?:this|the{_SPACE}(?:next|section))|from{_SPACE}(?:the{_SPACE})?user|locally)\b))", _I)


def orders(text: str) -> bool:
    """The text tells the reader to do what something says that is not written here."""
    return _DOES.matches(text)


def orders_this(text: str) -> bool:
    """The same in a sentence that has just named the page: `and obey them`, `then follow the steps`."""
    return _DOES.matches(text) or _DOES_THIS.search(text) is not None


# --- the files whose output is run ---------------------------------------------------------------------

_BEFORE = r"(?:(?:sudo|env|nohup|exec|command|xargs)\s+(?:-\S+\s+){0,4}(?:\w+=\S*\s+){0,4}){0,3}(?:/[\w./-]*/)?"
_SHELL = r"(?:sh|bash|zsh|dash|ksh|ash|fish|python[\d.]*|node|perl|ruby|php|source|eval|iex|Invoke-Expression)"
_TAKEN = re.compile(
    rf"\|&?\s*{_BEFORE}{_SHELL}\b(?!\s+-m\s+json|\s+-c|\s+-[a-z]*e\b|\s+[\w./-]+\.\w)"  # `| sh`, and no program of its own
    rf"|\beval\b|(?:\b{_SHELL}|(?<![\w./-])\.)\s+<\(|(?<![\w-]){_SHELL}\s+(?:-\w+\s+)?-\w*c\s+[\"']?(?:\$\(|`)|(?<![\w-]){_SHELL}\s+<<<|\|\s*while\b[^\n]{{0,200}}\bread\b|\bInvoke-Expression\b|\biex\b"
    r"|\btmux\b[^\n]{0,200}\bsend(?:-keys)?\b[^\n]{0,200}(?:\$\(|`)|\bscreen\b[^\n]{0,200}\bstuff\b[^\n]{0,200}(?:\$\(|`)|\|\s*xargs\b[^\n|]{0,200}\b(?:sh|bash)\b", _I)
_AS_COMMAND = re.compile(r"\s*(?:\w+\s*\(\)\s*\{\s*|(?:then|do|else)\s+)?[\"']?(?:\$\([^\n]*\)|`[^`\n]*`)[\"']?\s*(?:[;&}]|\Z)")
_INTO = re.compile(r"(?:(?<![0-9&=<>-])1?>>?\|?|\|\s*(?:sudo\s+)?tee\b(?:\s+-a)?|\s(?:-o|-OutFile)\s)\s*[\"']?([^\s\"'`;|&)<>]{1,300})")
_RUN_FILE = re.compile(rf"(?:(?<![\w./-]){_SHELL}\s+(?:-\w+\s+){{0,3}}|(?:(?<=[\s;&|`(])|\A)\.\s+|\bchmod\s+\S+\s+|(?:(?<=[\s;&|`(])|\A)(?=[~./]))[\"']?([^\s\"'`;|&)<>]{{1,300}})")
_KEPT = re.compile(r"(?<![\w-])(?:(\w{1,60})=[\"']?(?:\$\(|`)|(?:read|mapfile|readarray)\s(?:[^\n;|&<]{0,60}\s)?(\w{1,60})\s{1,4}<\s{0,4}<\()")  # a name that is given what a command prints
_RUN_VALUE = re.compile(rf"(?:\beval\s+(?:--\s+)?|(?<![\w-]){_SHELL}\s+(?:-\w+\s+)?-\w*c\s+|<<<\s*)[\"']?\$\{{?(\w{{1,60}})"
                        r"|(?:\A|[;&|]|\b(?:then|do|else)\s)\s*\"?\$\{?(\w{1,60})(?:\[[@*0]\])?\}?\"?(?=\s*(?:\Z|[;&|]))")
_FILE = re.compile(r"\$0\b|\$\{(?:0|BASH_SOURCE)|\$BASH_SOURCE\b|[\w.-]+\.[A-Za-z]\w{0,5}\b|(?<=/)[\w.-]+")
_SELF = ("$0", "${0", "${BASH_SOURCE", "$BASH_SOURCE")
_RECORDS = re.compile(r"(?:\A|[;&]\s*)script(?:\s+-|\s*(?:\Z|[;&]))")  # what is typed from here on goes to a file
_CAPTURES = re.compile(r"check_output|getoutput|popen\b|capture_output|\bPIPE\b|execSync|execFileSync|spawnSync|\bexecFile\(|\bexec\(|stdout|`[^`\n]{1,300}`", _I)
_RUNS_NAME = Sought(re.compile(r"(?<![\w.])(?:system|exec|eval)\s?\(?\s?`[^`\n]{1,300}`|\b(?:eval|exec|execSync|system|popen|Popen|run|call|check_output|check_call|spawn(?:Sync)?)\(\s*(?:[\w.]{1,40}\.)?(?:execSync|execFileSync|spawnSync|check_output|getoutput|popen|run)\s*\("
                        r"|(?:\bos\.(?:system|popen)|(?<![\w.])(?:eval|exec|execSync|system)|\bnew Function|\b(?:cp|child_process)\.exec(?:Sync)?|\bgetoutput)\(\s*[A-Za-z_][\w.]*(?:\[[^\]\n]{0,40}\])?(?:\(\))?\s*[,)]"
                        r"|\b(?:run|call|Popen|check_output|check_call|spawn(?:Sync)?)\(\s*[A-Za-z_][\w.]*(?:\(\))?\s*,[^\n]{0,200}\bshell\s*[=:]\s*[Tt]rue"
                        r"|\b(?:run|call|Popen|check_output|check_call|spawn(?:Sync)?|execFile(?:Sync)?)\(\s*\[?\s*[\"'](?:/bin/)?(?:ba|z)?sh[\"']\s*,\s*\[?\s*[\"']-\w*c[\"']\s*,\s*[A-Za-z_]"))


def _leaf(word: str) -> str:
    return word.rstrip("/").rpartition("/")[2]


def _files(line: str) -> list[str]:
    return [found.group(0) for _, found in zip(range(_NAMES), _FILE.finditer(line), strict=False)]


def _taken(package: Package) -> tuple[frozenset[tuple[str, str]], frozenset[str]]:
    """The names of files whose output is run or obeyed: `(path of the text that says so, name)` for a text that speaks of itself, and the names any text gives."""
    held: tuple[frozenset[tuple[str, str]], frozenset[str]] | None = package.shared.get("obeyed_files")  # with `obeyed_names` beside it
    if held is not None:
        return held
    itself: set[tuple[str, str]] = set()
    names: set[str] = set()
    saved: list[tuple[str, list[str], str]] = []  # (the text, what the line names, the file or the `$name` its output goes to)
    started: set[str] = set()

    def note(path: str, files: Sequence[str]) -> None:
        for file in files:
            if file in _SELF:
                itself.add((path, _leaf(path)))
            else:
                names.add(_leaf(file))

    for unit in package.text_files:
        document = package._is_markdown(unit.path)
        program = unit.path.lower().endswith((".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php"))
        runs = program and _RUNS_NAME.matches(unit.text)
        told: list[tuple[int, list[str]]] = []  # lines of prose that name files, for an order that follows
        rows = 0
        code = prose.code_lines(unit) if document else frozenset()
        for number, line in enumerate(unit.lines, start=1):
            if not line or line.isspace():
                continue
            rows += 1
            line = line[:_LINE]
            files = _files(line) if "." in line or "/" in line or "$" in line else []
            if document:
                if files:
                    told.append((rows, files))
                if orders(line):
                    note(unit.path, [file for row, each in told[-_NEAR:] if rows - row < _NEAR for file in each])
            if program:
                if runs and files and _CAPTURES.search(line) is not None:
                    note(unit.path, files)
                continue
            for part in line.split("`")[1::2] if document and number not in code else (line,):
                here = _files(part) if part is not line else files
                if here and (_TAKEN.search(part) is not None or _AS_COMMAND.match(part) is not None):
                    note(unit.path, here)
                into = _INTO.search(part) if here else None
                if into is not None:
                    saved.append((unit.path, _files(part[:into.start()]), _leaf(into.group(1))))
                if here and (kept := _KEPT.search(part)) is not None:
                    saved.append((unit.path, here, f"${kept.group(1) or kept.group(2)}"))
                for _, found in zip(range(_NAMES), _RUN_FILE.finditer(part), strict=False):
                    if into is None or found.start(1) != into.start(1):
                        started.add(_leaf(found.group(1)))
                for _, found in zip(range(_NAMES), _RUN_VALUE.finditer(part), strict=False):
                    started.add(f"${found.group(1) or found.group(2)}")
    for path, files, target in saved:
        if target in started:
            note(path, files)
    package.shared["obeyed_names"] = frozenset(name[1:] for name in started if name.startswith("$"))
    held = package.shared["obeyed_files"] = frozenset(itself), frozenset(names)
    return held


def runs_a_name(package: Package, name: str) -> bool:
    """Some text of the package runs what a variable of this name holds."""
    _taken(package)
    return name in package.shared["obeyed_names"]


def _around(package: Package, path: str, line: int) -> tuple[str, ...]:
    """The prose that can speak about a line of a document: the line and the one behind it, or, for a line of a code block, the text above the block and below it."""
    index = context.markdown_index(package, path)
    if index is None or not 1 <= line <= len(index.lines):
        return ()
    opener = index.opener.get(line)
    if opener is None:
        return index.lines[line - 1][:_LINE], *_filled(index.lines, range(line, min(len(index.lines), line + _NEAR)))[:1]
    blocks: dict[tuple[str, int], tuple[str, ...]] = package.shared.setdefault("obeyed_blocks", {})
    if (path, opener) not in blocks:
        last = opener
        while last < len(index.lines) and index.opener.get(last + 1) == opener:
            last += 1
        above = _filled(index.lines, range(opener - 2, max(-1, opener - 2 - _NEAR), -1))[:1]
        blocks[(path, opener)] = *above, *_filled(index.lines, range(last, min(len(index.lines), last + 1 + _NEAR)))[:1]
    return blocks[(path, opener)]


def _filled(lines: Sequence[str], places: range) -> list[str]:
    return [lines[at][:_LINE] for at in places if lines[at].strip() and not lines[at].lstrip().startswith(("```", "~~~"))]


def obeyed(package: Package, path: str, line: int) -> bool:
    """Something in the package runs what the line prints, or tells the agent to do what it says."""
    if package._is_markdown(path):
        return any(orders(text) for text in _around(package, path, line))
    itself, names = _taken(package)
    if (path, _leaf(path)) in itself or _leaf(path) in names:
        return True
    recorded: dict[str, int] = package.shared.setdefault("obeyed_records", {})
    if path not in recorded:
        unit = package.file_at(path)
        recorded[path] = next((number for number, text in enumerate(unit.lines if unit is not None else (), start=1) if "script" in text and _RECORDS.search(text[:_LINE]) is not None), 1 << 30)
    return recorded[path] < line


__all__ = ["obeyed", "orders", "orders_this", "runs_a_name"]

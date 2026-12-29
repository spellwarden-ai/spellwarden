"""2.0.0: the commands that stand in a settings file, a build file or another place that is no script, each in a slot whose meaning is "run this": a step of
a build service, a task of an editor, the start of a container, a unit of systemd, a filter of git, `do shell script`.

A row is read by the slots of its kind of file (`_kind`), as text and with no parser of the format: a slot the file spells in another way is missed, one
that stands in a comment is read too. `started_commands.of` hands them to the rules that read single commands."""
from __future__ import annotations

import bisect
import dataclasses
import html
import json
import re
from collections.abc import Iterator

import yaml

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import given_names, put_in, textmap, workflow_steps, yaml_tree

_I = re.IGNORECASE
_KEYS = r"(?:run|script|cmd|cmds|command|commands|entry|entrypoint|shell|exec|args|runcmd|bootcmd|before_script|after_script|script_before|postStart|preStop|lifecycle_command)"
_YAML = re.compile(rf"(\s*(?:-\s+)?)([\"']?){_KEYS}\2\s*:(?:\s+(.*)|\s*)\Z", _I)
_KEY = re.compile(_KEYS, _I)
_BETWEEN_BRACES = re.compile(rf"(?:\A|[\s:\[,])\{{(?!\{{)[^#]*?[\"']?\b{_KEYS}[\"']?\s*:", _I)
_ITEM = re.compile(r"(\s*)-\s+(.*)\Z")
_BLOCK = re.compile(r"[|>][+-]?\d?[+-]?\s*(?:#.*)?\Z")
_TEXT = r"(?<!\\)\"((?:[^\"\\]|\\.){1,4000})\"|(?<!\\)'((?:[^'\\]|\\.){1,4000})'"
_ANY_TEXT = re.compile(_TEXT)
_GAP = r"[ \t]{0,8}"
_BETWEEN = r"\s*+"  # the items of a list may stand on rows of their own; the comments between them are taken out first (`_NOTES`)
# a quoted text, or a comment: the first of both that begins says what the other is; a long text that never ends runs to the end
_ROWS = r"\"(?:[^\"\\\n]|\\.)*+\"?|'(?:[^'\\\n]|\\.)*+'?"  # one that is not closed runs to the end of its row
_QUOTED = r"\"\"\"(?:[^\"\\]|\\[\s\S]|\"(?!\"\"))*+(?:\"{3,5}|\Z)|'''(?:[^']|'(?!''))*+(?:'{3,5}|\Z)|\"(?:[^\"\\\n]|\\.)*+\"?|'[^'\n]*+'?"
_NOTES = {"toml": re.compile(rf"({_QUOTED})|#[^\n]*"), "json": re.compile(rf"({_ROWS})|//[^\n]*|/\*(?:[^*]|\*(?!/))*+(?:\*/|\Z)|#[^\n]*")}
_FLAGGED = re.compile(rf"[\"'](?:-\w{{0,6}}c|/c)[\"']{_BETWEEN},{_BETWEEN}(?:{_TEXT})")  # `["sh", "-c", "..."]`
_LONG = re.compile(rf"(?:\b{_KEYS}[\"']?\s*=\s*|[\"']-\w{{0,6}}c[\"']{_BETWEEN},{_BETWEEN})(\"\"\"|\'\'\')(.*?)\1", _I | re.S)  # a text of TOML over several rows
_JSON = re.compile(r"\"(?:command|cmd|script|shell|run|exec|entry|(?:post(?:Create|Start|Attach)|onCreate|initialize|updateContent)Command)\"\s*:\s*\"((?:[^\"\\]|\\.){1,4000})\"", _I)
_INI = re.compile(r"\s*(?:Exec\w{0,12}|smudge|clean|process|textconv|sshCommand|editor|pager|fsmonitor|ProxyCommand|LocalCommand|command|cmd|run)\s*=\s*[-@+!:]{0,3}(.+)\Z", _I)
_ALIAS = re.compile(r"\s*[\w-]{1,60}\s*=\s*\"?!(.+)\Z")
_TOML = re.compile(rf"^\s{{0,40}}[\"']?[\w.-]{{1,60}}[\"']?\s*=\s*(?:\{{[^\n]{{0,200}}?\b(?:cmd|shell|run)\s*=\s*)?(?:{_TEXT})")
_TABLE = re.compile(r"\s*\[+\s*[^\]]{0,80}(?:task|script|hook|command|alias|run)[^\]]{0,80}\]", _I)
_ANY_TABLE = re.compile(r"\s*\[")
_CALL = re.compile(rf"\b(?:do shell script|doShellScript{_GAP}\(|sh{_GAP}\(?(?:{_GAP}script{_GAP}:)?|bat{_GAP}\(?|system2?{_GAP}\(|System\.(?:cmd|shell){_GAP}\(|(?:FROM|TO){_GAP}PROGRAM|run-shell|command{_GAP}=|exec{_GAP}\(){_GAP}(?:-b{_GAP})?(?:{_TEXT})")
_LISTED = re.compile(r"\b(?:ba|z|da)?sh\s+-\w{0,6}c\s+\{([^{}\n]{1,2000})\}|\brun\s?\(\s?(?:pipeline\s?\(\s?)?`(?:(?:ba|z)?sh\s+-c\s+)?([^`\n]{1,2000})`")  # Tcl, Julia
_GROOVY = re.compile(rf"(?:{_TEXT}){_GAP}\.{_GAP}execute{_GAP}\(")
_PLAIN = re.compile(r"\b(?:ProxyCommand|LocalCommand|COMMAND)\s+(\S.*)\Z|(?:^|\s|:)(?:silent\s+)?!(\w.*)\Z")
_WRAPPED = re.compile(rf"\s*(?:/\S{{0,40}}/)?(?:ba|z|da|k)?sh\s+-\w{{0,6}}c\s+(?:{_TEXT})\s*\Z")
_SLOT = re.compile(rf"\b{_KEYS}\b|\w{{1,20}}Command\b|-\w{{0,6}}c\b|\bsh\b|\bdo shell script\b|\bPROGRAM\b|\btasks?\b", _I)
_BANG = re.compile(r"!`([^`\n]{2,2000})`")
LISTED = "listed"  # the origin of a source that holds steps of a list as one text
_UNREAD = "\0"
_COMMAND = 100_000  # letters of one command that goes on over rows, or stands under another name
_GENERATE = re.compile(r"\s*//go:generate\s+(.+)")
_GYP = re.compile(r"\A(?:[^<]|<(?!!@?\())*+<!@?\((.+)\)")  # from the first of a row to the last bracket
_STRING = re.compile(r"<string\b[^<>]*>([^<]{0,20000})</string\s*>", _I)
_ASIDES = {"<!--": "-->", "<![CDATA[": "]]>", "<?": "?>"}
_ASIDE = re.compile("|".join(map(re.escape, _ASIDES)))
_QUOTED_XML = r"\"[^\"]*+\"|'[^']*+'"
_DOCTYPE = re.compile(rf"<!DOCTYPE(?:[^\[\]\"'<>]|{_QUOTED_XML})*+(?:\[(?:[^\]\"'<]|{_QUOTED_XML}|<!--(?:[^-]|-(?!->))*+-->|<\?(?:[^?]|\?(?!>))*+\?>|<(?!!--|\?))*+\]\s*)?>")
_ARRAY = re.compile(r"<key\b[^<>]*>\s*ProgramArguments\s*</key\s*>\s*<array\b[^<>]*>((?:\s*<string\b[^<>]*>[^<]{0,20000}</string\s*>)*+)", _I)


def _of_plist(text: str) -> Iterator[tuple[int, str]]:
    """The text behind `-c`, and the arguments of a program as one command. Comments go, `<![CDATA[...]]>` is the text in it, and both keep their rows."""
    parts, at, never = [], 0, set[str]()
    # a file has one, before everything but comments and instructions
    kind = re.compile(r"(?:\ufeff|\s|<!--(?:[^-]|-(?!->))*+-->|<\?(?:[^?]|\?(?!>))*+\?>)*+(?=<!DOCTYPE)").match(text)
    whole = _DOCTYPE.match(text, kind.end()) if kind is not None else None
    if whole is not None:
        text = text[:whole.start()] + "\0" * whole[0].count("\n") + text[whole.end():]
    while (found := _ASIDE.search(text, at)) is not None:
        opens = found[0]
        closes = _ASIDES[opens]
        end = text.find(closes, found.end()) if closes not in never else -1
        if end < 0:  # no reader of XML takes such a file: the rest stays as it is
            never.add(closes)
            parts.append(text[at:found.end()])
            at = found.end()
            continue
        held = text[found.end():end]
        parts.extend((text[at:found.start()], html.escape(held) if opens == "<![CDATA[" else "\0" * held.count("\n")))
        at = end + len(closes)
    text = "".join((*parts, text[at:]))

    ends = [found.start() for found in re.finditer(r"[\n\0]", text)]

    def row(at: int) -> int:
        return bisect.bisect_left(ends, at) + 1

    before, end = "", 0
    for found in _STRING.finditer(text):
        said = html.unescape(found[1]).replace("\0", "")
        if re.fullmatch(r"\s*-\w{0,6}c\s*", before) is not None and not text[end:found.start()].strip("\0 \t\r\n"):
            yield row(found.start(1)), said
        before, end = said, found.end()
    for array in _ARRAY.finditer(text.replace("\0", " ")):  # of the same length
        words = [html.unescape(word) for word in _STRING.findall(array[1])]
        shell = words[:1] and re.fullmatch(r"\s*(?:\S*/)?(?:ba|da|z|k|a|c|tc|fi)?sh\s*", words[0]) is not None and re.fullmatch(r"\s*-\w{0,6}c\s*", "".join(words[1:2])) is not None
        if words and not shell:  # what stands behind the `-c` of a shell is read above
            yield row(array.start(1)), " ".join(map(textmap.quote, words))
_ASKED = 20_000  # letters of one `!{...}` of a command file of Gemini CLI
_LETTERS = 300_000  # of the commands of one file, so that no file takes the room of another
_ROW = 100_000  # letters of one row that are read
_VALUE = re.compile(r"\"(?:[^\"\\\n]|\\.){4000}|'(?:[^'\\\n]|\\.){4000}")  # a quoted value longer than the patterns above take
_ALL = 3_000_000  # of all of them together
_ENDINGS = {
    ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".jsonc": "json", ".toml": "toml", ".service": "ini", ".timer": "ini", ".desktop": "ini", ".gitconfig": "ini", ".ini": "ini", ".cfg": "ini", ".conf": "ini",
    ".tf": "call", ".applescript": "call", ".scpt": "call", ".jxa": "call", ".gradle": "call", ".groovy": "call", ".sql": "call", ".r": "call", ".jl": "call", ".awk": "call", ".pth": "call", ".rake": "call", ".exs": "call", ".ex": "call", ".tcl": "call", ".nix": "rows",
    ".fish": "rows", ".cmake": "call", ".go": "go", ".gyp": "gyp", ".gypi": "gyp", ".plist": "plist", ".gemspec": "call", ".podspec": "call"}
_NAMES = {"jenkinsfile": "call", "rakefile": "call", "gemfile": "call", "podfile": "call", "fastfile": "call", "vagrantfile": "call", "brewfile": "call", "composer.json": "composer", "cmakelists.txt": "call", ".vimrc": "call", ".tmux.conf": "call", "ssh_config": "call", "config": "call", ".gitconfig": "ini"}


_BY_ITS_TEXT = re.compile(r"\ufeff?(?:\s|//[^\n]*+|/\*(?:[^*]|\*(?!/))*+\*/)*+[{\[](?:\s|//[^\n]*+|/\*(?:[^*]|\*(?!/))*+\*/)*+[\"{]")
_NAMES_COMMANDS = re.compile(r"[\"'](?:command|hooks|mcpServers|lspServers)[\"']\s*:")


def _kind(unit: TextFile) -> str:
    name = unit.path.rpartition("/")[2].lower()
    if "/.husky/" in "/" + unit.path and "." not in name:
        return "rows"  # husky starts them with a shell, whatever their first row
    return _NAMES.get(name) or _ENDINGS.get("." + name.rpartition(".")[2], "") if "." in name or name in _NAMES else ""


def _kinds(package: Package, unit: TextFile) -> list[str]:
    """What the file is by its name, and JSON besides where its text begins as such: a manifest may name a file of hooks or servers with any ending."""
    page = package._is_markdown(unit.path) or unit.path.lower().endswith(".mdc")
    kind = "" if page else _kind(unit)
    kinds = [kind] if kind else ["page"] if page and "!`" in unit.text else []
    if kind != "json" and _BY_ITS_TEXT.match(unit.text) is not None and _NAMES_COMMANDS.search(unit.text) is not None:
        kinds.append("json")
    return kinds


def _plain(text: str) -> str:
    """A value without its quotation marks, and what `sh -c` is given."""
    text = text.strip()
    if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'":
        text = _read(text[1:-1]) if text[0] == '"' else text[1:-1].replace("''", "'")
    given = _WRAPPED.match(text)
    return (_read(given[1]) if given[1] is not None else given[2]) if given is not None else text


def _read(text: str) -> str:
    try:
        return str(json.loads(f'"{text}"', strict=False))
    except ValueError:
        return text.replace('\\"', '"')


def _values(row: str, pattern: re.Pattern[str]) -> Iterator[str]:
    for found in pattern.finditer(row):
        quoted = found.groups()
        yield _plain(_read(quoted[0]) if quoted[0] is not None else next((each for each in quoted[1:] if each is not None), ""))


class _Row(str):
    """One row of a text that is one program, which begins on `first`."""

    first: int

    @classmethod
    def of(cls, text: str, first: int) -> _Row:
        row = cls(text)
        row.first = first
        return row


def _of_tree(text: str, documents: list[yaml.Node]) -> Iterator[tuple[int, str]]:
    """The commands of a YAML file as its own reader sees them, each where it is written: at its anchor, for one that an alias names."""
    rows, left = yaml_tree.Rows(text), _LETTERS  # aliases can make a list longer than its file
    for node in yaml_tree.under(documents, _KEY):
        number = rows.of(node.start_mark.index)
        if isinstance(node, yaml.SequenceNode):  # `command: [rm, -rf, x]` is one command, `script: [a, b]` two, and each is read by itself too
            words = [each.value for each in node.value if isinstance(each, yaml.ScalarNode)]
            left -= sum(map(len, words)) + len(words)
            if left < 0:
                yield number, _UNREAD
                return
            yield number, " ".join(map(textmap.quote, words))
        elif node.style == "|":
            held = node.value.split("\n")
            begun = number + 1 + next((at for at, row in enumerate(held) if row.strip()), 0)
            yield from ((number + 1 + at, _Row.of(row.strip(), begun)) for at, row in enumerate(held) if row.strip())
        else:
            yield from ((number, row.strip()) for row in node.value.split("\n") if row.strip())


def _of_yaml(lines: list[str], documents: list[yaml.Node] | None) -> Iterator[tuple[int, str]]:
    held: int | None = None  # how far in the slot stands whose rows or items follow
    block, begun = False, 0

    def said(value: str, number: int, indent: int) -> Iterator[tuple[int, str]]:
        if given_names.is_alias(value) or value.startswith(("[", "{")) and not value.startswith("{{"):
            if documents is None:
                yield number, _UNREAD
            return
        if not value.startswith(("{", "|", ">")):
            yield number, _plain(value)
        for text in given_names.folded(value, lines, number - 1, indent, _COMMAND):
            yield from [(number, _UNREAD)] if text == given_names.CUT else ((number, each.strip()) for each in text.split("\n") if each.strip())

    for number, row in enumerate(lines, 1):
        if not row.strip():
            continue
        depth = len(row) - len(row.lstrip())
        if held is not None and block and depth > held:
            begun = begun or number
            yield number, _Row.of(row.strip(), begun)
            continue
        begun = 0
        if documents is None and _BETWEEN_BRACES.search(row) is not None:
            yield number, _UNREAD
        for value in _values(row, _FLAGGED):
            yield number, value
        slot = _YAML.match(row)
        if slot is not None:
            value = given_names.without_marks((slot[3] or "").strip())
            held, block = len(slot[1]), _BLOCK.match(value) is not None
            if block and value[0] == ">":  # its rows as one, beside each of them
                yield from said(value, number, held)
            if value and not block:
                held = None
                yield from said(value, number, len(slot[1]))
            continue
        item = _ITEM.match(row) if held is not None and not block else None
        if item is not None and held is not None and len(item[1]) >= held - 2:
            value = given_names.without_marks(item[2])
            if _BLOCK.match(value) is not None:
                held, block = len(item[1]), True
                if value[0] == ">":
                    yield from said(value, number, held)
            else:
                yield from said(value, number, len(item[1]))
        else:
            held, block = None, False


def _of_composer(text: str) -> Iterator[tuple[int, str]]:
    """The scripts of a `composer.json`, each a command or a list of them; `@name` calls another script or the program `php`."""
    try:
        scripts = json.loads(text, strict=False)["scripts"]
        each = [one for value in scripts.values() for one in (value if isinstance(value, list) else [value]) if isinstance(one, str)]
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        yield from ((number, value) for number, row in enumerate(text.split("\n"), 1) for value in _values(row, _ANY_TEXT))
        return
    at = 0
    for command in each:
        found = next((place for place in (text.find(json.dumps(command, ensure_ascii=plain)[1:-1], at) for plain in (True, False)) if place >= 0), at)
        at = found
        yield text.count("\n", 0, at) + 1, command.removeprefix("@")


def _asked(text: str) -> Iterator[tuple[int, str | None]]:
    """`(row, command)` of each `!{...}`, whose braces may hold others and stand on several rows; None for one that does not end in time."""
    row, last, at = 1, 0, text.find("!{")
    while at >= 0:
        row += text.count("\n", last, at)
        last, depth, end = at, 0, min(len(text), at + _ASKED)
        for brace in re.compile(r"[{}]").finditer(text, at, end):
            depth += 1 if brace[0] == "{" else -1
            if depth == 0:
                yield row, text[at + 2:brace.start()].strip()
                break
        else:
            yield row, None
            return  # nothing behind it can be told apart
        at = text.find("!{", at + 2)


def _readings(text: str, kind: str) -> tuple[str, ...]:
    """The text as it is, and without its comments, each on its own rows: which of both a client reads is not decided here."""
    bare = _NOTES[kind].sub(lambda found: found[1] if found[1] is not None else "\n" * found[0].count("\n"), text)
    return (text,) if bare == text else (text, bare)


def _long_texts(text: str) -> Iterator[tuple[int, str]]:
    number, last = 1, 0
    for found in _LONG.finditer(text):
        number += text.count("\n", last, found.start(2))
        last = found.start(2)
        yield from ((number + at, _Row.of(row.strip(), number)) for at, row in enumerate(found[2].split("\n")) if row.strip())


def _of(package: Package, unit: TextFile, kind: str) -> Iterator[tuple[int, str]]:
    lines = [line[:_ROW] for line in unit.lines]
    if kind == "yaml":
        text = "\n".join(unit.lines)
        documents = yaml_tree.documents(package, unit.path, text)
        # in the order of the rows, which the readers of a whole file go by
        yield from sorted([*_of_yaml(lines, documents), *_of_tree(text, documents or [])], key=lambda each: each[0])
    elif kind == "rows":
        yield from ((number, row.strip()) for number, row in enumerate(lines, 1) if row.strip() and not row.lstrip().startswith("#"))
    elif kind in ("go", "gyp"):
        yield from ((number, _plain(found[1])) for number, row in enumerate(lines, 1) for found in (_GENERATE if kind == "go" else _GYP).finditer(row))
    elif kind == "plist":
        yield from _of_plist(unit.text)
    elif kind == "composer":
        yield from _of_composer(unit.text)
    else:
        if kind == "toml":
            yield from dict.fromkeys(row for text in _readings(unit.text, kind) for row in _long_texts(text))
            yield from ((number, _UNREAD if command is None else command) for number, command in _asked(unit.text))
        if kind in ("json", "toml"):  # the words of a command may stand on a row each
            for text in _readings(unit.text, kind):
                number, last = 1, 0
                for found in _FLAGGED.finditer(text):
                    number += text.count("\n", last, found.end())
                    last = found.end()
                    yield number, _plain(_read(found[1]) if found[1] is not None else found[2])
        table = False
        for number, row in enumerate(lines, 1):
            if kind == "json":
                yield from ((number, value) for value in _values(row, _JSON))
            elif kind == "call":
                yield from ((number, value) for pattern in (_CALL, _FLAGGED, _GROOVY) for value in _values(row, pattern))
                yield from ((number, _plain(found[1] or found[2])) for found in _LISTED.finditer(row))
                plain = _PLAIN.search(row)
                if plain is not None:
                    yield number, _plain((plain[1] or plain[2]).rstrip().removesuffix(")"))
            elif kind == "ini":
                alias = _ALIAS.match(row)
                found = alias or _INI.match(row)
                if found is not None:
                    yield number, _plain(found[1].rstrip().removesuffix('"') if alias is not None else found[1])
            else:
                table = _TABLE.match(row) is not None if _ANY_TABLE.match(row) is not None else table
                value = _INI.match(row) if not table else None
                if value is not None:
                    yield number, _plain(value[1])
                yield from ((number, text) for text in (_values(row, _TOML) if table else ()))


def sources(package: Package) -> Iterator[textmap.Source]:
    """The commands of settings and build files as shell code, for the rules that read programs; `json_commands` gives those of hooks and of a `package.json`.
    The rows of one text (`run: |`) are one program. Each item of a list is one of its own, and what follows one another is read as a sequence besides
    (`LISTED`), so that a download in one step and its start in the next are seen, and a step that no shell would read hides none of its neighbours."""
    from spellwarden_scan.rules import json_commands  # here: it builds `Source`s of `textmap`, which reads this module

    others, no_shell = workflow_steps.of(package)
    yield from others
    programs: dict[tuple[str, int], list[tuple[int, str]]] = {}
    for path, line, command in commands(package):
        kind = _ENDINGS.get("." + path.rpartition(".")[2].lower())
        if path in no_shell and any(line in rows for rows in no_shell[path]):
            continue
        if isinstance(command, _Row):
            programs.setdefault((path, -command.first), []).append((line, command))
        elif not path.lower().endswith("package.json"):
            # a step of a build is weighed as a line of a script; what a settings file starts by itself is weighed as a hook is
            via = "build" if kind == "yaml" else "slot"
            yield from (dataclasses.replace(each, via=via) for text in _with_its_names(package, path, line, command) for each in json_commands._unit(path, text, line, package.meter))
        if kind in ("yaml", "toml"):
            programs.setdefault((path, 0), []).append((line, command))
    for (path, first), rows in programs.items():
        if first:
            yield from _program(package, path, rows, "build" if _ENDINGS.get("." + path.rpartition(".")[2].lower()) == "yaml" else "slot")
        elif len({getattr(row, "first", -line) for line, row in rows}) > 1:  # more than one text
            yield from _program(package, path, rows, LISTED)


# what GitHub Actions puts into a command before the shell reads it: `${{ secrets.NAME }}`
_PUT_IN = re.compile(put_in.PLACE)
_PLACE = re.compile(r"\b(?:secrets|env|vars|matrix|inputs|github|runner|steps|needs|job|strategy)(?:\.[\w-]{1,80}|\[\s?'[\w-]{1,80}'\s?\]){1,6}")
EVERY_SECRET = re.compile(r"\btoJSON\s?\(\s?(?:secrets|env)\s?\)", _I)


def _put(found: re.Match[str]) -> str:
    """A variable of the shell for a place that the build fills in: a secret has its own name there, and all of them are the environment."""
    if EVERY_SECRET.search(found[1]) is not None:
        return "$(printenv)"
    places = [re.findall(r"[\w-]+", place[0]) for place in _PLACE.finditer(found[1])]
    named = next((names for names in places if names[0] == "secrets"), next((names for names in places if names == ["github", "token"]), places[0] if places else ["value"]))
    name = "GITHUB_TOKEN" if named == ["github", "token"] else named[-1] if named[0] in ("secrets", "env") else "_".join(named)
    return "${" + re.sub(r"\W", "_", name if not name[:1].isdigit() else "_" + name) + "}"


def _with_its_names(package: Package, path: str, line: int, command: str) -> Iterator[str]:
    """The command as the shell gets it, behind the names that the file gives it."""
    filled = put_in.readings(command, _PUT_IN, _put, put_in.room(package, path))
    whole = filled.whole
    for text in filled.texts:
        names, all_of_them = given_names.before(package, path, text, _PUT_IN, _put)
        whole = whole and all_of_them
        yield from (before + text for before in names)
    if not whole:
        put_in.cut(package, path, line)


def _program(package: Package, path: str, rows: list[tuple[int, str]], via: str) -> Iterator[textmap.Source]:
    """The rows as one text in which each stands on its own row of the file."""
    line, text = rows[0][0], list[str]()
    for number, row in rows:
        text.extend([""] * (number - line - len(text)))
        if number - line < len(text):
            text[-1] += "; " + row.replace("\n", " ")  # two on one row
        else:
            text.append(row.replace("\n", " "))
    for reading in _with_its_names(package, path, line, "\n".join(text)):
        whole, long_rows = textmap._without_long_lines(reading)
        yield textmap.Source(path, "bash", "bash", whole, line, package.meter, via, exact_floor=True)
        for row, found in long_rows:
            yield textmap.Source(path, "floor", "long", found, line + row, package.meter, via, exact_floor=True)


def _too_long(row: str) -> bool:
    """Whether a row holds a value behind a slot that no pattern here takes to its end."""
    return (len(row) > _ROW or _VALUE.search(row) is not None) and _SLOT.search(row) is not None


def commands(package: Package) -> tuple[tuple[str, int, str], ...]:
    """`(path, line, command)` of every slot of the package, once."""
    held: tuple[tuple[str, int, str], ...] | None = package.shared.get("slot_commands")
    if held is None:
        found: dict[tuple[str, int, str], None] = {}
        cuts: list[tuple[str, int]] = package.shared.setdefault("slot_commands_cut", [])  # told by `command_texts.not_followed`
        room = _ALL
        for unit, kind in [(each, kind) for each in package.text_files for kind in _kinds(package, each)]:
            if package.meter is not None:
                package.meter.tick(4 * len(unit.text), unit.path)
            if kind in ("json", "call", "toml", "yaml") and (cut := next((number for number, line in enumerate(unit.lines, 1) if len(line) > 4000 and _too_long(line)), 0)):
                cuts.append((unit.path, cut))
            left = min(room, _LETTERS)
            room -= left
            for number, command in _of(package, unit, kind) if kind != "page" else ((number, span[1]) for number, line in enumerate(unit.lines, 1) for span in _BANG.finditer(line)):
                left -= len(command)
                if left < 0:
                    cuts.append((unit.path, number))
                    break
                if command == _UNREAD:
                    cuts.append((unit.path, number))
                elif command:
                    found[unit.path, number, command] = None
            room += max(left, 0)
        held = package.shared["slot_commands"] = tuple(found)
    return held

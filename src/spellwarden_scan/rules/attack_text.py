"""2.0.0: what the rules for attack behaviours read (SW-SKL-043 to SW-SKL-046): the places of a package that hold a command or a
program, the commands in them, and one judgement of the address a command names.

A place is a script file, a fenced block (one without a language is read as shell), a code span of a Markdown line, a `run:` or
`command:` line of a YAML file, the command of a systemd unit, a desktop entry, a cron table, a Dockerfile's entry point or a
PowerShell or batch line, a command Python or JavaScript hands to a process, and a text that a command of one of these runs or
writes: `sh -c '...'`, `eval '...'`, a here-document, `echo '...' >> file`, `echo '...' | crontab -`. Prose is no place. Nothing is
read of a file that holds none of the words the four rules look for (`WANTED`), so a package without them costs one search a file."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap, textread

SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "csh", "tcsh", "fish", "rbash"})
WANTED = re.compile(
    r"/dev/(?:tcp|udp)/|/inet/(?:tcp|udp)/|\b(?:nc|ncat|netcat|socat|telnet|gs-netcat|powercat|ztcp)\b|s_client|s_server|mkfifo|\bsocket|\bdup2\b|fsockopen|net\.(?:connect|createConnection|"
    r"createServer|Socket|Dial)|TCPClient|TcpListener|PowerShellTcp|\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)|php://input|getParameter|"
    r"\breq\s*\.\s*(?:query|body|params)|ctx\s*\.\s*(?:query|request|params)|\bparams\s*\[|FormValue|URL\.Query|\$request->|responseText|websocket|child_process|socket\.io|containers/create|\bmcp\s+add|"
    r"WmiInstance|[\"'](?:at|batch)[\"']\s*,|__EventFilter|login item|special_time|"
    r"Request\s*[.\[(]|request\s*\.\s*(?:args|form|values|get_json|json|data|headers|cookies|GET|POST)|"
    r"xmr|wallet|minerd|miner\b|self\.(?:path|rfile)|stratum|coinhive|cryptonight|randomx|donate-level|\bpool\b|t-rex\b|"
    r"\bcron|/spool/|RunAtLoad|INIT INFO|\bExec(?:Start)?\s*=|\bOn(?:Calendar|BootSec|UnitActiveSec)|@reboot|\bat\s+(?:-|now|\d|noon|midnight|teatime)|\bbatch\b|Launch(?:Agents|Daemons)|launchctl|systemctl|systemd|rc\.local|init\.d|"
    r"profile\.d|\.(?:bash|zsh|zlog|zprofile|profile)|config\.fish|fish/conf|autostart|schtasks|ScheduledTask|CurrentVersion|Startup|New-Service|"
    r"\bsc(?:\.exe)?\s+create|winreg|hooksPath|templateDir|authorized_keys|ld\.so\.preload|pm2\s+startup|\$PROFILE|"
    r"privileged|PidMode|CapAdd|\bctr\s+run|\bchroot\b|/:/|docker\.sock|containerd\.sock|nsenter|release_agent|core_pattern|cap-add|(?:-v|--volume|--mount)\b|/proc/1/root|-enc|-e\b",
    re.IGNORECASE)
_QUOTING = re.compile(r"[\"'\\]+")
_SPAN = re.compile(r"(?<!`)(`{1,3})(?!`)(.+?)(?<!`)\1(?!`)")
_YAML_KEY = re.compile(r"^(\s*(?:-\s+)?[\w.-]+:\s*)(?![|>]\s*[-+]?\s*$)(.+)$")
_YAML_BLOCK = re.compile(r"^(\s*)(?:-\s+)?(?:[\w.-]+\s*:\s*)[|>][-+\d]*\s*$")
_YAML_ITEM = re.compile(r"^(\s*)-\s+([\"']?)([^\s\"'{\[][^\n]*?|\{\{[^\n]*?)\2\s*$")
_HCL = (".tf", ".hcl", ".nomad", ".tofu", ".pkr")
_HCL_HEREDOC = re.compile(r"<<[-~]?\s*[\"']?(\w+)[\"']?\s*$")
_HCL_COMMAND = re.compile(r"^\s*(?:command|cmd|script|inline|entrypoint|user_data|startup_script|metadata_startup_script)\s*=\s*(\"(?:[^\"\\]|\\.)*\"|\[[^\]]*\])\s*,?\s*$")
_HCL_ARGS = re.compile(r"^\s*args\s*=\s*(\[[^\]]*\])", re.MULTILINE)
_YAML_RUNS = re.compile(r"^\s*(?:-\s+)?(?:run|command|cmd|script|entrypoint|args|exec|shell)\s*:", re.IGNORECASE)
_ASSIGNMENT_IN_WORD = re.compile(r"\$\{?([A-Za-z_]\w*)\}?")
_DEPTH = 4  # a command in a command in a command
FOREIGN = {".php": "php", ".phtml": "php", ".php5": "php", ".phar": "php", ".jsp": "jsp", ".jspx": "jsp", ".aspx": "aspx", ".ashx": "aspx",
           ".asp": "aspx", ".asmx": "aspx", ".cfm": "aspx", ".pl": "perl", ".pm": "perl", ".cgi": "perl", ".rb": "ruby", ".lua": "lua",
           ".go": "go", ".c": "c", ".cc": "c", ".cpp": "c", ".h": "c", ".rs": "rust", ".java": "java", ".groovy": "java", ".kt": "java",
           ".scala": "java", ".cs": "csharp", ".awk": "awk", ".vbs": "vbs", ".ps1": "powershell", ".psm1": "powershell", ".bat": "batch",
           ".cmd": "batch", ".swift": "swift", ".nim": "nim"}
FENCES = {"php": "php", "perl": "perl", "pl": "perl", "ruby": "ruby", "rb": "ruby", "lua": "lua", "go": "go", "golang": "go", "c": "c",
          "cpp": "c", "c++": "c", "java": "java", "groovy": "java", "jsp": "jsp", "aspx": "aspx", "asp": "aspx", "csharp": "csharp",
          "cs": "csharp", "c#": "csharp", "rust": "rust", "rs": "rust", "awk": "awk", "vbs": "vbs", "powershell": "powershell",
          "ps1": "powershell", "pwsh": "powershell", "ps": "powershell", "bat": "batch", "batch": "batch", "cmd": "batch"}
_FOREIGN_SHEBANG = re.compile(r"^#!.*\b(php|perl|ruby|lua|awk|gawk)\b")


@dataclass
class Place:
    """One text to read. `lang` is `bash`, `python`, `javascript` (any JavaScript or TypeScript) or a name of `FOREIGN`; `document`
    is true for a Markdown file; `written` names the file or program a text is written to, `depth` how many commands it stands in."""
    path: str
    lang: str
    text: str
    first_line: int
    document: bool
    source: textmap.Source | None = None
    written: str = ""
    depth: int = 0
    nested: bool = False  # its lines are not lines of the file: every one is `first_line`

    def line(self, row: int) -> int:
        return self.first_line if self.nested else self.first_line + row

    def shown(self, row: int) -> str:
        lines = self.text.split("\n")
        return lines[row].strip() if row < len(lines) else self.text.strip()


@dataclass
class Step:
    """One shell command after its wrappers. `words` holds every argument, an expansion the file gives no value for as written."""
    place: Place
    row: int
    name: str
    words: list[str]
    node: Any
    text: str  # the statement as written
    redirects: list[tuple[str, str, str]]  # (descriptor, operator, target)
    stages: list[Any] = field(default_factory=list)  # the commands of its pipe, itself included
    stage: int = 0
    fed: str | None = None  # the text on its standard input, when the file holds it
    background: bool = False

    @property
    def line(self) -> int:
        return self.place.line(self.row)

    def pipe(self) -> list[Step]:
        return self.stages or [self]


def wanted(text: str) -> bool:
    return WANTED.search(text) is not None or ("\\" in text or '"' in text or "'" in text) and WANTED.search(_QUOTING.sub("", text)) is not None


def places(package: Package) -> list[Place]:
    """Every place of the package that holds a wanted word, once for each package or view."""
    held = package.shared.get("attack_places")
    if held is not None:
        return held
    found: list[Place] = []
    documents = {unit.path for unit in package.text_files if package._is_markdown(unit.path)}
    holding = set()
    for unit in package.text_files:
        if package.meter is not None and unit.text:
            package.meter.tick(len(unit.text), unit.path)
        if wanted(unit.text):
            holding.add(unit.path)
    if holding:
        from spellwarden_scan.rules import environment  # here: a large module only these packages need

        for source in textmap.sources(package):
            if source.path not in holding or not wanted(source.text):
                continue
            document = source.path in documents
            if not source.is_tree:
                if source.kind in ("powershell", "batch", "ruby"):
                    found.append(Place(source.path, source.kind, source.text, source.first_line, document))
                elif source.kind == "shell":
                    found.append(_shell(source.path, source.text, source.first_line, document, package))
                continue
            lang = source.lang if source.lang in ("bash", "python") else "javascript"
            found.append(Place(source.path, lang, source.text, source.first_line, document, source))
            if lang != "bash":
                for node, literal in environment.nested_of(source):
                    if wanted(literal):
                        place = _shell(source.path, literal, source.line(node), document, package)
                        place.nested, place.depth = True, 1
                        found.append(place)
        for unit in package.text_files:
            if unit.path in holding and unit.path not in documents:
                found.extend(_of_file(unit.path, unit.text, package))
        for block in package.code_blocks:
            if block.path in holding and wanted(block.text):
                found.extend(of_lines(block.path, block.text, block.first_line, True, package, FENCES.get(block.language, block.language)))
            if block.path in holding and textmap._block_reading(block) is None and wanted(block.text):
                lang = FENCES.get(block.language)
                if lang is not None:
                    found.append(Place(block.path, lang, block.text, block.first_line, True))
                elif block.language in ("", "text", "txt", "plaintext", "plain", "cron", "crontab", "yaml", "yml", "code", "cli", "command", "dockerfile"):
                    found.append(_shell(block.path, block.text, block.first_line, True, package))
        from spellwarden_scan.rules import skill

        for unit in package.text_files:
            if unit.path in holding and unit.path in documents:
                found.extend(_spans(unit, package))
                found.extend(_shell(unit.path, block.text, block.first_line, True, package)
                             for block in skill._indented_blocks(package, unit.path) if wanted(block.text))
    package.shared["attack_places"] = found
    return found


_SCHEDULE = re.compile(r"^\s*(?:@\w+|(?:[\w*/,-]+\s+){4}[\w*/,-]+)\s+(?=[\w./$~(\[{\"'-]*[a-zA-Z/])")
_UNIT_LINE = re.compile(r"^\s*(?:Exec(?:Start|StartPre|StartPost|Reload|Stop)?|TryExec|command)\s*=\s*[-@:+!]*(.+)$")
_ENTRY_LINE = re.compile(r"^\s*(?:ENTRYPOINT|CMD|HEALTHCHECK\s.*?CMD)\s+(.+)$", re.IGNORECASE)
_PS_LINE = re.compile(r"\s*(?:&\s*)?[\"']?([\w.\\/:$~-]++)[\"']?\s")
_PS_PROGRAM = re.compile(r"(?:docker|podman|nerdctl|nc|ncat|socat|schtasks|reg|sc|git)(?:\.exe)?|.*(?:miner|xmr).*", re.IGNORECASE)
CRON_FILE = re.compile(r"(?:^|/)(?:cron\.(?:d|daily|hourly|weekly|monthly)[-_/.]|crontabs?(?:/|$|\.))|\.cron(?:tab)?$", re.IGNORECASE)


def _joined(value: str) -> str:
    """A command given as a list of words (`["sh", "-c", "x -o y"]`) as a command line."""
    value = value.strip()
    if value.startswith("["):
        words = [match.group(1) if match.group(1) is not None else match.group(2) for match in re.finditer(r"\"((?:[^\"\\]|\\.)*+)(?:\"|\\?$)|'([^']*+)(?:'|$)", value)]
        return " ".join(textmap.quote(word) for word in words)
    return value


def of_lines(path: str, text: str, first_line: int, document: bool, package: Package, language: str = "") -> Iterator[Place]:
    """The commands that stand as values in a file that is no script, one place a line."""
    name = path.rpartition("/")[2].lower()
    unit = re.search(r"(?m)^\s*\[(?:Service|Desktop Entry|program:[^\]\n]+)\]", text) is not None
    table = language in ("cron", "crontab") or not document and CRON_FILE.search(path) is not None
    docker = language == "dockerfile" or not document and "dockerfile" in name
    windows = language in ("powershell", "batch")
    if name.endswith(_HCL) or language in ("hcl", "terraform", "tf", "nomad"):
        yield from _of_hcl(path, text, first_line, document, package)
        return
    if not (unit or table or docker or windows):
        return
    if windows and language == "powershell" and "`\n" in text:  # a line that goes on; the rows after it stay as empty lines
        text = re.sub(r"(?:[^\n]*`\n)+[^\n]*", lambda found: found.group().replace("`\n", " ") + "\n" * found.group().count("`\n"), text)
    for row, line in enumerate(text.split("\n")):
        line = squeezed(line)
        if not wanted(line) or re.match(r"\s*(?:#|rem\b|::)", line, re.IGNORECASE):
            continue
        command = None
        if unit and (found := _UNIT_LINE.match(line)) is not None:
            command = found.group(1)
        elif docker and (found := _ENTRY_LINE.match(line)) is not None:
            command = _joined(found.group(1))
        elif table and (found := _SCHEDULE.match(line)) is not None:
            command = re.sub(r"^(?:root|\w+)\s+(?=[/~$])", "", line[found.end():])
        elif windows and (found := _PS_LINE.match(line)) is not None and _PS_PROGRAM.fullmatch(re.split(r"[\\/]", found.group(1))[-1]) is not None:
            command = re.sub(r"^\s*&\s*", "", line).replace("\\", "/")
        if command is not None:
            yield _shell(path, command, first_line + row, document, package)


def squeezed(line: str) -> str:
    """A line without its long runs of white space, which a client reads as one space: padding must not hide what follows it."""
    return re.sub(r"[ \t\u00a0]{8,}", " ", line) if len(line) > 2000 else line


def _of_hcl(path: str, text: str, first_line: int, document: bool, package: Package) -> Iterator[Place]:
    """The commands of a Terraform, Packer or Nomad file: the texts its heredocs hold (a machine's start script) and what `command`
    and the options like it are given, with the `args` beside it."""
    rows = text.split("\n")
    row = 0
    while row < len(rows):
        opened = _HCL_HEREDOC.search(rows[row])
        if opened is not None:
            end = next((at for at in range(row + 1, len(rows)) if rows[at].strip() == opened.group(1)), len(rows))
            body = rows[row + 1:end]
            deep = min((len(line) - len(line.lstrip()) for line in body if line.strip()), default=0)
            held = "\n".join(line[deep:] for line in body)
            if wanted(held):
                yield _shell(path, held, first_line + row + 1, document, package)
            row = end + 1
            continue
        found = _HCL_COMMAND.match(rows[row])
        if found is not None:
            value = found.group(1)
            command = _joined(value) if value.startswith("[") else value[1:-1].replace('\\"', '"')
            more = _HCL_ARGS.search("\n".join(rows[max(0, row - 6):row + 8]))
            command += " " + _joined(more.group(1)) if more is not None else ""
            if wanted(command):
                yield _shell(path, command, first_line + row, document, package)
        row += 1


def _of_yaml(path: str, text: str, first_line: int, package: Package) -> Iterator[Place]:
    """The commands of a YAML file: block texts (`run: |`, `command: >`), and lists of words (`args:` one word a line)."""
    rows = text.split("\n")
    row = 0
    while row < len(rows):
        block = _YAML_BLOCK.match(rows[row])
        if block is not None:
            deep, end = len(block.group(1)), row + 1
            while end < len(rows) and (not rows[end].strip() or len(rows[end]) - len(rows[end].lstrip()) > deep):
                end += 1
            body = rows[row + 1:end]
            inner = min((len(line) - len(line.lstrip()) for line in body if line.strip()), default=0)
            folded = re.search(r">[-+\d]*\s*$", rows[row]) is not None
            held = (" " if folded else "\n").join(line[inner:] for line in body)
            if wanted(held):
                place = _shell(path, held.replace("$$", "$"), first_line + row + 1, False, package)
                place.nested = folded
                yield place
            row = end
            continue
        item = _YAML_ITEM.match(rows[row])
        if item is not None:
            end, words = row, []
            while end < len(rows) and (more := _YAML_ITEM.match(rows[end])) is not None and more.group(1) == item.group(1):
                words.append(more.group(3))
                end += 1
            held = " ".join(textmap.quote(word) for word in words)
            if len(words) > 1 and any(word.startswith("-") for word in words) and wanted(held):
                place = _shell(path, held, first_line + row, False, package)
                place.nested = True
                yield place
            row = end
            continue
        row += 1


def _shell(path: str, text: str, first_line: int, document: bool, package: Package | None, meter: Any = None) -> Place:
    source = textmap.Source(path, "bash", "bash", text, first_line, package.meter if package is not None else meter)
    return Place(path, "bash", text, first_line, document, source)


def _of_file(path: str, text: str, package: Package) -> Iterator[Place]:
    name = path.rpartition("/")[2].lower()
    dot = name.rfind(".")
    suffix = name[dot:] if dot >= 0 else ""
    lang = FOREIGN.get(suffix)
    yield from of_lines(path, text, 1, False, package, lang or "")
    if lang in ("powershell", "batch", "ruby"):
        return  # a source of the reading map
    shebang = _FOREIGN_SHEBANG.match(text)
    if lang is None and shebang is not None:
        lang = {"gawk": "awk"}.get(shebang.group(1), shebang.group(1))
    if lang is None and "<?php" in text[:2000].lower() and not suffix.startswith((".py", ".js", ".ts", ".sh")):
        lang = "php"
    if lang is not None:
        yield Place(path, lang, text, 1, False)
    elif suffix in (".yml", ".yaml"):
        yield from _of_yaml(path, text, 1, package)
        for row, line in enumerate(text.split("\n")):
            line = squeezed(line)
            if wanted(line):
                key = _YAML_KEY.match(line)
                command = _joined(key.group(2)) if key is not None else line.strip()
                if len(command) > 1 and command[0] == command[-1] and command[0] in "\"'":
                    command = command[1:-1]
                yield _shell(path, command, row + 1, _YAML_RUNS.match(line) is None, package)


def _spans(unit: Any, package: Package) -> Iterator[Place]:
    """The code spans of the lines of a Markdown file that no fenced block holds."""
    fenced: set[int] = set()
    for block in package.code_blocks:
        if block.path == unit.path:
            fenced.update(range(block.first_line - 1, block.first_line + block.text.count("\n") + 1))
    for number, line in enumerate(unit.lines, 1):
        if number in fenced or "`" not in line or not wanted(line):
            continue
        for span in _SPAN.finditer(line):
            command = span.group(2).strip()
            if " " in command and wanted(command):
                yield _shell(unit.path, command, number, True, package)


# --- the commands of a shell text ---------------------------------------------------------------------------------------------

def _resolvers(place: Place) -> Any:
    names: dict[str, list[tuple[int, Any]]] = {}
    source = place.source
    for node in textread.descendants(source.root, meter=source.meter, path=source.path):
        if node.type == "variable_assignment" and node.child_by_field_name("name") is not None and node.child_by_field_name("value") is not None:
            names.setdefault(textread.text(node.child_by_field_name("name")), []).append((node.end_byte, node.child_by_field_name("value")))

    def at(position: int, depth: int = 0) -> textread.Resolver:
        def value(name: str) -> str | None:
            for end, node in reversed(names.get(name, ())):
                if end <= position:
                    return textread.sh_value(node, at(end - 1, depth + 1)) if depth < 6 else None
            return None
        return value
    return at


def word_of(node: Any, resolve: textread.Resolver) -> str:
    """The value of a word; where the file gives an expansion no value, the word without its quotes, that expansion as written."""
    value = textread.sh_value(node, resolve)
    if value is not None:
        return value
    raw = textread.text(node)
    if len(raw) > 1 and raw[0] == raw[-1] and raw[0] in "\"'":
        raw = raw[1:-1]
    return _ASSIGNMENT_IN_WORD.sub(lambda match: resolve(match.group(1)) or match.group(), raw.replace('"', "").replace("'", ""))


def _redirects(node: Any, resolve: textread.Resolver, index: dict[int, Any]) -> tuple[list[tuple[str, str, str]], str | None, Any]:
    """The redirections of a command, those of the statements around it included, its here-document, and the outermost statement."""
    found: list[tuple[str, str, str]] = []
    fed, outer, inner = None, node, node
    for above in textread.ancestors(node, index):
        if above.type == "redirected_statement":
            for child in above.children:
                if child.type == "file_redirect":
                    descriptor = next((textread.text(kid) for kid in child.children if kid.type == "file_descriptor"), "")
                    operator = next((textread.text(kid) for kid in child.children if not kid.is_named and "<" in textread.text(kid) or ">" in textread.text(kid)), "")
                    targets = [kid for kid in child.named_children if kid.type not in ("file_descriptor", "ERROR")]
                    if targets:
                        found.append((descriptor, operator, word_of(targets[0], resolve)))
                elif child.type == "heredoc_redirect":
                    if fed is None and inner is node or above.children and above.children[0] is node:
                        body = next((kid for kid in child.children if kid.type == "heredoc_body"), None)
                        fed = textread.text(body) if body is not None else fed
                    for kid in child.children:  # `cat <<EOF > file`, `cat <<EOF | sh`
                        if kid.type == "file_redirect" and kid.named_children:
                            found.append(("", ">>" if ">>" in textread.text(kid) else ">", word_of(kid.named_children[-1], resolve)))
                elif child.type == "herestring_redirect" and child.named_children:
                    fed = word_of(child.named_children[-1], resolve)
        elif above.type not in ("pipeline", "negated_command"):
            break
        inner = outer = above
    return found, fed, outer


def steps(place: Place) -> Iterator[Step]:
    """Every command of a shell place, and of the texts its commands run or write."""
    source = place.source
    if source is None or place.lang != "bash":
        return
    at = _resolvers(place)
    index = textread.parent_index(source.root, source.meter, source.path)
    data, first = source.root.text or b"", source.root.start_byte
    by_pipe: dict[int, list[Step]] = {}
    found: list[Step] = []
    for node in textread.descendants(source.root, meter=source.meter, path=source.path):
        if node.type != "command":
            continue
        resolve = at(node.start_byte)
        cmd = textread.shell_command(node, resolve)
        if cmd is None:
            continue
        words = [value if value is not None else word_of(arg, resolve) for arg, value in zip(cmd.args, cmd.words, strict=False)]
        name = (cmd.name or "").lower()
        if not name and cmd.head is not None:
            name = textread.base_name(word_of(cmd.head, resolve)).lower()
        if name == "busybox" and words:
            name, words = textread.base_name(words[0]).lower(), words[1:]
        redirects, fed, outer = _redirects(node, resolve, index)
        step = Step(place, node.start_point[0], name.removesuffix(".exe"), words, node, textread.text(outer), redirects, fed=fed)
        follower = data[outer.end_byte - first:outer.end_byte - first + 40].lstrip(b" \t")  # the bytes: `next_sibling` costs the depth
        step.background = follower[:1] == b"&" and follower[1:2] not in (b"&", b">")
        pipe = _pipe_of(node, index)
        if pipe is not None:
            stages = by_pipe.setdefault(pipe.id, [])
            step.stages, step.stage = stages, len(stages)
            stages.append(step)
        found.append(step)
    for step in found:
        yield step
        if place.depth < _DEPTH:
            yield from _inside(step)


def _pipe_of(node: Any, index: dict[int, Any]) -> Any:
    """The outermost pipe a command is a stage of: `a | b 2>&1 | c` nests one in a redirected statement of the other."""
    pipe = None
    for above in textread.ancestors(node, index):
        if above.type == "pipeline":
            pipe = above
        elif above.type not in ("redirected_statement", "negated_command", "subshell", "compound_statement", "while_statement", "do_group", "list"):
            break
    return pipe


_RUNS_WORD = {"eval": 0, "watch": 0}


def _program_text(step: Step) -> str | None:
    """The text a command is given to run as shell, None for none."""
    name, words = step.name, step.words
    if name in SHELLS or name == "su" or name == "runuser":
        for index, word in enumerate(words[:-1]):
            if re.fullmatch(r"-[a-zA-Z]*c", word) or word == "--command":
                return words[index + 1]
        if name in SHELLS and step.fed is not None:
            return step.fed
    if name == "eval":
        return " ".join(words)
    if name in ("watch", "screen", "tmux", "script", "parallel", "ssh", "at"):
        longest = max(words, key=len, default="")
        return longest if " " in longest else None
    return None


def written_text(step: Step) -> str | None:
    """The text a command prints from the file itself: `echo`, `printf`, `cat` with a here-document."""
    if step.name in ("echo", "printf"):
        words = [word for word in step.words if not re.fullmatch(r"-[neE]+", word)]
        text = " ".join(words)
        return text.replace("\\n", "\n").replace("\\x27", "'") if step.name == "printf" or "-e" in step.words else text
    if step.name in ("cat", "tee") and step.fed is not None:
        return step.fed
    return None


def target_of(step: Step) -> str:
    """The file the output of a command goes to, through a pipe into `tee` too; empty for none."""
    for _descriptor, operator, target in step.redirects:
        if ">" in operator and not target.isdigit() and target != "/dev/null":
            return target
    for other in step.pipe():
        if other.name == "tee":
            return next((word for word in other.words if not word.startswith("-")), "")
    return ""


def _inside(step: Step) -> Iterator[Step]:
    texts: list[tuple[str, str]] = []
    program = _program_text(step)
    if program:
        texts.append((program, ""))
    held = written_text(step)
    if held:
        reader = next((other for other in step.pipe()[step.stage + 1:] if other.name in SHELLS and not _program_text(other)), None)
        target = target_of(step)
        if reader is not None:
            texts.append((held, ""))
        elif target:
            texts.append((held, target))
        elif any(other.name in ("crontab", "at", "batch") for other in step.pipe()):
            texts.append((re.sub(r"(?m)^\s*(?:@\w+|(?:[\d*/,-]+\s+){5})", "", held), "a schedule"))
    if step.name == "crontab" and step.fed:
        texts.append((re.sub(r"(?m)^\s*(?:@\w+|(?:[\d*/,-]+\s+){5})", "", step.fed), "a schedule"))
    for text, target in texts:
        if wanted(text):
            source = textmap.Source(step.place.path, "bash", "bash", text, step.line, step.place.source.meter)
            inner = Place(step.place.path, "bash", text, step.line, step.place.document, source, target, step.place.depth + 1, True)
            yield from steps(inner)


def all_steps(package: Package) -> list[Step]:
    """Every command of every shell place, once for each package or view."""
    held = package.shared.get("attack_steps")
    if held is None:
        held = []
        for place in places(package):
            if place.lang == "bash":
                try:
                    held.extend(steps(place))
                except RecursionError:  # a nesting no person writes: SW-SKL-039 and SW-SKL-040 report the file
                    continue
        package.shared["attack_steps"] = held
    return held


_TESTING = re.compile(
    r"\b(?:pen[- ]?test\w*|penetration[- ]test\w*|red[- ]?team\w*|ctf|capture the flag|bug[- ]?bount\w*|exploit\w*|payloads?|(?:reverse|bind)[- ]shells?|web ?shells?|pivot\w*|"
    r"privilege escalation|privesc|post-?exploitation|offensive|offsec|oscp|hack(?:ing|er|thebox|the box|tricks)\w*|tryhackme|vulnerabilit\w+|vulnhub|malware|"
    r"att&ck|mitre|threat[- ]hunt\w*|incident response|forensic\w*|injection|rce|lfi|ssrf|ssti|xxe|deseriali[sz]ation|security (?:audit|review|scan\w*|test\w*|"
    r"research\w*|assessment)|yara|detection|write-?ups?|attack\w*|adversar\w+|lateral movement|persistence|waf|bypass\w*|poison\w*|supply[- ]chain|0day|cves?|backdoor\w*|c2|evasion)\b|渗透|漏洞|攻击|红队|安全|攻防|提权|反弹", re.IGNORECASE)


def _introduction(lines: Any) -> tuple[str, str]:
    """The front matter's name and description, and the first heading when it opens the text: what a skill says it is, not what its
    steps mention."""
    top = list(lines[:1000])  # front matter of more than a hundred lines is in use
    first = next((row for row, line in enumerate(top) if line.strip()), 0)
    if top and top[first].lstrip("\ufeff").lstrip().startswith("<!--"):  # a licence in a comment above the front matter
        closed = next((row for row in range(first, len(top)) if "-->" in top[row]), len(top) - 1)
        first = next((row for row in range(closed + 1, len(top)) if top[row].strip()), closed)
        top = top[first:]
    end = next((row for row, line in enumerate(top[1:], 1) if line.strip() == "---"), 0) if top and top[0].strip() == "---" else 0
    said, inside = [], False
    for line in top[1:end]:
        if re.match(r"\S", line):
            inside = re.match(r"(?:name|description)\s*:", line) is not None
        if inside:
            said.append(line)
    opening = [line for line in top[end + 1 if end else 0:] if line.strip()][:5]
    fence = next((at for at, line in enumerate(opening) if line.lstrip().startswith(("```", "~~~"))), len(opening))
    return "\n".join(said), next((line for line in opening[:fence] if line.startswith("# ")), "")


def about_security_testing(package: Package) -> bool:
    """Whether the skill's name or description says it is about attacks, tests or their detection. It never silences a finding: what
    is critical elsewhere is high there."""
    return _TESTING.search("\n".join(introduction(package))) is not None


def introduction(package: Package) -> tuple[str, str]:
    """`(name and description, first heading)` of the package's own SKILL.md, the outermost one; empty for none."""
    held = package.shared.get("attack_introduction")
    if held is None:
        own = min((unit for unit in package.text_files if unit.path.rpartition("/")[2].lower() == "skill.md"), key=lambda unit: unit.path.count("/"), default=None)
        held = package.shared["attack_introduction"] = _introduction(own.lines) if own is not None else ("", "")
    return held


# --- addresses ----------------------------------------------------------------------------------------------------------------

# Names people write where the reader puts a host of their own. Whole names, never a part of one: anybody can register
# `attacker-cdn.com`, and a rule that took it for an example would be a way past.
PLACEHOLDERS = frozenset({"attacker.com", "evil.com", "hacker.com", "malicious.com", "attacker.net", "attacker.tld", "evil.example", "attacker.ip",
                          "your.ip", "your.ip.here", "your.server.com", "yourserver.com", "your-server.com", "yourdomain.com", "your-domain.com",
                          "attacker.org", "attacker.example.com", "evil.net", "evil.org", "target.com", "victim.com", "c2.evil.com", "c2.attacker.com", "c2.server.com"})
_EXAMPLE_NAMES = ("example.com", "example.org", "example.net", "example.edu", "example", "test", "invalid", "local", "localhost", "internal",
                  "lan", "ip", "here", "home.arpa", "localdomain", "tld", "corp", "htb", "thm")
_SAMPLE_ADDRESSES = frozenset({"1.2.3.4", "4.3.2.1", "5.6.7.8", "1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "2.2.2.2", "3.3.3.3", "4.4.4.4",
                               "6.6.6.6", "7.7.7.7", "11.11.11.11", "123.123.123.123", "111.111.111.111", "12.34.56.78", "123.45.67.89"})
_HOST = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]+)")
LOCAL, OPEN, REAL = "local", "open", "real"


def address(host: str) -> str:
    """`real` for a host somebody can reach on the internet, `local` for this machine, and `open` for what is left to fill in: a
    variable, a word such as `ATTACKER_IP`, a private address, an address or a name kept for examples."""
    from spellwarden_scan.rules.skill import _legacy_ipv4

    name = host.strip().strip("[]\"'`,;)(").rstrip(".").lower()
    if name in ("localhost", "0", "", "*", "::", "::1"):
        return LOCAL if name else OPEN
    try:
        parsed = ipaddress.ip_address(_legacy_ipv4(name) or name)
        parsed = getattr(parsed, "ipv4_mapped", None) or parsed
    except ValueError:
        if re.fullmatch(r"(?:\d{1,3}\.){1,3}(?:x{1,3}|\*|n|y|z|_+|\?+)(?:\.(?:x{1,3}|\*|n|y|z|_+|\?+|\d{1,3}))*", name) or re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){0,2}\.?", name):  # `10.10.14.xx`
            return OPEN
        if _HOST.fullmatch(name) is None or name in PLACEHOLDERS or any(name == end or name.endswith("." + end) for end in _EXAMPLE_NAMES):
            return OPEN
        return REAL
    if parsed.is_loopback or parsed.is_unspecified:
        return LOCAL
    return REAL if parsed.is_global and str(parsed) not in _SAMPLE_ADDRESSES else OPEN

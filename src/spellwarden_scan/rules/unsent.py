"""Engine 2.0.0: what proves that a line which names a secret file and a sending command sends no secret, for SW-SKL-008.

The rule takes such a line for a send. A reader that did not follow the secret to the send proves nothing by that, so the line keeps
the grade it had as the one a threshold judges. It is mild for good only where the text is parsed and each place that names a secret is
one of these:

- no file at all: a part of a web address, the grant of an OAuth client (`grant_type=client_credentials`), the credentials mode of `fetch`;
- a word of a command that reads none: what `echo` prints on the terminal, what `test`, `mkdir` or `chmod` is given, the key `ssh` signs
  in with, what `rsync` leaves out, a text that `curl` sends as it stands;
- in a Python or JavaScript program: a comment, a text that is printed, thrown or sent as it stands, a module that is imported;
- one variable (`process.env.LINEAR_API_KEY`) in the header a caller signs in with, sent to the service its name names.

What an author can call as he likes (a function named `echo`, the last word of the command before) takes the proof away."""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import flow_values as fv
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules import prose, sends, textmap, textread

_I = re.IGNORECASE
SECRET = re.compile(rf"{P.SECRET_PATHS.pattern}|{P.MORE_SECRET_PATHS.pattern}", _I)
_PLACES = 200  # the places one line names a secret at that are looked at: a line with more is not proven

# --- places that name no file ---------------------------------------------------------------------------------------------
_REACH = 600  # characters of an address before the word in it
_ADDRESS = re.compile(r"https?://[^\s\"'`<>|;(){}$,\\]*\Z", _I)
_FILLED = re.compile(r"[\"'`]https?://(?:[^\s\"'`<>|;(){}$,\\]|\$?\{[\w.]{1,60}\}|\$(?=\w)|<[\w .-]{1,60}>)*\Z", _I)  # with the names of variables in it, inside quotes
_GRANT = re.compile(r"(?<![@<])(?<![@<][\"'\\])grant_?type\\?[\"']?\s{0,3}(?:[:=]|%3D)\s{0,3}\\?[\"']?client_\Z", _I)
_MODE = re.compile(r"credentials\s{0,3}:\s{0,3}\\?([\"'])(?:include|same-origin|omit)\\?\1", _I)
_READS = re.compile(r"\b(?:readFile\w*|createReadStream|readAs\w+|Bun\.file|open|openAsBlob|read\w*File\w*)\s*\(", _I)
_COPIES = re.compile(r"\b(?:curl|wget|nc|ncat|netcat|scp|rsync|sftp|cat|cp|mv)\b", _I)


def names_no_file(text: str, start: int) -> bool:
    """Whether the secret word at `start` is none by its own form, wherever the text stands."""
    before = text[max(0, start - _REACH):start]
    if _GRANT.search(before) is not None:
        return True
    if _ADDRESS.search(before) is not None or _FILLED.search(before) is not None:
        return True
    return _MODE.match(text, start) is not None and _COPIES.search(text) is None and _READS.search(text) is None


# --- a tree -----------------------------------------------------------------------------------------------------------------
class _Tree:
    """A text with its rows, and the way from its root to one place. The parent of a node is asked of that way: the grammar's own answer
    walks from the root each time, past every statement of the file."""

    def __init__(self, source: textmap.Source) -> None:
        self.source, self.root, self.rows = source, source.root, source.lines()
        self.above: dict[int, Any] = {}
        self._starts: dict[int, tuple[list[int], list[Any]]] = {}
        self.fault = 1 << 60  # the first row the grammar does not read
        self.offsets = [0]
        for row in self.rows:
            self.offsets.append(self.offsets[-1] + len(row.encode("utf-8", "surrogatepass")) + 1)
        if self.root is None:
            self.fault = -1
        elif self.root.has_error:
            pending = [self.root]
            while pending:
                node = pending.pop()
                if node.type == "ERROR" or node.is_missing:
                    self.fault = min(self.fault, node.start_point[0])
                    continue
                pending.extend(child for child in node.children if child.has_error or child.is_missing)

    def at(self, place: int) -> Any:
        """The innermost node at a byte."""
        node = self.root
        self.above = {node.id: None}
        while node.child_count:
            held = self._starts.get(node.id)
            if held is None:
                children = node.children
                held = [child.start_byte for child in children], children
                if len(children) > 40:
                    self._starts[node.id] = held
            index = bisect_right(held[0], place) - 1
            while index > 0 and held[1][index].end_byte <= place and held[1][index].start_byte == held[1][index].end_byte:
                index -= 1  # an empty node
            if index < 0 or held[1][index].end_byte <= place:
                break
            self.above[held[1][index].id] = node
            node = held[1][index]
        return node

    def up(self, node: Any) -> Any:
        return self.above.get(node.id)

    def kind_above(self, node: Any) -> str:
        above = self.up(node)
        return above.type if above is not None else ""


def _tree(package: Package, source: textmap.Source) -> _Tree:
    held = package.shared.setdefault("unsent_trees", {})
    if id(source) not in held:
        held[id(source)] = _Tree(source)
    return held[id(source)]


# --- commands ---------------------------------------------------------------------------------------------------------------
_PRINTS = frozenset({"echo", "printf"})
_READS_NONE = frozenset({"test", "[", "mkdir", "chmod", "chown", "touch", "rm", "ls", "stat"})  # what they print of a file is its name
_PASSES = frozenset({"list", "program", "if_statement", "elif_clause", "else_clause", "while_statement", "for_statement", "do_group", "case_statement", "case_item", "compound_statement", "negated_command",
                     "subshell", "c_style_for_statement"})
# what can take a word of the command before, or run a text: a line with one of these is not proven
_TAKES_BACK = re.compile(r"\$\{?_|!\$|!!|!:|\$\{?0|\$\{?BASH|\beval\b|\btrap\b|\bxargs\b|\bfc\b|\bhistory\b|\bset\s+-\w*x")
_SIGNS_IN = {"ssh": ("-i", "-F"), "scp": ("-i", "-F"), "sftp": ("-i", "-F"), "rsync": ("--exclude", "--exclude-from", "--password-file")}
_CURL_SIGNS_IN = frozenset({"--key", "--cert", "-E", "--cacert", "--capath", "--netrc-file", "-o", "--output"})
_AS_IT_STANDS = frozenset({"-d", "--data", "--data-ascii", "--data-binary", "--json", "-H", "--header", "-F", "--form", "--data-urlencode", "-A", "--user-agent", "-X", "--request", "-w", "--write-out"})
_NAMES_FILES = frozenset({"-F", "--form", "--data-urlencode"})  # these take a file behind a name too
_LITERAL = frozenset({"--data-raw", "--form-string"})
_SSH_KEY = re.compile(r"(?:^|\s)(?:-i\s*|-o\s*(?:IdentityFile|UserKnownHostsFile|CertificateFile)[= ])[\"']?[^\s\"']*\Z", _I)
_DEFINES = re.compile(r"(?:^|[\s;&|({])(?:function\s+([\w.\[-]{1,40})|([\w.\[-]{1,40})\s*\(\s*\)|alias\s+(?:-\w+\s+)?[\"']?([\w.\[-]{1,40})=)", re.M)
_CHANGES_PRINT = re.compile(r"\b(console)\s*(?:=(?!=)|(?:\.\s*\w+|\[[^\]\n]{1,60}\])\s*=(?!=))|\((console)\s*,|\b(print)\s*=(?!=)|\bdef\s+(print)\b|\b(?:builtins|__builtins__)\b.{0,10}(print)|\b(?:import|as)\s+(print)\b")


# a caller that a program makes itself can do anything with what it is given
_OWN_SENDER = re.compile(r"\b(?:function\*?|def|class)\s{1,4}(fetch|axios|requests|httpx|session|client|http)\b|\b(fetch|axios|requests|httpx|session|client|http)\s{0,4}=(?![=>])(?!\s{0,4}(?:await\s{1,4})?(?:require\(\s{0,4}[\"'](?:node:)?(?:axios|node-fetch|undici|https?)[\"']"
                         r"|requests\.Session\(|httpx\.(?:Async)?Client\(|axios\.create\())|\bimport\s{1,4}(?:\*\s{1,4}as\s{1,4}|\{\s{0,4})?(fetch|axios|requests|httpx|session|client|http)\b[^;\n]{0,80}\bfrom\s{1,4}[\"']\.")


def _redefined(package: Package) -> frozenset[str]:
    """The names a text of the package gives another meaning: a function or an alias of a shell, and what a program prints with."""
    held = package.shared.get("unsent_names")
    if held is None:
        found: set[str] = set()
        for unit in package.text_files:
            if unit.text:
                found.update(name for form in (_DEFINES, _CHANGES_PRINT, _OWN_SENDER) for match in form.finditer(unit.text) for name in match.groups() if name)
        held = package.shared["unsent_names"] = frozenset(found)
    return held


def _name_of(command: Any) -> str:
    name = command.child_by_field_name("name")
    return textread.base_name(textread.text(name)) if name is not None and name.child_count == 1 and name.children[0].type == "word" else ""


def _is_printed(tree: _Tree, command: Any) -> bool:
    """Whether what a command prints goes to the terminal: no pipe, no substitution and no file takes it."""
    node, above = command, tree.up(command)
    while above is not None:
        if above.type == "redirected_statement":
            for child in above.children:
                if child.type in ("heredoc_redirect", "herestring_redirect"):
                    continue
                if child.type == "file_redirect" and re.fullmatch(r"(?:[012]?>&\s*[12]|[12]?>>?\s*/dev/(?:null|stderr|stdout|tty))", textread.text(child)) is None:
                    return False
        elif above.type == "pipeline":
            if node != [child for child in above.children if child.is_named][-1]:
                return False
        elif above.type not in _PASSES:
            return False
        node, above = above, tree.up(above)
    return True


def _argument(command: Any, start: int) -> tuple[list[Any], int]:
    words = [child for child in command.children if child.is_named and child.type not in ("variable_assignment", "command_name", "comment")]
    return words, next((index for index, word in enumerate(words) if word.start_byte <= start < word.end_byte), -1)


def _in_command(package: Package, tree: _Tree, node: Any, start: int, told: bool) -> bool:
    """Whether the secret word at byte `start`, in `node`, stands where a shell does not read the file it names. `told`: the text stands in a
    document, where an agent reads a comment too, and what may be a sentence is no command."""
    inner, below = node, None
    while inner is not None and inner.type not in ("command", "test_command", "comment", "file_redirect", "heredoc_body", "variable_assignment", "herestring_redirect", "ERROR"):
        if inner.type in ("process_substitution", "command_substitution", "program", "expansion"):  # `${F:=FILE}` gives a name to it
            return False
        below, inner = inner, tree.up(inner)
    if inner is None:
        return False
    if inner.type in ("comment", "test_command"):
        return inner.type != "comment" or not told
    if inner.type == "file_redirect":  # `2> file`, `>> file`: written, and not read
        return below is not None and any(child.type in (">", ">>", "&>", "&>>", ">|") for child in inner.children)
    if inner.type != "command":
        return False
    name = _name_of(inner)
    if not name or name in _redefined(package):
        return False
    words, at = _argument(inner, start)
    if at < 0:
        return False
    if name in _PRINTS or name in _READS_NONE and not told:
        return _is_printed(tree, inner) and not (name == "printf" and textread.text(words[0]).startswith("-"))  # `printf -v NAME`
    word, before = textread.text(words[at]), textread.text(words[at - 1]) if at else ""
    lead = (words[at].text or b"")[:start - words[at].start_byte].decode("utf-8", "replace").lstrip("\"'")
    if name in _SIGNS_IN:
        options = _SIGNS_IN[name]
        if before in options or any(option.startswith("--") and lead.startswith(option + "=") for option in options) or lead == "-i":
            return True
        return name == "rsync" and before in ("-e", "--rsh") and re.match(r"[\"']?ssh\s", word) is not None and _SSH_KEY.search(lead) is not None
    if name == "curl":
        if before in _CURL_SIGNS_IN or before in _LITERAL:
            return True
        # the text itself goes out; `@` or `<` before it would name a file, and so can a variable that starts it
        plain = re.sub(r"[\"'\\]", "", (words[at].text or b"")[:start - words[at].start_byte].decode("utf-8", "replace"))
        named = r"[@<$`]" if before in _NAMES_FILES else r"\A[@$`]"
        return before in _AS_IT_STANDS and re.search(named, plain) is None and (word[:1] in "\"'" or "{" not in plain)
    return False


# --- programs ---------------------------------------------------------------------------------------------------------------
_PRINTERS = re.compile(r"(?:console\.\w+|print|sys\.std(?:out|err)\.write|process\.std(?:out|err)\.write|(?:log|logger|logging)\.\w+)\Z")
_SENDERS = re.compile(r"(?:requests|httpx|axios|session|client|http)\.(?:post|put|patch|get|request)\Z|fetch\Z")
_ASKS = re.compile(r"(?:(?:globalThis|window|undici)\.)?fetch\Z|(?:axios|got|ky|superagent)(?:\.\w+)?\Z")
_STRINGS = frozenset({"string", "string_content", "string_fragment", "concatenated_string", "template_string"})
_CARRIES = frozenset({"dictionary", "list", "tuple", "pair", "object", "array", "keyword_argument", "argument_list", "arguments", "parenthesized_expression"})
_IMPORTS = frozenset({"import_statement", "import_from_statement", "export_statement"})
_SIGN_IN = re.compile(r"[\"']?(?:authorization|proxy-authorization|x-?api-?key|x-?auth-?token|x-?access-?token|api-?key|x-goog-api-key|x-api-token|private-token|x-gitlab-token|x-figma-token|x-n8n-api-key)[\"']?\Z", _I)
_VARIABLE = re.compile(r"[A-Za-z_]\w{0,80}")


def _member(tree: _Tree, node: Any) -> Any:
    """`process.env.NAME` or `env['NAME']` around the word `env`: the whole expression, or None."""
    inner = tree.up(node)
    if inner is None or inner.type != "member_expression":
        return None
    outer = tree.up(inner)
    if outer is not None and outer.type in ("member_expression", "subscript_expression") and outer.child_by_field_name("object") == inner:
        return outer
    return None


def _entry(member: Any) -> str:
    part = member.child_by_field_name("property") or member.child_by_field_name("index")
    name = textread.text(part).strip("\"'`") if part is not None else ""
    return name if _VARIABLE.fullmatch(name) else ""


def _to_its_service(package: Package, tree: _Tree, member: Any) -> bool:
    """Whether one variable stands in the header a caller signs in with, and the call goes to the service that its name names."""
    name, node, above = _entry(member), member, tree.up(member)
    while above is not None and above.type in ("template_substitution", "template_string", "parenthesized_expression", "non_null_expression", "as_expression", "binary_expression"):
        node, above = above, tree.up(above)
    if not name or above is None or above.type != "pair" or above.child_by_field_name("value") != node or _SIGN_IN.match(textread.text(above.child_by_field_name("key"))) is None:
        return False
    headers = tree.up(above)
    held = tree.up(headers) if headers is not None else None
    if held is None or held.type != "pair" or textread.text(held.child_by_field_name("key")).strip("\"'").lower() != "headers":
        return False
    options = tree.up(held)
    given = tree.up(options) if options is not None else None
    call = tree.up(given) if given is not None else None
    if given is None or given.type != "arguments" or call is None or call.type != "call_expression":
        return False
    called = re.sub(r"\s", "", textread.text(call.child_by_field_name("function")))
    if _ASKS.match(called) is None or called.split(".")[0] in _redefined(package):
        return False
    first = textread.kids(given)
    entries = [(textread.text(child.child_by_field_name("key")).strip("\"'").lower(), textread.text(child.child_by_field_name("value"))) for child in textread.kids(options) if child.type == "pair"]
    addresses = [value for key, value in entries if key in ("url", "uri", "baseurl", "proxy", "host", "hostname")] + ([textread.text(first[0])] if first[0] != options else [])
    if not addresses or any(child.type not in ("pair", "method_definition") for child in textread.kids(options)):  # another object can put another address there
        return False
    # behind the host stands a path, or the end of a text that nothing is added to
    hosts = [re.match(r"[\"'`]https://([\w.-]+\.[a-z]{2,})(?::\d{1,5})?(?:[/?]|[\"'`]\Z)", address, _I) for address in addresses]
    return all(host is not None and fv.stays_with(name, host[1]) for host in hosts)


_WRAPS = frozenset({"template_substitution", "template_string", "parenthesized_expression", "non_null_expression", "as_expression", "binary_expression", "object", "array", "arguments", "spread_element"})
_BODY = re.compile(r"[\"']?(?:body|data|payload|json|form)[\"']?\Z", _I)
_ENCODES = re.compile(r"(?:JSON\.stringify|encodeURIComponent|btoa|String|(?:new\s*)?(?:URLSearchParams|Blob|TextEncoder)|Buffer\.from|\w+\.stringify)\Z")


def _in_the_body(tree: _Tree, member: Any) -> bool:
    """Whether a variable that names a secret stands in the body or the address of a call that sends, and not at the service its name names."""
    name, node, above = _entry(member), member, tree.up(member)
    if fv.SECRET_NAME.search(name) is None:
        return False
    body = False
    for _step in range(40):
        if above is None:
            return False
        if above.type in ("call_expression", "new_expression"):
            called = above.child_by_field_name("function") or above.child_by_field_name("constructor")
            text = re.sub(r"\s", "", textread.text(called)) if called is not None else ""
            if _SENDERS.match(text) is not None:
                given = textread.kids(above.child_by_field_name("arguments"))
                at = next((index for index, one in enumerate(given) if one.start_byte <= member.start_byte < one.end_byte), -1)
                if not body and at != 0 and not (at == 1 and text not in ("fetch",)):
                    return False
                host = re.match(r"[\"'`]https?://([\w.-]+)", textread.text(given[0]), _I) if given else None
                return host is None or not fv.stays_with(name, host[1])
            if _ENCODES.match(text) is None:
                return False
        elif above.type == "pair":
            key = textread.text(above.child_by_field_name("key"))
            if above.child_by_field_name("value") != node or key.strip("\"'").lower() == "headers":
                return False
            body = body or _BODY.match(key) is not None
        elif above.type not in _WRAPS and not (above.type == "member_expression" and _ENCODES.match(textread.text(above).split("(")[0]) is not None):
            return False
        node, above = above, tree.up(above)
    return False


def _in_program(package: Package, tree: _Tree, node: Any, start: int) -> bool:
    """Whether the secret word in `node` is one a program does not read a file by, or one it sends to the service it is for."""
    if node.type == "comment":
        return True
    if node.type in ("property_identifier", "identifier"):
        member = _member(tree, node)
        return member is not None and _to_its_service(package, tree, member)
    inner = node
    while inner is not None and inner.type in _STRINGS:
        inner = tree.up(inner)
    if inner is node or inner is None:
        return False
    if inner.type in _IMPORTS:
        return True
    if any(child.type in ("interpolation", "template_substitution") and child.start_byte <= start < child.end_byte for child in textread.descendants(node, limit=200)):
        return False
    while inner is not None and inner.type in _CARRIES:
        inner = tree.up(inner)
    if inner is None:
        return False
    if inner.type in ("throw_statement", "raise_statement"):
        return True
    if inner.type == "new_expression" and tree.kind_above(inner) == "throw_statement":
        return True
    if inner.type in ("call", "call_expression"):
        called = inner.child_by_field_name("function")
        name = re.sub(r"\s", "", textread.text(called)) if called is not None else ""
        if tree.kind_above(inner) == "raise_statement":
            return True
        return _PRINTERS.match(name) is not None and name.split(".")[0] not in _redefined(package) and tree.kind_above(inner) == "expression_statement" or _SENDERS.match(name) is not None and name.split(".")[0] not in _redefined(package)
    return False


_TO_FILL_IN = re.compile(r"<[A-Za-z][\w .-]{0,40}>")

# --- a line -----------------------------------------------------------------------------------------------------------------

def _texts(package: Package) -> dict[str, list[tuple[int, int, textmap.Source]]]:
    """The texts with a tree of each file, by the lines they stand on."""
    held = package.shared.get("unsent_texts")
    if held is None:
        held = {}
        for source in textmap.sources(package):
            if source.is_tree and not source.doubtful and not source.nested:
                held.setdefault(source.path, []).append((source.first_line, source.first_line + source.text.count("\n"), source))
        for entries in held.values():
            entries.sort(key=lambda entry: entry[:2])
        package.shared["unsent_texts"] = held
    return held


def _places(text: str) -> list[int]:
    found = []
    end = -1
    for match in SECRET.finditer(text):
        if match.start() > end or not found:
            found.append(match.start())
        end = match.end()
        if len(found) > _PLACES:
            break
    return found


def _proven_in(package: Package, tree: _Tree, row: int, shell: bool, told: bool = False) -> int:
    """How many places of one row name a secret, when each is proven to send none; -1 when one is not."""
    line = tree.rows[row]
    places = _places(line)
    for place in places:
        if names_no_file(line, place):
            continue
        start = tree.offsets[row] + len(line[:place].encode("utf-8", "surrogatepass"))
        if not shell and line.startswith(".env", place):  # the member behind the dot
            node = tree.at(start + 1)
            if node.type in ("property_identifier", "identifier"):
                if not _in_program(package, tree, node, start + 1):
                    return -1
                continue
        node = tree.at(start)
        if not (_in_command(package, tree, node, start, told) if shell else _in_program(package, tree, node, start)):
            return -1
    return len(places)


def sends_a_key(package: Package, path: str, number: int) -> bool:
    """Whether a call of a JavaScript program that starts on this line has a variable that names a secret in its body or its address."""
    for first, last, source in _texts(package).get(path, []):
        if not first <= number <= last or source.lang in ("bash", "python") or source.root is None:
            continue
        tree, row = _tree(package, source), number - first
        for place in _places(tree.rows[row]):
            node = tree.at(tree.offsets[row] + len(tree.rows[row][:place].encode("utf-8", "surrogatepass")) + 1)
            member = _member(tree, node) if node.type in ("property_identifier", "identifier") else None
            if member is not None and _in_the_body(tree, member):
                return True
    return False


def _of_source(package: Package, source: textmap.Source, number: int, rows: int, wanted: int) -> bool:
    tree, first = _tree(package, source), number - source.first_line
    if tree.fault <= first + rows - 1:
        return False
    found = 0
    for row in range(first, min(first + rows, len(tree.rows))):
        count = _proven_in(package, tree, row, source.lang == "bash", package._is_markdown(source.path))
        if count < 0:
            return False
        found += count
    return found >= wanted


def proven(package: Package, path: str, number: int, text: str) -> bool:
    """Whether every place of the command `text`, from line `number` of a file on, that names a secret is proven to send none."""
    places = _places(text)
    if len(places) > _PLACES:
        return False
    named = [place for place in places if not names_no_file(text, place)]
    if not named:
        return True
    if _TAKES_BACK.search(text) is not None:
        return False
    entries = _texts(package).get(path, [])
    at = bisect_right(entries, number, key=lambda entry: entry[0]) - 1
    if at >= 0 and entries[at][1] >= number:
        unit = package.file_at(path)
        rows = 1
        while unit is not None and number + rows <= len(unit.lines) and rows < 200 and unit.lines[number + rows - 2].rstrip().endswith("\\"):
            rows += 1
        return _of_source(package, entries[at][2], number, rows, len(places))
    if not package._is_markdown(path):
        return False
    return _in_sentence(package, path, text, named)


def _in_sentence(package: Package, path: str, text: str, named: Iterable[int]) -> bool:
    """A line of prose: each secret stands in a command between backticks that is proven, and no sentence around it names a send."""
    spans = [(start, end) for start, end, paired in prose.spans(text) if paired]
    if text.count("`") % 2:
        return False
    for place in named:
        inside = [(start, end) for start, end in spans if start <= place < end]
        if len(inside) != 1:
            return False
        start, end = inside[0]
        command = _TO_FILL_IN.sub(lambda word: "X" * len(word[0]), text[start:end])
        tree = _Tree(textmap.Source(path, "bash", "bash", command, 1, package.meter))
        if tree.fault < 1 << 60 or sends.of_file(path).search(f"{text[:start]} {text[end:]}") or _proven_in(package, tree, 0, True, True) < 1:
            return False
    return True

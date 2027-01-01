"""Engine 1.34.0 (text reading model spec 3.1, 3.6): the syntax trees the text rules read. One module loads the four grammars,
parses a text so that the scan's deadline can stop the parse, and keeps the walks of a tree on the same budget.

A grammar is imported at the first text that needs it, never when `spellwarden_scan` is imported, so a scan with no script of a
kind never loads its grammar (spec 3.1). A grammar that cannot be loaded is `ParserUnavailable`: the scan ends with the error
`parser_unavailable` (exit 2), never a pass (D72). `Parser.parse` is one call into C code, so the deadline is read from the
parse's progress callback: a parse that is cancelled raises `TimeLimit` with the stage `syntax_trees` (D89). A parse given a
byte string ignores that callback, so the text is always handed over in chunks.

There are no numeric bounds here: a text is read whole and the budget is the scan's one `Meter`."""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from spellwarden_scan.deadline import Deadline, Meter, TimeLimit

# the grammars, by the name a reading gives them
GRAMMARS = ("bash", "python", "javascript", "typescript", "tsx")
_LANGUAGES: dict[str, Any] = {}
_NEWLINE = re.compile(r"\r\n|\r")
PARSE_SECONDS = 5.0  # the longest one parse runs when the scan has no deadline of its own: a grammar can read some lines in quadratic time
_CHUNK = 2**10  # bytes handed to the parser at a time
_WORD = 2**7  # and to a node that is asked for its text, most of which are a name or a word: each step reads as many bytes, however short the text


class ParserUnavailable(RuntimeError):
    """A grammar the scan needs could not be loaded (engine 1.34.0 spec 3.1, D72). `grammar` is the name of `GRAMMARS`, `path` the
    file that needed it ("" when none), `cause` the import error's text. Spellwarden's own fault: a hosted caller ends the scan
    `error`, never `incomplete`, never `passed`."""

    def __init__(self, grammar: str, path: str, cause: str) -> None:
        where = f" (needed to read {path})" if path else ""
        super().__init__(f"the {grammar} grammar could not be loaded{where}: {cause}")
        self.grammar = grammar
        self.path = path
        self.cause = cause


def language(grammar: str, path: str = "") -> Any:
    """The `tree_sitter.Language` of `grammar`, imported and built at the first call. `ParserUnavailable` when the extension or the
    grammar's wheel cannot be imported or built."""
    found = _LANGUAGES.get(grammar)
    if found is not None:
        return found
    try:
        import tree_sitter  # here, not at the top: `import spellwarden_scan` never loads the C extension

        if grammar == "bash":
            import tree_sitter_bash

            pointer = tree_sitter_bash.language()
        elif grammar == "python":
            import tree_sitter_python

            pointer = tree_sitter_python.language()
        elif grammar == "javascript":
            import tree_sitter_javascript

            pointer = tree_sitter_javascript.language()
        else:
            import tree_sitter_typescript

            pointer = tree_sitter_typescript.language_tsx() if grammar == "tsx" else tree_sitter_typescript.language_typescript()
        found = tree_sitter.Language(pointer)
    except Exception as exc:  # an ImportError, or a grammar built for another version of the runtime
        raise ParserUnavailable(grammar, path, f"{type(exc).__name__}: {exc}") from None
    _LANGUAGES[grammar] = found
    return found


def clean(text: str) -> str:
    """The text with `\\r\\n` and `\\r` as `\\n`, so that a tree's rows are the file's line numbers (`package.split_lines`)."""
    return _NEWLINE.sub("\n", text) if "\r" in text else text


# 2.0.0: `\\rm x` at the start of a row is `rm` without its alias; the Bash grammar takes the stroke for a continuation of the row above. Since 2.3.0
# also `\\. ./kit`, a program by its path and a name in pieces
_STROKE = re.compile(rb"(?m)^[ \t]*(\\)(?=[A-Za-z_./](?:[\w./-]|\\(?=\w)|\$\{\w++\}|\$(?=\w))*+(?:[ \t;|&]|$))")
# what holds text or a list of words, where such a row begins no command, and what holds commands again inside it
_HOLDS_TEXT = frozenset(("string", "raw_string", "ansi_c_string", "translated_string", "heredoc_body", "heredoc_content", "heredoc_redirect", "array", "comment"))
_HOLDS_COMMANDS = frozenset(("command_substitution", "process_substitution"))


# the grammar needs the square of the number of such marks in a row: 15 KB of `)` take half a second
_RUN_OF_MARKS = re.compile(r"[)<>|]{64}")


def slow_alone(line: str) -> bool:
    """A line with so many marks in a row that nobody reads it a second time by itself: the text it stands in is parsed as a whole, unchanged."""
    return _RUN_OF_MARKS.search(line) is not None


def _without_strokes(data: bytes, root: Any, meter: Meter | None, path: str) -> bytes:
    """`data` with a space for the stroke of each row that begins a command so, as the first tree of the text shows it; `data` itself when there is none."""
    strokes = [match.start(1) for match in _STROKE.finditer(data)]
    if not strokes:
        return data
    changed = bytearray(data)
    around: list[tuple[int, str]] = []  # the ends and kinds of what is open, the innermost last
    comments: set[int] = set()  # where a comment ends
    nodes = ((node.start_byte, node.end_byte, node.type) for node in walk(root, meter, path) if node.type in _HOLDS_TEXT or node.type in _HOLDS_COMMANDS)
    held = next(nodes, None)
    for at in strokes:
        while held is not None and held[0] <= at:
            while around and around[-1][0] <= held[0]:
                around.pop()
            around.append((held[1], held[2]))
            if held[2] == "comment":
                comments.add(held[1])
            held = next(nodes, None)
        while around and around[-1][0] <= at:
            around.pop()
        row = data.rfind(b"\n", 0, at)
        above = row - len(data[max(0, row - _CHUNK):max(0, row)]) + len(data[max(0, row - _CHUNK):max(0, row)].rstrip(b"\\"))
        goes_on = row > 0 and (row - above) % 2 == 1 and row not in comments
        if not goes_on and not (around and around[-1][1] in _HOLDS_TEXT):
            changed[at] = 0x20
    return bytes(changed)


def parse(grammar: str, text: str, path: str, meter: Meter | None, *, seconds: float | None = None):
    """The root node of `text` parsed with `grammar`. The deadline is read from the progress callback, once for every `_CHUNK`
    bytes handed over and at each call of the callback; a cancelled parse is `TimeLimit(path, "syntax_trees")`. Without a meter
    (a scan with no deadline) a parse has `seconds`, or `PARSE_SECONDS`, of its own, so a line one grammar reads in quadratic time ends the scan
    `time_limit` (never a pass) instead of running for hours."""
    import tree_sitter

    data = clean(text).encode("utf-8", "surrogatepass")
    if data.count(0) > 1000:  # a text of another encoding, whose own reading is a text beside it: the grammars need the square of the zero bytes
        data = data.replace(b"\0", b" ")
    if grammar == "bash" and len(data) > 20_000 and not data.endswith(b"\n"):  # without it the grammar keeps every state to the end of the text (1 GB for 400 KB)
        data += b"\n"
    parser = tree_sitter.Parser(language(grammar, path))
    previous = None
    if meter is not None:
        previous, meter.stage = meter.stage, "syntax_trees"
        meter.tick(len(data), path)
    own = None if meter is not None else Deadline.after(PARSE_SECONDS if seconds is None else seconds)
    limit = meter.deadline if meter is not None else own

    def cancelled(*_state: object) -> bool:
        return limit.expired()

    def tree_of(content: bytes) -> Any:
        size = _CHUNK

        def read(offset: int, _point: object) -> bytes:
            return content[offset:offset + size]

        root = parser.parse(read, progress_callback=cancelled).root_node
        size = _WORD  # from here on it is asked for the text of single nodes only
        return root

    try:
        root = tree_of(data)
        if grammar == "bash" and b"\\" in data and (plain := _without_strokes(data, root, meter, path)) != data:
            root = tree_of(plain)
    except ValueError:  # the parse was cancelled by the callback
        if limit.expired():
            raise TimeLimit(path, "syntax_trees") from None
        raise
    finally:
        if meter is not None and previous is not None:
            meter.stage = previous
    return root


def walk(root: Any, meter: Meter | None = None, path: str | None = None) -> Iterator[Any]:
    """Every node under `root`, `root` first, in document order, without recursion (a tree can be nested deeper than the
    interpreter's stack). With a meter each node weighs one, so a walk meets the deadline."""
    cursor = root.walk()  # it keeps no node, where one keeps the list of its `children`
    previous = None
    if meter is not None:
        previous, meter.stage = meter.stage, "syntax_trees"
    try:
        node = root
        while True:
            if meter is not None:
                meter.tick(1, path)
            yield node
            if not cursor.goto_first_child():
                while not cursor.goto_next_sibling():
                    if not cursor.goto_parent():
                        return
            node = cursor.node
    finally:
        if meter is not None and previous is not None:
            meter.stage = previous

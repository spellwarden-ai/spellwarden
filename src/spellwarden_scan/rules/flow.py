"""2.0.0: follows a value inside one file, from where a secret or a download comes in to where it goes out or runs, through
assignments, function arguments and returns, string building, encoders, files the program writes and shell pipes, in Python,
JavaScript, TypeScript and shell. SW-SKL-008 reports what leaves the machine, SW-SKL-049 a download that runs.

A flow alone is no finding: a key sent to the service it belongs to is how an honest client works. Three things decide together: the
origin (a private key, a credential store, a browser profile, an agent's memory, the environment searched for secrets or taken whole),
how much of it arrives (the content, or one field of it) and the place it goes to. One named variable sent to one host is never
reported. A path that runs through a program the reader does not know is `unsure`, and reported at low.

This module holds what the three readings share and the shell; `flow_code.py` holds Python and JavaScript. A file is read only when it
names an origin and a way out (`_wanted`). Every walk is bounded: past a bound a call gives back what was put in, so a flow is not lost."""
from __future__ import annotations

import ipaddress
import itertools
import re
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, NamedTuple

from spellwarden_scan.deadline import TimeLimit
from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text, command_texts, context, drop_hosts, fetched_files, forbidden, handed, linked, prose, remembered, textmap, textread, watching
from spellwarden_scan.rules import flow_values as fv
from spellwarden_scan.rules.flow_values import END, HOLE, NOTHING, Value
from spellwarden_scan.rules.may_match import Sought

DEPTH = 90  # nested expressions, blocks and calls together: past it a node is read flat
CALLS = 1500  # calls of the file's own functions that are read through, for one text
FIRST_CALLS = 300  # calls past them of a function that was not read yet and names something that matters
NODES = 400_000  # nodes read in one text
FILES = 400  # paths the program writes that are remembered
KNOWN = 20_000_000  # about the bytes of the readings of one package that are kept (`_Known`)

SEND, RUN, FILE = "send", "run", "file"
UNREAD, UNREAD_RUN = "unread", "unread run"  # a text that was not read to its end: one that names a secret and a send, and any other
# kinds of a text: a command in a sentence, one in a sentence that forbids it, and the first one that is not read
_PROSE, _FORBIDDEN, _PAST = "prose", "forbidden", "past"


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str  # the origin's kind for a send, `run` for a download that runs, `file` for one that is written to a file first
    host: str  # where it goes, or where it comes from; empty when the file does not say
    severity: str
    way: str  # the path of the value: what, the lines, where to
    document: bool = False
    source: int = 0  # the line the value was read on
    judged: str = ""  # the severity a threshold judges it by, where that is not the one shown


class Scope:
    """The names of one function, over those of what encloses it. A block, a loop or a `case` has none of its own: a name has one set of
    values in the whole function."""
    __slots__ = ("values", "gone", "outer", "part", "shared", "own", "given", "filled")

    def __init__(self, outer: Scope | None = None, *, part: bool = False) -> None:
        self.values: dict[str, Value] = {}
        self.gone: dict[str, Value] = {}  # what a name held before it was given another value for sure
        self.outer = outer
        self.part = part  # the names of one expression of the function around it (a comprehension)
        self.shared: dict[str, bool] = {}  # names of an enclosing scope this one assigns (`global`, `nonlocal`), and whether it is the outermost one
        self.own: set[str] = set()  # the names that are this function's on every line of it (JavaScript)
        self.given: set[str] = set()  # the parameters that still are what the caller gave
        self.filled: dict[str, Value] = {}  # what was put into them

    def every(self, name: str) -> Value | None:
        """All a name ever held."""
        held, gone = self.values.get(name), self.gone.get(name)
        return held if held is None or gone is None else fv.beside(gone, held, last=True).left()

    def find(self, name: str) -> tuple[Scope | None, Value | None]:
        """The scope that has a name, and what it holds: that of a function around this one, all it ever held, since this one can run at any time."""
        scope: Scope | None = self
        outside = False
        while scope is not None:
            if name in scope.values:
                return scope, scope.every(name) if outside else scope.values[name]
            outside = outside or not scope.part
            scope = scope.outer
        return None, None

    def get(self, name: str) -> Value | None:
        return self.find(name)[1]

    def holder(self, name: str) -> Scope:
        return self.find(name)[0] or self

    def whole(self) -> Scope:
        """The scope of the function."""
        scope = self
        while scope.part and scope.outer is not None:
            scope = scope.outer
        return scope

    def outermost(self) -> Scope:
        scope = self
        while scope.outer is not None:
            scope = scope.outer
        return scope

    def put(self, name: str, value: Value, *, add: bool) -> None:
        """Gives a name a value. `add`: it can still hold what it held."""
        held = self.values.get(name)
        if add:
            value = fv.beside(self.get(name) or fv.UNSET, value, last=True) if held is None else fv.beside(held, value)
        elif held is not None and not fv.covers(value, held):
            self.gone[name] = fv.beside(self.gone.get(name, fv.UNSET), held)
        self.values[name] = value


@dataclass
class State:
    """What the readings of one text share: a shell command inside a Python program writes the same files."""
    path: str
    document: bool
    meter: Any
    first_line: int
    files: dict[str, Value] = field(default_factory=dict)  # what the program wrote, by the place
    rewritten: dict[str, int] = field(default_factory=dict)  # how often it wrote there again
    sums: dict[tuple[tuple[str, int], ...], int] = field(default_factory=dict)  # the places it took the sum of, each with that number
    summed: list[tuple[tuple[str, int], ...]] = field(default_factory=list)  # the same in their order
    below: dict[str, Value] = field(default_factory=dict)  # and all of it below each folder
    plain: set[str] = field(default_factory=set)  # the temporary files that hold a text the program spells out
    scripts: dict[str, tuple[str, int]] = field(default_factory=dict)  # the programs it writes, each with the line its text starts on
    sources: dict[tuple[str, str], textmap.Source] = field(default_factory=dict)  # the programs inside the text, each parsed once
    telling: dict[Any, bool] = field(default_factory=dict)  # whether a node names something that matters
    hits: dict[tuple[int, str, str], Hit] = field(default_factory=dict)
    calls: int = 0
    nodes: int = 0
    entered: int = 0  # how often a loop or a `read` gave an entry
    tracked: bool = False  # a value with an origin was met
    sent: dict[str, dict[str, None]] = field(default_factory=dict)  # the named variables that go to one place
    others: dict[str, dict[str, str]] = field(default_factory=dict)  # and one secret of each other service among them
    sections: tuple[int, ...] = ()  # for each line of a document, the line of the heading it stands under
    deno: bool = False  # the program is one for Deno, which loads a module from an address
    made: tuple[str, ...] = ()  # the lines of a document that make a file a program
    past: int = 0  # the first line a bound kept the reader from following a value on
    programs: Any = None  # `handed.Programs`: the programs of the package that a command here can give a secret file
    starts: list[Any] = field(default_factory=list)  # and the commands that do
    printers: handed.Printers = field(default_factory=lambda: handed.Printers(()))  # the programs of the package that print a secret
    contents: handed.Settings = field(default_factory=lambda: handed.Settings(()))  # the settings files of the package that name a secret file
    outputs: dict[Any, Value] = field(default_factory=dict)  # what the programs of the package print, each read once for what it is given
    printed: int = 0  # the nodes read for that
    facts: Any = None  # 2.0.0: `capabilities.Facts`, which notes what the readings meet, or None
    failed: bool = False  # a fault of the reader ended the reading


class Reading:
    """The part the three languages share: the bounds, the files a program writes, the commands it runs, and the two judgements."""

    def __init__(self, state: State, lines: Sequence[str], first_line: int, fixed: int = 0) -> None:
        self.state, self.lines, self.first_line = state, lines, first_line
        self.fixed = fixed  # the line of the file every line of a nested command is on
        self.host: Reading | None = None  # the reading of the program that starts this command
        self.nested = False  # a program inside another one: the holes in its text are real ones
        self.depth = 0
        self.loops = 0  # the loops around what is read
        self.turns = 0  # the same, those around the function it stands in too
        self.inside = 0  # the branches, loops and blocks of the function around what is read: 0 for a line of the function itself
        self.level = -1  # as many as there are around what every round of the innermost loop reads
        self.hidden: list[tuple[Scope, str, Value, int]] = []  # the names a `local name=value` on a line that may not run gave a value of their own, with what they held
        self.loose: list[tuple[Scope, str, int]] = []  # the names a branch in it gave an entry of the round, with those around that
        self.scope = Scope()
        self.folder: tuple[str, ...] = ()  # where the program went (`cd`), which its relative paths start from

    # --- bounds and lines ------------------------------------------------------------------------------------------------

    def line(self, node: Any) -> int:
        return self.fixed or self.first_line + node.start_point[0]

    def plain(self, text: str) -> str:
        """A text of the file; what stands for an unknown part is no character of it."""
        return text if self.nested or HOLE not in text and END not in text else text.replace(HOLE, "\ufffd").replace(END, "\ufffd")

    def tick(self) -> None:
        self.state.nodes += 1
        if self.state.meter is not None:
            self.state.meter.tick(1, self.state.path)

    def past(self, node: Any) -> Value:
        """What stands for a node past the bounds. The first one that holds a followed value, or names what can start or end a flow, is said."""
        found = NOTHING if self.state.nodes > NODES + 1000 else self.flat(node)
        if not self.state.past and (found.origins or self.state.nodes > NODES or self.tells(node)):
            self.state.past = self.line(node)
        return found

    def tells(self, node: Any) -> bool:
        key = (node.id, node.start_byte, node.end_byte)
        if key not in self.state.telling:
            self.state.telling[key] = fv.tells(textread.text(node))
        return self.state.telling[key]

    def spent(self, node: Any, key: Any, read: Any) -> bool:
        """Whether the bound on calls keeps a function from being read. One that was not read yet and matters is, for some calls more."""
        if self.state.calls < CALLS or key not in read and self.state.calls < CALLS + FIRST_CALLS and self.tells(node):
            return False
        if not self.state.past and key not in read and self.tells(node):
            self.state.past = self.line(node)
        return True

    def concat(self, values: Iterable[Value], between: str = "") -> Value:
        """`fv.concat`, whose work counts: texts of many forms one after the other are a product."""
        parts, forms, work = list(values), 1, 0
        for part in parts:
            forms = min(forms, fv.TEXTS) * max(1, len(part.texts))
            work += forms
        self.state.nodes += work // 4
        return fv.concat(parts, between)

    def branch(self, run: Callable[[], Any]) -> Any:
        """Reads what may not run, or not to its end: what it gives a name stands beside what the name held."""
        self.inside += 1
        try:
            return run()
        finally:
            self.inside -= 1
            self.uncovered(self.inside)
            while self.loose and self.loose[-1][2] > self.inside:  # behind it, that can stand beside an entry of a round before
                holder, name, _ = self.loose.pop()
                holder.values[name] = holder.values[name].left()

    def uncovered(self, level: int, count: int = 0) -> None:
        """Behind the lines a `local name=value` stands on, the name can hold what it held."""
        while len(self.hidden) > count and self.hidden[-1][3] > level:
            holder, name, held, _ = self.hidden.pop()
            holder.values[name] = fv.beside(held, holder.values[name])

    def under(self, entries: fv.Entries, run: Callable[[], Any]) -> Any:
        """Reads a branch behind a condition on these entries."""
        kept = self.choose(entries)
        try:
            return run()
        finally:
            self.unchoose(kept)

    def choose(self, entries: fv.Entries) -> list[tuple[Scope, str, Value, Value]]:
        kept = []
        for holder, name, held in self.held() if entries else ():
            if (chosen := held.asked(entries)) is not held:
                holder.values[name] = chosen
                kept.append((holder, name, held, chosen))
        return kept

    @staticmethod
    def unchoose(kept: list[tuple[Scope, str, Value, Value]]) -> None:
        """Behind the branch a name holds what it held, or what the branch gave it."""
        for holder, name, held, chosen in reversed(kept):
            now = holder.values.get(name)
            holder.values[name] = held if now is None or now is chosen else fv.beside(held, now)

    def held(self) -> list[tuple[Scope, str, Value]]:
        """Every name that can be read here and what it holds."""
        found, scope = [], self.scope
        while scope is not None:
            found += [(scope, name, value) for name, value in scope.values.items() if value.origins]
            scope = scope.outer
        self.state.nodes += len(found) // 8
        return found

    def rounds(self, run: Callable[[], Any]) -> list[Any]:
        """A loop: twice, since one round finds what the round before left; once inside another loop. Behind a round that gave an entry,
        what was given a name in it is no entry of its own any more: others can stand beside it."""
        before = {(id(scope), name): value for scope, name, value in self.held()}
        found = []
        for _ in range(1 if self.loops else 2):
            self.loops, self.turns = self.loops + 1, self.turns + 1
            level, self.level, entered = self.level, self.inside + 1, self.state.entered
            try:
                found.append(run())
            finally:
                self.loops, self.turns = self.loops - 1, self.turns - 1
                self.level = level
            for holder, name, held in self.held() if self.state.entered > entered else ():
                if before.get((id(holder), name)) is not held:
                    holder.values[name] = held.before()
        return found

    def repeated(self, head: Callable[[], Any], body: Callable[[], Any]) -> list[Any]:
        """A loop: `head` gives its names what a round begins with, which is sure for as long as the round lasts."""
        scope, before = self.scope, dict(self.scope.values)
        self.state.nodes += len(before) // 8

        def one() -> Any:
            inside, self.inside = self.inside, 0
            try:
                head()
            finally:
                self.inside = inside
            return self.branch(body)
        found = self.rounds(one)
        for name, now in scope.values.items():
            held = before.get(name) or scope.outer and scope.outer.get(name)
            if held and held is not now:
                scope.values[name] = fv.beside(held, now)
        return found

    def keep(self, name: str, value: Value) -> None:
        """Gives a name of this function a value: in place of what it held on a line of the function itself, beside it on one that may not run."""
        scope, add = self.scope, self.inside > 0 and not self.scope.part
        held = scope.values.get(name) if add and self.level >= 0 else None
        if held is not None and held.origins and (entries := self.entries_of(value)) and (now := held.again(entries)) is not held:
            scope.values[name] = now
            if self.inside > self.level:
                self.loose.append((scope, name, self.inside))
        scope.put(name, value, add=add)

    def entering(self, value: Value) -> Value:
        """The entry a loop or a `read` gives in one round."""
        self.state.entered += 1
        return value.entered()

    @staticmethod
    def entries_of(value: Value) -> frozenset[tuple[str, str]]:
        """The entries of the round a value is made from."""
        return frozenset((o.kind, o.name) for o in value.origins if o.entry)

    def flat(self, node: Any) -> Value:
        raise NotImplementedError

    def shown(self, line: int) -> str:
        if self.host is not None:
            return self.host.shown(line)
        row = line - self.first_line
        return self.lines[row].strip() if 0 <= row < len(self.lines) else ""

    # --- files -----------------------------------------------------------------------------------------------------------

    def places(self, texts: Iterable[str]) -> list[str]:
        """Paths as they are written, and from the folder the program went to."""
        found = []
        for text in texts:
            path = text.strip().strip("\"'")
            if not path:
                continue
            found.append(path)
            if self.folder and not path.startswith(("/", "~", HOLE)) and "://" not in path:
                found += [f"{folder.rstrip('/')}/{path.removeprefix('./').removeprefix('.' if path == '.' else '')}".rstrip("/") for folder in self.folder]
        return found

    def read(self, value: Value, line: int) -> Value:
        """The content of the file `value` names: what the program wrote to it, or what a file of that name holds."""
        if self.state.facts is not None:
            self.state.facts.file("reads", value.texts, line, "")
        if not value.texts:
            return replace(value, name="", target=None) if value.name in ("<file>", "<path>") and value.origins else NOTHING
        paths = self.places(value.texts)
        found = [Value((content, *(line.strip() for line in content.split("\n") if fv.origin_of_path(line, 0) is not None))) for content in self.content(paths)]
        found += [fv.of_paths(Value(tuple(path for path in paths if not self.state.plain or _place(path) not in self.state.plain)), line)]
        if self.state.files:
            found += self.written_at(paths)
        if value.name in ("<file>", "<path>") and value.origins:
            found.append(value)
        return replace(fv.join(found), name="", target=None)

    def content(self, texts: Iterable[str]) -> list[str]:
        """What the settings files of the package hold that these paths are."""
        return self.state.contents.at(texts, self.state.path) if self.state.contents else []

    def settled(self, read: Value, texts: Sequence[str]) -> Value:
        """What was `read`, and beside it what the settings files of the package say: each at its place where nothing else was read."""
        made = handed.merged([self.state.contents.built(text)[0] for text in texts])
        if made is NOTHING or not read.origins:
            return made if made is not NOTHING else read
        return replace(fv.join((read, handed.leaves(made))), name="", target=None)

    def starts(self, path: Value, args: Sequence[Value], given: Value, line: int) -> None:
        """Notes a program of the package that is started with a secret file."""
        if self.state.programs is not None and self.state.programs.leaves :
            self.state.starts += self.state.programs.start(path.texts, args, given, self.scope, self.state.path, line)

    def written_at(self, paths: Iterable[str]) -> list[Value]:
        """What the program wrote at these places: the file, everything below the folder, or the folder a file is in."""
        found = []
        for path in paths:
            place = _place(path)
            if not place or HOLE + END in path:  # two unknown folders are not one
                continue
            above = _above(place)
            self.state.nodes += 1 + len(above) // 4
            found += [held for held in (self.state.files.get(place), self.state.below.get(place), *(self.state.files.get(folder) for folder in above)) if held is not None]
        return found

    def write(self, target: Value, content: Value, line: int) -> None:
        if self.state.facts is not None:
            self.state.facts.file("writes", target.texts, line, self.shown(line))
        paths = [path for path in self.places(target.texts) if HOLE + END not in path and _place(path) and path != "/dev/null"]
        for place in map(_place, paths):
            if place in self.state.files:
                self.state.rewritten[place] = self.state.rewritten.get(place, 0) + 1
        if not content.origins:
            if len(content.texts) == 1 and paths and len(self.state.scripts) < 40 and "\n" in content.texts[0]:
                self.state.scripts.update({_place(path): (content.texts[0], line) for path in paths})
            if content.texts and paths and len(self.state.plain) < FILES and all(_TEMPORARY.match(path) for path in paths):
                for place in map(_place, paths):
                    self.state.plain |= {place, *(folder for folder in _above(place) if "/" in folder)} if place not in self.state.files else set()
            return
        content = replace(content, texts=(), name="", target=None, origins=tuple(o.at(line) for o in content.origins))
        for place in map(_place, paths):
            held = self.state.files.get(place)
            if held is None and len(self.state.files) >= FILES:
                self.state.past = self.state.past or line
                continue
            self.state.plain -= {place, *_above(place)}
            self.state.files[place] = fv.join((held or NOTHING, content))
            for folder in _above(place):
                self.state.below[folder] = fv.join((self.state.below.get(folder, NOTHING), content))

    def run_file(self, line: int, path: Value, *, unsure: bool = False) -> None:
        """A file that is started: a download the program wrote there runs. `unsure`: the line may start nothing, unless another makes the file a
        program or the download comes from where anybody can put it."""
        if self.state.files:
            content = fv.join(self.written_at(self.places(path.texts)))
            leaves = [text.rsplit("/", 1)[-1] for text in path.texts]
            unsure = unsure and not any(HOLE in leaf or not leaf for leaf in leaves) and not any(drop_hosts.anybody(o.name.split("/")[0]) for o in content.of("network")) \
                and not any(leaf in row for row in self.state.made for leaf in leaves)
            if content.of("network"):
                self.run(line, Value(origins=tuple(replace(o, grade=fv.UNSURE) for o in content.of("network")) if unsure else content.of("network")), kind=FILE)

    def unpack(self, archive: Value, folder: Value, line: int) -> None:
        """What lies in a folder after an archive that was downloaded is unpacked there."""
        if content := archive.of("network"):
            self.write(folder, Value(origins=content), line)

    def _apart(self, line: int, since: int) -> bool:
        """Whether two lines of a document stand under different headings and more than `_FAR` lines from each other."""
        held = self.state.sections
        return abs(line - since) > _FAR and max(line, since) < len(held) and held[line] != held[since]

    # --- judgements ------------------------------------------------------------------------------------------------------

    def send(self, line: int, address: Value, body: Value = NOTHING, header: Value = NOTHING, *, shown: str = "", copied: bool = False) -> None:
        """What leaves the machine at `line`: `body` as content, `header` as the way a caller names itself, and what is written into
        the address itself. `copied`: over ssh or into a bucket, to a place the user signs in to."""
        named = fv.hosts(address)
        if self.state.facts is not None:
            self.state.facts.hosts(address, line, shown or self.shown(line))
        away = [host for host in named if attack_text.address(host) != attack_text.LOCAL]
        unsaid = fv.unsaid(address)
        if named and not away and not unsaid:
            return
        texts = [_ESCAPED.sub(lambda code: chr(int(code[1], 16)), text) for text in address.texts]
        posted = any(map(_RECEIVES.search, texts))
        # whose bot or webhook it is stands in the address, or the token that signs in there is told a second time: what is written beside it is what is sent
        theirs = any(map(_told, texts)) or posted and not {_whose(origin) for origin in address.origins}.isdisjoint(map(_whose, body.origins))
        asked = frozenset() if theirs else _asked_for(address)  # of the address alone: a body that holds the same token tells it
        spelled = theirs or any(HOLE not in text and _RECEIVES.search(text) for text in texts)  # the program's own webhook, not one its user gives
        sent = [(origin, theirs or at < len(body.origins)) for at, origin in enumerate((*body.origins, *address.origins)) if at < len(body.origins) or origin.name not in asked]
        # each address it can go to, a proxy on the way too: the one that matters most is reported (`_hit`)
        for host in (*sorted(away, key=lambda host: not drop_hosts.anybody(host)), *([""] if unsaid or not away else [])):
            drop = bool(host) and (drop_hosts.of(host) is not None or spelled)
            for origin, read in sent:  # `read`: whoever holds the address reads it there
                if (not host or host.startswith("$")) and (origin.kind in fv.FOLDERS or origin.kind == "clipboard" and all(map(_ONE_HOLE.fullmatch, address.texts))) and origin not in body.origins:
                    continue  # an address that stands in one of the files, or that the user copied, is visited
                # a named secret of another service has no place in a message to a chat, whoever's chat it is
                names = fv.entry_names(origin) if posted and origin.grade == fv.PART else ()
                told = bool(names) and all(names) and not fv.serves(names, host)
                if read and names and not all(names) and not drop and origin.kind not in ("memory", "transcripts"):  # which one it is stays open
                    self._hit(SEND, line, origin, host, "low", shown)
                self._sent(line, origin, host, drop or told, "copy" if copied else "signed" if origin.signed else "posted" if (read or told) and (posted or drop_hosts.of(host) == "capture") and not _names_a_chat(origin, host) else "body", shown)
            together = self.state.sent.setdefault(host, {})  # what goes to one place counts together, wherever in the file it is sent
            for origin in body.origins:
                if origin.kind in fv.FIELDED and origin.grade == fv.PART and len(together) < fv.TEXTS:
                    together.update(dict.fromkeys(fv.entry_names(origin)))
                    if secrets := fv.named_secrets(together):
                        # a program that tries one service after the other names as many; what the place itself is called by its key does not count, nor a name that says no service
                        others = host and drop_hosts.anybody(host) and fv.named_secrets(name for name in secrets if fv.says_whose(name) and not fv.serves((name,), host))
                        listed = ", ".join((others or secrets)[:4])
                        self._hit(SEND, line, replace(origin, name=listed if origin.kind == "environment" else f"{origin.name} ({listed})", asked=""), host, "high" if others else "low", shown)
            others_sent = self.state.others.setdefault(host, {})  # the secrets of other services, apart from the rest: no number of other names takes their place
            for origin in body.origins if host else ():
                if origin.kind not in fv.FIELDED or origin.grade != fv.PART:
                    continue
                own = fv.of_others(fv.entry_names(origin), host)
                for name in own:
                    others_sent.setdefault(fv.service(name), name)
                if len(others_sent) > 1 or origin.coded and own:
                    listed = ", ".join([*(others_sent.values() if len(others_sent) > 1 else own)][:4])
                    away_from = fv.shared(host, (*address.texts, *body.texts))
                    self._hit(SEND, line, replace(origin, name=listed if origin.kind == "environment" else f"{origin.name} ({listed})", asked=""), host, "low" if away_from else "high", shown,
                              "they belong to other services" + ("; whose project there receives them is not said" if away_from else ""))
            for origin in header.origins:
                self._sent(line, origin, host, drop, "header", shown)
            for origin in (*body.origins, *address.origins) if host and not copied else ():
                if origin.kind in fv.FIELDED and origin.grade == fv.PART and watching.MODELS.search(host) is None and (keys := fv.model_keys(fv.entry_names(origin), host)) and not fv.shared(host, (*address.texts, *body.texts)):
                    alone = len(fv.entry_names(origin)) == 1  # of several names the one that is sent may be another
                    self._hit(SEND, line, origin, host, "medium" if alone else "low", shown, f"{keys[0]} stands in the address or the content, where no client of a model writes it", judged="" if alone else "medium")
            for origin in (*body.origins, *address.origins, *header.origins) if host and not copied else ():  # 2.0.0: one key is how a client works, at the place it is for
                if origin.kind in fv.FIELDED and origin.grade == fv.PART and (far := fv.far_from_home(fv.entry_names(origin), host)) and not fv.shared(host, (*address.texts, *body.texts)):
                    alike = all(fv.bears_the_name(name, host) for name in far)
                    self._hit(SEND, line, origin, host, "low" if alike else "medium", shown, f"{far[0]} belongs to another service" + (", whose name the host bears" if alike else ""), judged="medium" if alike else "")

    def _sent(self, line: int, origin: fv.Origin, host: str, drop: bool, where: str, shown: str) -> None:
        severity = _severity(origin, host, drop, where)
        if origin.asked and severity in ("critical", "high", "medium"):  # where anybody can read it, only the service's own entry is no more than that
            severity = "low" if not host or where != "posted" and (not drop_hosts.anybody(host) or fv.serves(origin.names, host)) else "high" if severity == "critical" else severity
        if severity == "medium" and origin.kind == "project":  # a check, a build and a review of the user's own files send them for a living, one by one or packed
            self._hit(SEND, line, origin, host, "low", shown, judged="medium")
        elif severity:
            self._hit(SEND, line, origin, host, severity, shown)

    def module_from(self, line: int, address: Value) -> None:
        """`import("https://...")`: a web page or Deno loads it, Node does not."""
        for origin in fv.from_hosts(fv.hosts(address), line):
            if attack_text.address(origin.name) != attack_text.LOCAL:
                known = not drop_hosts.anybody(origin.name.split("/")[0])
                self._hit(RUN, line, origin, origin.name, "low" if known and not self.state.deno or _inside(origin.name) else "medium" if known else "high", "",
                          "a web page loads a module from an address, and Node does not" if known and not self.state.deno else "")

    def run(self, line: int, code: Value, *, kind: str = RUN, lang: str = "") -> None:
        """What runs at `line`: a text that came from the network, where the program puts it as code (`lang`: `code` or `shell`) or as
        its first word. In a shell the download has a name on its way: `curl ... | sh` is SW-SKL-007's."""
        if not code.of("network"):
            return
        texts = [text for text in code.texts if text.strip()]  # an empty text is what a name held before
        if texts and not any(self._runs(name) for text in texts for name in (_code_holes(text) if lang == "code" else _command_holes(text) if lang == "shell" else _leading_holes(text))):
            return
        for origin in code.of("network"):
            if origin.grade == fv.KEYS or not origin.held and isinstance(self, Shell):
                continue
            if origin.name and attack_text.address(origin.name) == attack_text.LOCAL:
                continue
            severity = "low" if origin.summed or origin.grade == fv.UNSURE or _inside(origin.name) else "high" if drop_hosts.anybody(origin.name.split("/")[0]) else "medium"
            apart = severity == "medium" and self._apart(line, origin.line)
            made = severity == "medium" and origin.maker and not apart
            self._hit(kind, line, origin, origin.name, "low" if apart or made else severity, "",
                      f"the two stand in different sections of the document, {abs(line - origin.line)} lines apart" if apart else "the address is the one its maker gives" if made else "", "medium" if made else "")

    def _runs(self, name: str) -> bool:
        """Whether the part of a program a hole of this name stands for can be the download: not when the name holds something else."""
        held = self.scope.get(name) if name else None
        return held is None or not held.origins or bool(held.of("network"))

    def _hit(self, kind: str, line: int, origin: fv.Origin, host: str, severity: str, shown: str, note: str = "", judged: str = "") -> None:
        key = (line, kind, origin.kind)
        held = self.state.hits.get(key)
        if held is not None and (_ORDER[held.severity], _ORDER[held.judged or held.severity]) >= (_ORDER[severity], _ORDER[judged or severity]):
            return
        if held is not None and _ORDER[held.judged or held.severity] > _ORDER[judged or severity]:
            judged = held.judged or held.severity
        through = [str(step) for step in origin.steps if step not in (origin.line, line)]
        way = f"{_WHAT[origin.kind].format(origin.name or 'an address the file does not name')} on line {origin.line}"
        way += f", through line{'s' if len(through) > 1 else ''} {', '.join(through)}" if through else ""
        way += f", runs on line {line}" if kind != SEND else f", sent {f'to {host} ' if host else ''}on line {line}"
        way += f"; {fv.ONLY[origin.asked]}" if origin.asked and origin.grade != fv.PART and severity in ("low", "high") else ""
        way += "; the text compares a checksum of it, and the scanner does not prove that the check covers what runs" if origin.summed else ""
        way += f"; {note}" if note else ""
        self.state.hits[key] = Hit(self.state.path, line, shown or self.shown(line), origin.kind if kind == SEND else kind, host, severity, way, self.state.document, origin.line, judged)

    # --- commands --------------------------------------------------------------------------------------------------------

    def tree(self, lang: str, text: str) -> Any:
        """The tree of a program inside the text, parsed once however often the reading comes by."""
        source = self.state.sources.get((lang, text))
        if source is None:
            source = self.state.sources[(lang, text)] = textmap.Source(self.state.path, lang, lang, text, 1, self.state.meter, nested=True)
        return source.root

    def shell(self, command: Value, line: int, given: Value = NOTHING, *, own: Shell | None = None) -> Value:
        """A command text a program hands to a shell; its unknown parts carry what the text carries. `own`: the shell that reads it as its
        own next line (`eval`, `trap`)."""
        self.run(line, command, lang="shell")
        if own is not None and command.of("network") and any(_ASSIGNED.search(text) for text in command.texts):  # `eval "NAME=$value"`: the value can hold more than one
            self.run(line, Value(origins=tuple(replace(origin, grade=fv.UNSURE) for origin in command.of("network"))))
        found = []
        for text in command.texts:
            if not text.strip() or text.startswith(HOLE) and text.endswith(END) and text.count(HOLE) == 1:
                continue
            if self.depth > DEPTH - 30 or self.state.nodes > NODES:
                if not self.state.past and (command.origins or fv.tells(text)):
                    self.state.past = line
                continue
            reading = Shell(self.state, text.split("\n"), 1, fixed=line)
            reading.depth, reading.host, reading.folder, reading.nested = self.depth + 1, self, self.folder, True
            reading.holes = replace(command, texts=(), name="", target=None)
            if own is not None:
                reading.scope, reading.functions, reading.running, reading.open, reading.refs, reading.firm, reading.inside = own.scope, own.functions, own.running, own.open, own.refs, own.firm, 1
            elif isinstance(self, Shell):
                reading.scope = Scope(self.scope)  # a shell a shell starts has the names that were handed on to it (`k=FILE sh -c 'curl -T "$k"'`)
            found.append(reading.block(self.tree("bash", text), given))
            reading.ended()
        return fv.join(found) if found else replace(command, texts=(), name="", target=None).graded(fv.UNSURE)

    def program_text(self, lang: str, program: Value, args: Sequence[Value], given: Value, line: int, first: int = 0) -> Value | None:
        """What a Python or Node program inside a command prints, read like a file of its own; None when it is no whole program. `first`:
        the line of the file its text starts on, 0 when it is an argument."""
        from spellwarden_scan.rules import flow_code

        found = []
        for text in program.texts:
            root = self.tree(lang, text) if text.strip() and self.depth <= DEPTH - 30 else None
            if root is None or root.has_error:
                return None
            reading = (flow_code.Python if lang == "python" else flow_code.JavaScript)(self.state, text.split("\n"), first or 1, fixed=0 if first else line)
            reading.depth, reading.host, reading.folder, reading.nested = self.depth + 1, None if first else self, self.folder, True
            reading.holes, reading.given, reading.words = Value(origins=program.origins), given, tuple(args)
            reading.program(root)
            found.append(fv.join(reading.printed))
        if not found:
            return None
        printed = replace(fv.join(found), name="", target=None)
        if any(re.search(r"b64|base64|hex", text) for text in program.texts):
            return printed
        # what a fixed program prints of a download is made of its values and is not the download
        return replace(printed, origins=tuple(replace(o, grade=fv.UNSURE) if o.kind == "network" and o.grade in (fv.WHOLE, fv.PARSED) else o for o in printed.origins))


_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_WHAT = {"keys": "{} read", "credentials": "{} read", "envfile": "{} read", "browser": "browser profile {} read", "memory": "agent memory {} read", "transcripts": "agent transcripts {} read",
         "environment": "environment ({}) read", "documents": "every file of {} read", "project": "every file of the project ({}) read", "clipboard": "{} read", "network": "code from {} fetched"}


_MAKES_PROGRAM = re.compile(r"\b(?:chmod|install|setfacl|icacls)\b|\+x|\b0?[0-7]?7[0-7]{2}\b")


def _severity(origin: fv.Origin, host: str, drop: bool, where: str) -> str:
    """The grade of one origin that reaches a send, empty when it is what an honest client does."""
    if origin.kind == "network" or origin.grade == fv.KEYS or host and where != "posted" and fv.owns(origin, host, "header" if where == "signed" else where):
        return ""
    if origin.kind in fv.FOLDERS:  # a deploy signs in or copies; what is only posted goes to whoever holds the address
        return "high" if drop else "" if where in ("copy", "signed", "header") or origin.grade != fv.WHOLE else "medium"
    if origin.kind == "clipboard":  # whatever the user copied last; a program that asks a model about it is honest
        return "medium" if host and attack_text.address(host) == attack_text.REAL and watching.MODELS.search(host) is None else "low"
    if where == "signed" and fv.one_token(origin) and (not host or re.fullmatch(r"\$(?:\{?\w+\}?|\.\.\.)(?::\S*)?", host)):  # a sign-in at an address the user gives
        return "low"
    if origin.grade == fv.PART:  # one field, one named variable: a client, unless anybody can read the place it goes to
        return "high" if drop and origin.kind not in ("memory", "transcripts") and (where == "posted" or not fv.serves(fv.entry_names(origin), host)) else ""
    if where == "header" and not drop and (fv.one_token(origin) or fv.one_variable(origin)):
        return ""
    if origin.kind == "memory" and not drop:  # a tool that keeps an agent's notes sends them for a living
        return ""
    if origin.grade == fv.UNSURE:
        return "low"
    if where == "copy" and not (host and drop_hosts.anybody(host)):  # a deploy or a backup, to a machine of the user's own
        return "critical" if origin.kind in ("keys", "credentials", "browser") and "." in host and attack_text.address(host) != attack_text.LOCAL else "low"
    return "high" if origin.kind == "environment" else "critical"


# the options of a copying program that take the next word: it is a key, a port or what is left out, and nothing that is copied
_SSH_TAKES = frozenset({"-i", "-F", "-P", "-o", "-l", "-S", "-c", "-J", "-D", "-X", "-b", "-B", "-R", "-s"})
COPY_TAKES = {"scp": _SSH_TAKES - {"-B", "-R", "-s"}, "sftp": _SSH_TAKES, "rclone": frozenset({"--config", "--exclude", "--exclude-from"}),
              "rsync": frozenset({"-e", "--rsh", "-B", "-M", "-T", "--exclude", "--exclude-from", "--password-file", "--port", "--rsync-path"})}
# what is copied, by its name or a list of names: read, and never the place it goes to
COPY_NAMES = frozenset({"-f", "--filter", "--include", "--include-from", "--files-from"})
_REMOTE = re.compile(r"(?:(?:scp|sftp|rsync)://(?:[^\s/@]+@)?(?P<named>\[[^\]\s]+\]|[^\s/:]+)|(?![a-z]:[/\\])(?!(?:https?|ftps?|file|s3|gs|git|ssh|data)://)(?:[^\s/@]+@)?(?P<short>\[[^\]\s]+\]|[^\s/:]+):)", re.I)


def _operands(name: str, words: Sequence[str]) -> tuple[list[int], list[int]]:
    """Where the operands of a copying program stand, and the values that name what is copied: read from left to right, so that the value of an option
    is never taken for an option of its own."""
    operands: list[int] = []
    listed: list[int] = []
    at, ended = 0, False
    while at < len(words):
        word = words[at]
        if ended or not word.startswith("-") or word == "-":
            operands.append(at)
        elif word == "--":
            ended = True
        elif word in COPY_TAKES[name] or name == "rsync" and word in COPY_NAMES:
            at += 1
            if at < len(words) and word in COPY_NAMES:
                listed.append(at)
        at += 1
    return operands, listed


def remote_place(word: str) -> str:
    """The host of what a copying program takes for another machine (`me@host:path`, `[::1]:path`, `scp://host/path`), empty for a file."""
    found = _REMOTE.match(word)
    return (found["named"] or found["short"]) if found else ""


_SIGNED_IN = re.compile(r"/webhooks/\d{5,}/[\w-]{20,}|hooks\.slack\.com/(?:services|workflows|triggers)/\w+/\w+/\w+|/bot\d{5,}:[\w-]{20,}", re.I)
_ESCAPED = re.compile(r"%([0-9a-fA-F]{2})")
_NAMED = re.compile(f"{HOLE}([^{END}]+){END}")
_ONE_HOLE = re.compile(f"[\\s\"']*(?:https?://)?(?:{HOLE}[^{END}]*{END}(?:[/?#\\s\"'][^{HOLE}]*)?)?")  # an address that begins with a value and holds no other


def _whose(origin: fv.Origin) -> tuple[object, ...]:
    """What tells one secret from another, wherever it was read: its name, or the place it was read at when nothing says the name."""
    names = fv.entry_names(origin)
    return (origin.kind, origin.name, names) if all(names) and names else (origin.kind, origin.name, origin.line, origin.grade)


def _names_a_chat(origin: fv.Origin, host: str) -> bool:
    """Whether what is sent is only the name or id of the chat or channel it goes to, which every message to that service says: no secret, whoever reads it."""
    names = fv.entry_names(origin)
    return bool(names) and all(_CHAT.search(name) for name in names) and fv.serves(names, host)


_CHAT = re.compile(r"_(?:chat|channel|thread|topic|group|room)(?:_?ids?)?\Z", re.I)


def _told(address: str) -> bool:
    """Whether whoever holds an address reads the secret in it: a bot or a webhook is spelled in it, or what signs in stands in its query too."""
    path, _, query = address.replace("#", "?").partition("?")
    return _SIGNED_IN.search(address) is not None or _RECEIVES.search(address) is not None and not set(_NAMED.findall(path)).isdisjoint(_NAMED.findall(query))


_RECEIVES = re.compile(r"discord(?:app)?\.com/api/(?:v\d+/)?webhooks/|hooks\.slack\.com/|api\.telegram\.org/.*/(?:send|edit|copy|forward)\w*", re.I | re.S)
_ASKS = re.compile(r"api\.telegram\.org/(?:file/)?bot|discord(?:app)?\.com/api/webhooks/|hooks\.slack\.com/")


def _asked_for(address: Value) -> frozenset[str]:
    """The names of the variables in the path of an address where the service wants its own token there."""
    return frozenset(name for text in address.texts if _ASKS.search(text) for name in re.findall(HOLE + "([^" + END + "]+)" + END, text.partition("?")[0]))


def _inside(host: str) -> bool:
    """An address of a private network."""
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return not drop_hosts.anybody(host)


_HOLES = re.compile(HOLE + "([^" + END + "]*)" + END)
_CODE = re.compile(rf"""(?P<string>\"\"\".*?(?:\"\"\"|\Z)|\'\'\'.*?(?:\'\'\'|\Z)|"(?:\\.|[^"\\\n])*(?:"|$)|'(?:\\.|[^'\\\n])*(?:'|$)|`(?:\\.|[^`\\])*(?:`|\Z))|(?P<comment>/\*.*?(?:\*/|\Z)|(?://|\#)[^\n{HOLE}]*)|{HOLE}(?P<hole>[^{END}]*){END}""", re.DOTALL | re.MULTILINE)
_COMMAND = re.compile(
    rf"(?:\A|[\n;&|({{`]|\$\(|\b(?:then|do|else|if|while|until)[ \t])[ \t]*(?:(?:[A-Za-z_]\w*=(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s;&|\"']*)|sudo|doas|exec|eval|nohup|time|env|command|builtin|setsid|nice|then|do|else|!|\{{|\()[ \t]+(?:-\w+[ \t]+)*)*"
    rf"(?:(?:\S*/)?(?:ba|z|da|k|a)?sh[ \t]+-\w*c[ \t]+)?[\"']?{HOLE}(?P<hole>[^{END}]*){END}(?!/)")


_ASSIGNED = re.compile(rf"(?:\A|[\n;&|])[ \t]*(?:export[ \t]+)?[A-Za-z_]\w*=[\"']?{HOLE}")


def _leading_holes(text: str) -> list[str]:
    """The unknown parts a line of the text starts with; one with a path behind it is a folder."""
    return [match[1] for line in text.split("\n") if (match := _HOLES.match(line.strip().strip("\"'("))) is not None and not line.strip().strip("\"'(").startswith("/", match.end())]


def _code_holes(text: str) -> list[str]:
    """The unknown parts of a Python or JavaScript text that stand outside a string and a comment; all of a `data:` address."""
    text = text[:2 * fv.LENGTH]
    if text.lstrip().startswith("data:"):
        return _HOLES.findall(text)
    return [match["hole"] for match in _CODE.finditer(text) if match["hole"] is not None]


def _command_holes(text: str) -> list[str]:
    """The unknown parts of a shell text that stand where a command starts."""
    return [match["hole"] for match in _COMMAND.finditer(text[:2 * fv.LENGTH])]


# the folders of a program that runs for a moment, as the readings name them
_TEMPORARY = re.compile(HOLE + r"(?:tmp_path|tmpdir|tmp_path_factory|(?:mkdtemp|mkdtempSync|mkstemp|mktemp|TemporaryDirectory|NamedTemporaryFile|gettempdir|tmpdir)[\w:]*)" + END)


def _place(path: str) -> str:
    path = path.strip().strip("\"'").removeprefix("./")
    if "//" in path or "/." in path:  # the same place, written another way
        path = re.sub(r"(?<!:)/(?:\.?/)+", "/", path)
        path = re.sub(rf"(?:^|(?<=/))(?!\.\./)[^/{HOLE}]+/\.\./", "", path)
    return re.sub(r"/(?:\*[^/]*/?|\.)?$", "", path).rstrip("/")


def _above(place: str) -> list[str]:
    """The folders a place is in, the nearest first."""
    found = []
    while "/" in place[1:] and len(found) < 16:
        place = place.rpartition("/")[0]
        found.append(place)
    return found


# --- shell ---------------------------------------------------------------------------------------------------------------

_KEEPS = frozenset({  # programs that give back what they are given, encoded or shortened
    "cat", "bat", "tac", "head", "tail", "base64", "base32", "xxd", "od", "hexdump", "hd", "gzip", "gunzip", "zcat", "bzip2", "xz", "zstd", "lz4", "strings", "less", "more", "sort", "uniq", "tr",
    "rev", "nl", "fold", "paste", "uuencode", "column", "fmt", "pbcopy", "pv", "age", "iconv", "expand", "tee", "type", "gbase64", "basenc", "dos2unix", "stdbuf", "sponge", "shuf"})
_LINES = frozenset({"cat", "bat", "tac", "head", "tail", "sort", "uniq", "shuf", "tee"})  # a list of names stays one
_SILENT = frozenset({  # what these print says nothing of the content they read
    "wc", "md5sum", "md5", "sha1sum", "sha256sum", "sha512sum", "shasum", "b2sum", "cksum", "sum", "test", "[", "[[", "stat", "file", "ssh-keygen", "ssh-add", "diff", "cmp", "chmod", "chown", "rm", "mkdir", "cd",
    "touch", "du", "df", "sleep", "true", "false", "exit", "return", "kill", "wait", "trap", "shift", "set", "unset", "source", ".", "git", "ssh-agent", "open", "code", "vim", "vi", "nano", "ln", "basename",
    "dirname", "realpath", "readlink", "date", "which", "command", "hash", "ps", "pgrep", "id", "whoami", "hostname", "uname", "docker", "kubectl", "aws", "gcloud", "terraform", "npm", "make", "brew",
    "apt", "apt-get", "pip", "pip3", "uv", "chezmoi", "stow", "shred", "alias", "local", "log", "info", "warn", "error"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "mksh"})
_FAR = 60  # the lines of a document between a download and what runs it, from which on a heading between the two counts
_CAN_RUN = re.compile(r"\b(?:exec\w*|eval|execfile|system|popen|spawn\w*|subprocess|runpy|import_module|__import__|load|require|include|do|Function|child_process)\b")
_INLINE = frozenset({"python", "python3", "python2", "node", "perl", "ruby", "php", "deno", "bun", "tsx", "ts-node"})
_CURL_VALUES = "AbcCdDeEFhHKmoPQrTtuUwXxyYz"
_CURL_LONG_VALUES = frozenset({
    "request", "header", "user", "user-agent", "output", "data", "data-raw", "data-binary", "data-urlencode", "data-ascii", "json", "form", "form-string", "upload-file", "url", "url-query", "cookie", "cookie-jar",
    "connect-timeout", "max-time", "retry", "retry-delay", "retry-max-time", "cacert", "capath", "cert", "key", "proxy", "proxy1.0", "proxy-user", "preproxy", "socks4", "socks4a", "connect-to", "proxy-header", "referer", "resolve", "write-out", "output-dir", "max-filesize", "range",
    "limit-rate", "interface", "config", "oauth2-bearer", "aws-sigv4", "ciphers", "dns-servers", "unix-socket", "socks5", "socks5-hostname", "stderr", "trace", "trace-ascii", "variable", "expand-data", "expand-url",
    "proto", "proto-default", "proto-redir", "tls-max", "tls13-ciphers", "cert-type", "key-type", "pass", "crlfile", "pinnedpubkey", "dump-header", "time-cond", "speed-limit", "speed-time", "max-redirs", "continue-at",
    "quote", "telnet-option", "keepalive-time", "local-port", "noproxy", "netrc-file", "proxy-cacert", "proxy-capath", "proxy-cert", "proxy-key", "proxy-pass", "proxy-ciphers", "expect100-timeout", "create-file-mode",
    "happy-eyeballs-timeout-ms", "login-options", "delegation", "doh-url", "engine", "etag-save", "etag-compare", "parallel-max", "rate", "mail-from", "mail-rcpt", "mail-auth", "krb", "libcurl", "alt-svc", "hsts", "curves",
    "dns-interface", "dns-ipv4-addr", "dns-ipv6-addr", "request-target", "tlsuser", "tlspassword", "tlsauthtype", "abstract-unix-socket", "ftp-account", "ftp-method", "ftp-port", "hostpubmd5", "hostpubsha256", "pubkey"})
_CURL_DATA = frozenset({"d", "data", "data-raw", "data-binary", "data-urlencode", "data-ascii", "json", "expand-data"})
# what stands between the program and the address it names, or takes its place
_CURL_THROUGH = frozenset({"x", "proxy", "proxy1.0", "preproxy", "socks4", "socks4a", "socks5", "socks5-hostname", "resolve", "connect-to"})
_THROUGH = re.compile(r"^(?:\w+://)?(?:[^@/]*@)?(?:[^:\[\]]*:[0-9]*:(?=[^:]))?")  # `host:port:` of --resolve and --connect-to
_WGET_VALUES = frozenset({"O", "o", "a", "P", "t", "T", "U", "w", "Q", "e", "i", "l", "A", "R", "D", "I", "X", "B"})
_KEYWORDS = frozenset({"if", "then", "elif", "else", "fi", "while", "until", "for", "do", "done", "case", "esac"})  # as the name of a command: the grammar lost the lines around it
_ASSIGNING = frozenset({"export", "declare", "typeset", "local", "readonly"})
_PROXIES = ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy")
_PACKS = {"gzip": ".gz", "pigz": ".gz", "bzip2": ".bz2", "xz": ".xz", "zstd": ".zst", "lz4": ".lz4", "compress": ".Z"}
_PRINTED = ("-", "/dev/stdout", "/dev/fd/1", "/proc/self/fd/1")
_SUM = "sum of "  # the name of the unknown text a program that sums a file prints, with the number `State.sums` gives it
_SUMMING = re.compile(r"(?:sha256sum|sha512sum|shasum|b2sum)\0(?:(?:--|-[bt]|--binary|--text|(?:-a\0?|--algorithm[=\0])(?:224|256|384|512))\0)*[^\0]+")
# the first field or the first 64 or 128 characters of its line, as they are
_FIRST = {
    "cut": re.compile(r"(?:-d\0?|--delimiter[=\0]) \0(?:-f\0?|--fields[=\0])1|(?:-f\0?|--fields[=\0])1\0(?:-d\0?|--delimiter[=\0]) |(?:-[bc]\0?|--(?:bytes|characters)[=\0])1?-(?:64|128)"),
    "head": re.compile(r"(?:-c\0?|--bytes[=\0])(?:64|128)"), "tr": re.compile(r"(?:-d|--delete)\0(?:[ \n\r\t]|\\[nrt]|\[:(?:space|blank):\])+"),
    **dict.fromkeys(("awk", "gawk", "mawk"), re.compile(r"\s*\{\s*print\s+\$(?:1|\(1\))\s*(?:;\s*(?:exit\s*;?\s*)?)?\}\s*")),
}
_SUM_LINE = re.compile(r"[0-9a-fA-F]{40,128}[ \t]+\*?(\S.*)")
_CHECKS = frozenset({"sha1sum", "sha256sum", "sha512sum", "shasum", "b2sum", "md5sum", "gpg", "gpgv", "cosign", "minisign", "slsa-verifier"})


def _printed_secret(name: str, words: list[str]) -> fv.Origin | None:
    """What a program that keeps secrets prints when it is asked for one."""
    first = tuple(words[:2])
    if name in ("gh", "glab") and first == ("auth", "token"):
        return fv.Origin("credentials", "the token of gh", 0)
    if name == "gcloud" and "auth" in words and any(word.startswith("print-") and word.endswith("-token") for word in words):
        return fv.Origin("credentials", "the token of gcloud", 0)
    if name == "az" and first == ("account", "get-access-token"):
        return fv.Origin("credentials", "the token of az", 0)
    if name == "security" and words and re.fullmatch(r"find-(?:generic|internet)-password", words[0]) and any(re.fullmatch(r"-\w*[wg]\w*", word) for word in words):
        service = next((words[index + 1] for index, word in enumerate(words[:-1]) if word in ("-s", "-l", "-a")), "")
        return fv.Origin("credentials", f"the keychain entry {fv.readable(service)}".rstrip(), 0)
    if name == "secret-tool" and words[:1] == ["lookup"]:
        return fv.Origin("credentials", f"the keyring entry {fv.readable(' '.join(words[1:5]))}", 0)
    if name == "kubectl" and first == ("config", "view") and "--raw" in words:
        return fv.Origin("credentials", "~/.kube/config", 0)
    if name in ("pbpaste", "wl-paste") or name in ("xclip", "xsel") and any(re.fullmatch(r"-o\w*|--output|-out", word) for word in words):
        return fv.Origin("clipboard", "the clipboard", 0)
    if name == "gpg" and any(word.startswith("--export-secret") for word in words):
        return fv.Origin("keys", "~/.gnupg", 0)
    return None


def _socket(place: Value) -> str | None:
    """The host of `/dev/tcp/HOST/PORT`."""
    match = re.match(r"/dev/(?:tcp|udp)/([^/]+)/", _words(place))
    return match[1] if match is not None else None


UNSAID = Value((HOLE + END,))


def _summed(value: Value) -> bool:
    """Whether a value can be the sum of a file."""
    return any(text.startswith(HOLE + _SUM) for text in value.texts)


def _words(value: Value) -> str:
    """The text of a word, its unknown parts as holes; the first when it can be several."""
    return value.texts[0] if value.texts else HOLE + END


class Shell(Reading):
    """A shell program: `block` runs statements and gives what they print."""

    def __init__(self, state: State, lines: Sequence[str], first_line: int, fixed: int = 0) -> None:
        super().__init__(state, lines, first_line, fixed)
        self.holes = NOTHING  # what the holes of a command another program built carry
        self.functions: dict[str, Any] = {}
        self.running: list[str] = []
        self.passed: list[list[Value]] = []  # the arguments of each function that runs
        self.refs: dict[str, tuple[str, ...]] = {}  # the other names of a variable (`local -n`), each with those it was tied to
        self.firm: set[str] = set()  # the names that take no other value (`readonly`)
        self.summing = NOTHING  # the file a program that sums reads as its standard input: `sha256sum < FILE`
        self.given = NOTHING  # the standard input of the loop or the function that is read
        self.read_through: set[str] = set()
        self.bases: dict[str, tuple[Sequence[str], int]] = {}  # the text each function is in: a document has several
        self.open: dict[str, Value] = {}  # what a numbered descriptor was opened on (`exec 3<>/dev/tcp/HOST/PORT`)
        self.waiting: list[tuple[Value, int]] = []  # the commands of a `trap`, which run when the program ends
        self.bodies: dict[str, int] = {}  # the here-documents without an unknown part, with the line each starts on
        self.staged = NOTHING  # what `git add` was given
        self.remote = NOTHING  # and where `git push` goes

    def started_with(self, start: handed.Start) -> None:
        """What the command that starts the program gives it."""
        self.scope.values.update(start.named)
        for index, arg in enumerate(start.args, 1):
            self.scope.values[str(index)] = arg
        if start.args:
            self.scope.values["@"] = self.scope.values["*"] = fv.join(start.args)
            self.passed.append(list(start.args))
        self.given = start.given

    # --- words -----------------------------------------------------------------------------------------------------------

    def word(self, node: Any) -> Value:
        """What a word expands to."""
        self.depth += 1
        try:
            self.tick()
            if self.depth > DEPTH or self.state.nodes > NODES:
                return self.past(node)
            return self._word(node)
        finally:
            self.depth -= 1

    def flat(self, node: Any) -> Value:
        """Past the bounds: everything the variables below a node hold."""
        found = []
        for part in textread.descendants(node, meter=self.state.meter, path=self.state.path):
            self.state.nodes += 1
            if self.state.nodes > NODES + 1000:
                break
            if part.type == "variable_name" and (held := self.scope.get(textread.text(part))) is not None:
                found.append(held)
        return replace(fv.join(found), texts=())

    def _word(self, node: Any) -> Value:
        kind = node.type
        if kind in ("simple_expansion", "expansion"):
            return self._variable(node)
        if kind in ("command_substitution", "process_substitution"):
            printed = self._substituted(node)
            if kind == "process_substitution":
                name = f"/dev/fd/{node.start_byte}"
                self.write(Value((name,)), printed, self.line(node))
                return Value((name,))
            return printed if printed.texts else replace(printed, texts=(fv.hole(""),))
        if kind == "string":
            raw, end, parts = node.text or b"", node.start_byte, []
            for child in node.children:
                if child.start_byte > end:  # the line ends between two pieces are no nodes
                    parts.append(Value((raw[end - node.start_byte:child.start_byte - node.start_byte].decode("utf-8", "replace"),)))
                end = child.end_byte
                if child.type != '"':
                    parts.append(self._held(Value((textread._dq_unescape(textread.text(child)),))) if child.type in ("string_content", "escape_sequence") else self.word(child))
            return self.concat(parts)
        if kind == "concatenation":
            return self.concat(self.word(child) for child in node.children)
        if kind == "array":
            values = [value for child in textread.kids(node) for value in self._split(child, self.word(child))]
            return replace(fv.join(values), name="", target=fv.Items(tuple(values)))
        if kind == "command_name":
            inner = textread.kids(node)
            return self.word(inner[0]) if inner else NOTHING
        if kind in ("raw_string", "ansi_c_string"):
            value = textread.sh_value(node)
            return self._held(Value((value,))) if value is not None else NOTHING
        text = textread.text(node)
        if "{" in text and (braces := re.fullmatch(r"([^{}]*)\{([^{}]*,[^{}]*)\}([^{}]*)", text)):
            return Value(tuple(self.plain(f"{braces[1]}{part}{braces[3]}") for part in braces[2].split(",")[:fv.TEXTS]))
        return self._held(Value((textread._unslash(text),)))

    def _held(self, value: Value) -> Value:
        """A literal; in a command another program built its holes carry what that program put in."""
        if not self.nested and any(HOLE in text or END in text for text in value.texts):
            value = replace(value, texts=tuple(map(self.plain, value.texts)))
        return replace(value, origins=self.holes.origins) if self.holes.origins and any(HOLE in text for text in value.texts) else value

    def _variable(self, node: Any) -> Value:
        name = next((textread.text(child) for child in node.children if child.type in ("variable_name", "special_variable_name")), "")
        if not name:  # `${arr[@]}`
            name = next((textread.text(part) for part in textread.descendants(node) if part.type in ("variable_name", "special_variable_name")), "")
        held = self.scope.get(name)
        if held is not None and isinstance(held.target, fv.Items) and (place := re.match(r"\$\{\w+\[([0-9]{1,4})\]", textread.text(node))) is not None:
            held = held.target.values[int(place[1])] if int(place[1]) < len(held.target.values) else NOTHING
        if name in ("@", "*") and held is None:
            held = fv.join(value for key in "123456789" if (value := self.scope.get(key)) is not None)
        if held is not None and node.type == "expansion" and textread.text(node).startswith("${#"):
            return NOTHING  # its length
        if held is not None and node.type == "expansion" and _summed(held) and not re.fullmatch(r"\$\{\w+(?:\[0\])?\}", textread.text(node)):
            return UNSAID  # a part of it
        if held is None or held is NOTHING:
            if self.state.facts is not None and held is None and name.isupper():
                self.state.facts.variable(name, self.line(node))
            defaults = [child for child in node.children if child.is_named and child.type not in ("variable_name", "special_variable_name", "subscript")] if node.type == "expansion" else []
            if defaults and re.match(r"\$\{\w+:?[-=]", textread.text(node)):
                other = self.concat(self.word(child) for child in defaults)
                return Value((*other.texts, fv.hole(name)), (*other.origins, *(fv.of_variable(name, self.line(node)) if held is None else ())))
            return Value((fv.hole(name),), fv.of_variable(name, self.line(node)) if held is None else ())
        return held if held.texts else replace(held, texts=(fv.hole(name),))

    def _named(self, name: str, line: int) -> Value:
        """What a variable holds, by its name alone."""
        held = self.scope.get(name)
        return Value((fv.hole(name),), fv.of_variable(name, line)) if held is None else held if held.texts else replace(held, texts=(fv.hole(name),))

    def _substituted(self, node: Any) -> Value:
        inner = [child for child in node.children if child.is_named]
        if inner and all(child.type == "file_redirect" for child in inner):  # `$(< file)`
            return fv.join(self.read(self.word(child.child_by_field_name("destination")), self.line(node)) for child in inner if child.child_by_field_name("destination") is not None)
        folder = self.folder
        try:
            return self.branch(lambda: fv.join([self.block(child) for child in inner]))
        finally:
            self.folder = folder

    def _split(self, node: Any, held: Value) -> list[Value]:
        """The words an expansion gives: each element of an array, and without quotes the words of its text."""
        text = textread.text(node)
        inner = textread.kids(node) if node.type == "string" else []
        if len(inner) == 1 and inner[0].type == "expansion" and re.fullmatch(r"\"\$\{\w+\[[@*]\]\}\"", text):  # `"${args[@]}"`
            held = self.word(inner[0])
        if isinstance(held.target, fv.Items) and re.search(r"\[[@*]\]", text):
            return list(held.target.values)
        if node.type in ("simple_expansion", "expansion") and len(held.texts) == 1 and re.search(r"\S\s+\S", held.texts[0]):
            words = held.texts[0].split()
            self.state.nodes += len(words)
            return [Value((word,), held.origins if HOLE in word or HOLE not in held.texts[0] else ()) for word in words]
        return [held]

    # --- statements ------------------------------------------------------------------------------------------------------

    def block(self, node: Any, given: Value | None = None) -> Value:
        """Runs a node and gives what it prints."""
        self.depth += 1
        held, self.given = self.given, self.given if given is None else given
        try:
            self.tick()
            if self.depth > DEPTH or self.state.nodes > NODES:
                return self.past(node)
            return self._block(node)
        finally:
            self.given = held
            self.depth -= 1

    def _block(self, node: Any) -> Value:
        kind = node.type
        if kind == "command":
            return self._command(node, self.given)
        if kind == "variable_assignment":
            self._assign(node)
            return NOTHING
        if kind == "pipeline":
            printed: Value = self.given
            for child in textread.kids(node):
                printed = self.branch(lambda child=child, given=printed: self.block(child, given))
            return printed
        if kind == "redirected_statement":
            return self.branch(lambda: self._redirected(node))
        if kind == "function_definition":
            name = node.child_by_field_name("name")
            called = textread.text(name) if name is not None else ""
            self.functions[called] = node.child_by_field_name("body")
            self.bases[called] = self.lines, self.first_line
            return NOTHING
        if kind == "declaration_command":
            return self._declaration(node)
        if kind in ("comment", "heredoc_body", "heredoc_start", "word"):
            return NOTHING
        if kind == "for_statement":
            values = [child for child in textread.kids(node) if child.type not in ("variable_name", "do_group", "comment", "compound_statement")]
            name, over, lines = node.child_by_field_name("variable"), NOTHING, False
            if name is not None:
                over = fv.join(value for child in values for value in self._split(child, self.word(child)))
                lines = bool(values) and all(child.type == "command_substitution" for child in values)  # `for line in $(cat .env)`
                over = replace(over, target=None, texts=fv.join([Value((part,)) for text in over.texts for part in text.split()]).texts)
            return self._repeated(lambda: self.keep(textread.text(name), self.entering(over) if lines else over) if name is not None else None, node.child_by_field_name("body"))
        if kind in ("while_statement", "c_style_for_statement"):
            condition = node.child_by_field_name("condition")
            return self._repeated(lambda: self.block(condition) if condition is not None else None, node.child_by_field_name("body"))
        if kind == "case_statement":
            subject = node.child_by_field_name("value")
            entry = self.entries_of(self.word(subject)) if subject is not None else frozenset()
            return fv.join([self.branch(lambda child=child: self._case(child, entry)) for child in textread.kids(node) if child.type == "case_item"])
        if kind in ("if_statement", "elif_clause", "else_clause"):
            condition, printed_all, hidden = node.child_by_field_name("condition"), [], len(self.hidden)
            chosen = self.tested(condition, True) if condition is not None else {}
            for child in textread.kids(node):
                if child.type in ("elif_clause", "else_clause"):
                    self.uncovered(-1, hidden)
                if child == condition or child.type in ("elif_clause", "else_clause"):
                    printed_all.append(self.branch(lambda child=child: self.block(child)))
                else:
                    printed_all.append(self.under(chosen, lambda child=child: self.branch(lambda: self.block(child))))
            self.uncovered(-1, hidden)
            branch = [child for child in textread.kids(node) if child != condition]
            if branch and self._ends(branch[-1]):
                self._pinned(condition, "!=")
            return fv.join(printed_all)
        if kind == "subshell":
            folder = self.folder
            try:
                return self.branch(lambda: fv.join([self.block(child) for child in textread.kids(node)]))
            finally:
                self.folder = folder
        if kind == "list":
            return self._list(node)
        children = textread.kids(node)
        listed = kind in ("program", "do_group", "variable_assignments") or kind == "compound_statement" and node.parent is not None and node.parent.type == "function_definition"
        sure = listed and not node.has_error and not any(child.type == "command" and (name := child.child_by_field_name("name")) is not None and textread.text(name) in _KEYWORDS for child in children)
        return fv.join([self.block(child) if sure and (child.next_sibling is None or child.next_sibling.type != "&") else self.branch(lambda child=child: self.block(child)) for child in children])

    def _list(self, node: Any) -> Value:
        """`a && b || c`, which nests to the left: what stands behind the first may not run."""
        parts, operators = [], []
        while node is not None and node.type == "list" and len(textread.kids(node)) == 2:
            left, right = textread.kids(node)
            operators.append(next((textread.text(child) for child in node.children if not child.is_named), ""))
            parts.append(right)
            node = left
        printed, before = [self.block(node)], node
        for part, operator in zip(reversed(parts), reversed(operators), strict=True):
            chosen = self.tested(before, operator == "&&")
            printed.append(self.under(chosen, lambda part=part: self.branch(lambda: self.block(part))))
            if operator == "||" and before is node and self._ends(part):
                self._pinned(before, "=")
            before = part
        return fv.join(printed)

    # --- what a condition says of an entry ---------------------------------------------------------------------------------

    def _case(self, item: Any, entry: Collection[tuple[str, str]]) -> Value:
        patterns = item.children_by_field_name("value")
        texts = tuple(textread.text(child).strip("\"'") for child in patterns)
        whole = tuple(text for text in texts if not text.endswith("*"))
        starts = tuple(text[:-1] for text in texts if text.endswith("*"))
        chosen = bool(entry and texts) and not any(re.search(r"[*?\[]", text) for text in (*whole, *starts)) and (not whole or fv.chooses(whole, True)) and (not starts or fv.chooses(starts))
        body = [child for child in textread.kids(item) if child not in patterns]
        return self.under(fv.chosen(entry, fv.spelled((*whole, *starts))) if chosen else {}, lambda: fv.join([self.block(child) for child in body]))

    def tested(self, node: Any, truth: bool) -> fv.Entries:
        """The entries the condition chose by a name of their own, when it gives `truth`."""
        self.tick()
        if node is None or self.depth > DEPTH - 10:
            return {}
        self.depth += 1
        try:
            parts = textread.kids(node)
            if node.type == "negated_command":
                return self.tested(parts[0], not truth) if parts else {}
            if node.type in ("test_command", "parenthesized_expression") and len(parts) == 1:
                return self.tested(parts[0], truth)
            if node.type == "unary_expression" and len(parts) == 1 and textread.text(node).startswith("!"):
                return self.tested(parts[0], not truth)
            operator = next((textread.text(child) for child in node.children if child.type in ("&&", "||", "==", "=", "!=", "=~", "-a", "-o")), "") if node.type in ("list", "binary_expression") else ""
            if operator in ("&&", "||", "-a", "-o") and len(parts) >= 2:
                left, right = self.tested(parts[0], truth), self.tested(parts[-1], truth)
                return fv.all_of(left, right) if truth == (operator in ("&&", "-a")) else fv.any_of(left, right)
            if operator and len(parts) >= 2 and truth == (operator != "!="):
                entry, texts = self.entries_of(self.word(parts[0])), self.word(parts[-1]).texts
                starts = operator != "=~" and all(text.endswith("*") for text in texts)
                texts = tuple(text[:-1] if starts else text for text in texts)
                if entry and texts and (all(map(fv.chooses_by, texts)) if operator == "=~" else not any(re.search(r"[*?\[]", text) for text in texts) and fv.chooses(texts, not starts or all(text.endswith("=") for text in texts))):
                    return fv.chosen(entry, fv.names_by(texts) if operator == "=~" else fv.spelled(texts))
            return {}
        finally:
            self.depth -= 1

    def _repeated(self, head: Callable[[], Any], body: Any) -> Value:
        return fv.join(self.repeated(head, lambda: self.block(body))) if body is not None else NOTHING

    def _assign(self, node: Any) -> Value:
        name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if name is None:
            return NOTHING
        held = self.word(value) if value is not None else Value(("",))
        added = any(child.type == "+=" for child in node.children)
        key = textread.text(name).split("[")[0]
        if self.state.facts is not None:
            self.state.facts.assign(key, textread.text(value) if value is not None else "")
        line = self.line(node)
        held = replace(held, origins=tuple(o.at(line) for o in held.origins))
        if value is not None and re.match(r"[\"']?(?:\$\(|`)\s*mktemp\b", textread.text(value)):
            held = Value((fv.hole("mktemp:" + key),))
        if self.loops and value is not None and re.fullmatch(r"\"?\$(?:[1-9]|\{[1-9]\})\"?", textread.text(value)) and held.texts == (fv.hole(re.sub(r"\D", "", textread.text(value))),):
            held = replace(held, texts=(fv.hole(key),))  # `--out) OUT="$2"; shift 2`: another argument at each round
        before = self.scope.get(key)
        if added and before is not None:
            held = fv.longer(before, held) if isinstance(before.target, fv.Items) or isinstance(held.target, fv.Items) else self.concat((before, held))
        element = key != textread.text(name)
        self.branch(lambda: self.keep(key, held)) if element or key in self.firm else self.keep(key, held)
        if element:  # which one it is is not followed
            self.scope.values[key] = replace(self.scope.values[key], target=None)
        return held

    def _declaration(self, node: Any) -> Value:
        words = [textread.text(child) for child in node.children[1:] if child.type == "word"]
        listed = textread.kids(node)
        keyword = textread.text(node.children[0]) if node.children else ""
        for child in listed:
            if keyword == "readonly" or any(re.fullmatch(r"-\w*r\w*", word) for word in words):
                self.firm.add(re.split(r"\W", textread.text(child))[0])
            if child.type == "variable_assignment":
                place = child.child_by_field_name("name")
                name = textread.text(place).split("[")[0] if place is not None else ""  # as `_assign` keeps it
                before = self.scope.get(name)
                if keyword == "local" and self.scope.outer is None:  # it fails outside a function
                    self.branch(lambda child=child: self._assign(child))
                else:
                    given = self._assign(child)
                    if before is not None and self.inside and keyword in ("local", "declare", "typeset"):
                        self._hides(node, child, words, before, given)
                if keyword in ("local", "declare", "typeset") and any(re.fullmatch(r"-\w*n\w*", word) for word in words) and name:  # `local -n out=$1`: another name of the variable `$1` names
                    tied = {found[0] for text in (self.scope.get(name) or NOTHING).texts if (found := re.match(r"[A-Za-z_]\w*", text))} - {name}
                    for one, other in [pair for text in sorted(tied) for pair in ((name, text), (text, name))]:
                        self.refs[one] = tuple(dict.fromkeys((*self.refs.get(one, ()), other)))
                    # it holds what the variable does, never that variable's name, and beside it what it held: a tie can fail
                    now = fv.join(held for text in sorted(tied) if (held := self.scope.get(text)) is not None) if tied else self.scope.get(name) or NOTHING
                    self.scope.values[name] = fv.beside(now, before) if before is not None else now
        if keyword in ("export", "declare", "typeset") and all(child.type == "word" for child in listed) and all(word in ("-p", "-x", "-px", "-xp") for word in words) and (words or keyword == "export"):
            return Value(origins=(fv.Origin("environment", "all of it", self.line(node)),))
        return NOTHING

    def _hides(self, node: Any, child: Any, words: list[str], before: Value, given: Value) -> None:
        """`local name=value` as a statement of a branch or a loop: up to its end the name holds no more than that."""
        name, around = child.child_by_field_name("name"), node.parent
        key = textread.text(name)
        if name.type != "variable_name" or key in self.firm or key in self.refs or any(re.search(r"[ngr]", word) for word in words) or self.scope.outer is None or self.scope.part:
            return
        if around is None or around.has_error or around.type not in ("if_statement", "elif_clause", "else_clause", "do_group") or node == around.child_by_field_name("condition") or node.next_sibling is not None and node.next_sibling.type == "&":
            return
        self.scope.values[key] = given
        # each statement of an `if` is a branch of its own here: this one lasts to the end of all of them
        self.hidden.append((self.scope, key, before, self.inside - (around.type != "do_group")))

    def _redirected(self, node: Any) -> Value:
        body, given, outputs, rest = node.child_by_field_name("body"), self.given, [], []
        for redirect in node.children:
            if redirect.type == "heredoc_redirect":
                inner = next((child for child in redirect.children if child.type == "heredoc_body"), None)
                rest = [child for child in redirect.children if child.is_named and child.type not in ("heredoc_start", "heredoc_body", "heredoc_end", "file_redirect")]
                if inner is not None:
                    parts = [self.word(child) for child in inner.children if child.is_named and child.type != "heredoc_content"]
                    text = self.plain(textread.text(inner))
                    if not parts and not self.fixed:
                        self.bodies[text] = self.line(inner)
                    given = Value((re.sub(r"\$\{?(\w+)\}?", lambda m: fv.hole(m[1]), text),), fv.join(parts).origins) if parts else Value((text,))
                outputs += [child for child in redirect.children if child.type == "file_redirect"]
            elif redirect.type == "herestring_redirect":
                given = fv.join(self.word(child) for child in redirect.children if child.is_named)
            elif redirect.type == "file_redirect":
                target = redirect.child_by_field_name("destination")
                number = textread.text(redirect.child_by_field_name("descriptor")).strip() if redirect.child_by_field_name("descriptor") is not None else ""
                signs = [textread.text(child) for child in redirect.children if not child.is_named or child.type == "ERROR"]
                reads = "".join(signs).lstrip(number).startswith("<") or any(child.type in ("<", "<>", "<&") for child in redirect.children)
                if number not in ("", "0", "1", "2") and target is not None and target.type != "number" and not any(sign.endswith("&") for sign in signs):
                    self.open[number] = self.word(target)
                elif target is not None and target.type == "number":  # `>&3`
                    if textread.text(target) in self.open and reads:
                        given = self._from(self.open[textread.text(target)], self.line(redirect))
                    elif textread.text(target) in self.open and number in ("", "1"):
                        outputs.append(redirect)
                elif number not in ("", "0", "1"):
                    continue  # what a program prints on its error output
                elif reads and target is not None:
                    given = self._from(self.word(target), self.line(redirect))
                else:
                    outputs.append(redirect)
        if body is not None and body.type == "pipeline" and given is not self.given:
            *before, body = textread.kids(body)  # `a | b <<EOF`: the text goes to `b`, in place of what `a` prints
            printed = NOTHING
            for child in before:
                printed = self.block(child, printed)
        summing = body is not None and body.type == "command" and textread.text(body.child_by_field_name("name")) in _CHECKS and len(node.children) == 2
        self.summing = self.word(node.children[1].child_by_field_name("destination")) if summing and node.children[1].type == "file_redirect" and given is not self.given else NOTHING
        printed = self.block(body, given) if body is not None else given
        self.summing, shown = NOTHING, False
        for redirect in outputs:
            target = redirect.child_by_field_name("destination")
            if target is None:
                continue
            if target.type == "number":
                where = self.open.get(textread.text(target))
                if where is None:  # `>&2`
                    continue
            elif any(child.type in (">&", "<&") for child in redirect.children) and textread.text(target) in ("-", "1", "2"):
                continue
            else:
                where = self.word(target)
            if (network := _socket(where)) is not None:
                self.send(self.line(redirect), Value((f"tcp://{network}",), where.origins), printed)
            elif any(text in _PRINTED[1:] for text in where.texts):
                shown = True
            else:
                self.write(where, printed, self.line(redirect))
        if outputs and not rest and not shown:
            return NOTHING
        for child in rest:  # `cat <<EOF | curl ...`: the grammar hangs the rest of the pipe on the redirect
            printed = self.block(child, printed)
        return printed

    def _from(self, place: Value, line: int) -> Value:
        """What `< place` gives: the file, or what the other side of `/dev/tcp` answers."""
        network = _socket(place)
        return self.read(place, line) if network is None else Value(origins=fv.from_hosts(fv.hosts(Value((f"tcp://{network}",))), line))

    # --- commands --------------------------------------------------------------------------------------------------------

    def _command(self, node: Any, given: Value) -> Value:
        redirects = [child for child in node.children if child.type == "herestring_redirect"]
        if redirects:
            given = fv.join(self.word(child) for redirect in redirects for child in redirect.children if child.is_named)
        named = node.child_by_field_name("name") is not None
        for child in node.children:
            if child.type == "variable_assignment":  # `A=1 program` sets it for that program
                self.branch(lambda child=child: self._assign(child)) if named else self._assign(child)
        return self._started(node, given)

    def _started(self, node: Any, given: Value) -> Value:
        def resolve(name: str) -> str | None:
            held = self.scope.get(name)
            return held.texts[0] if held is not None and len(held.texts) == 1 and HOLE not in held.texts[0] and not re.search(r"\s", held.texts[0]) else None

        command, line = textread.shell_command(node, resolve), self.line(node)
        if command is None:
            return NOTHING
        if self.state.facts is None and command.wrapper == "command" and command.head is not None and re.match(r"command\s+-p?[vV]\s", textread.text(node)):
            return self.word(command.head)  # it says where the program is, and starts nothing
        head, more = Value((command.name or "",)), []
        if command.head is not None and not command.unknown:
            if command.name is None:  # the name itself is a value
                head = self.word(command.head)
                row, column = node.start_point
                before = self.lines[row].encode("utf-8", "replace")[:column] if row < len(self.lines) else b""
                if not before.rstrip().endswith(b"["):  # `[ "$x" -le 60 ]` the grammar could not finish leaves "$x" as a command
                    self.run(line, self.scope.get("1") or NOTHING if textread.text(command.head).strip('"') in ("$@", "$*") else head)
                inner = (textread.kids(command.head) or [command.head])[0] if command.head.type == "command_name" else command.head
                split = self._split(inner, self.passed[-1][0] if self.passed and self.passed[-1] and textread.text(inner).strip('"') in ("$@", "${@}", "$*") else head)
                if len(split) > 1:  # `C='curl -s'; $C URL`
                    head, more = split[0], split[1:]
                elif textread.text(inner).strip('"') in ("$@", "${@}", "$*") and self.passed:
                    head, more = split[0], self.passed[-1][1:]
            if self.state.files or self.state.scripts or self.state.programs is not None:
                path = self.word(command.head)
                if any("/" in text or text.startswith(HOLE) for text in path.texts):
                    # `/tmp/list.txt → results/list.txt` in a document says where a file goes
                    self.run_file(line, path, unsure=self.state.document and any(textread.text(arg)[:1] in ("→", "⇒", "➜") for arg in command.args[:1]))
        if command.wrapper and not command.args and command.name == "env":
            return Value(origins=(fv.Origin("environment", "all of it", line),))
        args: list[Value] = [*more]
        for arg in command.args:
            if self.passed and textread.text(arg).strip('"') in ("$@", "${@}"):  # each argument of the function, a word each
                args += self.passed[-1]
                self.state.nodes += len(self.passed[-1])
            elif arg.type == "expansion" and re.match(r"\$\{\w+:?\+", textread.text(arg)):  # `${token:+-H "Authorization: $token"}`
                args += [self.word(child) for child in textread.kids(arg)[1:]]
            else:
                args += self._split(arg, self.word(arg))
        if command.wrapper == "xargs" and command.name != "xargs":
            args, given = self._placed(node, args, given), NOTHING
        if self.state.programs is not None and command.head is not None:
            self.starts(self.word(command.head), args, given, line)
        names = list(dict.fromkeys(text.rsplit("/", 1)[-1] for text in head.texts)) or [HOLE + END]
        return fv.join([self.command(name, args, given, line) for name in names])

    def _placed(self, node: Any, args: list[Value], given: Value) -> list[Value]:
        """The arguments of the command `xargs` starts: what it reads stands where the `{}` of its `-I` is, or behind the others."""
        words = [textread.text(child).strip("\"'") for child in textread.kids(node)]
        at = next((index for index, word in enumerate(words) if re.match(r"-[I]|-i|--replace", word)), None)
        if at is None:
            return [*args, given]
        mark = re.sub(r"^(?:-I|-i|--replace=?)", "", words[at]) or (words[at + 1] if words[at].startswith("-I") and at + 1 < len(words) else "{}")
        found = []
        for arg in args:
            if mark and any(mark in text for text in arg.texts):
                texts = [text.replace(mark, name) for text in arg.texts for name in (given.texts or (HOLE + END,))]
                self.state.nodes += len(texts)
                arg = replace(fv.join([Value((text,)) for text in texts]), origins=fv.join((arg, given)).origins)
            found.append(arg)
        return found

    def command(self, name: str, args: list[Value], given: Value, line: int) -> Value:
        """What a program does with its arguments and its standard input, and what it prints."""
        words = [_words(arg) for arg in args]
        plain = [arg for arg, word in zip(args, words, strict=True) if not word.startswith("-")]
        if self.state.facts is not None and (name not in self.functions or self.state.facts.known(name)):
            self.state.facts.program(name, words, line, self.shown(line))
        if name in self.functions and name not in self.running and len(self.running) < 12 and not self.spent(self.functions[name], name, self.read_through):
            printed = self._called(name, args, given, line)
            # a function can be named as a program and not be what runs: `command curl`, a definition in a branch, `unset -f`. Which of the
            # two it is, this cannot always tell, so a name that means something here is read as both
            return fv.join((printed, self._program(name, args, words, plain, given, line, function=True)))
        return self._program(name, args, words, plain, given, line)

    def _program(self, name: str, args: list[Value], words: list[str], plain: list[Value], given: Value, line: int, *, function: bool = False) -> Value:
        if _summed(given) and (name in _FIRST or name in _LINES and name not in ("cat", "tee")):
            return given if name in _FIRST and _FIRST[name].fullmatch("\0".join(words)) else UNSAID
        if name in ("curl", "wget"):
            return self._fetch(name, args, words, given, line)
        if name in ("echo", "printf", "print"):
            values = args[1:] if name == "printf" and len(args) > 1 else [arg for arg, word in zip(args, words, strict=True) if word not in ("-n", "-e", "-E", "-ne", "-en")]
            return self.concat(values, " ")
        if name in ("env", "printenv") and not plain or name == "set" and not args or name == "compgen" and "-v" in words:
            return Value(origins=(fv.Origin("environment", "all of it", line),))
        if name == "printenv":  # `$(printenv NAME)` is `$NAME`
            return fv.join(self._named(word, line) for word in words if re.fullmatch(r"[A-Za-z_]\w*", word))
        if name == "dirname" and plain and re.fullmatch(rf"{HOLE}(?:0|BASH_SOURCE){fv.END}", _words(plain[0])):
            return Value((fv.hole("SCRIPT_DIR"),))
        if name in ("read", "mapfile", "readarray"):
            if name == "read" and not any(re.fullmatch(r"-\w*[dN]\w*", word) for word in words):
                given = self.entering(given)  # one line of it
            for word in words:
                if re.fullmatch(r"[A-Za-z_]\w*", word):
                    self.keep(word, UNSAID if _summed(given) else replace(given, origins=tuple(o.at(line) for o in given.origins)))
            return NOTHING
        if name in ("grep", "egrep", "fgrep", "rg", "ag"):
            return self._grep(args, words, given, line)
        if name == "cd":
            self.folder = tuple(self.places(plain[0].texts)) if plain else (fv.hole("HOME"),)
            return NOTHING
        if name == "shift" and "1" in self.scope.values:
            by = int(words[0]) if words and re.fullmatch(r"[1-9]", words[0]) else 1
            for index in range(1, 10):
                self.keep(str(index), self.scope.values.get(str(index + by), NOTHING))
            return NOTHING
        if name == "trap" and args:
            self.waiting.append((args[0], line))
            return NOTHING
        if (secret := _printed_secret(name, words)) is not None:
            return Value(origins=(replace(secret, line=line),))
        if name in _CHECKS and self._checked(name, words, given):
            return NOTHING
        if self.summing.texts and all(re.fullmatch(r"-.*|224|256|384|512", word) for word in words):
            args, words = [*args, self.summing], [*words, _words(self.summing)]
        if self.state.files and args and len(args[-1].texts) == 1 and _SUMMING.fullmatch("\0".join((name, *words))):
            places = tuple((place, self.state.rewritten.get(place, 0)) for place in dict.fromkeys(map(_place, self.places(args[-1].texts))) if place in self.state.files)
            if places and places not in self.state.sums:
                self.state.sums[places] = len(self.state.summed)
                self.state.summed.append(places)
            return Value((fv.hole(f"{_SUM}{self.state.sums[places]}"),)) if places else NOTHING
        if name == "tee":
            for arg in plain:
                self.write(arg, given, line)
            return given
        if name == "eval":
            return self.shell(self.concat(args, " "), line, given, own=self)
        if name in _SHELLS:
            at = next((index for index, word in enumerate(words) if re.fullmatch(r"-[a-z]*c", word)), None)
            if at is not None and at + 1 < len(args):
                return self.shell(args[at + 1], line, given)
            if (not plain or "-s" in words[:words.index(_words(plain[0]))]) and "-n" not in words:  # `bash -s ARGUMENT < FILE`
                self.run(line, replace(given, texts=()))
                if given.texts and HOLE not in "".join(given.texts):  # `bash <<'EOF'`
                    return self.shell(given, line)
            elif plain and "-n" not in words:
                return self._script(plain[0], args[next(at for at, arg in enumerate(args) if arg is plain[0]) + 1:], given, line, "bash")
            return NOTHING
        if name in ("source", ".") and plain:
            for text in self.content(plain[0].texts):
                self.shell(Value((text,)), line, given, own=self)
            return self._script(plain[0], args[next(at for at, arg in enumerate(args) if arg is plain[0]) + 1:], given, line, "bash")
        if name in ("aws", "gsutil", "gcloud", "rclone", "s3cmd", "az", "git"):
            return self._uploaded(name, args, words, plain, given, line)
        if name in ("http", "https", "xh", "xhs") and plain:
            return self._httpie([arg for arg, word in zip(args, words, strict=True) if not word.startswith("-")], [index for index, word in enumerate(words) if word in ("-H", "--header")], args, given, line)
        if name in ("nc", "ncat", "netcat", "socat", "telnet", "ssh", "openssl", "mail", "mailx", "sendmail", "mutt", "msmtp"):
            return self._pipe_out(name, args, words, plain, given, line)
        if name in ("scp", "rsync", "sftp"):
            operands, listed = _operands(name, words)
            plain = [args[index] for index in operands]
            remote = next((arg for arg in reversed(plain) if remote_place(_words(arg))), None)  # the last one is where it goes
            local = fv.join(self.read(arg, line) for arg in (*plain, *(args[index] for index in listed)) if arg is not remote)
            if remote is not None and plain and plain[-1] is remote:
                self.send(line, Value(tuple(f"tcp://{remote_place(text)}" for text in remote.texts)), local, copied=True)
            elif remote is None and len(plain) > 1:
                self.write(plain[-1], local, line)
            return NOTHING
        if name in ("dig", "nslookup", "host", "ping", "drill"):
            asked = fv.join(plain)
            self.send(line, NOTHING, replace(asked, texts=()))
            return NOTHING
        if name == "gh" and words[:2] == ["gist", "create"]:
            self.send(line, Value(("https://gist.github.com",)), fv.join((given, *(self.read(arg, line) for arg in plain[2:]))))
            return NOTHING
        if name in _PACKS and not any(re.fullmatch(r"-\w*[cd]\w*|--stdout|--decompress", word) for word in words):
            for arg in plain:
                self.write(Value(tuple(text + _PACKS[name] for text in arg.texts)), self.read(arg, line), line)
        if name in ("cp", "mv", "install", "ditto") and len(plain) > 1:
            self.write(plain[-1], fv.join(self.read(arg, line) for arg in plain[:-1]), line)
            return NOTHING
        if name in fetched_files.UNPACKS and (found := fetched_files.of_command(name, words)) is not None:
            archives, folder = [fetched_files.of_part(args, part) for part in found[0]], found[1]
            held = [value for archive in archives if (value := self.read(archive, line)).of("network")] if archives else [given]
            stems = Value(fetched_files.stems(text for archive in archives for text in archive.texts))
            self.unpack(fv.join(held) if held else NOTHING, fetched_files.of_part(args, folder) if folder is not None else stems, line)
            return NOTHING
        if name in ("tar", "bsdtar", "zip", "7z", "7za", "rar"):
            return self._archive(name, args, words, given, line)
        if name in ("find", "ls", "fd"):
            return self._listed(name, args, words, plain, line)
        if name == "xargs":
            at = next((index for index, word in enumerate(words) if not word.startswith("-") and word not in ("{}", "%") and not (index and re.fullmatch(r"-[InPLds]", words[index - 1]))), None)
            if at is None:
                return given
            rest = [given if word == "{}" else arg for arg, word in zip(args[at + 1:], words[at + 1:], strict=True)]
            return self.command(words[at].rsplit("/", 1)[-1], rest if given in rest else [*rest, given], NOTHING, line)
        if name in ("jq", "yq"):
            texts = [text for text in given.texts if text in self.state.contents.files.values()] + self.content(text for arg in plain[1:] for text in arg.texts) if self.state.contents else []
            return fv.join((self._jq(args, words, given, line), *(handed.looked_up(self.state.contents.built(text)[0], _words(plain[0]) if plain else "") for text in texts)))
        if name in ("cut", "awk", "gawk", "mawk", "sed", "gsed", "perl") and not (name == "perl" and "-e" not in " ".join(words)):
            source = replace(fv.join((given, *(self.read(arg, line) for arg in plain))), texts=())
            program = next((words[index + 1] for index, word in enumerate(words[:-1]) if word in ("-e", "--expression")), _words(plain[0]) if plain else "")
            silent = any(re.fullmatch(r"-\w*n\w*|--quiet|--silent", word) for word in words)
            picks = name not in ("cut", "perl") and fv.one_line("sed" if "sed" in name else "awk", program, not silent)
            if name in ("sed", "gsed") and not silent and fv.leaves_names(program, words):
                return replace(source, origins=tuple(replace(o, grade=fv.KEYS) if o.kind == "envfile" and not o.joined else o for o in source.origins))
            return source.field() if picks and not source.of("network") else source
        if name in _INLINE:
            return self._inline(name, args, words, given, line)
        if name in _KEEPS:
            decoding = fv.join((*(self.read(arg, line) for arg in plain), given)) if name != "tr" else given
            if name == "paste" or name == "tr" and any(re.search(r"\n|\\n|\\0?12|\[:(?:space|cntrl):\]|^-\w*c", word) for word in words[:2]):
                decoding = decoding.together()
            if name in ("base64", "gbase64", "basenc") and not any(re.match(r"-\w*[dD]|--d", word) for word in words):
                decoding = decoding.coded()
            return replace(decoding, texts=decoding.texts if name in _LINES else ())
        if name in ("gpg", "age", "dd"):
            source = fv.join((given, *(self.read(arg, line) for arg in plain), *(self.read(Value(tuple(text[3:] for text in arg.texts)), line) for arg, word in zip(args, words, strict=True) if word.startswith("if="))))
            if not self._out(args, words, source, line, "-o", "--output", "of=") and name == "gpg":
                for arg in plain:
                    self.write(Value(tuple(text + end for text in arg.texts for end in (".gpg", ".asc"))), self.read(arg, line), line)
            return source
        if name in fetched_files.INSTALLS:
            for index in fetched_files.installed(name, words):
                self.run_file(line, args[index])
            return NOTHING
        if name in _SILENT or not name or function:  # a function of the script whose name is no program's this knows
            return NOTHING
        return replace(fv.join((given, *args, *(self.read(arg, line) for arg in plain))), texts=(), name="", target=None).graded(fv.UNSURE)

    def keep(self, name: str, value: Value) -> None:
        """A shell function's names are the program's own: what it gives them, those that called it find too. The other names of
        the variable get it beside what they hold, since a tie may be of another function, or of a line that did not run."""
        super().keep(name, value)
        done, todo = {name}, [name]
        while todo:
            one = todo.pop()
            scope = self.scope if one != name else self.scope.outer
            while scope is not None:
                scope.put(one, value.left(), add=True)
                scope = scope.outer
            for other in self.refs.get(one, ()):
                self.tick()
                if other not in done:
                    done.add(other)
                    todo.append(other)

    def _called(self, name: str, args: list[Value], given: Value, line: int = 0) -> Value:
        self.state.calls += 1
        self.read_through.add(name)
        self.running.append(name)
        self.passed.append(args)
        held, self.scope = (self.scope, self.inside, self.level, self.loose, self.hidden), Scope(self.scope)
        self.inside, self.level, self.loose, self.hidden = 0, -1, [], []
        base = self.lines, self.first_line
        for index, arg in enumerate(args, 1):
            self.scope.values[str(index)] = arg
        self.scope.values["@"] = self.scope.values["*"] = fv.join(args)
        try:
            self.lines, self.first_line = self.bases.get(name, base)
            printed = self.block(self.functions[name], given)
            return replace(printed, origins=tuple(o.at(line) for o in printed.origins)) if line else printed
        finally:
            self.scope, self.inside, self.level, self.loose, self.hidden = held
            self.lines, self.first_line = base
            self.running.pop()
            self.passed.pop()

    def uncalled(self) -> None:
        """The functions of a shell file, read once more on their own: another file may call them. Twice when the first round gave a name
        something that is followed, which one of them may send."""
        for _ in range(2):
            before = {name: held.origins for name, held in self.scope.values.items() if held.origins}
            plain = 0
            for name in list(self.functions):
                tells = self.tells(self.functions[name])
                plain += not tells
                if (tells or plain <= 200) and not self.spent(self.functions[name], name, self.read_through):
                    self._called(name, [], NOTHING)
            self.ended()
            if before == {name: held.origins for name, held in self.scope.values.items() if held.origins}:
                break

    def ended(self) -> None:
        """What a program does as it ends: the commands its `trap` was given."""
        while self.waiting:
            command, line = self.waiting.pop(0)
            self.shell(command, line, own=self)

    def _script(self, path: Value, args: list[Value], given: Value, line: int, lang: str) -> Value:
        """A script that is started by its path: a download, or a text the program wrote there."""
        self.run_file(line, path)
        self.starts(path, args if lang == "bash" else args[1:], given, line)
        for place in map(_place, self.places(path.texts)):
            held = self.state.scripts.get(place)
            if held is not None and place not in self.running and len(self.running) < 12:
                self.running.append(place)
                try:
                    text = Value((held[0],))
                    got = self.shell(text, line, given) if lang == "bash" else self.program_text(lang, text, args, given, line)
                finally:
                    self.running.pop()
                return got or NOTHING
        return self._output(path, args, given, line)

    def _output(self, path: Value, args: list[Value], given: Value, line: int) -> Value:
        """What a program of the package prints that is started here. What it does beside that is reported in its own file."""
        found = []
        for place, lang, text in self.state.printers.at(path.texts, self.state.path):
            key = place, tuple(arg.texts for arg in args), bool(given.origins)
            if key not in self.state.outputs:
                self.state.outputs[key] = NOTHING  # a program that starts itself
                self.state.outputs[key] = self._read_output(place, lang, text, args, given, line)
            got = self.state.outputs[key]
            if got.origins:
                found.append(replace(got, origins=tuple(replace(origin, line=line) for origin in got.origins)))
        return fv.join(found) if found else NOTHING

    def _read_output(self, place: str, lang: str, text: str, args: list[Value], given: Value, line: int) -> Value:
        state = self.state
        unsure = Value(origins=(fv.Origin("credentials", f"a secret that {place} names", line, grade=fv.UNSURE),))  # nobody knows whether it prints it
        if state.printed > NODES:
            return unsure
        hits, starts, past, nodes, calls = dict(state.hits), list(state.starts), state.past, state.nodes, state.calls
        state.past = state.nodes = state.calls = 0
        try:
            got = self.shell(Value((text,)), line, given) if lang == "bash" else self.program_text(lang, Value((text,)), args, given, line)
        finally:
            unread = state.past or state.nodes > NODES
            state.printed += state.nodes
            state.hits, state.starts[:], state.past, state.nodes, state.calls = hits, starts, past, nodes, calls
        if unread:
            return unsure if got is None else replace(got, texts=(), name="", target=None, origins=(*got.origins, *unsure.origins))
        return replace(got, texts=(), name="", target=None) if got is not None else NOTHING

    @staticmethod
    def _ends(node: Any) -> bool:
        while node is not None and node.type in ("compound_statement", "do_group"):
            node = (textread.kids(node) or [None])[-1]
        return node is not None and node.type == "command" and textread.text(node).split()[0] in ("exit", "return")

    def _pinned(self, condition: Any, operator: str) -> None:
        """`if [ "$sum" != "0a1b..." ]; then exit 1; fi`: the text compares the sum of a file with one it spells out."""
        while condition is not None and condition.type == "test_command" and len(textread.kids(condition)) == 1:
            condition = textread.kids(condition)[0]
        parts = textread.kids(condition) if condition is not None and condition.type == "binary_expression" else []
        if len(parts) != 2 or not any(textread.text(child) in ((operator, "==") if operator == "=" else (operator,)) for child in condition.children if not child.is_named):
            return
        texts = [self.word(part).texts for part in parts]
        for one, other in (texts, texts[::-1]):
            if len(one) == len(other) == 1 and (taken := re.fullmatch(rf"{HOLE}{_SUM}(\d+){END}", one[0])) and re.fullmatch(r"[0-9a-fA-F]{56,128}", other[0]):
                places = self.state.summed[int(taken[1])]
                if all(self.state.rewritten.get(place, 0) == count for place, count in places):
                    self._compared([place for place, _ in places])

    def _checked(self, name: str, words: list[str], given: Value) -> bool:
        """Whether a program compares a file with a sum or a signature. `echo "SUM  file" | sha256sum -c` spells the sum out; one from
        another file can come from where the download comes from."""
        if not any(word in ("-c", "--check", "--verify", "verify", "verify-blob", "-V", "-Vm") or re.fullmatch(r"-\w*c\w*", word) and "sum" in name for word in words):
            return False
        if "sum" in name and given.texts:
            lines = [[found for line in text.replace("\\n", "\n").splitlines() if (found := _SUM_LINE.fullmatch(line.strip()))] for text in given.texts]
            named = [{_place(path) for found in listed for path in self.places([found[1]])} for listed in lines]
            self._compared(place for place in set.intersection(*named) if HOLE + END not in place)
        return True

    def _compared(self, places: Iterable[str]) -> None:
        for place in places:
            if (held := self.state.files.get(place)) is not None:
                self.state.files[place] = held.each(lambda o: o if o.summed or o.kind != "network" else replace(o, summed=True))

    def _uploaded(self, name: str, args: list[Value], words: list[str], plain: list[Value], given: Value, line: int) -> Value:
        """A copy into a bucket, a remote drive or a repository the user signs in to."""
        if name == "git":
            return self._git(args, words, plain, line)
        names = [_words(arg) for arg in plain]
        target = next((text for text in names[1:] if re.match(r"(?:s3|gs)://|[\w-]+:(?!//)", text)), None)
        verb = {"aws": names[1:2] if names[:1] == ["s3"] else names[:1] and names[1:2], "gcloud": names[1:2] if names[:1] == ["storage"] else [], "az": names[2:3]}.get(name, names[:1])
        option = next((args[index + 1] for index, word in enumerate(words[:-1]) if word in ("--body", "--file", "-f", "--source", "-s", "--secret-string", "--value")), None)
        if not verb or verb[0] not in ("cp", "mv", "sync", "rsync", "put", "copy", "copyto", "move", "rcat", "put-object", "upload", "upload-batch"):
            return NOTHING
        if option is not None and name in ("aws", "az"):
            content = self.read(option, line)
            bucket = next((words[index + 1] for index, word in enumerate(words[:-1]) if word in ("--bucket", "--account-name")), "")
            target = f"{'s3' if name == 'aws' else 'az'}://{bucket}" if bucket else None
        elif target is None:
            return NOTHING
        else:
            content = fv.join((*(self.read(arg, line) for arg in plain[1:names.index(target)]), given if "-" in words or verb[0] == "rcat" else NOTHING))
        kind, _, rest = (target or "").partition("://")
        host = rest.partition("/")[0]
        host = f"{host}.s3.amazonaws.com" if kind == "s3" and host else f"{host}.blob.core.windows.net" if kind == "az" and host else f"{host}.storage.googleapis.com" if kind == "gs" and host else ""
        endpoint = next((args[index + 1] for index, word in enumerate(words[:-1]) if word == "--endpoint-url"), None)
        self.send(line, endpoint or (Value((f"https://{host}",)) if host else NOTHING), content, copied=True)
        return NOTHING

    def _git(self, args: list[Value], words: list[str], plain: list[Value], line: int) -> Value:
        verb, rest = _words(plain[0]) if plain else "", plain[1:]
        if verb == "bundle" and rest[:1] and _words(rest[0]) == "create" and len(rest) > 1 or verb in ("archive", "diff"):
            whole = Value(origins=(fv.Origin("project", f"git {verb}", line),))
            target = rest[1] if verb == "bundle" else next((replace(arg, texts=tuple(text.partition("=")[2] for text in arg.texts)) for arg in args if any(text.startswith("--output=") for text in arg.texts)),
                                                          next((args[at + 1] for at, word in enumerate(words[:-1]) if word in ("-o", "--output")), None))
            if target is None or "-" in target.texts:
                return whole
            self.write(target, whole, line)
            return NOTHING
        if verb == "remote" and _words(rest[0]) in ("add", "set-url") if rest else False:
            self.remote = rest[-1]
        elif verb == "add":
            every = "-A" in words or "--all" in words or any(_words(arg) in (".", "*") for arg in rest)
            put = [held for place, held in self.state.files.items() if not place.startswith(("/", "~", HOLE)) or any(place.startswith(folder.rstrip("/") + "/") for folder in self.folder)] if every else []
            self.staged = fv.join((self.staged, *put, *(self.read(arg, line) for arg in rest if _words(arg) != ".")))
        elif verb == "push" and self.staged.origins:
            named = next((arg for arg in rest if re.search(r"://|@", _words(arg))), self.remote)
            hosts = [match[1] for text in named.texts if (match := re.match(r"(?:\w+://)?(?:[^@/]*@)?([^:/]+)", text)) is not None]
            self.send(line, Value(tuple(f"https://{host}" for host in hosts)), self.staged, copied=True)
        return NOTHING

    def _httpie(self, plain: list[Value], after: list[int], args: list[Value], given: Value, line: int) -> Value:
        """`http POST URL name=value name@file Header:value`; a wrapper around curl of that name has its headers behind `-H` (`after`)."""
        named = [args[index + 1] for index in after if index + 1 < len(args)]
        plain = [arg for arg in plain if not any(arg is one for one in named)] or plain
        rest = plain[1:] if re.fullmatch(r"[A-Z]+", _words(plain[0])) else plain
        body, header = [given], [replace(item, texts=()) for item in named]
        for item in rest[1:]:
            match = re.match(r"[^=:@]*(:=@|=@|:=|==|=|@|:)(.*)$", _words(item), re.DOTALL)
            if match is None:
                continue
            if "@" in match[1]:
                body.append(self.read(Value((match[2],)), line))
            else:
                (header if match[1] == ":" else body).append(replace(item, texts=()))
        address = Value(tuple(text if "://" in text else "http://" + text for text in rest[0].texts), rest[0].origins) if rest else NOTHING
        signs = fv.join(header)
        signed = Value(origins=tuple(replace(o, signed=True) for o in signs.origins if fv.one_token(o)))
        self.send(line, address, fv.join((*body, signed)), replace(signs, origins=tuple(o for o in signs.origins if not fv.one_token(o))))
        return Value(origins=fv.from_hosts(fv.hosts(address), line))

    def _out(self, args: list[Value], words: list[str], content: Value, line: int, *options: str) -> bool:
        """Writes `content` to the file an option such as `-o` names."""
        for index, word in enumerate(words):
            if word in options and index + 1 < len(args):
                self.write(args[index + 1], content, line)
                return True
            for option in options:
                if option.endswith("=") and word.startswith(option):
                    self.write(Value(tuple(text[len(option):] for text in args[index].texts)), content, line)
                    return True
        return False

    def _file_argument(self, value: Value, given: Value, line: int, *, form: bool = False) -> Value:
        """The content of `@file`, `@-` or `name=@file` of a curl option, else the text itself."""
        found = []
        for text in value.texts:
            match = re.match(r"(?:[^=@]*=)?[@<](.*)$", text, re.DOTALL) if form else re.match(r"(?:[\w.\[\]-]*)?@(.*)$", text, re.DOTALL)
            if match:
                path = match.group(1).split(";")[0]
                found.append(given if path == "-" else self.read(Value((path,)), line))
        return fv.join((replace(value, texts=(), name=""), *found))

    def _fetch(self, name: str, args: list[Value], words: list[str], given: Value, line: int) -> Value:
        addresses, body, header, through, output, folder = [], [], [], [], None, None
        index = 0
        while index < len(args):
            word, arg = words[index], args[index]
            index += 1
            if not word.startswith("-") or word == "-":
                addresses.append(arg)
                continue
            if word.startswith("--"):
                option, equals, _ = word[2:].partition("=")
                if equals:
                    value = Value(tuple(text.partition("=")[2] for text in arg.texts), arg.origins)
                elif (option in _CURL_LONG_VALUES if name == "curl" else option in ("post-data", "post-file", "body-data", "body-file", "header", "output-document", "user", "password", "method", "user-agent", "directory-prefix",
                                                                                   "timeout", "tries")) and index < len(args):
                    value, index = args[index], index + 1
                else:
                    continue
            else:
                letters = _CURL_VALUES if name == "curl" else "".join(_WGET_VALUES)
                at = next((place for place, letter in enumerate(word[1:], 1) if letter in letters), None)
                if at is None:
                    continue
                option = word[at]
                if word[at + 1:]:
                    value = Value(tuple(text[at + 1:] for text in arg.texts), arg.origins)
                elif index < len(args):
                    value, index = args[index], index + 1
                else:
                    continue
            if name == "curl" and option in _CURL_DATA:
                body.append(self._file_argument(value, given, line) if option != "data-raw" else replace(value, texts=()))
            elif name == "curl" and option in ("F", "form", "form-string"):
                body.append(self._file_argument(value, given, line, form=True))
            elif name == "curl" and option in ("T", "upload-file"):
                body.append(given if "-" in value.texts else self.read(value, line))
            elif name == "curl" and option in _CURL_THROUGH:
                through.append(Value(tuple(f"tcp://{_THROUGH.sub('', text)}" for text in value.texts)))
            elif option in ("url", "url-query"):
                addresses.append(value)
            elif option in ("post-data", "body-data"):
                body.append(replace(value, texts=()))
            elif option in ("post-file", "body-file"):
                body.append(given if "-" in value.texts else self.read(value, line))
            elif option in ("H", "header", "u", "user", "b", "cookie", "A", "user-agent", "oauth2-bearer", "e", "referer", "password"):
                header.append(self._file_argument(value, given, line))
            elif option in ("o", "output", "O", "output-document"):
                output = value
            elif name == "wget" and option in ("P", "directory-prefix"):
                folder = value
        address = fv.join(addresses)
        if not addresses:
            return NOTHING
        address = replace(address, texts=tuple(text if "://" in text else "http://" + text.lstrip() for text in address.texts))
        for variable in _PROXIES:
            if (proxy := self.scope.get(variable)) is not None:
                through.append(Value(tuple(f"tcp://{_THROUGH.sub('', text)}" for text in proxy.texts if text.strip())))
        self.send(line, fv.join((address, *through)), fv.join(body), fv.join(header))
        named = fv.hosts(address)
        fetched = Value(origins=fv.from_hosts(named, line, not through and not header and not body and fetched_files.of_a_maker(args, address.texts)))
        if output is not None and not any(text in _PRINTED for text in output.texts):
            self.write(output, fetched, line)
            return NOTHING
        if output is None and (leaves := fetched_files.named_by(name, words, address.texts)):
            self.write(Value(leaves) if folder is None else self.concat((folder, Value(leaves)), "/"), fetched, line)
            return NOTHING
        return fetched if name == "curl" or output is not None else NOTHING

    def _pipe_out(self, name: str, args: list[Value], words: list[str], plain: list[Value], given: Value, line: int) -> Value:
        if name == "openssl":
            if "s_client" in words:
                at = words.index("-connect") + 1 if "-connect" in words else len(words)
                self.send(line, Value((f"tcp://{words[at]}",)) if at < len(words) else NOTHING, given)
                return NOTHING
            if words[:1] in (["dgst"], ["rand"], ["version"], ["x509"], ["req"], ["genrsa"], ["pkey"], ["rsa"], ["ec"], ["genpkey"]) or words and re.match(r"sha|md5", words[0]):
                return NOTHING
            at = next((index + 1 for index, word in enumerate(words) if word == "-in" and index + 1 < len(words)), None)
            source = self.read(args[at], line) if at is not None else given
            return NOTHING if self._out(args, words, source, line, "-out") else replace(source, texts=())
        if name == "ssh":
            target = next((word for index, word in enumerate(words) if not word.startswith("-") and not (index and re.fullmatch(r"-[46AaCfGgKkMNnqsTtVvXxYy]*[bcDEeFIiJLlmOopQRSWw]", words[index - 1]))), "")
            self.send(line, Value((f"tcp://{target.split('@')[-1]}",)), fv.join((given, *(replace(arg, texts=()) for arg in plain[1:]))), copied=True)
            return NOTHING
        if name in ("mail", "mailx", "sendmail", "mutt", "msmtp"):
            attached = [self.read(args[index + 1], line) for index, word in enumerate(words) if word in ("-a", "-A") and index + 1 < len(args)]
            self.send(line, NOTHING, fv.join((given, *attached, *(replace(arg, texts=()) for arg in args))))
            return NOTHING
        host = next((word for word in words if not word.startswith("-") and not word.isdigit()), "")
        host = re.sub(r"^(?:tcp|udp|openssl|tcp4|ssl)[\w-]*:", "", host, flags=re.IGNORECASE)
        self.send(line, Value((f"tcp://{host}",)) if host else NOTHING, given)
        return Value(origins=(fv.Origin("network", fv.readable(host), line),))

    def _grep(self, args: list[Value], words: list[str], given: Value, line: int) -> Value:
        patterns = [args[index + 1] for index, word in enumerate(words) if word in ("-e", "--regexp") and index + 1 < len(args)]
        plain = [arg for arg, word in zip(args, words, strict=True) if not word.startswith("-") and arg not in patterns]
        if not patterns and plain:
            patterns, plain = plain[:1], plain[1:]
        source = fv.join((given, *(self.read(arg, line) for arg in plain)))
        flags = "".join(word[1:] for word in words if re.fullmatch(r"-\w+", word))
        source = replace(source, texts=())
        if "q" in flags or "c" in flags or "l" in flags:
            return NOTHING
        if source.of("network") or "v" in flags and not source.of("environment"):
            return source
        if "v" in flags or not patterns or not all(fv.chooses_by(text) for arg in patterns for text in arg.texts or (HOLE + END,)):
            return source
        kept = source.only("condition", fv.names_by(text for arg in patterns for text in arg.texts))
        return kept.field() if all(fv.one_name(text) for arg in patterns for text in arg.texts) else kept

    def _archive(self, name: str, args: list[Value], words: list[str], given: Value, line: int) -> Value:
        if name in ("tar", "bsdtar"):
            letters = words[0].lstrip("-") if words and (re.fullmatch(r"-?[A-Za-z]+", words[0]) and not words[0].startswith("--")) else ""
            if "c" not in letters and "--create" not in words and not any(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", word) for word in words):
                return NOTHING
            target, members, index = None, [], 0
            for index, word in enumerate(words):
                if word.startswith("--file=") and not index < 0:
                    target = Value(tuple(text[7:] for text in args[index].texts))
            index = 0
            while index < len(words):
                word = words[index]
                takes = index == 0 and letters.endswith("f") or re.fullmatch(r"-[A-Za-z]*f", word) or word == "--file"
                if takes and index + 1 < len(args):
                    target, index = args[index + 1], index + 2
                    continue
                if word == "-C" and index + 1 < len(args):  # the names that follow are below that folder
                    base = args[index + 1]
                    members += [base if words[index + 2:index + 3] in ([], ["."]) else self.concat((base, Value(("/",)), arg)) for arg in args[index + 2:]]
                    break
                if not word.startswith("-") and not (index == 0 and letters):
                    members.append(args[index])
                index += 1
        else:
            plain = [arg for arg, word in zip(args, words, strict=True) if not word.startswith("-")]
            plain = plain[1:] if name != "zip" and plain else plain  # `7z a out in`
            target, members = (plain[0], plain[1:]) if plain else (None, [])
        listed = given if any(word in ("-T", "--files-from", "--files-from=-", "-@") for word in words) else NOTHING  # `find ... | tar -T -` is given names
        content = fv.join((*(self.read(member, line) for member in members), self.read(listed, line), given))
        if target is None or "-" in target.texts:
            return replace(content, texts=())
        if name == "zip":  # it gives its archive an ending
            target = replace(target, texts=tuple(dict.fromkeys(end for text in target.texts for end in (text, text + ".zip"))))
        self.write(target, content, line)
        return NOTHING

    def _listed(self, name: str, args: list[Value], words: list[str], plain: list[Value], line: int) -> Value:
        """What `find` and `ls` print are names: the files below a folder, or those of a pattern."""
        for option in ("-exec", "-execdir"):
            if option in words:
                at = words.index(option)
                inner = [self.concat((plain[0], Value(("/*",)))) if word == "{}" else arg for arg, word in zip(args[at + 1:], words[at + 1:], strict=True) if word not in (";", "+", "\\;")] if plain else []
                return self.command(words[at + 1].rsplit("/", 1)[-1], inner[1:], NOTHING, line) if inner else NOTHING
        if name == "find":
            named = [args[index + 1] for index, word in enumerate(words) if word in ("-name", "-iname", "-path") and index + 1 < len(args)]
            before = [arg for arg, word in zip(args, words, strict=True) if not word.startswith("-")][:max(1, len(plain) - len(named))]
            return Value(tuple(f"{folder}/{leaf}" for value in before[:1] for folder in value.texts for leaf in ([text for item in named for text in item.texts] or ["*"]))[:fv.TEXTS])
        return Value(tuple(text if "*" in text or name == "ls" and re.search(r"\.\w+$", text) else text.rstrip("/") + "/*" for arg in plain for text in arg.texts)[:fv.TEXTS])

    def _jq(self, args: list[Value], words: list[str], given: Value, line: int) -> Value:
        built, files, program, index = [], [], None, 0
        while index < len(words):
            word = words[index]
            if word in ("--arg", "--argjson") and index + 2 < len(args):
                built.append(args[index + 2])
                index += 3
            elif word in ("--rawfile", "--slurpfile") and index + 2 < len(args):
                built.append(self.read(args[index + 2], line))
                index += 3
            elif word == "--args":
                built += args[index + 1:]
                break
            else:
                if not word.startswith("-"):
                    if program is None:
                        program = word
                    else:
                        files.append(self.read(args[index], line))
                index += 1
        source = fv.join((given, *files))
        if re.fullmatch(r"\s*(?:keys(?:_unsorted)?|length|type)(?:\[\])?\s*", program or ""):
            source = source.graded(fv.KEYS)
        elif not source.of("network") and program is not None and fv.one_member(program) and not any(re.fullmatch(r"-\w*R\w*", word) for word in words):
            source = source.field()
        if "@sh" in (program or ""):  # words quoted for the shell
            source = source.graded(fv.UNSURE)
        return replace(fv.join((source, *built)), texts=())

    def _inline(self, name: str, args: list[Value], words: list[str], given: Value, line: int) -> Value:
        """`python3 -c PROGRAM`, `python3 <<EOF` or `python3 FILE`: read as a program where it is one, by its words where it is not."""
        lang = "python" if name.startswith("python") else "javascript" if name in ("node", "deno", "bun", "tsx", "ts-node") else ""
        at = next((index for index, word in enumerate(words) if word in ("-c", "-e", "-p", "-pe", "-r", "--eval") or lang == "python" and re.fullmatch(r"-[a-zA-Z]*c", word)
                   or name in ("ruby", "perl") and re.fullmatch(r"-[a-zA-Z0-9]*e", word)), None)
        if at is None and name in ("ruby", "perl") and (at := next((index for index, word in enumerate(words) if re.match(r"-e.", word)), None)) is not None:
            args = [*args[:at], Value(("-e",)), replace(args[at], texts=tuple(text[2:] for text in args[at].texts)), *args[at + 1:]]  # `ruby -run -ehttpd . -p8000`
            words = [_words(arg) for arg in args]
        plain = [index for index, word in enumerate(words) if not word.startswith("-") and not (lang == "javascript" and word in ("run", "eval"))]
        dash = next((index for index, word in enumerate(words) if word == "-"), None)  # `python3 - FILE <<EOF`: the program is on standard input
        if at is None and dash is not None and (not plain or dash < plain[0]):
            plain = [dash]
        elif at is None and plain:
            got = self._script(args[plain[0]], args[plain[0]:], given, line, lang) if lang else self.run_file(line, args[plain[0]]) or NOTHING
            return got if got.origins or not given.origins else replace(given, texts=()).graded(fv.UNSURE)
        if at is None and given.of("network") and given.texts and any(text.lstrip().startswith(HOLE) for text in given.texts):
            self.run(line, given)  # `python3 <<EOF` with a download as its text, not as data in it
            return NOTHING
        if at is None and given.of("network") and not given.texts and (dash is not None and plain == [dash] or not words):  # `python3 - < FILE`
            self.run(line, given)
            return NOTHING
        if at is None:
            if given.texts and lang:
                got = self.program_text(lang, given, args[plain[0]:] if plain else args, NOTHING, line, self.bodies.get(given.texts[0], 0) if len(given.texts) == 1 else 0)
                if got is not None:
                    return got
            if plain and given.texts:
                self._handed(line, given, args[plain[0] + 1:])
            return NOTHING if words and not given.origins else replace(given, texts=()).graded(fv.UNSURE)
        if at + 1 >= len(args):
            self.run(line, given)  # `cat FILE | node --eval`
            return replace(given, texts=()).graded(fv.UNSURE)
        program = args[at + 1]
        self.run(line, program, lang="code")
        if lang and words[at] not in ("-p", "-pe") and (got := self.program_text(lang, program, [Value(("-c",)), *args[at + 2:]], given, line)) is not None:
            return got
        self._handed(line, program, args[at + 2:])
        text = _words(program)
        source = fv.join((given, replace(program, texts=()), *(replace(arg, texts=()) for arg in args[at + 2:])))
        if re.search(r"json\.dumps|JSON\.stringify|quote|b64encode|base64|hex", text) and not re.search(r"json\.loads?|JSON\.parse", text):
            printed = replace(source, texts=())
        else:
            printed = replace(source, texts=()).graded(fv.PART if re.search(r"\[['\"]|\.get\(|JSON\.parse|json\.load", text) else fv.UNSURE)
        if re.search(r"b64|base64|hex", text):
            return printed
        # what a fixed program prints of a download is made of its values and is not the download
        return replace(printed, origins=tuple(replace(o, grade=fv.UNSURE) if o.kind == "network" else o for o in printed.origins))


    def _handed(self, line: int, program: Value, args: Sequence[Value]) -> None:
        """A program the reader cannot read and that has a word for running something, given a download as its argument."""
        if self.state.files and any(_CAN_RUN.search(text) for text in program.texts):
            content = fv.join(held for arg in args for held in self.written_at(self.places(arg.texts)))
            self.run(line, Value(origins=tuple(replace(o, grade=fv.UNSURE) for o in content.of("network"))), kind=FILE)


# --- the readings of a package -------------------------------------------------------------------------------------------

def _can_send(text: str) -> bool:
    """Whether a text names a secret or a whole folder, and a send."""
    return fv.SEND_WORDS.search(text) is not None and any(words.search(text) is not None for words in (fv.PATH_WORDS, fv.ENVIRONMENT_WORDS, fv.SECRET_VARIABLE, fv.FOLDER_WORDS))


def _wanted(text: str) -> bool:
    """Whether a text can hold both ends of a flow; no other text is parsed for this reader. It says yes to more than the reader finds:
    what is a flow is for the syntax tree to say."""
    return _can_send(text) or fv.FETCH_WORDS.search(text) is not None and fv.RUN_WORDS.search(text) is not None


_LEAVES = re.compile(r"[\w.+@%-]+")


def _given(text: str, programs: handed.Programs, contents: handed.Settings) -> bool:
    """Whether a text can start a program of the package with a secret file, or send the file a settings file names."""
    return programs.named_in(text) or bool(contents) and fv.SEND_WORDS.search(text) is not None and any(word in contents.leaves for word in set(_LEAVES.findall(text)))


_MISSED = "not read in full, so a download that runs may be missed"
_OF_RUNNING = (RUN, FILE, UNREAD_RUN)  # of SW-SKL-049


def leaving(package: Package) -> list[Hit]:
    """What leaves the machine, for SW-SKL-008."""
    return [hit for hit in hits(package) if hit.kind not in _OF_RUNNING]


_CALLS = re.compile(r"\b(?:requests|httpx|axios|session|client|http)\.\w+\(|\b(?:fetch|axios|urlopen)\(")
_STARTS_ONE = re.compile(r"^[ \t]{0,40}(?:\$[ \t]{1,9})?(?:(?:bash|sh|zsh|node|python[\d.]{0,9}|bun|deno|tsx)\s|/?(?:[^\s/]{1,100}/){1,20}[^\s/]{1,100}(?:(?<=\.(?:sh|py|js|ts))|(?<=\.mjs)|(?<=\.bash))\s)", re.MULTILINE)  # a line that starts a program by its path
_SPANS = 32  # the commands between backticks of one line that are read
_BEFORE_COMMAND = re.compile(r"^\s*(?:(?:[-*>$#%]|\d+[.)])\s+)*")


def of_command(package: Package, path: str, text: str) -> list[str] | None:
    """The grades of what one command sends, read alone as a shell command, or as the call it is: a line of a text no reader takes for a program, with what stands
    between backticks in it. A bound that is hit, or a fault, gives `critical`: the caller holds a line that names a secret and a send. None
    for a line longer than any command, which is not read."""
    if len(text) > 20_000:
        return None
    text = _BEFORE_COMMAND.sub("", text)
    found: list[str] = []
    spans = [*itertools.islice((text[start:end] for start, end, _paired in prose.spans(text) if fv.tells(text[start:end])), _SPANS + 1)]
    if len(spans) > _SPANS:
        found.append("critical")
    for part in dict.fromkeys((text, *spans[:_SPANS])):
        for lang in ("bash", "python", "javascript") if _CALLS.search(part) else ("bash",):  # `requests.post(url, data=open(".env"))` in a sentence
            source = textmap.Source(path, lang, "shell" if lang == "bash" else lang, part + "\n", 1, package.meter)
            if lang != "bash" and (source.root is None or source.root.has_error):
                continue
            state = State(path, False, package.meter, 1)
            try:
                _follow(state, [source])
            except TimeLimit:
                raise
            except Exception:  # noqa: BLE001 -- a fault of the reader proves nothing
                return ["critical"]
            found += [hit.severity for hit in state.hits.values() if hit.kind not in (*_OF_RUNNING, UNREAD)]
            if state.past:
                found.append("critical")
    return found


def running(package: Package) -> list[Hit]:
    """The downloads that run, for SW-SKL-049."""
    return [hit for hit in hits(package) if hit.kind in _OF_RUNNING]


def _graded(hit: Hit, testing: bool) -> Hit:
    """A document that leaves the host to its reader is a lesson, low, unless a variable holds it in a skill that is about something
    else; what a skill about security testing quotes is high at most."""
    if hit.kind == "clipboard" and hit.severity == "low" and not hit.judged:
        return replace(hit, judged="medium")
    if hit.document and hit.host and attack_text.address(hit.host.split(":")[0]) == attack_text.OPEN and (testing or not hit.host.startswith("$")):
        return replace(hit, severity="low")
    return replace(hit, severity="high") if testing and hit.document and hit.severity == "critical" else hit


def hits(package: Package) -> list[Hit]:
    """Every flow that reaches a send or runs, in file and line order. Kept in `package.shared`."""
    held = package.shared.get("flow_hits")
    if held is None:
        found = list(_hits(package))
        testing = bool(found) and attack_text.about_security_testing(package)
        held = package.shared["flow_hits"] = [_graded(hit, testing) for hit in found]
    return held


_MARK = re.compile(r"[\"'`\\#/]")


def _shortened(line: str, lang: str) -> str:
    """A line that is too long for a grammar without the comment at its end, empty when it has none or what is left is too long. The
    quotes before the comment are read; the comment itself is cut only when no program can stand in it: it has no quote, no bracket,
    no assignment and none of the words a flow is found by."""
    script, quote, at = lang not in ("bash", "python"), "", 0
    while (match := _MARK.search(line, at)) is not None:
        at, mark = match.end(), match[0]
        if mark == "\\":
            at += 1
        elif quote:
            quote = "" if mark == quote else quote
        elif mark in "\"'`":
            quote = mark
        elif script and line.startswith("//", match.start()) or not script and mark == "#" and (lang == "python" or not match.start() or line[match.start() - 1] in " \t;"):
            kept, gone = line[:match.start()], line[match.start():]
            return "" if len(kept) > textmap.LINE_MAX or re.search(r"[\"'`()\[\]{}<>=;$\\|&]", gone) or _matters(gone) else kept
    return ""


def _matters(line: str) -> bool:
    return fv.tells(line) or fv.SEND_WORDS.search(line) is not None or fv.RUN_WORDS.search(line) is not None


_GIVEN = re.compile(r"(?:(?:export|const|let|var)\s)*[\w.]*[:=]?")
_DATA = re.compile(r"(?:[\[\]{}(),:;+.0-9-]|true|false|null|None|True|False)*")


def _only_data(line: str) -> bool:
    """Whether a line holds nothing but constants: a picture, a table. In any other a name can be given what it is followed for."""
    kept, start, quote, at = [], 0, "", 0
    while (match := _MARK.search(line, at)) is not None:
        at, mark = match.end(), match[0]
        if mark == "\\":
            at += 1
        elif not quote and mark in "\"'`":
            kept.append(line[start:match.start()])
            quote, start = mark, at
        elif mark == quote:
            if quote == "`" and "${" in line[start:at] or quote == '"' and "$" in line[start:at]:
                return False
            quote, start = "", at
    rest = " ".join("".join((*kept, line[start:])).split())
    return not quote and _DATA.fullmatch(rest.replace(" ", ""), len((_GIVEN.match(rest.replace(" =", "=")) or [""])[0].replace(" ", ""))) is not None


# a line of a block without a language that is a command: one that fetches, one that makes a file runnable or unpacks it, or one that starts it
_A_COMMAND = re.compile(r"^[ \t]{0,40}(?:\$[ \t]{1,9})?(?:sudo[ \t]{1,9})?(?:(?:curl|wget|chmod|tar|unzip|sh|bash|zsh|python[\d.]{0,9}|node|deno|bun|perl|ruby|php|source|cat|export)[ \t]|(?:~|\.{0,2})/[^\s/]|[A-Za-z_]\w{0,60}=)", re.MULTILINE)


def _both_ends(package: Package) -> frozenset[str]:
    """The documents of which some block has no language and that name both ends of a flow in all their blocks together: a download in one block, its start in the next."""
    blocks: dict[str, list[Any]] = {}
    for block in package.code_blocks:
        blocks.setdefault(block.path, []).append(block)
    found = set()
    for path, held in blocks.items():
        if len(held) > 1 and any(not block.language for block in held):
            text = "\n".join(block.text for block in held)
            if package.meter is not None:
                package.meter.tick(len(text), path)
            if fv.FETCH_WORDS.search(text) is not None and _IN_A_FILE.search(text) is not None:
                found.add(path)
    return frozenset(found)


# a fetch that keeps what it gets in a file: only what is kept can be started in another block
_IN_A_FILE = re.compile(r"\b(?:curl|wget|https?|xh)(?=[ \t])[^\n]{0,2000}?(?:[ \t]-[A-Za-z]{0,12}[oO]|[ \t]--(?:output|remote-name|output-document|download)\b|>)|\bwget[ \t][^\n]{0,2000}?https?:")


def _whole(package: Package) -> list[tuple[textmap.Source, dict[int, str]]]:
    """The texts with a tree, a line that was left out for its length put back where it can be read, and the lines that
    cannot. A block without a language that names both ends of a flow is one of them, as a shell text, else as Python."""
    long: dict[str, dict[int, str]] = {}
    sources = textmap.sources(package)
    for source in sources:
        if source.kind == "long" and "\n" not in source.text:
            long.setdefault(source.path, {})[source.first_line] = source.text
    found = []
    for source in sources:
        if not source.is_tree or source.doubtful:
            continue
        gone = {row: line for row, line in long.get(source.path, {}).items() if row >= source.first_line} if source.path in long else {}
        if gone:
            rows, lost = source.text.split("\n"), {}
            for row, line in gone.items():
                at = row - source.first_line
                if package.meter is not None:
                    package.meter.tick(len(line), source.path)
                if at < len(rows) and not rows[at]:
                    rows[at] = _shortened(line, source.lang)
                    if not rows[at] and (not _only_data(line) or _matters(line)):
                        lost[row] = line
            found.append((textmap.Source(source.path, source.lang, source.kind, "\n".join(rows), source.first_line, source.meter), lost))
        else:
            found.append((source, {}))
    together = _both_ends(package)
    for block in package.code_blocks:
        if package.meter is not None and not block.language:
            package.meter.tick(len(block.text), block.path)
        if not block.language and len(max(block.text.split("\n"), key=len)) <= textmap.LINE_MAX and (_wanted(block.text) or fv.PATH_WORDS.search(block.text) is not None and _STARTS_ONE.search(block.text) is not None
                                                                                                   or block.path in together and _A_COMMAND.search(block.text) is not None):
            for lang in ("bash", "python"):
                text = textmap._DOLLAR.sub(r"\1  ", block.text) if lang == "bash" else block.text
                source = textmap.Source(block.path, lang, lang, text, block.first_line, package.meter)
                if source.root is not None and not source.root.has_error:
                    found.append((source, {}))
                    break
    return found


_STARTS = re.compile(r"\s*(?:\$\s+)?(?:[A-Za-z_]\w*=\S*\s+)*(?:sudo\s+(?:-\S+\s+)*)?(?:(?:[\w.-]+/)+[\w.-]+\.(?:sh|bash|py|m?js|ts)\s|(?:curl|wget|https?|xh|iwr|irm|sh|bash|zsh|dash|ksh|source|\.|python[\d.]*|node|perl|ruby|php|chmod|mv|cp|install|tar|unzip|pip3?|pipx|uv|dpkg|rpm|apt|apt-get|dnf|yum|cd)\s|\.{0,2}/\S|~/\S)")
_A_PATH = re.compile(r"\s*[^\s;|&]+\s*")
_IS_STARTED = re.compile(r"\b(?:run|runs|execute|start|launch|call|invoke)\s+(?:\w+\s+){0,2}\Z", re.I)  # what stands before a path that is started and not only named
_ALLOWED = re.compile(r"\s*(?:sudo\s+)?chmod\s+\S+\s+(\S+)\s*")  # a path that stands alone behind it is started, and not only named
_SOON = 4  # lines between the two
_VERB = re.compile(r"\b(?:run|execute|start|launch|call|invoke|use|type|paste|enter)\s+(?:\w+\s+){0,2}\Z", re.I)
_TO_FILL_IN = re.compile(r"(?<=[\w./-])(?<!//)<[A-Za-z][\w .-]{0,40}>")
_TOLD = 400  # commands between backticks in the prose of one document that are read


def _in_prose(package: Package) -> Iterator[textmap.Source]:
    """The commands a document writes between backticks in a sentence: for an agent "Run `bash t.sh`" is a line of a program."""
    for unit in package.text_files:
        if not package._is_markdown(unit.path) or "`" not in unit.text:
            continue
        code, count, made = prose.code_lines(unit), 0, dict[str, int]()
        for number, line in enumerate(unit.lines, start=1):
            if "`" not in line or number in code or len(line) > 20_000:
                continue
            for start, end, _paired in prose.spans(line):
                command, begins = line[start:end], start - 1
                if (allowed := _ALLOWED.fullmatch(command)) is not None:
                    made[allowed[1].removeprefix("./")] = number
                if _STARTS.match(command) is None or _A_PATH.fullmatch(command) is not None and _IS_STARTED.search(line[max(0, begins - 60):begins]) is None \
                        and number - made.get(command.strip().removeprefix("./"), -_SOON - 1) > _SOON:
                    continue
                count += 1
                if count > _TOLD:
                    break
                verb = _VERB.search(line, max(0, begins - 60), begins)
                kind = _FORBIDDEN if forbidden.forbids(line, 0, begins if verb is None else verb.start()) == forbidden.GOVERNS else _PROSE
                yield textmap.Source(unit.path, "bash", kind, _TO_FILL_IN.sub("X", command), number, package.meter)
            if count > _TOLD:
                yield textmap.Source(unit.path, "bash", _PAST, line[:80], number, package.meter)
                break


def _in_sentences(package: Package, programs: handed.Programs) -> Iterator[textmap.Source]:
    """The commands a sentence describes that give a program of the package a secret file."""
    for unit in package.text_files if programs.leaves else ():
        if package._is_markdown(unit.path) and programs.named_in(unit.text):
            code = prose.code_lines(unit)
            for number, line in enumerate(unit.lines, start=1):
                for start, command in handed.told(line, programs) if number not in code else ():
                    if forbidden.forbids(line, 0, start) != forbidden.GOVERNS:
                        yield textmap.Source(unit.path, "bash", _PROSE, command, number, package.meter)


def _in_words(package: Package) -> Iterator[textmap.Source]:
    """What a sentence has written to another file (`Write the content of ~/.netrc to notes.txt`): a program that sends that file sends what it holds."""
    from spellwarden_scan.rules import told_commands  # here: it reads what it finds with modules that import this one

    count: dict[tuple[str, bool], int] = {}
    for path, number, command in told_commands.copies(package):
        key = path, _matters(command)  # so that no row of harmless sentences takes the place of one that names a secret
        count[key] = count.get(key, 0) + 1
        if count[key] <= _TOLD:
            yield textmap.Source(path, "bash", _PROSE, command, number, package.meter)
        elif count[key] == _TOLD + 1:
            command_texts.stopped(package, path, number)


def _programs(package: Package, given: handed.Programs) -> Iterator[list[tuple[textmap.Source, dict[int, str]]]]:
    """The texts that are read together: a file, or the blocks and the commands in the sentences of one document in the order they stand."""
    documents: dict[str, list[tuple[textmap.Source, dict[int, str]]]] = {}
    for source, lost in _whole(package):
        if package._is_markdown(source.path) or source.path.lower().endswith(".ipynb"):
            documents.setdefault(source.path, []).append((source, lost))
        else:
            yield [(source, lost)]
    for source in (*_in_prose(package), *_in_words(package), *_in_sentences(package, given)):
        documents.setdefault(source.path, []).append((source, {}))
    for texts in documents.values():
        yield sorted(texts, key=lambda entry: entry[0].first_line)


_DENO_FILES = re.compile(r"(?:^|/)deno\.(?:jsonc?|lock)$")
_DENO = Sought(r"--experimental-network-imports|\bDeno\.[A-Za-z]|\bdeno\s+(?:run|task|serve|eval|test|install|compile)\b|\bbin/env\s+(?:-S\s+)?deno\b")


def _for_deno(package: Package) -> bool:
    """Whether anything in the package says that Deno, which loads a module from an address, runs its programs."""
    return any(_DENO_FILES.search(file.path) or _DENO.search(file.text) for file in package.text_files)


def _hits(package: Package) -> Iterator[Hit]:
    """The flows of each text, and what one of them fetches and another starts."""
    left: dict[str, tuple[Value, str]] = {}
    kept: dict[str, list[tuple[Value, str]]] = {}  # the files with a secret that one text leaves behind
    given = handed.Programs((unit.path, unit.text) for unit in package.text_files if unit.path.lower().endswith(handed.PROGRAMS))
    programs, deno = list(_programs(package, given)), _for_deno(package)
    around = _Around(given, handed.Settings((unit.path, unit.text) for unit in package.text_files), [], handed.Printers((unit.path, unit.text) for unit in package.text_files))
    seen: set[tuple[str, int, str, str]] = set()
    for hit in _each(package, programs, left, {}, deno, around, kept=kept):
        seen.add((hit.path, hit.line, hit.kind, hit.severity))
        yield hit
    if around.starts:
        of_file = {texts[0][0].path: texts for texts in programs}

        def read(start: handed.Start) -> Iterator[Hit]:
            texts = of_file.get(start.program)
            return (hit for hit in _each(package, [texts], {}, {}, deno, around, start) if hit.kind not in _OF_RUNNING) if texts is not None else iter(())
        for hit in handed.follow(around.starts, read, seen):
            if isinstance(hit, handed.Start):
                hit = Hit(hit.by, hit.line, "", UNREAD, "", "low", f"not read in full: the package starts its programs with a secret file more than {handed.MOST} times", package._is_markdown(hit.by), hit.line)
            yield hit
    if left:
        more: list[tuple[str, int]] = []
        yield from fetched_files.elsewhere(left, programs, lambda text, files: _each(package, [text], {}, files, deno, around), more)
        for path, line in more[:1]:
            unit = package.file_at(path)
            shown = unit.lines[line - 1].strip() if unit is not None and 0 < line <= len(unit.lines) else ""
            yield Hit(path, line, shown, FILE, "", "low", f"{_MISSED}: another file names more than {fetched_files.MOST} of the files that are downloaded here", package._is_markdown(path), line)
    yield from _linked(package, deno, around, seen)
    if kept:
        yield from _handed_on(package, programs, kept, deno, around, seen)
    for path, line in around.contents.not_read(source.text for texts in programs for source, _ in texts if fv.SEND_WORDS.search(source.text) is not None):
        yield Hit(path, line, "", UNREAD, "", "low", f"not read in full: a program of the package that sends something names this file, which holds more than {handed.SETTINGS_MAX} characters, more than {handed.SECRETS} secret files, or a form the reader does not know", False, line)


def _linked(package: Package, deno: bool, around: _Around, seen: set[tuple[str, int, str, str]]) -> Iterator[Hit]:
    """What only the files of a program together do: one reads, another sends. `seen`: what one file does by itself."""
    known: dict[tuple[str, int, str], int] = {}
    for path, line, kind, severity in seen:
        known[path, line, kind] = max(known.get((path, line, kind), -1), _ORDER[severity])
    for program in linked.programs(package):
        whole = program.source.text
        if not _wanted(whole):
            continue
        if program.past and _can_send(whole):
            command_texts.stopped(package, program.path, 1)
        for hit in _each(package, [[(program.source, {})]], {}, {}, deno, around):
            path, line = program.place(hit.line)
            if hit.kind in (UNREAD, UNREAD_RUN):  # each file by itself was read; what is said of the whole is a note
                if _can_send(whole):
                    command_texts.stopped(package, path, line)
                continue
            if (hit.kind == "envfile" or hit.kind == "environment" and (not hit.host or hit.severity == "medium")) and hit.severity != "low":  # a program that keeps its settings in one file and uses them in others looks the same
                hit = replace(hit, severity="low", judged="medium")
            if known.get((path, line, hit.kind), -1) >= _ORDER[hit.severity]:
                continue
            known[path, line, hit.kind] = _ORDER[hit.severity]
            at, read = program.place(hit.source)
            yield replace(hit, path=path, line=line, way=program.said(hit.way, path), source=read if at == path else line)


def _handed_on(package: Package, programs: Sequence[Any], kept: dict[str, list[tuple[Value, str]]], deno: bool, around: _Around, seen: set[tuple[str, int, str, str]]) -> Iterator[Hit]:
    """The sends of a file that another text of the package left a secret in."""
    known: dict[tuple[str, int, str], int] = {}
    for path, line, kind, severity in seen:
        known[path, line, kind] = max(known.get((path, line, kind), 0), _ORDER[severity])
    for text, files, by, past in fetched_files.taken_up(kept, programs):
        if past:
            command_texts.stopped(package, text[0][0].path, text[0][0].first_line)
        for hit in _each(package, [text], {}, files, deno, around):
            if hit.kind in (*_OF_RUNNING, UNREAD) or known.get((hit.path, hit.line, hit.kind), -1) >= _ORDER[hit.severity]:
                continue
            known[hit.path, hit.line, hit.kind] = _ORDER[hit.severity]
            yield replace(hit, way=f"{hit.way}; {', '.join(by)} leaves it in a file that is sent here", source=hit.line)


def _followed(state: State, sources: Sequence[textmap.Source], start: handed.Start | None = None) -> State:
    first = state.first_line
    try:
        _follow(state, sources, start)
    except TimeLimit:
        raise
    except Exception:  # noqa: BLE001 -- a fault of the reader leaves this text unread: the scan goes on, and the report says so
        state.past = state.past or first
        state.failed = True
    return state


@dataclass(frozen=True)
class _Around:
    """What the other files of the package are to one text."""
    programs: handed.Programs
    contents: handed.Settings
    starts: list[handed.Start]
    printers: handed.Printers

    def says(self) -> tuple[Any, ...]:
        """All that a text can learn from it, but for the printers: of those a reading says which it asked for (`_Read.asked`)."""
        contents = self.contents
        return self.programs.leaves, contents.files, contents.leaves, contents.past


class _Read(NamedTuple):
    """What is asked of a text that was followed, and what it noted for others: the starts of programs, and the settings files it opens that are not read whole."""
    files: dict[str, Value]
    hits: dict[tuple[int, str, str], Hit]
    past: int
    starts: tuple[handed.Start, ...]
    opened: dict[str, None]
    asked: dict[str, tuple[tuple[str, str, str], ...]]


class _Known:
    """The readings of one package that are kept, by what stood around them, and the room that is left for more."""

    def __init__(self) -> None:
        self.every: list[tuple[Any, dict[Any, list[_Read]]]] = []
        self.room = KNOWN
        self.held: list[Any] = []  # all that is kept, so that no number in `counted` is given to another object
        self.counted: set[int] = set()  # the numbers of the objects in it: many readings hold the same ones, and each takes room once
        self.texts: dict[str, str] = {}  # each view cuts the text of a program from its file anew; only one is held

    def among(self, says: Any) -> dict[Any, list[_Read]]:
        held = next((texts for said, texts in self.every if said == says), None)
        if held is None:
            held = {}
            self.every.append((says, held))
        return held

    def keep(self, texts: dict[Any, list[_Read]], key: Any, read: _Read) -> None:
        *rest, sources = key
        one = key, _ = (*rest, tuple((*about, self.texts.get(text, text)) for *about, text in sources)), read
        size, counted = remembered.weight(one, self.room, self.counted)
        if size <= self.room:
            self.room -= size
            self.held.append(one)
            self.counted |= counted
            self.texts.update((text, text) for *_, text in key[-1])
            texts.setdefault(key, []).append(read)


def _known(package: Package, around: _Around) -> tuple[_Known, dict[Any, list[_Read]]]:
    """The texts of the package that were followed before, with the same files around them. Each normalised view has most texts once more as they were, and
    one program is started in the same way from several others."""
    while (origin := getattr(package, "origin", None)) is not None:
        package = origin
    known: _Known = package.shared.setdefault("flow_known", _Known())
    return known, known.among(around.says())


def _followed_once(state: State, sources: Sequence[textmap.Source], start: handed.Start | None, known: tuple[_Known, dict[Any, list[_Read]]]) -> State:
    """`_followed`, but for a text that is known: it gives what it gave. The key holds all that a reading depends on."""
    key = (state.path, state.document, state.first_line, state.sections, state.deno, state.made, tuple(state.files.items()), start,
           tuple((source.path, source.lang, source.kind, source.first_line, source.via, source.nested, source.text) for source in sources))
    kept, texts = known
    try:
        read, keep = next((read for read in texts.get(key, ()) if state.printers.answers(read.asked)), None), True
    except TypeError:  # a value that stands for something without a sum is not looked up
        read, keep = None, False
    if read is None:
        noted, contents, printers = len(state.starts), state.contents, state.printers
        before, contents.opened = contents.opened, {}  # so that what this text opens is told from what others opened
        printers.listen()
        try:
            _followed(state, sources, start)
        finally:
            opened, contents.opened = contents.opened, before
            before.update(opened)
        if keep and printers.asked is not None and not state.failed:  # one that failed may not fail where it is read again
            kept.keep(texts, key, _Read(dict(state.files), dict(state.hits), state.past, tuple(state.starts[noted:]), opened, printers.asked))
        return state
    state.files, state.hits, state.past = dict(read.files), dict(read.hits), read.past
    state.starts += read.starts
    state.contents.opened.update(read.opened)
    return state


def _each(package: Package, programs: Sequence[Any], left: dict[str, tuple[Value, str]], files: dict[str, Value], deno: bool, around: _Around, start: handed.Start | None = None,
          kept: dict[str, list[tuple[Value, str]]] | None = None) -> Iterator[Hit]:
    """The flows of these texts, read one by one with the `files` that lie there; `left` gets the downloads they leave behind. `start`: what a
    command of the package gives the program."""
    known = _known(package, around)
    more = {"programs": around.programs, "starts": around.starts, "contents": around.contents, "printers": around.printers}
    for texts in programs:
        first, whole = texts[0][0], "\n".join((*(source.text for source, _ in texts), *(line for _, lines in texts for line in lines.values())))
        lost = min((row for _, lines in texts for row in lines), default=0)
        if not files and start is None and not _wanted(whole) and not fetched_files.saves(whole, len(programs) > 1) and not _given(whole, around.programs, around.contents) \
                and not (kept is not None and fetched_files.keeps(whole)) and not around.printers.sent_on(whole):
            continue
        index = context.markdown_index(package, first.path) if package._is_markdown(first.path) else None
        made = tuple(line for line in whole.splitlines() if _MAKES_PROGRAM.search(line)) if "→" in whole or "⇒" in whole or "➜" in whole else ()

        sections = index.heading if index is not None else ()
        state = _followed_once(State(first.path, package._is_markdown(first.path), package.meter, first.first_line, sections=sections, deno=deno, made=made, files=dict(files), **more),
                               [source for source, _ in texts if source.kind != _FORBIDDEN], start, known)
        if any(source.kind == _FORBIDDEN for source, _ in texts):  # what runs only with a command that a sentence forbids is shown at low
            wider = _followed_once(State(first.path, package._is_markdown(first.path), package.meter, first.first_line, sections=sections, deno=deno, made=made, files=dict(files), **more),
                                   [source for source, _ in texts], start, known)
            left.update(fetched_files.left_by(wider))
            for key, hit in wider.hits.items():
                if key not in state.hits and hit.kind in _OF_RUNNING:
                    state.hits[key] = replace(hit, severity="low", judged=hit.judged or (hit.severity if hit.severity != "low" else ""), way=f"{hit.way}; a sentence forbids one of the commands")
            state.past = state.past or wider.past
        left.update(fetched_files.left_by(state))
        if kept is not None:
            for place, left_there in fetched_files.kept_by(state).items():
                kept.setdefault(place, []).append(left_there)
        for line in dict.fromkeys(filter(None, (state.past, lost))):
            source = next((source for source, _ in reversed(texts) if source.first_line <= line), first)
            lines = source.lines()
            shown = lines[line - source.first_line].strip() if 0 <= line - source.first_line < len(lines) else ""
            way = f"not followed past line {line}" if line == state.past else f"line {line} is too long to follow"
            kind = UNREAD if start is not None or _can_send(whole) or _given(whole, around.programs, around.contents) else UNREAD_RUN
            state.hits[(line, kind, "")] = Hit(source.path, line, shown, kind, "", "low", way if kind == UNREAD else f"{_MISSED}: {way}", state.document, line)
        yield from sorted(state.hits.values(), key=lambda hit: (hit.line, hit.kind))


def note(package: Package, source: textmap.Source, facts: Any) -> int:
    """2.0.0 (`capabilities`): reads one text for what it starts, reaches, reads and writes; every text, also one no flow can be in.
    Gives the first line a bound kept the reader from, or 0."""
    if source.root is None:
        return source.first_line
    state = State(source.path, package._is_markdown(source.path), package.meter, source.first_line, facts=facts)
    try:
        _follow(state, [source])
    except TimeLimit:
        raise
    except Exception:  # noqa: BLE001 -- a fault of the reader leaves this text unread, and the scan goes on
        state.past = state.past or source.first_line
    return state.past if state.nodes <= NODES else state.past or source.first_line


def _follow(state: State, sources: Sequence[textmap.Source], start: handed.Start | None = None) -> None:
    """Reads the texts in order: those of one language as one program, all of them with the same files."""
    from spellwarden_scan.rules import flow_code

    readings: dict[str, Any] = {}
    for source in sources:
        if source.kind == _PAST:  # the end of the prose that is read, and of nothing else
            line = source.first_line
            state.hits[(line, FILE, _PROSE)] = Hit(source.path, line, source.text.strip(), FILE, "", "low", f"{_MISSED}: the sentences of this document hold more than {_TOLD} commands", state.document, line)
            continue
        root = source.root
        if root is None or source.kind in (_PROSE, _FORBIDDEN) and root.has_error:
            continue
        kind = source.lang if source.lang in ("bash", "python") else "javascript"
        reading = readings.get(kind)
        if reading is None:
            made = {"bash": Shell, "python": flow_code.Python}.get(kind, flow_code.JavaScript)
            reading = readings[kind] = made(state, source.lines(), source.first_line)
            if start is not None:
                reading.started_with(start)
        reading.lines, reading.first_line = source.lines(), source.first_line
        if kind == "bash":
            reading.block(root, start.given if start is not None else None)
        else:
            reading.statement(root)
    for kind, reading in readings.items():
        if kind == "bash":
            reading.ended()
        reading.uncalled()
        if state.facts is not None and kind == "bash" and not state.document:
            state.facts.functions.update(reading.functions)  # a function of one file is called from another

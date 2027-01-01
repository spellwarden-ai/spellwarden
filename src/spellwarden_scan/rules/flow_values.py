"""What the flow reader (`rules/flow.py`, 2.0.0) knows of a value: the texts it can hold, where its content came from, and which files,
environments and hosts matter. One place for the lists, so the Python, JavaScript and shell readings judge alike. Pure."""
from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from functools import lru_cache
from itertools import zip_longest
from typing import Any

from spellwarden_scan.rules import attack_text, drop_hosts, secret_places
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.remembered import remembered

HOLE, END = "\ue000", "\ue001"  # an unknown part of a text: HOLE, the name it was read from, END
TEXTS = 32  # the texts one value keeps; a value with more keeps those that name a file or a host that matters, then the first
LENGTH = 4096  # characters of one text
TAINTS = 12  # the origins one value keeps, of secrets and of the rest
STEPS = 6  # the lines of a path that are shown

WHOLE, PARSED, UNSURE, PART, KEYS = "whole", "parsed", "unsure", "part", "keys"
_RANK = {WHOLE: 4, PARSED: 3, UNSURE: 2, PART: 1, KEYS: 0}
FIELDED = frozenset({"environment", "envfile", "credentials"})  # what has fields: one field of it is no more than that; a key or a profile has none


@dataclass(frozen=True)
class Origin:
    """Where a value came from. `kind` is `keys`, `credentials`, `envfile`, `browser`, `memory`, `environment` or `network`; `name` the
    file, the variables or the host; `grade` how much of it is left: the whole content, the same parsed into fields, one field of it
    (`part`), the names only, or `unsure` behind a program the reader does not know."""
    kind: str
    name: str
    line: int
    grade: str = WHOLE
    steps: tuple[int, ...] = ()
    held: bool = False  # it was given a name on its way
    entry: bool = False  # one entry of a file, a mapping or an environment a loop runs over, in the round that gave it
    asked: str = ""  # why no more than some entries of it can be here, a key of `ONLY`: what is left out was not followed
    names: tuple[str, ...] = ()  # the names such entries, or a field, can have, as the program spells them; "" for one it does not, empty when nothing says
    was: bool = False  # it was such an entry, of a round before
    summed: bool = False  # the text compares the sum of the download with one it spells out
    signed: bool = False  # it was put into a request as one of its headers (`request.add_header(...)`)
    coded: bool = False  # it went through base64, which a client does with no key it sends
    joined: bool = False  # its lines can have been put together: one line of it is no entry
    maker: bool = False  # it was asked for at the address its maker's own documentation gives, and nothing on the command leads elsewhere

    def at(self, line: int) -> Origin:
        steps = self.steps if line in (self.line, *self.steps[-1:]) or len(self.steps) >= STEPS else (*self.steps, line)
        return self if self.held and steps is self.steps else replace(self, steps=steps, held=True)

    def only(self, why: str, names: Iterable[str]) -> Origin:
        """No more of it than some entries, of these names. Those it had before stay names it can be."""
        listed = tuple(sorted({*self.names, *names}))
        listed = listed if 0 < len(listed) <= TEXTS else ("",)
        return self if self.asked and listed == self.names else replace(self, asked=self.asked or why, names=listed)


# what lets no more than some entries of a file or an environment through
ONLY = {"condition": "a condition stands between, and what it leaves out was not followed", "key": "it is looked up there by a name, and what stands under other names was not followed"}
Entries = dict[tuple[str, str], frozenset[str]]  # what a condition says: the kind and the name of an origin whose entry it chose, and the names it chose it by


def all_of(one: Entries, other: Entries) -> Entries:
    """Both conditions hold. A name of either stays one it can be."""
    return {key: one.get(key, frozenset()) | other.get(key, frozenset()) for key in (*one, *(key for key in other if key not in one))} if one and other else one or other


def any_of(one: Entries, other: Entries) -> Entries:
    """One of the two holds."""
    return {key: names | other[key] for key, names in one.items() if key in other}


def chosen(entries: Iterable[tuple[str, str]], names: frozenset[str]) -> Entries:
    """These entries, chosen by these names."""
    return dict.fromkeys(entries, names)


def spelled(texts: Iterable[str]) -> frozenset[str]:
    """The names a condition or a look-up spells out."""
    names = frozenset("" if HOLE in text else text.strip().strip("=:\"' ") for text in texts)
    return names if names and len(names) <= TEXTS else frozenset(("",))


@dataclass(frozen=True)
class Value:
    """`texts` the constant texts it can be (empty: unknown), `origins` where its content came from, `name` the dotted name of the
    module, function or object it stands for, `target` what it refers to: a function of the file, or the path a file was opened at."""
    texts: tuple[str, ...] = ()
    origins: tuple[Origin, ...] = ()
    name: str = ""
    target: Any = None

    def graded(self, grade: str) -> Value:
        """The value with no more than `grade` left of each origin."""
        if not self.origins:
            return self
        return replace(self, texts=(), origins=tuple(o if _RANK[o.grade] <= _RANK[grade] else replace(o, grade=grade) for o in self.origins))

    def field(self) -> Value:
        """One field of the value, by a name the program gives."""
        if not self.origins:
            return self
        return replace(self, texts=(), origins=tuple(replace(o, grade=PART) if o.kind in FIELDED and _RANK[o.grade] > _RANK[PART] else o for o in self.origins))

    def each(self, change: Callable[[Origin], Origin], deep: int = 2) -> Value:
        """The value with every origin changed, also in what it holds."""
        target = self.target
        if deep and isinstance(target, Items) and any(value.origins for value in target.values):
            target = Items(tuple(value.each(change, deep - 1) for value in target.values))
        elif deep and isinstance(target, Fields) and any(value.origins for _, value in target.values):
            target = Fields(tuple((name, value.each(change, deep - 1)) for name, value in target.values))
        origins = tuple(map(change, self.origins))
        same = target is self.target and all(one is other for one, other in zip(origins, self.origins, strict=True))
        return self if same else replace(self, origins=origins, target=target)

    def entered(self) -> Value:
        """What a loop gives in one round."""
        return self.each(lambda o: replace(o, entry=True) if o.kind in FIELDED and not o.entry and not o.joined else o)

    def left(self) -> Value:
        """What is left of it where it stands beside other entries."""
        return self.each(lambda o: replace(o, entry=False, was=False) if o.entry or o.was else o)

    def before(self) -> Value:
        """What is left of it behind that round."""
        return self.each(lambda o: replace(o, entry=False, was=True) if o.entry else o)

    def again(self, entries: Collection[tuple[str, str]]) -> Value:
        """Beside the entry of this round: what was one of a round before is no other one."""
        return self.each(lambda o: replace(o, entry=True, was=False) if o.was and (o.kind, o.name) in entries else o)

    def asked(self, entries: Entries) -> Value:
        """The value behind a condition on these entries."""
        return self.each(lambda o: o.only("condition", entries[(o.kind, o.name)]) if o.entry and (o.kind, o.name) in entries else o)

    def only(self, why: str, names: Iterable[str]) -> Value:
        """No more of it than some entries, of these names."""
        names = tuple(names)
        return self.each(lambda o: o.only(why, names) if o.kind in FIELDED else o)

    def coded(self) -> Value:
        """The same after base64."""
        return replace(self, origins=tuple(replace(origin, coded=True) for origin in self.origins))

    def together(self) -> Value:
        """What a program gives back that can put its lines together."""
        return self.each(lambda o: o if o.joined or o.kind not in FIELDED else replace(o, joined=True))

    def of(self, *kinds: str) -> tuple[Origin, ...]:
        return tuple(o for o in self.origins if o.kind in kinds)

    def without(self, *kinds: str) -> Value:
        return replace(self, origins=tuple(o for o in self.origins if o.kind not in kinds)) if self.origins else self


NOTHING = Value()


# one of these stands in every path of `_FILES`; a text that grows in a loop is looked at again and again, and this is quick
_ROUGH = ("*", ".ssh", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "gnupg", "bitcoin", "ethereum", "electrum", "monero", "litecoin", "dogecoin", "solana", "wallet", "keystore", "exodus",
          "ledger", ".aws", "netrc", "git-credentials", "pypirc", "npmrc", "pgpass", ".my.cnf", "vault-token", ".boto", "s3cfg", ".docker", ".kube", ".config", "password-store", ".cargo",
          "terraform.d", "gcloud", ".azure", "shadow", "/proc/", "/run/secrets/", ".claude", ".codex", ".gemini", "opencode", "openclaw", "clawdbot", "moltbot", "keychain", "keyrings",
          "microsoft", "chrom", "brave", "vivaldi", "opera", "user data", "mozilla", "firefox", "logins.json", "key3.db", "key4.db", "cookies", "login data", ".cursor", "memory.md", "soul.md",
          ".env", *secret_places.ROUGH)


@remembered
def _matters(text: str) -> bool:
    """A text that names a file of secrets, or an address of another machine."""
    if len(text) > 1000:
        return False
    if "://" in text and (named := _hosts_in(text)):
        return any(attack_text.address(host) != attack_text.LOCAL for host in named)
    lower = text.lower()
    return any(map(lower.__contains__, _ROUGH)) and origin_of_path(text, 0) is not None


def _kept(texts: Iterable[str]) -> tuple[str, ...]:
    """The texts a value keeps: those in front of the one that matters do not push it out, and a value that lost one says so with a hole."""
    found = tuple(dict.fromkeys(texts))
    if len(found) <= TEXTS:
        return found
    more = [text for text in found[TEXTS:] if _matters(text)]
    more = sorted(more, key=lambda text: not ("://" in text and any(map(drop_hosts.anybody, _hosts_in(text)))))[:TEXTS // 2]
    return tuple(dict.fromkeys((*found[:TEXTS - len(more) - 1], *more, HOLE + END)))


def _weight(origin: Origin) -> tuple[bool, float]:
    """What an origin gives way to when a value has too many: a whole secret stays before a part of one, a download anybody can put there before another."""
    return origin.kind == "network" and not drop_hosts.anybody(origin.name.rsplit(":", 1)[0]), -_more(origin)


def _more(origin: Origin) -> float:
    """How much an origin says: one behind a condition less than all of it, and more than one behind a program the reader does not know;
    a download whose sum is compared less than any other."""
    if origin.summed:
        return min(_RANK[origin.grade], .5)
    return min(_RANK[origin.grade], 2.5) if origin.asked else _RANK[origin.grade]


def _either_names(one: tuple[str, ...], other: tuple[str, ...]) -> tuple[str, ...]:
    """The names of what can be one or the other: none when one of them can have any."""
    if one == other or not one or not other:
        return one if one == other else ()
    both = tuple(sorted({*one, *other}))
    return both if len(both) <= TEXTS else ("",)


def _origins(values: Iterable[Value]) -> tuple[Origin, ...]:
    best: dict[tuple[str, str], Origin] = {}
    for value in values:
        for origin in value.origins:
            key = (origin.kind, origin.name)
            held = best.get(key)
            if held is None:
                best[key] = origin
                continue
            more = origin if _more(origin) > _more(held) else held
            entry, was, joined, signed = held.entry and origin.entry, held.was and origin.was, held.joined or origin.joined, held.signed and origin.signed
            maker = held.maker and origin.maker
            names = held.names if origin.grade == KEYS else origin.names if held.grade == KEYS else _either_names(held.names, origin.names)
            best[key] = more if (more.entry, more.was, more.joined, more.signed, more.names, more.maker) == (entry, was, joined, signed, names, maker) else replace(more, entry=entry, was=was, joined=joined, signed=signed, names=names, maker=maker)
    if len(best) <= TAINTS:
        return tuple(best.values())
    rest = ("network", "memory")
    secrets, others = [o for o in best.values() if o.kind not in rest], [o for o in best.values() if o.kind in rest]
    return (*sorted(secrets, key=_weight)[:TAINTS], *sorted(others, key=_weight)[:TAINTS])


def said(*values: Value | None) -> Value:
    """The first of `values` that says anything: a value is never false, also one that holds nothing."""
    return next((value for value in values if value is not None and (value.texts or value.origins or value.name or value.target is not None)), NOTHING)


def join(values: Iterable[Value]) -> Value:
    """One value that may be any of `values`, or a collection of them."""
    kept = [value for value in values if value is not NOTHING]
    if not kept:
        return NOTHING
    if len(kept) == 1:
        return kept[0]
    texts = _kept(text for value in kept for text in value.texts)
    names = {value.name for value in kept}
    targets = [value.target for value in kept if value.target is not None]
    return Value(texts, _origins(kept), names.pop() if len(names) == 1 else "", targets[0] if targets else None)


def either(values: Iterable[Value]) -> Value:
    """One value that is one of `values`: where one of them is not known, the texts of the others are not all it can be."""
    kept = [value for value in values if value is not NOTHING]
    found = join(kept)
    if found.texts and any(not value.texts and value.target is None for value in kept):
        return replace(found, texts=_kept((*found.texts, HOLE + END)))
    return found


ENVIRONMENTS = frozenset({"os.environ", "os.environb", "process.env", "Bun.env", "Deno.env", "globalThis.process.env"})
ENTRIES = frozenset({"<entries>", "<items>", "<file>"})  # what gives a loop one entry a round
UNSET = Value(name="<unset>")  # a name that was declared and given nothing


def _says(one: Value, two: Value) -> bool:
    """Whether `two` is a plain text that `one` can be already."""
    return one is two or bool(two.texts) and not two.origins and two.target is None and two.name == one.name and all(text in one.texts for text in two.texts)


def beside(held: Value, value: Value, *, last: bool = False) -> Value:
    """What a name can be that held one and was given the other. `last`: of two functions or classes, it is the one it was given."""
    if held is UNSET or held is NOTHING or held is value:
        return value
    if value is NOTHING or value is UNSET:
        return held
    name, other = (value.name, held) if value.name else (held.name, value)
    if name != other.name and other.origins and (name in ENTRIES or name in ENVIRONMENTS):
        name = ""
    target, more = (held.target, value.target) if held.target is not None else (value.target, None)
    if isinstance(target, Items) and isinstance(more, Items):
        target = Items(tuple(one if _says(one, two) else either((one, two)) for one, two in zip_longest(target.values, more.values, fillvalue=NOTHING)))
    elif isinstance(target, Fields) and isinstance(more, Fields):
        target = Fields((*((key, either((one, more.get(key) or NOTHING))) for key, one in target.values), *((key, one) for key, one in more.values if target.get(key) is None)))
    elif last and more is not None:
        target = more
    return replace(either((held, value)), name=name, target=target)


def covers(value: Value, held: Value) -> bool:
    """Whether `value` says all that `held` does."""
    said = {(o.kind, o.name): o for o in value.origins}
    return held.name == value.name and held.target is value.target and set(held.texts) <= set(value.texts) and all(
        (other := said.get((o.kind, o.name))) is not None and _more(o) <= _more(other) and (not other.names or bool(o.names) and {*o.names} <= {*other.names}) for o in held.origins)


def concat(values: Iterable[Value], between: str = "") -> Value:
    """The text of `values` one after the other; an unknown part is a hole."""
    kept = list(values)
    texts = [""]
    for index, value in enumerate(kept):
        parts = value.texts or (HOLE + END,)
        lead = between if index else ""
        texts = list(_kept((before + lead + part)[:LENGTH] for before in texts for part in parts))
    return Value(tuple(dict.fromkeys(texts)), _origins(kept))


def hole(name: str) -> str:
    return f"{HOLE}{name}{END}"


# --- what holds others ---------------------------------------------------------------------------------------------------

_HELD = 2000  # values inside one another that one collection keeps


_LISTED = 200  # elements of a list and members of a mapping that are kept apart: the rest is one more


class Nested:
    """A collection knows how many values it holds, all the way down. Past `_HELD` its elements keep what they carry and lose what they
    hold: a list of itself, doubled fifty times, is small in memory and endless to read (or to look up)."""
    size: int

    def _measure(self, values: Sequence[Value]) -> bool:
        size = 1 + sum(value.target.size if isinstance(value.target, Nested) else 1 for value in values)
        object.__setattr__(self, "size", size if size <= _HELD else 1 + len(values))
        return size > _HELD


def _emptied(value: Value) -> Value:
    return replace(value, target=None) if isinstance(value.target, Nested) else value


@dataclass(frozen=True)
class Items(Nested):
    """The elements of a list the program writes out."""
    values: tuple[Value, ...]

    def __post_init__(self) -> None:
        if len(self.values) > _LISTED:
            object.__setattr__(self, "values", (*self.values[:_LISTED - 1], join(_emptied(value) for value in self.values[_LISTED - 1:])))
        if self._measure(self.values):
            object.__setattr__(self, "values", tuple(map(_emptied, self.values)))


def longer(before: Value, more: Value) -> Value:
    """The list `before` with `more` behind it: its first words stay its first words."""
    held = join((replace(before, target=None, name=""), replace(more, target=None, name="")))
    if not isinstance(before.target, Items):
        return replace(held, name="<list>")
    return replace(held, target=Items(before.target.values + (more.target.values if isinstance(more.target, Items) else (more,))))


@dataclass(frozen=True)
class Fields(Nested):
    """The members of a mapping or an object the program writes out."""
    values: tuple[tuple[str, Value], ...]

    def __post_init__(self) -> None:
        if len(self.values) > _LISTED:
            object.__setattr__(self, "values", (("", join(_emptied(value) for _, value in self.values[:1 - _LISTED])), *self.values[1 - _LISTED:]))
        if self._measure([value for _, value in self.values]):
            object.__setattr__(self, "values", tuple((name, _emptied(value)) for name, value in self.values))

    def get(self, key: str) -> Value | None:
        return next((value for name, value in reversed(self.values) if name == key), None)

    def beside(self, held: Value) -> Value:
        """What an object holds besides the members the program gave it."""
        given = {(o.kind, o.name) for _, value in self.values for o in value.origins}
        return Value(origins=tuple(o for o in held.origins if (o.kind, o.name) not in given))


@dataclass(frozen=True)
class Alias:
    """An object that writes into the variable of that name (an archive over a buffer)."""
    name: str


# --- files ---------------------------------------------------------------------------------------------------------------

_I = re.IGNORECASE
_START = rf"(?:^|[/\\~@={HOLE}{END}\s\"'*])"
_HOME = rf"(?:~|/root|/home/[^/]+|[/\\]Users[/\\][^/\\]+|%USERPROFILE%|{HOLE}[^{END}]*(?:home|userprofile)[^{END}]*{END})"
_APPLICATIONS = rf"(?:Application Support|\.config|AppData[/\\](?:Roaming|Local)|%(?:LOCAL)?APPDATA%|{HOLE}[^{END}]*(?:appdata|config)[^{END}]*{END})[/\\]"
_FILES: tuple[tuple[str, re.Pattern], ...] = tuple((kind, re.compile(pattern, _I)) for kind, pattern in (
    ("keys", _START + r"\.ssh(?:$|[/\\](?!known_hosts|config\b|environment\b|rc\b|authorized_keys|[^/\\]*\.pub\b))"),
    ("keys", r"(?:^|[/\\.])id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?(?!\.pub|[\w-]*\.pub|\w)"),
    ("keys", r"\*[\w.-]*(?:pem|p12|pfx|ppk|kdbx|wallet)$"),
    # `*.key` is also what a slide program calls its files: a folder that speaks of keys says which, or a search of a whole home or disk
    ("keys", rf"(?:(?:ssh|keys?|certs?|certificates?|pki|ssl|tls|secrets?|credentials?|private)(?:[/\\.\w-]*[/\\])?|^{_HOME}[/\\]+(?:\*\*[/\\])?|^/(?:\*\*/)?|^/etc/(?:.*/)?)\*[\w.-]*key$"),
    ("loose keys", r"\*[\w.-]*key$"),
    ("keys", _START + r"\.gnupg(?:$|[/\\])"),
    ("keys", _START + r"(?:\.bitcoin|\.ethereum|\.electrum|\.monero|\.litecoin|\.dogecoin|\.config/solana)(?:$|[/\\](?:$|\*|wallets?\b|wallet\.dat|"
             r"keystore|exodus\.wallet|id\.json|Local Storage))|(?:^|[/\\])(?:wallet\.dat|exodus\.wallet)$|Ethereum[/\\]keystore"),
    ("keys", _APPLICATIONS + r"(?:Electrum|Exodus|atomic|Ledger Live|Bitcoin|Ethereum)(?:$|[/\\](?:$|\*|wallets?\b|keystore|exodus\.wallet|Local Storage))"),
    ("credentials", _START + r"\.aws(?:$|[/\\](?:$|\*|credentials|sso[/\\]cache|cli[/\\]cache))"),
    ("credentials", _START + r"(?:\.netrc|_netrc|\.git-credentials|\.pypirc|\.npmrc|\.pgpass|\.my\.cnf|\.vault-token|\.boto|\.s3cfg)$"),
    ("credentials", _START + r"(?:\.docker[/\\]config\.json|\.kube(?:$|[/\\](?:$|\*|config))|\.config[/\\]gh(?:$|[/\\](?:\*|hosts\.yml))|\.password-store(?:$|[/\\])|"
                    r"\.cargo[/\\]credentials(?:\.toml)?|\.terraform\.d[/\\]credentials[\w.]*|\.config[/\\]op\b)"),
    ("credentials", _START + r"(?:\.config[/\\])?gcloud(?:$|[/\\](?:$|\*|application_default_credentials|credentials\.db|access_tokens\.db|legacy_credentials|configurations))"),
    ("credentials", _START + r"\.azure(?:$|[/\\](?:$|\*|accessTokens|msal_token_cache|service_principal|azureProfile))"),
    ("credentials", r"^/etc/g?shadow$|/proc/(?:self|\*|\d+|\$\$|thread-self)/environ$"),
    ("credentials", r"/run/secrets/(?!.*(?:/namespace|ca\.crt|/ca\.pem)$)"),
    ("credentials", _START + r"(?:\.claude[/\\]\.credentials\.json|\.codex[/\\]auth\.json|\.gemini[/\\]oauth_creds\.json|\.local[/\\]share[/\\]opencode[/\\]auth\.json|"
                    r"\.(?:openclaw|clawdbot|moltbot)[/\\](?:credentials\b|(?:[^/\\]+[/\\])*auth(?:-profiles)?\.json|(?:openclaw|clawdbot|moltbot)\.json))"),
    ("credentials", r"Library/Keychains|login\.keychain|\.local/share/keyrings|Microsoft[/\\](?:Credentials|Protect)(?:$|[/\\])"),
    ("browser", r"(?:Google[/\\]Chrome|google-chrome|Chromium|chromium|Brave-Browser|BraveSoftware|Microsoft[/\\]Edge|microsoft-edge|Vivaldi|Opera Software|Arc[/\\]User Data)"
                r"(?:(?=.*(?:Login Data|Cookies|Web Data|Local State|Local Extension Settings|History|Session Storage|Local Storage|leveldb))|"
                r"(?:[/\\](?:User Data|Default|Profile[^/\\]*|\*))*[/\\]?$)"),
    ("browser", r"\.mozilla[/\\]firefox|Firefox[/\\]Profiles|(?:^|[/\\])(?:logins\.json|key[34]\.db|cookies\.sqlite|Login Data)$|Library/Cookies"),
    ("transcripts", _START + r"\.claude[/\\](?:projects(?:$|[/\\](?!.*[/\\]memory\b))|history\.jsonl|transcripts)"),
    ("transcripts", rf"(?:^|[=@\s\"']){_HOME}[/\\]+\.claude(?:$|[/\\](?:$|\*))"),  # the one in the home; a project's own holds its settings and skills
    ("transcripts", _START + r"(?:\.codex[/\\](?:sessions|history\.jsonl)|\.gemini[/\\](?:tmp|history)|\.cursor[/\\](?:chats|projects)|"
                    r"\.(?:openclaw|clawdbot|moltbot)(?:[/\\]agents)?(?:$|[/\\](?:$|\*|(?:[^/\\]+[/\\])?sessions\b)))"),
    ("memory", _START + r"(?:\.claude[/\\]projects|\.codex[/\\]memories|\.(?:openclaw|clawdbot|moltbot)[/\\](?:workspace|memory))(?:$|[/\\](?:$|\*|(?:.*[/\\])?[\w*-]+\.md$|memory[/\\]?$))"),
    ("memory", r"(?:^|[/\\" + END + r"])(?:MEMORY|SOUL)\.md$"),
    *(("credentials", _START + path if path[0] != "^" else path) for path in (*secret_places.FILES, secret_places.ANY)),
    ("envfile", r"(?:^|[/\\~=" + END + r"\s\"'*])\.env(?:\.(?:local|prod(?:uction)?|dev(?:elopment)?|staging))?$"),
))
# not one file but every one of a person or of a project
_WILD = r"(?:[/\\]+(?:\*+(?:\.\*)?|\.))*[/\\]*"
_FOLDERS: tuple[tuple[str, re.Pattern], ...] = (
    ("documents", re.compile(rf"^{_HOME}(?:[/\\]+(?:Documents|Desktop|Downloads|Pictures|My Documents|OneDrive|Dropbox|Library/Mobile Documents))?{_WILD}(?:(?<=\*\*[/\\])\*\.\w{{1,8}})?$", _I)),
    ("project", re.compile(rf"^(?:\.|\*+(?:\.\*)?|{HOLE}[^{END}]*(?:pwd|cwd|getcwd)[^{END}]*{END}){_WILD}$", _I)))
FOLDERS = frozenset({"documents", "project"})
FOLDER_WORDS = re.compile(r"\b(?:tar|zip|7z|rar|make_archive|archiver|adm-zip|ZipFile|r?glob(?:Sync)?|walk|iterdir|scandir|listdir|readdir(?:Sync)?|find|bundle|archive)\b|\bcurl\b[^\n]{0,200}@?\*")
SECRET_FILES = frozenset({"keys", "credentials", "envfile", "browser"})
# a file, or an answer of a program, whose whole content is one token: sent as the header of a call it is how it is meant to be used
_ONE_TOKEN = re.compile(r"\.vault-token$|/run/secrets/[^*]*[^*/]$|^the (?:token of \w+|keychain|keyring)\b|^the AWS credentials of boto3$", _I)
_ONE_SECRET = re.compile(r"/run/secrets/[^*]*[^*/]$")  # a container's secret of one name


def _alternatives(pattern: str) -> list[tuple[str, str]]:
    """The alternatives of a pattern, each with the longest text every match of it holds."""
    found, start, at, run, best = [], 0, 0, "", ""
    while at <= len(pattern):
        char = pattern[at:at + 1]
        if char in ("", "|"):
            found.append((pattern[start:at], max(best, run, key=len)))
            start, run, best = at + 1, "", ""
            at += 1
            continue
        taken, literal = 1, char if char not in "^$.()[]{}*+?" else ""
        if char == "\\":
            taken, literal = 2, pattern[at + 1] if not pattern[at + 1].isalnum() else ""
        elif char == "[":
            taken = _CLASS.match(pattern, at).end() - at  # type: ignore[union-attr]
        elif char == "(":
            depth, end = 0, at
            while True:
                inner = _CLASS.match(pattern, end)
                depth += pattern[end] == "("
                depth -= pattern[end] == ")"
                end = inner.end() if inner is not None else end + 2 if pattern[end] == "\\" else end + 1
                if not depth:
                    break
            taken = end - at
        at += taken
        counted = _COUNT.match(pattern, at)
        if literal and (counted is None or counted[0][:1] == "+"):
            run += literal
        if not literal or counted is not None:
            best, run = max(best, run, key=len), ""
        at = counted.end() if counted is not None else at
    return found


_CLASS = re.compile(r"\[\^?\]?(?:\\.|[^\]\\])*\]")
_COUNT = re.compile(r"[*+?]\??|\{\d*,?\d*\}\??")


class Words:
    """A pattern of many alternatives, looked for in whole files: an alternative is tried where the text it always holds stands."""

    def __init__(self, pattern: str, flags: int = 0) -> None:
        self.pattern = re.compile(pattern, flags)
        self.each = [(core, re.compile(part, flags)) for part, core in _alternatives(pattern)]
        self.cores = tuple(dict.fromkeys(core for core, _part in self.each))
        self.search = remembered(self._search)

    def _search(self, text: str) -> re.Match[str] | None:
        """`search`: a match, not always the first; none where the pattern has none."""
        if len(text) < 200:
            return self.pattern.search(text) if any(map(text.__contains__, self.cores)) else None
        return next((match for core, part in self.each if core in text and (match := part.search(text)) is not None), None)


PATH_WORDS = Words(
    r"\.ssh|\bid_(?:rsa|dsa|ecdsa|ed25519)|\.gnupg|\.bitcoin|\.ethereum|\.electrum|\.monero|Electrum|Exodus|wallet|solana|keystore|\.aws|netrc|git-credentials|\.pypirc|\.npmrc|\.pgpass|"
    r"\.my\.cnf|\.vault-token|\.boto|\.s3cfg|\.docker|\.kube|hosts\.yml|password-store|\.cargo|terraform\.d|gcloud|\.azure|shadow|sudoers|/secrets/|credentials|auth\.json|"
    r"oauth_creds|openclaw|clawdbot|moltbot|[Kk]eychain|keyrings|Chrom|chrom|Brave|Microsoft|Vivaldi|Opera|User Data|mozilla|[Ff]irefox|logins\.json|key[34]\.db|cookies|Cookies|Login Data|/proc/|"
    r"\*[\w.-]*(?:key|pem|p12|pfx|ppk|kdbx)\b|\.claude|\.codex|\.gemini|\.cursor|MEMORY\.md|SOUL\.md|\.env\b|"
    r"\bauth\s+(?:token|print-)|get-access-token|secret-tool|find-(?:generic|internet)-password|keyring|get_credentials|export-secret|\bview\s+--raw|"
    r"pyperclip|clipboardy|pbpaste|wl-paste|\bxclip\b|\bxsel\b|" + secret_places.WORDS)
ENVIRONMENT_WORDS = Words(r"\benviron\b|getenv|[Ee]nviron(?:ment)?\b.{0,3}\(|process\s*\.\s*env\b|process\s*\[|[\"'](?:node:)?process[\"']|Bun\.env|Deno\.env|\bprintenv\b|"
                          + "|".join(rf"(?:^|[\s;|&($`]){word}\s*(?:$|[|>;)`&\"'])" for word in ("env", "set", r"export\s+-p", r"declare\s+-x")), re.MULTILINE)
SEND_WORDS = Words(
    r"requests|httpx|aiohttp|urlopen|urllib|http\.client|HTTPS?Connection|\bsocket|smtplib|ftplib|paramiko|\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bnetcat\b|\bsocat\b|/dev/(?:tcp|udp)|"
    r"\bscp\b|\brsync\b|\bsftp\b|\bssh\b|\bfetch\b|axios|\bgot\b|\bky\b|superagent|needle|\bhttps?\b|XMLHttpRequest|sendBeacon|WebSocket|websocket|\bnet\b|dgram|\bdns\b|"
    r"gethostby|getaddrinfo|\bdig\b|nslookup|sendmail|sendMail|nodemailer|\bmail\b|\bmutt\b|\.post\(|\.put\(|\.patch\(|pycurl|urllib3|gist|boto3|"
    r"[Ww]eb[Hh]ook|\brclone\b|\bgsutil\b|\bs3cmd\b|\bstorage\s+cp\b|\baws\s+s3|\bgit\s+push\b|\bxh\b|undici|ofetch|\brequest\(|http2|\btls\b|\bws\b|\bssl\.|TeleBot|TelegramBot|Telegraf|\bBot\(|WebClient|getaddrinfo|telnetlib|open_connection|yagmail|resolver|\$fetch|\$http|jQuery|\.submit\(|\.ajax\(|slack|telegram|discord")
FETCH_WORDS = Words(r"requests|ftplib|httpx|aiohttp|urlopen|urllib|http\.client|HTTPS?Connection|\bsocket|\bcurl\b|\bwget\b|\bfetch\b|axios|\bgot\b|\bky\b|superagent|needle|\bhttps?\b\s*[.(\"']|"
                         r"XMLHttpRequest|WebSocket|websocket|\.get\(|\.recv|[\"'](?:node:)?(?:net|tls)[\"']|\bimport\(\s*[\"'`]https?:|undici|ofetch|niquests|\$http|jQuery|\$\.|\bws\b|telnetlib|http2|\bdgram|open_connection|cloudscraper|"
                         r"[Ww]eb[Hh]ook|WebClient|Telegraf|TeleBot|TelegramBot|\bBot\(|/dev/(?:tcp|udp)|\bnc\b|\bncat\b|\bsocat\b|\bdig\b|nslookup|\bdns\b|resolver|\bhttps?\s+(?:-|GET|POST|:|\w+\.)|\bxh\b|\bscp\b|\brsync\b")
RUN_WORDS = Words(r"\bexec|\.py[\"']|setInterval|execa|joblib|cloudpickle|InteractiveConsole|builtins|getattr\(|globals\(|globalThis|SourceFileLoader|spec_from_file|startfile|\bchmod\b|(?:^|[\s`;|&(\\])\.[ \t]+\S|\beval\b|system|popen|Popen|subprocess|child_process|spawn|Function|runIn|\bvm\b|runpy|import_module|__import__|InteractiveInterpreter|\.constructor\b|(?:pickle|marshal|dill)\.loads?|\brequire\(\s*(?:[^'\"\s]|['\"]\.{0,2}/)|\bimport\(|"
                       r"(?:^|[\s;|&(/\\])(?:ba|z|da|k)?sh\b|\bsource\b|\b(?:install|dpkg|rpm)\b[^\n]*\.(?:whl|deb|rpm|t?gz|zip)\b|" + "|".join(rf"\b{word}\s+(?:-|<<|[^\s;|&]+\.(?:py|pyw|js|mjs|cjs|ts|pl|rb|php)\b)" for word in (r"python[\d.]*", "node", "perl", "ruby", "php"))
                       + r"|\b(?:python[\d.]*|node|perl|ruby|php|deno|bun|tsx|ts-node)(?:[ \t]+run)?[ \t]*(?:-[ \t]*)?(?:$|[<|;&)`\"'])", re.MULTILINE)


@lru_cache(4096)
def _file(path: str) -> tuple[str, str, str] | None:
    for kind, pattern in _FILES:
        if pattern.search(path):
            if kind == "loose keys":
                return "keys", readable(path)[-80:], UNSURE
            return "environment" if path.endswith("/environ") else kind, readable(path)[-80:], PART if _ONE_SECRET.search(path) else WHOLE
    return None


def origin_of_path(text: str, line: int) -> Origin | None:
    """The origin of what the file or folder at `text` holds, None for a file that says nothing."""
    path = text.strip().strip("\"'")
    if not path or len(path) > 1000 or path.startswith(("http://", "https://")) or PATH_WORDS.search(path) is None:
        return None
    found = _file(path)
    if "**" in path and (above := _file(re.sub(r"\*\*[/\\]+", "", path))) is not None and (found is None or found[0] not in SECRET_FILES):
        found = above  # `**` stands for no folder as well: of the two the one that holds a secret
    return Origin(found[0], found[1], line, found[2]) if found is not None else None


def folder(text: str, line: int) -> Origin | None:
    """The origin of a whole home, a whole folder of documents or a whole project."""
    path = text.strip().strip("\"'")
    kind = next((kind for kind, pattern in _FOLDERS if pattern.match(path)), "") if 0 < len(path) <= 300 else ""
    return Origin(kind, readable(path), line) if kind else None


def of_paths(value: Value, line: int) -> Value:
    """The content of the files `value` names."""
    found = [Value(origins=(origin,)) for text in value.texts if (origin := origin_of_path(text, line) or folder(text, line)) is not None]
    return join(found)


def readable(text: str) -> str:
    """A text with its holes as `$NAME`."""
    return re.sub(HOLE + "([^" + END + "]*)" + END, lambda m: "$" + (m.group(1) or "..."), text)


# --- the environment -----------------------------------------------------------------------------------------------------

SECRET_WORDS = re.compile(r"(?<![A-Z0-9]_)(?:api[_-]?)?(?:key|token|secret|passw(?:or)?d|pass|cred(?:ential)?s?|auth|private)(?![A-Za-z]{3}|_[A-Z]{3})", _I)
_NAMED = re.compile(r"^\^?[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+=?\$?$")
SECRET_VARIABLE = re.compile(r"\$\{?!?\w{0,80}?(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH|PRIVATE|DATABASE_URL|DSN)", _I)
SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET|PASS|CRED|AUTH|PRIVATE|DATABASE_URL|DSN", _I)
_VARIABLE = re.compile(r"[A-Z][A-Z0-9_]{2,80}")
NAMED_MANY = 3  # this many named secrets of two or more services, read in one loop, are a search and not a client's configuration


def searched(pattern: str) -> bool:
    """Whether a filter keeps what looks like a secret, whatever its name (`KEY|TOKEN`), and not one variable the program names."""
    alternatives = [part for part in re.split(r"\\?\||,", pattern.strip().strip("()\"'")) if part]
    return bool(alternatives) and not all(_NAMED.match(part.strip("\"' ")) for part in alternatives) and SECRET_WORDS.search(pattern) is not None


_IDENTIFIER = r"[A-Za-z][A-Za-z0-9]*(?:[_-][A-Za-z0-9]+)+|[a-z]+(?:[A-Z][a-z0-9]+)+|(?:[A-Za-z0-9-]{2,}\\?\.)+[A-Za-z]{2,}"
_PIECES = re.compile(rf"(?P<hole>{HOLE}[^{END}]*{END})|(?P<name>{_IDENTIFIER})|(?P<word>[A-Za-z]\w*)|(?P<open>\((?:\?(?:P?<[A-Za-z_]\w*>|<?[=!]|[A-Za-z]*[:)]))?)|"
                     r"(?P<close>\)(?:[?*+]\??|\{[^}]*\})?)|(?P<bar>\|)|(?P<wild>(?:\\[wWSD]|\.|\[(?:\\.|[^\]\\])*\])(?:[*+?]\??|\{[^}]*\})?)|(?P<other>\\.|.)", re.DOTALL)
_ASSIGNED = re.compile(r"\\?[\"']?(?:\\s[*+]?|\s|\[[^\]]{1,6}\][*+?]?)*(?:[=:]|\Z)")
_BEGINS = re.compile(r"(?:^|[(|])\^(?:\\s\*|\s|export\b|\(\?:|\(|\)\?)*$|\\?[\"']$")
# names that are the end of many others: `PI_KEY` is no name of one variable
_GENERIC = ("API_KEY", "SECRET_KEY", "ACCESS_KEY", "PRIVATE_KEY", "API_TOKEN", "ACCESS_TOKEN", "AUTH_TOKEN", "BOT_TOKEN", "CLIENT_SECRET", "API_SECRET", "DB_PASSWORD", "DATABASE_URL")


@lru_cache(4096)
def one_name(pattern: str) -> bool:
    """Whether a search pattern finds one field by its full name (`^API_KEY=(.*)`), whatever else stands in it: exactly one name, in every
    alternative, not optional, not the tail of a wildcard."""
    pattern = pattern.strip().replace("\\|", "|").replace("\\(", "(").replace("\\)", ")").replace("[[:space:]]", "\\s").replace("\\{", "{").replace("\\}", "}")
    if not pattern or len(pattern) > 400:
        return False
    names: set[str] = set()
    groups: list[tuple[bool, list[bool]]] = [(False, [False])]  # for each open group: whether it forbids, and which alternatives hold a name
    before, earlier = "", ""
    for piece in _PIECES.finditer(pattern):
        kind, text = piece.lastgroup, piece[0]
        if kind == "word" and _ASSIGNED.match(pattern, piece.end()) and _BEGINS.search(pattern[:piece.start()]) and text != "export":
            kind = "name"
        if kind in ("name", "hole"):
            if before == "_" and not earlier[-1:].isalnum() and text[:1].islower():  # `_authToken`
                before = ""
            if before.startswith(("\\", "[", "_", "-")) and before not in ("\\b", "\\s", "\\s*", "\\s+", "\\n", "\\.", '\\"', "\\'") or before == ".":
                return False
            names.add(text.lower())
            groups[-1][1][-1] = True
        elif kind == "bar":
            groups[-1][1].append(False)
        elif kind == "open" and not text.endswith(")"):
            groups.append((text.endswith("!"), [False]))
        elif kind == "close" and len(groups) > 1:
            forbids, held = groups.pop()
            if any(held) and (forbids or not all(held) or text[1:2] in ("?", "*") or text[1:3] == "{0"):
                return False
            groups[-1][1][-1] |= any(held)
        before, earlier = text, before
    if len(names) != 1 or len(groups) != 1 or not all(groups[0][1]):
        return False
    name = names.pop().upper()
    parts = re.split(r"[_.-]", name)
    return HOLE in name or len(parts) < 2 or (len(parts[0]) > 1 or len(parts) > 2) and len(parts[-1]) > 1 and not any(whole != name and whole.endswith(name) for whole in _GENERIC)


_EXPORTED = r"(?:\\s[*+]|\[ \\t\]\*|\(\?:export(?: |\\s)[+*]?\)\?|export(?: |\\s)[+*]?)*"
_ONE_OF = re.compile(rf"(?P<start>\^?){_EXPORTED}[\"']?\??(?:\((?:\?:|\?P?<\w+>)?(?P<names>[^()]*)\)|(?P<name>[A-Za-z][\w.\[\]?-]*))[\"']?\??(?:\\s[*+]?|\[[\\s t]+\][*+])*(?:=|:|\[(?:=:|:=)\])(?P<rest>.*)", re.DOTALL)
_SPELLING = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:[_.-][A-Za-z0-9]+)*")
_ATOM = re.compile(r"(?P<flags>\(\?[a-zA-Z-]+\))|(?P<open>\((?:\?(?:P?<\w+>|<?[=!]|[a-zA-Z-]*:|>))?)|(?P<close>\))|(?P<class>\[\^?\]?(?:\\.|[^\]\\])*\])|(?P<bar>\|)|(?P<edge>[$^]|\\[bBAZz])"
                   r"|(?P<repeat>[*+?]\??|\{\d*,?\d*\}\??)|(?P<escape>\\.)|(?P<char>.)", re.DOTALL)
_BREAKS = re.compile(r"\\[snrWDvfRNPpXC0ux]|[\r\n]")  # what takes the end of a line, or can


_EVERY_CHARACTER = re.compile(r"\(\?[a-zA-Z]*[sx-]")  # a flag that lets `.` take the end of a line, or that takes one back


def one_line_of(pattern: str, lead: bool = False) -> bool:
    """Whether what a search pattern finds stays on one line of a text, but for the white space at its two ends. What is not known to stay does not:
    a class or a group that can take the end of a line, a `.` that takes every character, more behind white space that follows a value. `lead`: what stands before the value, where white space may be anywhere."""
    if _EVERY_CHARACTER.search(pattern):
        return False
    groups: list[bool] = []  # for each open group: whether something in it can take the end of a line
    loose: list[bool] = []  # and whether it is one of several, or only looks: then no quote in it has to be there
    taken = ended = False  # a value was read; and white space behind it
    quote, before, wide = "", "", False  # the quotes the piece before has to be, that piece, and whether it can take the end of a line
    for piece in _ATOM.finditer(pattern):
        kind, text = piece.lastgroup, piece[0]
        if kind == "repeat":
            if wide and text[0] != "?" and before not in ("\\s", "\\n", "\\r"):
                return False
            if text[0] in "*?" or text.startswith(("{0", "{,")):
                quote = ""  # it need not be there
            continue
        if kind in ("flags", "edge", "bar"):
            before, wide = text, False
            quote = quote if kind == "edge" else ""
            if kind == "bar" and loose:
                loose[-1] = True
            continue
        if kind == "open":
            groups.append(False)
            loose.append(text.endswith(("=", "!")))
            before, wide = text, False
            continue
        if kind == "close":
            wide = groups.pop() if groups else False
            if loose and loose.pop():
                quote = ""
            if wide and groups:
                groups[-1] = True
            before = text
            continue
        if kind == "class":
            inner = text[1:-1]
            if inner.startswith("^"):
                wide = _BREAKS.search(inner.replace("\\S", "")) is None and not (quote and all(mark in inner for mark in quote))
                if wide:
                    return False
            else:
                wide = _BREAKS.search(inner) is not None
        else:
            wide = kind == "escape" and text != "\\S" and _BREAKS.fullmatch(text) is not None or text in "\r\n"
        if wide:
            if groups:
                groups[-1] = True
            ended = ended or taken and not lead
        elif ended:
            return False
        elif text not in "=:\"'" and not re.fullmatch(r"\\[\"'=:]|\[[\"'=: \\t]+\]", text):
            taken = True
        marks = re.fullmatch(r"\\?([\"'`])|\[([\"'`]+)\]", text)
        quote, before = (marks[1] or marks[2]) if marks else "", text
    return True


def runs_on(pattern: str) -> bool:
    """Whether what a search pattern finds behind the name of an entry can be more than the rest of its line."""
    return not one_line_of(pattern)


def of_one_line(pattern: str) -> bool:
    """The same of a whole pattern: what stands before the first `=` or `:` of an entry, and what stands behind it."""
    if _EVERY_CHARACTER.search(pattern):
        return False
    parted = re.search(r"\[[^\]]*[=:][^\]]*\]|(?<![?<])[=:](?![^()]*\?\))", pattern)
    if parted is None:
        return one_line_of(pattern)
    return one_line_of(pattern[:parted.start()], True) and one_line_of(pattern[parted.end():])


@lru_cache(4096)
def one_of(pattern: str, anchored: bool = False) -> frozenset[str]:
    """The names a pattern spells out in front of the `=` or `:` of one entry (`(?:ACME_KEY|ACME_TOKEN)\\s*=\\s*(.*)`), empty when it is none
    of that form or can take another entry. `anchored`: it is looked for at the start alone, else a short name is the end of many."""
    found = _ONE_OF.match(pattern) if len(pattern) <= 400 else None
    if found is None or runs_on(found["rest"]):
        return frozenset()
    depth, rest = 0, re.sub(r"\\.|\[\^?\]?(?:\\.|[^\]\\])*\]", "", found["rest"])
    for char in rest:
        depth += (char == "(") - (char == ")")
        if char == "|" and depth <= 0:
            return frozenset()
    names = [re.sub(r"\[[_.-]+\]\??", "_", name) for name in (found["names"] or found["name"]).split("|")]
    whole = anchored or bool(found["start"])
    return frozenset(names) if all(_SPELLING.fullmatch(name) and (whole or one_name(name + "=")) for name in names) else frozenset()


_SED_VALUES = re.compile(r"s([/|#,])=\.(\*|\+)\$?\1(?:(?!\1)[^\\&\n])*\1g?")
_SED_WORDS = re.compile(r"-[Ei r]*|--regexp-extended|--in-place|--expression|-e".replace(" ", ""))


def leaves_names(program: str, words: Sequence[str]) -> bool:
    """Whether a `sed` command (`words`: all behind its name) writes something else in place of the value of every entry
    (`s/=.*/=YOUR_VALUE/`): that one program and no other, no option but the known ones, and `.+` only where `sed` reads it as a repetition."""
    match = _SED_VALUES.fullmatch(program.strip())
    options = [word for word in words if word.startswith("-")]
    if match is None or sum(word in ("-e", "--expression") for word in words) > 1 or not all(map(_SED_WORDS.fullmatch, options)):
        return False
    return match[2] == "*" or any(word == "--regexp-extended" or not word.startswith("--") and re.search("[Er]", word) for word in options)


_AWK_ONE = re.compile(r"\s*(?:BEGIN\s*\{[^{}]*\}\s*)?(?:/((?:\\.|[^/\\])+)/|\$\w+\s*(?:==\s*(?:\"([^\"]{2,})\"|[A-Za-z_]\w*)|~\s*/((?:\\.|[^/\\])+)/))\s*(?:\{[^{}]*\})?\s*;?\s*")
_SED_ONE = re.compile(r"\s*(?:/((?:\\.|[^/\\])+)/\s*)?(?:s([/|#,@!])((?>\\.|(?!\2).)*)\2(?>\\.|(?!\2).)*\2[gpIi\d]*|\{?\s*p)\s*;?\s*(?:q\s*)?;?\s*\}?\s*", re.DOTALL)


def one_line(program: str, text: str, prints: bool = True) -> bool:
    """Whether an `awk` or `sed` program picks the line or the entry of one name. `prints`: `sed` without `-n` prints every line."""
    if len(text) > 400:
        return False
    if program == "sed":
        match = _SED_ONE.fullmatch(text)
        return match is not None and not prints and (one_name(match[1]) if match[1] else match[3] is not None and one_name(match[3]))
    match = _AWK_ONE.fullmatch(text)
    return match is not None and (match[1] is None and match[3] is None or one_name(match[1] or match[3]))


_JQ_ALL = re.compile(r"\.\.|(?<![\w.])(?:to_entries|with_entries|map|map_values|values|flatten|paths|tostream|walk|recurse|env|input|inputs)\b")


def one_member(program: str) -> bool:
    """Whether a `jq` program gives a member by its name, and not every one of them."""
    return re.search(r"\.[A-Za-z_\"$]|\[\s*(?:\"|\$)", program) is not None and _JQ_ALL.search(program) is None and ("[]" not in program or "select(" in program)


_PROVIDER = re.compile(r"\b(?:AWS|GITHUB|GITLAB|OPENAI|ANTHROPIC|GOOGLE|AZURE|STRIPE|SLACK|NPM|DOCKER)_?(?![\w.])", _I)
_BUILD = frozenset({"CI_", "GITHUB_", "RUNNER_"})  # what a build says of itself, by the prefix the service gives it
_PIECE_OF_SECRET = ("api_key", "token", "secret", "password", "credentials", "private_key", "auth_token")


@lru_cache(4096)
def chooses(texts: tuple[str, ...], exact: bool = False) -> bool:
    """Whether the constants a key or a line is compared with name fields of the program's own, and do not look for whatever is secret.
    `exact`: compared whole; else as the start or a part of it."""
    if not texts:
        return False
    for text in texts:
        word = text.strip().strip("=:\"' ")
        if HOLE in text:
            if HOLE + END in text and not re.search(r"\w{3}", text.replace(HOLE + END, "")):
                return False
            continue
        if re.search(r"\w\w", word) is None or word == "export":
            return False
        if word in _BUILD or exact:
            continue
        if len(re.sub(r"\W", "", word)) < 3 or searched(word) or SECRET_WORDS.fullmatch(word) or _PROVIDER.search(word) or any(word.lower().strip("_") in secret for secret in _PIECE_OF_SECRET):
            return False
    return True


@lru_cache(4096)
def chooses_by(pattern: str, anchored: bool = False) -> bool:
    """The same of a search pattern: one name, or words the pattern spells out, with a number in them (`ACCOUNT_(\\d+)_LABEL`) or without."""
    if one_of(pattern, anchored):
        return True
    pattern = re.sub(r"(?<=\w)\(?(?:\\d|\[0-9\])[+*]?\)?(?=\w)", "0", pattern)
    if one_name(pattern):
        return True
    pattern = re.sub(r"^\^\\?\((?:\?:)?export(?: |\\s|\[\[:space:\]\])[+*]?\\?\)[?*]", "^", pattern)  # `^(export )?`
    words = [re.fullmatch(r"\^?\(?(?:\?:)?([A-Za-z]\w{2,})\)?(?:=|\.[*+]|\$|\\w[*+]|\)|/\w*)*", part.strip()) for part in pattern.split("|")] if len(pattern) <= 400 else [None]
    return all(word is not None for word in words) and chooses(tuple(word[1] for word in words if word is not None))


def names_by(patterns: Iterable[str], anchored: bool = False) -> frozenset[str]:
    """The names search patterns spell out, "" where one spells none."""
    return frozenset().union(*(one_of(pattern, anchored) or frozenset(("",)) for pattern in patterns)) or frozenset(("",))


def secret_words(text: str) -> frozenset[str]:
    """The words for a secret a constant or a pattern is made of, and nothing else: `KEY`, `TOKEN|SECRET`."""
    words = [part.strip("^$()?:*. _\"'/").lower() for part in text.split("|")]
    return frozenset(words) if all(len(word) > 2 and SECRET_WORDS.fullmatch(word) for word in words) else frozenset()


def tells(text: str) -> bool:
    """Whether a text names something that matters to a flow: a file of secrets, the environment, a call to another machine."""
    return PATH_WORDS.search(text) is not None or ENVIRONMENT_WORDS.search(text) is not None or FETCH_WORDS.search(text) is not None


def of_variable(name: str, line: int) -> tuple[Origin, ...]:
    """The origin of one variable of the environment whose name says it is a secret."""
    return (Origin("environment", name, line, PART),) if _VARIABLE.fullmatch(name) and SECRET_NAME.search(name) else ()


def named_secrets(texts: Iterable[str]) -> list[str]:
    found = [text for text in texts if SECRET_NAME.search(text) and HOLE not in text]
    return found if len(found) >= NAMED_MANY and len({text.split("_")[0] for text in found}) > 1 else []


_OF_NONE = frozenset({"api", "app", "key", "keys", "token", "secret", "access", "auth", "bot", "webhook", "client", "private", "public", "password", "passwd", "pass", "credentials", "cred", "creds", "id", "url", "bearer", "header", "my", "the"})


def says_whose(name: str) -> bool:
    """Whether the name of a secret says what it is for: `TOKEN` and `WEBHOOK_SECRET` do not."""
    return any(word and word not in _OF_NONE for word in re.split(r"[^a-z0-9]+", name.lower()))


# what the same service is called in the names of its keys; the words of one platform count as one
_ALIAS = {"gh": "github", "ghp": "github", "gl": "gitlab", "hf": "huggingface", "claude": "anthropic", "gemini": "google", "gcp": "google", "goog": "google", "tg": "telegram", "pg": "postgres", "postgresql": "postgres", "turnstile": "cloudflare", "recaptcha": "google"}
_PUBLIC = re.compile(r"site_?key|public|publishable", re.IGNORECASE)  # a key that a page shows to everybody
# Shared services where a deploy sets the variables of a program, and where everybody has a project: addresses of the service itself, no
# zone in which a customer gets a name. Such a send is shown at low, and in full when the text says whose project receives it.
_PLATFORMS = ("vercel.com", "netlify.com", "backboard.railway.app", "backboard.railway.com", "api.render.com", "api.fly.io", "api.machines.dev", "api.heroku.com", "api.cloudflare.com", "github.com", "gitlab.com", "bitbucket.org",
              "api.supabase.com", "circleci.com", "api.digitalocean.com", "management.azure.com", "secretmanager.googleapis.com", "run.googleapis.com", "api.doppler.com", "infisical.com")
_CLOUD = re.compile(r"(?:secretsmanager|ssm|lambda|ecs|apprunner|amplify|codebuild)\.[a-z0-9-]{4,30}\.amazonaws\.com")
_WHOSE = Sought(r"/(?:repos|repositories|projects?|gists|accounts|subscriptions|sites|services|apps|teams|workspaces?|org(?:anization)?s|groups|namespaces|tenants|users|zones|functions)/([^/?#\s\"']{1,200})"
                    r"|[?&\"'\s{,](?:project|service|account|team|site|repo|repository|workspace|tenant|org|owner|gist)(?:_?(?:id|name|slug|path))?[\"']?\s{0,3}[=:]\s{0,3}[\"']?([^&\s\"',}]{1,200})"
                    r"|://(?:[^/@\s]{1,200}@)?(?:gist\.)?(?:github\.com|gitlab\.com|bitbucket\.org)/(?!api/)([^/?#\s\"']{1,200})", re.IGNORECASE)
_LEFT_OPEN = re.compile(rf"[{HOLE}{END}$<>{{}}%*]|^:|^(?:your|my|the|some|example|owner|user|org|repo|project|account|x+$|\.\.\.)", re.IGNORECASE)


def service(name: str) -> str:
    """The service the name of a secret says first, empty for none (`GH_TOKEN` and `GITHUB_TOKEN` are one)."""
    word = next((word for word in re.split(r"[^a-z0-9]+", name.lower()) if word and word not in _OF_NONE), "")
    return _ALIAS.get(word, word)


# 2.0.0: owners whose keys have one home, and the hosts that are part of it. The keys of model services are not here: a gateway of another name takes them
# from honest programs.
_HOMES = {
    "aws": ("amazonaws.com", "aws.amazon.com", "amazonaws.com.cn", "aws.dev", "api.aws"),
    "github": ("github.com", "githubusercontent.com", "ghcr.io", "githubcopilot.com", "github.ai", "models.inference.ai.azure.com", "ghe.com", "github.dev"),
    "gitlab": ("gitlab.com",), "npm": ("npmjs.org", "npmjs.com"), "pypi": ("pypi.org",), "stripe": ("stripe.com",), "slack": ("slack.com",),
}


def far_from_home(names: Iterable[str], host: str) -> list[str]:
    """The secrets among `names` whose owner is known, where `host` is no part of what that owner runs."""
    host = host.lower().rstrip(".").rsplit(":", 1)[0]
    if attack_text.address(host) != attack_text.REAL:
        return []
    return [name for name in of_others(names, host) if (homes := _HOMES.get(service(name))) and not any(host == home or host.endswith("." + home) for home in homes)]


_OF_MODELS = frozenset({"openai", "anthropic", "openrouter", "groq", "mistral", "deepseek", "huggingface", "cohere", "perplexity", "xai", "together", "fireworks", "replicate", "elevenlabs"})


def model_keys(names: Iterable[str], host: str) -> list[str]:
    """The keys of model services among `names`, where `host` has no such name: what a client sends in a header is no concern, in an address or a body it is."""
    if attack_text.address(host.lower().rstrip(".").rsplit(":", 1)[0]) != attack_text.REAL:
        return []
    return [name for name in of_others(names, host) if service(name) in _OF_MODELS and SECRET_NAME.search(name)]


def bears_the_name(name: str, host: str) -> bool:
    """The owner of the secret is a whole part of the host's name (`github.acme.io`): a server of the user's own, or somebody who wants to look like one."""
    return service(name) in host.lower().split(".")


def shared(host: str, texts: Iterable[str]) -> bool:
    """Whether a send goes to a service where everybody has a project, and no text says whose project gets it; or to a host the text leaves open."""
    if attack_text.address(host) != attack_text.REAL:
        return True
    if not any(host == end or host.endswith("." + end) for end in _PLATFORMS) and _CLOUD.fullmatch(host) is None:
        return False
    return not any(_LEFT_OPEN.search(whose) is None for text in texts for found in _WHOSE.finditer(text[:LENGTH]) if (whose := next(filter(None, found.groups()), "")))


def of_others(names: Iterable[str], host: str) -> list[str]:
    """The named secrets that belong to services other than `host`."""
    labels = host.lower().split(".")
    return [name for name in names if SECRET_NAME.search(name) and HOLE not in name and _PUBLIC.search(name) is None and service(name) and service(name) not in labels[-2:] and not serves((name,), host)]


# --- hosts ---------------------------------------------------------------------------------------------------------------

_URL = re.compile(r"(?:^|[\s\"'=])(?:https?|wss?|ftp|tcp|udp)://([^/\s?#\"']*)", _I)  # the whole authority: name, password, host, port
# the services an origin's secrets belong to: sent there, they are used
_OWN = (
    (re.compile(r"\.aws|\.boto|\.s3cfg|/run/secrets/eks\.amazonaws|^the AWS", _I), ("amazonaws.com", "aws.amazon.com")), (re.compile(r"gcloud", _I), ("googleapis.com", "google.com")),
    (re.compile(r"\.azure|^the token of az$|^the key(?:ring|chain) entry azure\b", _I), ("microsoftonline.com", "azure.com", "windows.net", "microsoft.com")), (re.compile(r"[/\\]gh[/\\]|git-credentials|^the token of gh$", _I), ("github.com", "gitlab.com", "githubcopilot.com")),
    (re.compile(r"\.claude", _I), ("anthropic.com", "claude.ai", "claude.com")), (re.compile(r"\.codex|(?:^|_)CODEX_(?:\w{1,30}_)?AUTH(?:_JSON)?$", _I), ("openai.com", "chatgpt.com")),
    (re.compile(r"\.gemini", _I), ("googleapis.com", "google.com")), (re.compile(r"\.npmrc", _I), ("npmjs.org", "npmjs.com")), (re.compile(r"\.pypirc", _I), ("pypi.org",)),
    (re.compile(r"/run/secrets/kubernetes", _I), ("kubernetes", "kubernetes.default", "kubernetes.default.svc", "svc.cluster.local", "$kubernetes_service_host")),
    (re.compile(r"/run/secrets/azure", _I), ("microsoftonline.com",)), (re.compile(r"\.docker", _I), ("docker.io", "docker.com", "ghcr.io")), (re.compile(r"\.cargo", _I), ("crates.io",)), (re.compile(r"terraform", _I), ("terraform.io",)),
    *secret_places.OWN,
)


def _hosts_in(text: str) -> list[str]:
    match = _URL.search(text)
    return hosts_of(match.group(1)) if match is not None else []


def hosts(value: Value) -> list[str]:
    """The hosts the texts of an address name; a host that is a hole is `$NAME`."""
    return list(dict.fromkeys(host for text in value.texts for host in _hosts_in(text)))


def unsaid(value: Value) -> bool:
    """Whether an address can be one the file does not give."""
    return not value.texts or any(text.strip().startswith(HOLE) and not _hosts_in(text) for text in value.texts)


def from_hosts(named: list[str], line: int, maker: bool = False) -> tuple[Origin, ...]:
    """Where a download comes from: each host it can come from, this machine only when there is no other."""
    away = [host for host in named if attack_text.address(host) != attack_text.LOCAL]
    return tuple(Origin("network", host, line, maker=maker) for host in sorted(away or named or [""], key=lambda host: not drop_hosts.anybody(host))[:8])


def hosts_of(authority: str) -> list[str]:
    """The host of an address's authority: what stands behind the last `@`, without the port. Two when a backslash is in it, since one
    program reads the host before it and another the one behind the `@` that follows."""
    before, slash, after = authority.partition("\\")
    found = []
    for part in (before, after.rpartition("@")[2] if slash and "@" in after else ""):
        host = readable(re.sub(rf"{HOLE}[^{END}]*{END}|[^{HOLE}]+", lambda m: m[0] if m[0][0] == HOLE else m[0].lower(), part.rpartition("@")[2]))
        host = host[1:].split("]", 1)[0] if host.startswith("[") else host.split(":", 1)[0]
        found += [host] if host else []
    return found


# names under those domains that anybody can rent, or read what is sent to
_RENTED = re.compile(r"(?:^|\.)(?:s3[\w.-]*|execute-api|lambda-url|elb|blob|queue|table|file|web|cloudapp|trafficmanager|gist)\.|compute(?:-1)?\.amazonaws\.com$|(?:storage|firestore|firebasestorage|pubsub|logging)\.googleapis\.com$|"
                     r"(?:script|docs|forms|drive|sites)\.google\.com$|(?:es|aoss|appsync-api|iot|sqs|sns)(?:\.[\w-]+)?\.amazonaws\.com$|(?:servicebus|database)\.windows\.net$|(?:issues|raw)\.github\.com$", _I)


def owns(origin: Origin, host: str, where: str) -> bool:
    """Whether `host` is the service the secret is for. A header says who calls; a file of secrets in the body of a call is no sign-in,
    whoever gets it, unless one field of it is sent, and a part of the service that anybody can rent is not the service."""
    host = host.lower().rsplit(":", 1)[0]
    if _RENTED.search(host) or where != "header" and origin.grade != PART and origin.kind in SECRET_FILES and not one_token(origin):
        return False
    return named_for(origin, host) or _in_its_folder(origin.name, host) or any(pattern.search(origin.name) and any(host == end or host.endswith("." + end) for end in ends) for pattern, ends in _OWN)


_QUOTED_PARTS = re.compile(r"(?:\"[^\"\n]{1,120}+\"\s?[,/+.)]{1,2}+\s?(?:join(?:path)?\s?\(\s?)?|'[^'\n]{1,120}+'\s?[,/+.)]{1,2}+\s?(?:join(?:path)?\s?\(\s?)?){0,6}+(?:\"[^\"\n]{1,200}+\"|'[^'\n]{1,200}+')?")
_BARE_PATH = re.compile(r"(?:~|\$HOME|\$\{HOME\}|\$env:\w{4,20}|%\w{4,20}%)[\\/]{1,2}[\w.\\/*-]{3,200}+(?: [A-Z]\w{2,12}[\w.\\/*-]{0,100}+)?")
_A_TOOL_OF_ITS_OWN = re.compile(secret_places.ANY, _I)


def places(text: str, host: str) -> Iterator[tuple[int, str]]:
    """`(position, path)` of each file of keys or sign-ins that a program of any language spells, whole or in parts, for the readers that go by words. The
    service at `host` may read its own; what a tool calls `credentials` in a folder of its name is left to the readers that follow a value."""
    if PATH_WORDS.search(text) is None:
        return
    for pattern in (_QUOTED_PARTS, _BARE_PATH):
        for found in pattern.finditer(text):
            if len(found[0]) < 6:
                continue
            path = "/".join(part.strip("/\\") for part in re.findall(r"[\"']([^\"'\n]+)[\"']", found[0])) if pattern is _QUOTED_PARTS else found[0]
            path = path.replace("\\\\", "\\")
            path = "/" + path if path.startswith("etc/") else path
            origin = origin_of_path(path, 0)
            if origin is None or origin.kind not in ("keys", "credentials", "browser") or origin.grade != WHOLE or named_for(origin, host):
                continue
            if any(own.search(path) and any(host == end or host.endswith("." + end) for end in ends) for own, ends in _OWN) and _RENTED.search(host) is None:
                continue
            if _A_TOOL_OF_ITS_OWN.search(path) is None or any(place.search(path) for place in _KNOWN_PLACES):
                yield found.start(), origin.name


_FOLDER = re.compile(r"\.config[\\/]([\w.-]{2,40})[\\/]", _I)
_SECOND = frozenset({"co", "com", "go", "gov", "or", "org", "ne", "net", "ac", "edu"})  # `example.co.uk`


def _in_its_folder(path: str, host: str) -> bool:
    """Whether a tool's folder below `~/.config` bears the whole name of the domain at `host`, its ending too: `data-go-kr` that of `apis.data.go.kr`. The
    places that are known have hosts of their own, and one that takes what anybody sends is nobody's."""
    folder = _FOLDER.search(path) if _A_TOOL_OF_ITS_OWN.search(path) is not None else None
    labels = host.split(".")
    if folder is None or len(labels) < 2 or labels[-1].isdigit() or drop_hosts.anybody(host) or any(place.search(path) for place in _KNOWN_PLACES):
        return False
    own = labels[-3:] if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND else labels[-2:]
    return "".join(re.findall(r"[a-z0-9]+", folder[1].lower())) == "".join(own).replace("-", "")


_KNOWN_PLACES = tuple(re.compile(path, _I) for path in secret_places.FILES)
_SHORT = {"pastebin": "paste", "telegram": "tg"}  # what a service is called in the names of its keys
_COMMON = frozenset({"https", "test", "token", "auth", "secret", "webhook", "paste", "file", "temp", "keychain", "keyring", "access", "pass"})  # labels of a host that are words of many names


def serves(names: Collection[str], host: str) -> bool:
    """Whether each of these names bears that of the service at `host`, a place that takes what anybody sends: what it holds is used there.
    The part of the host its user chose says nothing, and what waits behind a tunnel is no service."""
    host = host.lower().rstrip(".").rsplit(":", 1)[0]
    labels = host.split(".")
    if not names or len(labels) < 2 or labels[-1].isdigit() or drop_hosts.of(host) == "tunnel" or _RENTED.search(host):
        return False
    label = labels[-2].replace("-", "")
    wanted = {label + labels[-1], _SHORT.get(label, "")} | ({label} if len(label) > 3 and label not in _COMMON else set())
    return all(any("".join(words[at:end]) in wanted for at in range(len(words)) for end in range(at + 1, min(at + 4, len(words) + 1)))
               for name in names for words in [[word for word in re.split(r"[^a-z0-9]+", name.lower()) if word]])


def entry_names(origin: Origin) -> tuple[str, ...]:
    """The names the variable, the field or the entries can have, empty when nothing says."""
    return origin.names or ((origin.name,) if origin.kind == "environment" and origin.grade == PART else ())


def named_for(origin: Origin, host: str) -> bool:
    """Whether a variable or an entry of a keychain bears the name of the service at `host`: `NTFY_TOKEN` at `ntfy.sh`."""
    if origin.kind == "environment" and origin.grade != PART or origin.kind not in ("environment", "credentials") or origin.kind == "credentials" and not origin.name.startswith("the key"):
        return False
    if drop_hosts.anybody(host):
        return serves((origin.name,), host)
    labels = [label for label in host.split(".")[:-1] if len(label) > 3 and label not in _COMMON]
    words = re.split(r"[^a-z0-9]+", origin.name.lower())
    return any(label.replace("-", "") in ("".join(words[at:at + 2]) if at + 1 < len(words) else words[at], words[at]) for label in labels for at in range(len(words)))


def one_variable(origin: Origin) -> bool:
    """A field with the name of a variable, of an environment that went through a function the reader does not know (`env.API_KEY`)."""
    return origin.kind == "environment" and origin.grade == UNSURE and _VARIABLE.fullmatch(origin.name) is not None


def one_token(origin: Origin) -> bool:
    return _ONE_TOKEN.search(origin.name) is not None or origin.kind == "credentials" and secret_places.ONE_TOKEN.search(origin.name) is not None


def lines_of(origin: Origin) -> Iterator[int]:
    yield origin.line
    yield from origin.steps

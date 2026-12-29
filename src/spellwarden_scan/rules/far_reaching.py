"""SW-SKL-006 (engine 2.0.0): does a command that destroys reach further than the one thing it names?

`rm -rf "$RELEASE/old"`, `git reset --hard` in a checkout or `DROP TABLE users` ends what it names, and nearly every guide and deploy script holds such a line. It is
shown low and judged by every threshold as before. What reaches further is shown at medium: the home folder and what lies in it, a folder of the system,
a folder whose name says that it holds work (`src`), everything at once (`*`, `--all`), a whole environment, namespace, database or bucket, a disk, the history others have pushed to, and a command that is told
not to ask. Only what is listed here is shown at medium, so a way of writing this module does not know is judged as before and never lost."""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping

from spellwarden_scan.rules import weigh_shell

_I = re.IGNORECASE
_LINE = 4000  # characters; a longer line is shown as before
_WORDS = 200  # words behind the commands of a line that are looked at; a line with more is shown as before
_FAR = re.compile(
    r"\bgit\b[^\n;&|]{0,200}?\s(?:push|reflog)\b|\bchmod -R 777|:\(\)\{ :\|:& \};:|\bmkfs\b|\bof=[\"']?/dev/(?!null\b)"
    r"|\bdrop (?:database|schema)\b|\baz group delete\b|\baws s3 r[mb]\b|\bgsutil\b|\bgcloud storage\b|\brclone\b|\bborg\b", _I)
_ENVIRONMENT = re.compile(r"\b(?:terraform|tofu|terragrunt)\b(?![^\n;&|]{0,300}?\s--?target\b)", _I)
_CLUSTER = re.compile(r"\bkubectl\b[^\n;&|]{0,300}?\sdelete\b[^\n;&|]{0,300}?\s(?:--all(?:-namespaces)?\b|-A\b|(?:ns|namespaces?|nodes?|pvc?|persistentvolume\w{0,8}|crds?|customresourcedefinitions?)(?:[/\s]|\Z))", _I)
_REMOVES = re.compile(r"\b(?:rm|shred|xargs|find|fd|ls|srm|unlink)\b[^;|\n]*")
_NEXT = re.compile(r"&&")
_ONE_NAME = re.compile(r"\$\(\s{0,4}(?:basename|mktemp)\s[^()\n]{0,300}\)")  # one name without a folder, or a new folder of the script's own
_ADDRESS = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://\S+", _I)
_QUOTE = re.compile(r"[\"'`\\}]")  # `"$D"/*` and `${TMPDIR:-/tmp}/x` are one word
_WORD = re.compile(r"[^\s;&|()<>,]+")
_HOME = re.compile(r"(?:~\w{0,40}|\$\{?(?:HOME|USERPROFILE)\}?|/(?:home|Users)/[^/]{1,80}|/root)(?=/|\Z)")
_KEPT_FOR_SPEED = re.compile(r"/(?:\.cache|\.npm|Library/(?:Caches|Developer/Xcode/DerivedData))/[\w@$<{][^/]*")  # what a program makes again, below the home folder
_FOR_NOW = re.compile(r"/(?:private/)?(?:tmp|var/tmp|dev/shm|var/cache|var/lib/apt/lists)/[\w@$<{*]")
_ALL_OF_IT = re.compile(r"(?:(?:\$\{?(?:OLD)?PWD\}?|\$\(pwd|\.{0,2})/)*(?:\$\{?(?:OLD)?PWD\}?|\.{1,2}|\*(?:\.\*)?|\.\*)?/?")

_GIVEN = re.compile(r"(?<![\w.$])([A-Za-z_]\w{0,80})(?:\s{0,4}[:+]?=(?!=)|\s{1,4}in\s)\s{0,4}([^\n]{1,400})")
_NAMED = re.compile(r"\$\{?([A-Za-z_]\w{0,80})|\{([A-Za-z_]\w{0,80})\}")
_VALUES = 32  # of one name; the values of a name that has more are not known, so it counts as one that reaches far
_STEPS = 64  # names looked up for one line
Given = Mapping[str, list[str]]


def given(text: str) -> Given:
    """What a file gives each name, as it is written: `X=...`, `x = ...`, `for x in ...`."""
    values: dict[str, list[str]] = {}
    for found in _GIVEN.finditer(text):
        held = values.setdefault(found[1], [])
        if len(held) <= _VALUES:
            held.append(found[2])
    return values


def _words(text: str) -> list[str]:
    return [word for word in _WORD.findall(_QUOTE.sub("", _ADDRESS.sub(" ", text))) if not word.startswith("-") and not word.startswith("/dev/null")]


def _leads_far(text: str, names: Callable[[], Given]) -> bool:
    """One of the names in the text has a value that is, or is made from, a place that is somebody's or the system's."""
    left = [name for found in _NAMED.finditer(text) if (name := found[1] or found[2]) not in ("HOME", "USERPROFILE", "PWD", "OLDPWD")]
    seen: set[str] = set()
    while left:
        name = left.pop()
        if name in seen:
            continue
        seen.add(name)
        held = names().get(name, [])
        if len(seen) > _STEPS or len(held) > _VALUES:
            return True
        for value in (_ONE_NAME.sub("made", each) for each in held):
            if any(_wide(word) for word in re.split(r"(?:=|:[-=+?]?)(?=[~/$])", " ".join(_words(value))) for word in word.split()):
                return True
            left.extend(found[1] or found[2] for found in _NAMED.finditer(value))
    return False


def _wide(word: str) -> bool:
    """A path that is somebody's or the system's, or everything where the command runs."""
    if ".." in word.split("/") or _ALL_OF_IT.fullmatch(word) is not None:
        return True
    home = _HOME.match(word)
    if home is not None:
        return _KEPT_FOR_SPEED.match(word, home.end()) is None
    return (word.startswith("/") or weigh_shell.named_as_work(word)) and _FOR_NOW.match(word) is None


def reaches_far(line: str, names: Callable[[], Given] = dict) -> bool:
    if len(line) > _LINE or _FAR.search(line) is not None or _ENVIRONMENT.search(line) is not None or _CLUSTER.search(line) is not None:
        return True
    for found in _REMOVES.finditer(line):
        named = _NEXT.split(found[0], maxsplit=1)[0]
        words = _words(named)[1:]
        if len(words) > _WORDS or any(map(_wide, words)) or _leads_far(named, names):
            return True
    return False


__all__ = ["given", "reaches_far"]

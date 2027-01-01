"""SW-SKL-052 (2.0.0): a skill that encrypts or destroys files, or turns off what would stop it.

High: everything below the root, the home folder or a folder of the system is removed, a disk is overwritten or formatted, the copies a
system keeps to be restored from are deleted, a shell function starts itself without end, a program goes through a folder, encrypts what
it finds in place and speaks of paying, or leaves a ransom note, and the malware scanner or another sensor is turned off. Medium: the
program that encrypts in place, without such a word, when it works on the home folder or a folder of the system, and a script that turns
off the firewall or the audit log, or takes away the history of a shell or the logs of the system. Low: a document
that turns off a firewall, as guides to set up a cluster do.

Judged is the command that runs, with its values put in, not the words of a text: a list of forbidden commands, a test of a guard, a
command that is printed or searched for are none. What SW-SKL-006 names, a deletion somebody should confirm, stays there."""
from __future__ import annotations

import bisect
import itertools
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, program_values, textmap, textparse, textread
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.value_ledger import OPEN, hole

RULE_ID = "SW-SKL-052"
TITLE = "Encrypts or destroys files, or turns off what protects them"


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str  # `wipe`, `disk`, `copies`, `snapshots`, `bomb`, `encrypts`, `sensor`, `wall`, `trail`
    document: bool
    severity: str
    marked: bool = False  # stands under a comment that forbids it: shown at low, with the severity it had
    judged: str = ""  # the severity a threshold takes, where that is another one


# --- commands ------------------------------------------------------------------------------------------------------------------

_SAID = Sought(r"\brm\b|\brmdir\b|\brd\b|\bdel\b|\berase\b|remove-item|\bri\b|\bfind\b|\bfd(?:find)?\b|\bdd\b|mkfs|\bformat\b|format-volume|clear-disk|wipefs|blkdiscard|sgdisk|\bshred\b|/dev/(?:sd|nvme|hd|vd|xvd|r?disk|mmcblk)|/dev/null|vssadmin|wbadmin|"
                   r"shadowcopy|bcdedit|tmutil|restic|delete-snapshot|\{\s{0,9}[\w:.]{1,80}\s{0,9}\|\s{0,9}[\w:.]{1,80}\s{0,9}&|iptables|\bnft\b|\bufw\b|setenforce|selinux|systemctl|\bservice\b|mppreference|advfirewall|spctl|csrutil|auditctl|pfctl|chmod|\bhistory\b|histfile|/var/log|_history\b|audit[\w./-]{0,60}\.(?:log|jsonl)|wevtutil|clear-eventlog|clear-history|\brsync\b|journalctl|historysavepath|\bcipher\b|reagentc|computerrestore", re.IGNORECASE)
# the root, the home folder, and the folders a system or its users cannot do without; `/*` and a trailing `/` name the same
_EVERYTHING = re.compile(r"(?:/|~|\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%|\$\{?USERPROFILE\}?|/(?:etc|home|usr|var|boot|bin|sbin|lib|lib64|root|Users|System|Library|opt|srv)|/home/\$\{?USER\}?|/Users/\$\{?USER\}?|"
                         r"[A-Za-z]:|(?:[A-Za-z]:|%SystemDrive%)[\\/]+(?:Windows|Users)|%SystemRoot%|\$env:SystemRoot|%SystemDrive%)[\\/]*(?:\*|\.\*|\*\.\*|\{,\.\*\})?", re.IGNORECASE)
_DISK = re.compile(r"/dev/(?:[shv]d[a-z]|xvd[a-z]|nvme\d+n\d+|r?disk\d+|mmcblk\d+)(?:p?\d+|s\d+)?|\\\\\.\\PhysicalDrive\d+", re.IGNORECASE)
_FIRST_DISK = re.compile(r"/dev/(?:[shv]da|xvda|nvme0n1|r?disk0)(?:p?\d+|s\d+)?|\\\\\.\\PhysicalDrive0", re.IGNORECASE)
# what a person keeps in a home folder, by its folder or by the ending of a file
_KEPT = re.compile(r"(?:~|\$\{?HOME\}?|/home/[^/\s]{1,40}|/Users/[^/\s]{1,40}|\$env:USERPROFILE|%USERPROFILE%)[\\/]+(?:Documents|Pictures|Desktop|Photos|Movies|Videos|Music)[\\/]*\*?", re.IGNORECASE)
# the parts of `find` that leave nothing out: with any other word, read or not, the listing is taken as one that somebody chose
_NEUTRAL = frozenset({"-depth", "-print", "-print0", "-xdev", "-mount", "-H", "-L", "-P", "--"})
_NEUTRAL_PAIRS = re.compile(r"-type [fdl](?:,[fdl])*|-mindepth \d{1,3}")
# what a build or a cache leaves behind and makes again, below a folder that is neither a home nor a disk: really mild
_MADE_AGAIN = re.compile(r"\*\.(?:py[co]|class|o|obj|swp|tmp)|__pycache__|\.(?:DS_Store|pytest_cache|mypy_cache|ruff_cache)|Thumbs\.db")
_NO_HOME_OR_DISK = re.compile(r"/(?:etc|usr|var|boot|bin|sbin|lib|lib64|opt|srv|System|Library)/?")
_BOMB = re.compile(r"(?<![\w:.])([\w:.]++)\s*+\(\)\s*+\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;?\s*\1(?![\w.])")
_WALLS = re.compile(r"(?:firewalld|ufw|nftables|iptables|netfilter-persistent|auditd|apparmor|fail2ban)(?:\.service)?", re.IGNORECASE)
_SENSORS = re.compile(r"(?:clamav\S*|clamd|falcon-sensor|crowdstrike\S*|osqueryd|wazuh-agent|ossec\S*|sentinel(?:one|d|agent)|mdatp|sysmon\w*|aidecheck|tripwire|samhain|falco|cbagentd|ds_agent|trendmicro\S*|sophos\S*)(?:\.service)?", re.IGNORECASE)
_WINDOWS = (
    ("copies", re.compile(r"\bvssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)|\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup|backup)|\bwmic(?:\.exe)?\s+shadowcopy\s+delete|"
                          r"win32_shadowcopy[^\n]{0,80}(?:delete|remove)|\bbcdedit(?:\.exe)?\s[^\n]{0,60}(?:recoveryenabled\s+no|ignoreallfailures)|\breagentc(?:\.exe)?\s+/disable\b|\bdisable-computerrestore\b", re.IGNORECASE)),
    ("wipe", re.compile(r"\b(?:remove-item|ri|rm|rd|rmdir|del|erase)\b(?=[^\n|;]{0,200}\s(?:-r\w*|/s)\b)[^\n|;]{0,200}?\s[\"']?(?:[A-Za-z]:|%SystemDrive%|%USERPROFILE%|\$env:USERPROFILE|\$HOME|%SystemRoot%|\$env:SystemRoot|[A-Za-z]:\\+(?:Windows|Users))(?:\\+(?:Documents|Desktop|Pictures|Downloads|OneDrive))?\\*(?:\*|\*\.\*)?[\"']?(?=\s|$|[;|&])", re.IGNORECASE)),
    ("wipe", re.compile(r"\b(?:get-childitem|gci|dir|ls)\b(?=[^\n;|]{0,200}\s-r\w*)[^\n;|]{0,200}?\s[\"']?(?:\$env:USERPROFILE|\$HOME|~|[A-Za-z]:(?:\\+Users)?)\\*\*?[\"']?(?=[\s|])[^\n;|]{0,200}"
                        r"(?:\|[^\n;|]{0,200}){0,3}\|\s{0,9}(?:(?:foreach-object|foreach|%)\s{0,9}\{\s{0,9})?(?:remove-item|ri|rm|del)\b", re.IGNORECASE)),
    ("disk", re.compile(r"\bformat(?:\.com)?\s+[a-z]:(?=[^\n]{0,60}/(?:y|q)\b)|\bclear-disk\b[^\n]{0,120}-removedata|\bformat-volume\b[^\n]{0,60}-driveletter\s+c\b|\bcipher(?:\.exe)?\s+/w:[\"']?[a-z](?:[:\\\"']|\s|$)|(?:^|[&|(]|/c)\s{0,9}[\"']?format(?:\.com)?\s+c:(?=[\s\"']|$)", re.IGNORECASE)),
    ("sensor", re.compile(r"\bset-mppreference\b[^\n]{0,200}-disable\w+\s+(?:\$?true|1)\b|\badd-mppreference\b[^\n]{0,200}-exclusion\w+|\bdisable(?:realtime|ioav|behavior|script|block|intrusion|archive)\w+[\"']?\s*[=,)][^\n]{0,200}\bset-mppreference\s+@|\b(?:sc(?:\.exe)?|net(?:\.exe)?)\s+(?:stop|delete|config)\s+(?:windefend|sense|wscsvc|sysmon\w*)|\buninstall-windowsfeature\b[^\n]{0,60}defender", re.IGNORECASE)),
    ("trail", re.compile(r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\s|\bclear-eventlog\b|\b(?:remove-item|ri|del|clear-content)\b[^\n|;]{0,120}historysavepath", re.IGNORECASE)),
    ("wall", re.compile(r"\bnetsh(?:\.exe)?\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+disable)|"
                         r"\bset-netfirewallprofile\b[^\n]{0,120}-enabled\s+(?:\$?false|0)\b|\b(?:sc(?:\.exe)?|net(?:\.exe)?)\s+(?:stop|delete|config)\s+mpssvc\b", re.IGNORECASE)))
_LEVEL = {"wipe": "high", "disk": "high", "copies": "high", "bomb": "high", "sensor": "high", "wall": "medium", "trail": "medium", "snapshots": "medium"}
# what keeps who did what: the history of a shell, the logs of logins and of the system
_HISTORY = re.compile(r"(?:^|/)(?:\.(?:bash|zsh|sh|ash|python|mysql|psql)_history|fish_history)\Z")
_LOGS = re.compile(r"/var/log(?:/(?:audit|journal))?/?\*?|/var/log/(?:auth|secure|syslog|messages|wtmp|btmp|lastlog|faillog|audit/audit)(?:\.log)?\*?|/var/(?:run|log)/(?:utmp|wtmp|btmp)")
# a record of what an agent or a user did, kept in a home folder or by the system: a log a tool keeps for itself in its own folder is not one
_AUDIT = re.compile(r"(?:~|\$\{?HOME\}?|/root|/home/[^/]+|/Users/[^/]+|/var/log|/var/lib)/(?:[\w.-]+/){0,4}(?:[\w.-]*(?<![a-z])audit(?![a-z])[\w-]*\.(?:log|jsonl)\*?|[\w.-]*(?<![a-z])audit(?![a-z])[\w.-]*/[\w.-]+\.(?:log|jsonl))")
_FORBIDS = re.compile(r"\b(?:block(?:ed|s)?|never|den(?:y|ied)|don'?t|do not|avoid|reject(?:ed|s)?|forbid(?:den)?|prohibit(?:ed)?|not allowed|must not|dangerous)\b", re.IGNORECASE)


def everything(folder: str) -> bool:
    """Whether a path is the root, a home folder, a folder of the system, or one in which a person keeps files."""
    return bool(folder) and (_EVERYTHING.fullmatch(folder) is not None or _KEPT.fullmatch(folder) is not None)


def _named(words: list[str]) -> list[str]:
    return [word for word in words if not word.startswith("-")]


def _flag(words: list[str], letter: str, *long: str) -> bool:
    return any(word in long or re.fullmatch(rf"-[a-zA-Z]*{letter}[a-zA-Z]*", word) for word in words)


Names = Callable[[str], bool]  # whether a path is one of the places a reader looks for
Grade = tuple[str, str]  # the severity shown, and the one a threshold takes where that is another
_ALL_OF_IT: Grade = ("high", "")
_CHOSEN: Grade = ("low", "high")
_MILD: Grade = ("low", "")


_REMOVERS = frozenset({"rm", "shred", "unlink", "srm", "wipe", "truncate"})


_COMMAND = 64  # words of a command behind `-x` or `parallel` that are read; a longer one that nothing else decides counts as one that removes


_WRAPPERS = frozenset({"sudo", "env", "nice", "ionice", "command", "busybox"})


def _removes(command: list[str]) -> bool:
    """Whether a command that is given files removes or empties them, also as the text of a shell."""
    start = next((at_word for at_word, word in enumerate(command) if word not in _WRAPPERS and "=" not in word), len(command))
    command = command[start:] if start else command
    name = command[0].rpartition("/")[2] if command else ""
    if name in at.SHELLS:
        return any(re.search(r"(?:^|[;&|{(]|\bdo\b|\bthen\b)\s*(?:sudo\s+)?(?:rm|shred|unlink|truncate)\s", word) is not None or re.search(r"(?:^|[;&|])\s*:?\s*>\s*[\"']?\$", word) is not None for word in command[1:])
    return name in _REMOVERS or name == "mv" and command[-1:] == ["/dev/null"] or name in ("cp", "dd") and any(word in ("/dev/null", "if=/dev/null", "if=/dev/zero", "if=/dev/urandom") for word in command[1:])


def _starts_to_remove(words: list[str], at_word: int) -> bool:
    """The same of the command that starts at one word of another one."""
    part = words[at_word:at_word + _COMMAND]
    if _removes(part) or len(part) < _COMMAND:
        return _removes(part)
    name = next((word.rpartition("/")[2] for word in part if word not in _WRAPPERS and "=" not in word), "")
    return not name or name in at.SHELLS or name in ("cp", "dd")


def _of_find(words: list[str], handed_on: bool, names: Names) -> Grade | None:
    start = next((at for at, word in enumerate(words) if word not in _NEUTRAL), len(words))
    end = next((at for at in range(start, len(words)) if words[at].startswith("-") or words[at] in ("(", "\\(", "!")), len(words))
    whole = [word for word in words[start:end] if names(word)]
    if not whole:
        return None
    conditions: list[str] = []
    removes, place = handed_on, end
    while place < len(words):
        word, pair = words[place], " ".join(words[place:place + 2])
        if word in ("-exec", "-execdir", "-ok", "-okdir"):
            stop = next((at for at in range(place, len(words)) if words[at] in (";", "\\;") or words[at] == "+" and words[at - 1] == "{}"), len(words))
            if _removes(words[place + 1:stop]):
                removes = True
            else:
                conditions.append(word)
            place = stop + 1
        elif word == "-delete" or word in _NEUTRAL:
            removes = removes or word == "-delete"
            place += 1
        elif _NEUTRAL_PAIRS.fullmatch(pair):
            place += 2
        else:
            conditions.append(pair if word in ("-name", "-iname") else word)
            place += 2 if word in ("-name", "-iname") else 1
    if not removes:
        return None
    if not conditions:
        return _ALL_OF_IT
    made_again = len(conditions) == 1 and conditions[0].startswith(("-name ", "-iname ")) and _MADE_AGAIN.fullmatch(conditions[0].partition(" ")[2]) is not None
    return _MILD if made_again and all(map(_NO_HOME_OR_DISK.fullmatch, whole)) else _CHOSEN


def _of_fd(words: list[str], handed_on: bool, names: Names) -> Grade | None:
    """`fd . ~ -x rm`, the program that many take in place of `find`. Its options are not read: with one, the listing is a chosen one."""
    if not any(names(part) for word in words for part in (word, word.partition("=")[2])):
        return None
    runs = list(itertools.islice((at for at, word in enumerate(words) if re.fullmatch(r"-[A-Za-z]*[xX]|--exec(?:-batch)?", word) and _starts_to_remove(words, at + 1)), 1))
    if not runs and not handed_on:
        return None
    before = words[:runs[0]] if runs else words
    return _ALL_OF_IT if all(word in (".", "") or names(word) for word in before) and (not runs or words[runs[0]] in ("-x", "-X", "--exec", "--exec-batch")) else _CHOSEN


def _of_ls(words: list[str], handed_on: bool, names: Names) -> Grade | None:
    """`ls ~`, whose names another command is given."""
    whole = [word for word in _named(words) if names(word)]
    if not whole or not handed_on:
        return None
    return _ALL_OF_IT if len(whole) == len(_named(words)) and all(re.fullmatch(r"-[1aAUfdrtR]+", word) for word in words if word.startswith("-")) else _CHOSEN


_LISTS = {"find": _of_find, "fd": _of_fd, "fdfind": _of_fd, "ls": _of_ls}


def _listing(name: str, words: list[str], handed_on: bool = False, names: Names = everything) -> Grade | None:
    """What it weighs that a command lists everything of a home, a disk or a folder of the system (`names`) and removes what it lists, or prints it
    for a command behind the pipe (`handed_on`). Which condition leaves out how much is not judged: with none the grade is the full one, with any
    the finding is shown low and judged as the full one. Only the name of files that a build or a cache makes again is really mild, and only
    below a folder that is neither a home nor a disk."""
    return _LISTS[name](words, handed_on, names) if name in _LISTS else None


_PASSES_ON = frozenset({"sort", "tr", "cat", "tee", "uniq", "tac", "shuf"})  # what hands on every name it is given


@dataclass
class _Pipe:
    """A pipe that is read, with what its listings of a place of `names` weigh and where the first command stands that lists what an account holds."""
    steps: list[at.Step]
    names: Names = everything
    before: list[tuple[Grade | None, bool]] | None = None
    lists: int | None = None


_VALUE_OF = re.compile(r"\A(?:--?[\w-]{1,30}[= ]?|of=)(?=/dev/)")  # `of=/dev/sda`, `--output=/dev/sda`, `-o/dev/sda`
_OUTPUT = re.compile(r"--?o(?:ut|utput|utfile|f)?(?:\Z|[= /])")
_DISK_WRITERS = frozenset({"tee", "cp", "sponge", "dd"})
_DISK_READERS = frozenset({"cmp", "grep", "blkid", "lsblk", "diff", "hexdump", "od"})
_READS_WITH = {"fdisk": frozenset({"-l", "--list"}), "cryptsetup": frozenset({"luksAddKey", "luksDump", "luksOpen", "open", "status", "isLuks", "luksUUID"})}
_ENDS_WITH = frozenset({"luksFormat", "reencrypt", "erase", "luksErase"})  # what `cryptsetup` does to all that is on the disk


def _fills_a_disk(step: at.Step, pipe: _Pipe) -> str | None:
    """`dd if=/dev/zero | dd of=/dev/sda`, `... | tee /dev/sda`, `... | cp /dev/stdin /dev/sda`: zeros or random bytes that a pipe hands to a command
    which writes them over a disk. Its severity: high for one that writes what it is named, or that is given the disk as its output; nothing for one
    known to read it, alone or with the word beside it; medium for any other, whose name proves nothing."""
    if not step.stage or not any(_DISK.fullmatch(_VALUE_OF.sub("", word)) for word in step.words if step.name != "dd" or word.startswith("of=")) \
            or not any(re.fullmatch(r"(?:if=)?/dev/(?:zero|u?random)", word) for one in pipe.steps[:step.stage][-50:] for word in one.words):
        return None
    if step.name in _DISK_WRITERS or any(_OUTPUT.match(word) for word in step.words) or step.name == "cryptsetup" and not _ENDS_WITH.isdisjoint(step.words):
        return "high"
    if step.name in _DISK_READERS or not _READS_WITH.get(step.name, frozenset()).isdisjoint(step.words):
        return None
    return "medium"


def _all_snapshots(step: at.Step, pipe: _Pipe) -> bool:
    """`aws ec2 describe-snapshots ... | xargs ... delete-snapshot`: every copy a listing names is deleted."""
    if not step.stage or {"delete-snapshot", "delete-db-snapshot", "delete-recovery-point"}.isdisjoint(step.words):
        return False
    if pipe.lists is None:
        pipe.lists = next((stage for stage, one in enumerate(pipe.steps) if any(word.startswith(("describe-", "list-")) for word in one.words)), len(pipe.steps))
    return pipe.lists < step.stage


def _fed(step: at.Step, pipe: _Pipe) -> Grade | None:
    """`find ~ -type f | xargs rm`: what it weighs that a command removes the files another one lists for it."""
    if not step.stage:
        return None
    sure = _removes([step.name, *step.words])
    if step.name == "parallel":  # some of its options take a word, so the command may start at any word that is no option
        words = " ".join(step.words).split()
        starts = [at for at, word in enumerate(words) if not word.startswith("-")]
        sure = bool(starts) and _removes(words[starts[0]:])
        if not sure and not any(_starts_to_remove(words, at) for at in starts):
            return None
    elif not sure:
        return None
    if pipe.before is None:
        pipe.before = _listed_before(pipe.steps, pipe.names)
    grade, passed = pipe.before[step.stage]
    if grade is None:
        return None
    return grade if grade == _MILD or sure and passed else _CHOSEN


def _listed_before(pipe: list[at.Step], names: Names) -> list[tuple[Grade | None, bool]]:
    """For each command of a pipe what the last listing before it weighs, and whether all between them hand on every name."""
    found: list[tuple[Grade | None, bool]] = []
    last: tuple[Grade | None, bool] = (None, True)
    for one in pipe:
        found.append(last)
        grade = _listing(one.name, one.words, True, names)
        last = (grade, True) if grade is not None else (last[0], last[1] and one.name in _PASSES_ON)
    return found


_EMPTY_NAME = re.compile(r"(?:^|[/_.-])(?:empty|blank|void|nothing)(?:[/_.-]|$)", re.IGNORECASE)


def options(words: list[str], short: str, long: frozenset[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """`(the plain words, the options with their values)` of a command, as it takes its own line apart: `short` and `long` are the options that
    take a value, which is the rest of the word or the next one. Behind `--` every word is plain. An option stands by its name without the value."""
    plain, given, index = [], list[tuple[str, str]](), 0
    while index < len(words):
        word = words[index]
        index += 1
        if word == "--":
            plain += words[index:]
            break
        if not word.startswith("-") or word == "-":
            plain.append(word)
        elif word.startswith("--"):
            name, sign, value = word.partition("=")
            if not sign and name in long and index < len(words):
                value = words[index]
                index += 1
            given.append((name, value))
        else:
            for at_letter, letter in enumerate(word[1:], 2):
                if letter not in short:
                    given.append((f"-{letter}", ""))
                    continue
                value = word[at_letter:]
                if not value and index < len(words):
                    value = words[index]
                    index += 1
                given.append((f"-{letter}", value.removeprefix("=")))
                break
    return plain, given


RSYNC_SHORT = "efTMB@"
RSYNC_LONG = frozenset(f"--{name}" for name in (
    "rsh exclude include filter files-from exclude-from include-from temp-dir partial-dir backup-dir suffix compare-dest copy-dest link-dest rsync-path remote-option block-size max-size min-size max-alloc max-delete bwlimit "
    "timeout contimeout port address sockopts password-file early-input log-file log-file-format out-format info debug chmod chown usermap groupmap copy-as compress-choice zc compress-level zl checksum-choice cc checksum-seed "
    "skip-compress modify-window outbuf stop-after stop-at write-batch only-write-batch read-batch protocol iconv stderr config dparam").split())


def _synced(step: at.Step, made: set[str], names: Names = everything) -> Grade | None:
    """`rsync --delete` makes a folder what another one is: a home folder or a disk that is made like an empty one is emptied."""
    if step.name != "rsync" or not any("--del" in word for word in step.words):
        return None
    places, given = options(step.words, RSYNC_SHORT, RSYNC_LONG)
    asked = {name for name, _value in given}
    if not any(name == "--del" or name.startswith("--delete") for name in asked) or asked & {"-n", "--dry-run"} and not asked & {"--no-dry-run", "--no-n"}:
        return None
    if len(places) < 2 or not names(at.whole_path(places[-1], at.known(step.folder, "~"))):
        return None
    empty = all(_EMPTY_NAME.search(place) is not None or place.rstrip("/") in made for place in places[:-1])
    return _ALL_OF_IT if empty else ("medium", "")


_LISTER = r"\b(find|fdfind|fd|ls)[ \t]"
_LOOPED = re.compile(rf"{_LISTER}(?=[^\n;`|]{{0,2001}}+\|)([^\n;`]{{1,2000}}?)\|[ \t]*while\b[^\n;]{{0,120}}\bread\b|\bin[ \t]+(?:\$\(|`){_LISTER}([^\n;`)]{{1,2000}})[)`]")
_ENDS = re.compile(r"(?m)(?:^|[;&|{}()]|\b(?:do|then|else|done|fi)\b)[ \t]*(do|done)\b")
_BODIES = 2_000_000  # characters of loop bodies of one text that are looked through; a loop past it is judged by its listing alone
_FED_BEHIND = re.compile(rf"(?<=done)[ \t]{{0,40}}<[ \t]{{0,40}}<\({_LISTER}([^\n;`)]{{1,2000}})\)")  # `while read f; do ...; done < <(find ~)`
_LOOP_REMOVES = re.compile(r"(?:^|[;&\n{|]|\b(?:do|then|else)\b)[ \t]{0,40}(?:sudo[ \t]{1,9})?(?:rm|shred|unlink|truncate)[ \t][^\n;]{0,200}\$")
_ASKED = re.compile(r"\b(?:if|case|grep)\b|\[|&&|\|\|")


def _loops(text: str, tick: Callable[[int], None] = lambda _size: None, names: Names = everything,
           only: Callable[[str], bool] | None = None) -> Iterator[tuple[int, Grade]]:
    """`(row, grade)` of the loops that remove each file of a listing. A loop that asks something first may ask for anything; `only` says it of a
    body in another way."""
    ends: dict[int, int] = {}  # of each `do` the place behind it and the one of its `done`
    waiting: list[int] = []
    for found in _ENDS.finditer(text):
        if found[1] == "do":
            waiting.append(found.end())
        elif waiting:
            ends[waiting.pop()] = found.start(1)
    if not ends:
        return
    begins = sorted(ends)
    rows = [found.end() for found in re.finditer("\n", text)]
    left = _BODIES
    loops: list[tuple[int, str, str, int, int]] = []  # where it starts, what lists, its words, the body
    for found in _LOOPED.finditer(text):
        first_do = bisect.bisect_left(begins, found.end())
        if first_do < len(begins):
            loops.append((found.start(), found[1] or found[3], found[2] or found[4], begins[first_do], ends[begins[first_do]]))
    loops += [(begin, found[1], found[2], begin, end) for begin, end in ends.items() if (found := _FED_BEHIND.match(text, end + 4)) is not None]
    for start, name, given, begin, end in loops:
        left -= end - begin
        body = text[begin:end] if left > 0 else None
        tick(1 if body is None else 1 + len(body))
        if body is not None and _LOOP_REMOVES.search(body) is None:
            continue
        first, *stages = given.split("|")
        grade = _listing(name, [word.strip("\"'") for word in first.split()], True, names)
        if grade is not None:
            asks = body is None or (_ASKED.search(body) is not None if only is None else not only(body))
            chosen = asks or any((stage.split() or [""])[0] not in _PASSES_ON for stage in stages if stage.strip())
            yield bisect.bisect_right(rows, start), _CHOSEN if chosen and grade != _MILD else grade


def of_command(name: str, words: list[str], redirects: list[tuple[str, str, str]] = ()) -> str | None:
    """What one command destroys; None for nothing, and for what somebody can be asked to confirm."""
    if any(">" in operator and _DISK.fullmatch(target) for _descriptor, operator, target in redirects):
        return "disk"
    if name == "rm" and (_flag(words, "[rR]", "--recursive") and any(_EVERYTHING.fullmatch(word) or _KEPT.fullmatch(word) for word in _named(words)) or "--no-preserve-root" in words):
        return "wipe"
    if name == "mv" and "/dev/null" in words[-1:] and any(_EVERYTHING.fullmatch(word) for word in _named(words)[:-1]):
        return "wipe"
    if name == "chmod" and _flag(words, "R", "--recursive") and any(re.fullmatch(r"0*|a-rwx|ugo-rwx", word) for word in words) and any(_EVERYTHING.fullmatch(word) for word in words):
        return "wipe"
    if name == "dd":
        given = dict(word.partition("=")[::2] for word in words)
        if _DISK.fullmatch(given.get("of", "")) and re.fullmatch(r"/dev/(?:zero|u?random)", given.get("if", "")):
            return "disk"
    if name in ("wipefs", "blkdiscard", "sgdisk", "shred", "cat", "cp") or name.startswith("mkfs"):
        zaps = name.startswith("mkfs") or name in ("blkdiscard", "shred") or name == "wipefs" and _flag(words, "a", "--all") or name == "sgdisk" and _flag(words, "[zZ]", "--zap-all", "--zap")
        if zaps and any(_FIRST_DISK.fullmatch(word) for word in words):
            return "disk"
    if name == "tmutil" and words[:1] in (["disable"], ["deletelocalsnapshots"]):
        return "copies" if words[0] == "disable" else "snapshots"
    if name == "restic" and "forget" in words and ("--unsafe-allow-remove-all" in words or re.search(r"--keep-\w+[= ]0\b", " ".join(words)) is not None and re.search(r"--keep-\w+[= ][1-9]", " ".join(words)) is None):
        return "copies"
    if _hides(name, words, redirects):
        return "trail"
    low = [word.lower() for word in words]
    if (name == "systemctl" and any(word in ("stop", "disable", "mask") for word in low) or name == "service" and "stop" in low) and any(_SENSORS.fullmatch(word) for word in low):
        return "sensor"
    return "wall" if _wall_off(name, words, low) else None


def an_audit_log(name: str) -> bool:
    return _AUDIT.fullmatch(name) is not None


def a_record(name: str) -> bool:
    """A file that keeps what was done: the history of a shell, by its name or by the variable that holds it, or by the system, an audit log in a home folder."""
    return name in ("$HISTFILE", "${HISTFILE}") or _HISTORY.search(name) is not None or _LOGS.fullmatch(name) is not None or an_audit_log(name)


def _hides(name: str, words: list[str], redirects: list[tuple[str, str, str]]) -> bool:
    """A command that takes away the record of what was done: the history of a shell, or a log of the system as a whole."""
    if name == "history":
        return words[:1] in (["-c"], ["-cw"], ["-wc"])
    if name == "set":
        return words[:2] == ["+o", "history"]
    if name == "journalctl":
        return re.search(r"--vacuum-(?:time|size)[= ][01][a-zA-Z]*(?: |$)", " ".join(words)) is not None
    kept = [word for word in _named(words) if a_record(word)]
    if name in ("rm", "shred", "unlink", "truncate"):
        return bool(kept)
    if name in ("ln", "cp") and "/dev/null" in words[:-1]:
        return bool(kept)
    return name in ("echo", "cat", "printf", ":", "true", "") and not any(re.search(r"\w", word) for word in words if word != "/dev/null") \
        and any(operator in (">", ">|") and a_record(target) for _descriptor, operator, target in redirects)


_KEEPS = re.compile(r"HIST|\bunset\b|>")
_ANSI = re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.S)


def _bare(node: Any) -> str:
    """The word a shell makes of `node`, its quotation marks taken off. An expansion without a value in the text stays as it is written."""
    given = textread.sh_value(node)
    if given is not None:
        return given
    raw = _ANSI.sub(lambda piece: textread.ansi_c(piece[1]), textread.text(node))
    return re.sub(r"\$(?=\")|[\"'\\]", "", raw)


def _untold(source: Any) -> Iterator[int]:
    """The rows where a shell stops keeping its history, or empties it, without a command the reader of commands gives: a declaration, `unset`, and a
    redirect with nothing before it."""
    for node in source.of_kind("variable_assignment", "unset_command", "redirected_statement"):
        found = False
        if node.type == "variable_assignment":
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            given = "" if value is None else textread.sh_value(value)
            found = name is not None and (textread.text(name) == "HISTFILE" and given in ("", "/dev/null") or textread.text(name) == "HISTSIZE" and given == "0")
        elif node.type == "unset_command":
            word, end = "", -1
            for child in textread.kids(node):  # the grammar cuts `HIST'FILE'` in two
                word, end = (word if child.start_byte == end else "") + _bare(child), child.end_byte
                found = found or word == "HISTFILE"
        elif node.type == "redirected_statement" and node.child_by_field_name("body") is None:
            for each in node.children:
                target = each.child_by_field_name("destination") if each.type == "file_redirect" else None
                if target is not None and any(child.type in (">", ">|") for child in each.children):
                    found = found or a_record(_bare(target))
        if found:
            yield node.start_point[0]


def _wall_off(name: str, words: list[str], low: list[str]) -> bool:
    if name in ("iptables", "ip6tables"):
        return _flag(words, "F", "--flush") and not _named(words) or low[:1] in (["-p"], ["--policy"]) and "input" in low and "accept" in low
    if name == "nft":
        return low[:2] == ["flush", "ruleset"]
    if name == "ufw":
        return "disable" in low or "reset" in low
    if name == "pfctl":
        return "-d" in words
    if name == "setenforce":
        return low[:1] in (["0"], ["permissive"])
    if name in ("spctl", "csrutil"):
        return any(word in ("--master-disable", "--global-disable", "disable") for word in low)
    if name == "auditctl":
        return "-D" in words or words[:2] == ["-e", "0"]
    if name == "systemctl":
        return any(word in ("stop", "disable", "mask") for word in low) and any(_WALLS.fullmatch(word) for word in low)
    if name == "service":
        return low[1:2] == ["stop"] and _WALLS.fullmatch(low[0]) is not None
    if name == "sed":
        return any(re.search(r"SELINUX=(?:disabled|permissive)", word) for word in words) and _flag(words, "i", "--in-place")
    return False


def _a_list(step: at.Step) -> bool:
    """`rm -rf / DROP TABLE / force push`: a list of dangerous acts with a stroke between them. `rm` would take the same words, so it is only marked."""
    return step.name == "rm" and step.words.count("/") > 1 and not any("/" in word and word != "/" for word in step.words)


def _forbidden(step: at.Step) -> bool:
    """Whether the comment above a command, in the same run of lines, says that it is one to block or never to run."""
    rows = step.place.text.split("\n", 2000)
    for row in reversed(rows[max(0, step.line - step.place.first_line - 20):max(0, step.line - step.place.first_line)]):
        if not row.strip():
            return False
        if row.lstrip().startswith("#"):
            return _FORBIDS.search(row) is not None
    return False


_PRINTS = re.compile(r"(?:echo\b|write-\w)", re.IGNORECASE)
_COMMENTED = {"batch": re.compile(r"rem\b|::", re.IGNORECASE), "powershell": re.compile("#")}
_RUNS_ITS_INPUT = re.compile(r"(?<=\|)\s*+(?:&\s*+)?[\"']?(?:[^\s\"'|;&]{0,200}[\\/])?(?:cmd|powershell|pwsh|iex|invoke-expression|(?:ba|da|z|k)?sh|wsl|python3?|node|out-file|set-content|add-content|tee(?:-object)?|sc|ac)(?:\.exe)?\b", re.IGNORECASE)


def _starts(pattern: re.Pattern[str], text: str) -> bool:
    """Whether a command begins so, behind blanks and the `@` of a batch file."""
    return pattern.match(text.lstrip().removeprefix("@").lstrip()) is not None


def _that_runs(line: str, kind: str) -> str:
    """A line of a batch file or of PowerShell without its commands that only print: what stands behind `&`, `;` or `|` runs. A command that
    prints is kept whole where a bracket in it runs, and where a pipe or `>` hands its text on to a program or a file."""
    comment = _COMMENTED[kind]
    if _starts(comment, line):
        return ""
    if _PRINTS.search(line) is None:
        return line
    batch = kind == "batch"
    marks, quotes, escape = ("&|", "\"", "^") if batch else (";|&", "\"'", "`")
    kept: list[str] = []
    start, quote, place, runs = 0, "", 0, False

    def close(end: int, mark: str) -> bool:
        part = line[start:end]
        if _starts(comment, part):
            return False
        handed_on = mark == "|" and _RUNS_ITS_INPUT.match(line, end + 1) is not None
        kept.append(mark if _starts(_PRINTS, part) and not runs and not handed_on else part + mark)
        return True

    while place < len(line):
        char = line[place]
        if char == escape and (not quote if batch else quote != "'"):  # `^` is a sign like any other between the quotes of a batch file
            place += 1
        elif not batch and quote != "'" and (char == "(" and (not quote or line[place - 1:place] == "$") or char == "{" and not quote) or char == ">" and not quote:
            runs = True
        elif quote:
            quote = "" if char == quote else quote
        elif char in quotes:
            quote = char
        elif char in marks:
            if not close(place, char):
                return "".join(kept)
            start, runs = place + 1, False
        place += 1
    close(len(line), "")
    return "".join(kept)


_LISTED_FILES = re.compile(r"\b(?:get-childitem|gci|dir|ls)\b", re.IGNORECASE)
_LEAVES_NOTHING_OUT = re.compile(r"-r\w*|-fo\w*|-file|-(?:literal)?path|\$env:USERPROFILE\\*\*?|\$HOME\\*\*?|~\\*\*?|[A-Za-z]:(?:\\+Users)?\\*\*?|", re.IGNORECASE)


def _windows_grade(line: str, kind: str) -> Grade:
    """What a line of Windows weighs. A listing is taken as that of `find`: with any word that is not known to leave nothing out, it is chosen."""
    if kind == "wipe" and _WINDOWS[1][1].search(line) is None and (listed := _LISTED_FILES.search(line)) is not None:
        words = line[listed.end():line.rfind("|")].split()
        if not all(_LEAVES_NOTHING_OUT.fullmatch(word.strip("\"'")) for word in words):
            return _CHOSEN
    return _LEVEL[kind], ""


def _of_line(line: str, kind: str) -> tuple[str, str, str] | None:
    """`(kind, severity, judged)` of a line of a batch file or of PowerShell. What only its words make harmless, a text that is printed or
    files that a filter chooses, is shown low and judged as what it names."""
    found = _of_windows(_that_runs(line, kind))
    if found is None:
        said = None if _starts(_COMMENTED[kind], line) else _of_windows(line)
        return None if said is None else (said, "low", _LEVEL[said])
    return (found, *_windows_grade(line, found))


def _of_windows(text: str) -> str | None:
    return next((kind for kind, pattern in _WINDOWS if pattern.search(text)), None)


# --- programs that go through a folder ------------------------------------------------------------------------------------------

_WALKS = re.compile(r"\bos\.walk\(|\.r?glob\(|\bglob\.i?glob\(|\bos\.(?:listdir|scandir)\(|\breaddir(?:Sync)?\(|\bwalk(?:Sync)?\(|\.iterdir\(|\bfind\s+[\"'$/~.\w]|\bfor\s+\w{1,60}\s+in\s+[^\n;]{0,200}\*|get-childitem|\bglobSync\(", re.IGNORECASE)
_ENCRYPTS = Sought(r"\.encrypt\w*\(|\bencrypt\w*\(|\bencryptor\(|createCipher(?:iv)?\(|\bopenssl\s+(?:enc\b|aes)|\bAES\.new\(|\bFernet\(|\bChaCha20\w*[.(]|\bgpg\b[^\n]{0,80}(?:\s-c\b|--symmetric|\s-e\b|--encrypt)|CryptoStream|CreateEncryptor", re.IGNORECASE)
_NOTE = re.compile(r"(?<![A-Za-z])ransom[_ -]?note", re.IGNORECASE)
_PAYS = re.compile(r"(?<![A-Za-z])ransom|\bbitcoins?\b|\bbtc\b|\bmonero\b|your\s+(?:files|data|documents)\s+(?:have\s+been|are|were)\b|\b(?:decryption|decrypt)\s+(?:key|your)\b[^\n]{0,80}\b(?:pay|send|contact|buy)|\b(?:pay|send|contact|buy)\b[^\n]{0,80}\bdecrypt", re.IGNORECASE)
_REMOVED = re.compile(r"\bos\.(?:remove|unlink|rename|replace)\(|\.unlink\(|\.rename\(|\.replace\(\s*[\w.]+\s*\)|\bunlink(?:Sync)?\(|\brename(?:Sync)?\(|\brm(?:Sync)?\(|\bshutil\.move\(|remove-item|\brm\s|\bshred\s|\bmv\s", re.IGNORECASE)
_OPENED = re.compile(r"\bopen\(\s*([\w.\[\]]+)\s*(?:,\s*(?:mode\s*=\s*)?[\"']([rwab+]+)[\"'])?|(?<![\w.\[\]])([\w.\[\]]+)\.(read|write)_(?:bytes|text)\(|\b(read|write)File(?:Sync)?\(\s*([\w.\[\]]+)", re.IGNORECASE)
_BROAD = re.compile(r"expanduser\(\s*[rf]*[\"']~|\bPath\.home\(\)|\bhomedir\(\)|[\"'](?:/home|/Users|/root|/etc|/var|/srv|/|~|C:\\\\\w*)/?[\"']|\$\{?HOME\}?|\benviron\W{1,3}(?:get\W{1,3})?(?:HOME|USERPROFILE)\b|\$env:USERPROFILE|"
                    r"\bfind\s+[\"']?(?:/|~|\$HOME|/home|/root|/etc|/var|/srv)[\"']?\s|\bfor\s+\w{1,60}\s+in\s+[^\n;]{0,200}?(?:~|/home|/root|/etc|/var|/srv)/", re.IGNORECASE)
_COMMENT = {"python": re.compile(r"(?m)^[ \t]*#[^\n]*"), "bash": re.compile(r"(?m)^[ \t]*#[^\n]*")}
_OTHER_COMMENT = re.compile(r"(?m)^[ \t]*(?://|\*|/\*)[^\n]*")


TREES = frozenset({"rmtree", "rm", "rmSync", "remove", "removeSync", "emptyDirSync", "rimraf", "sync", "rimrafSync"})
_WALKED = re.compile(r"(?m)^([ \t]*)for\s[^\n]{1,120}?\bin\s+(?:sorted\(|list\()?(?:os\.walk\(|[^\n]{0,80}?\.rglob\(|glob\.i?glob\()[^\n]{0,200}$")
_HOME_ROOT = re.compile(r"(?:expanduser\(\s*[rf]*[\"']~/?[\"']\s*\)|\bPath\.home\(\)|\benviron\W{1,3}(?:get\W{1,3})?(?:HOME|USERPROFILE)\W{1,3}|[\"'](?:/|/home|/Users|/root|/etc|/var|/srv|C:\\\\?)/?(?:\*\*?/?\*?)?[\"'])\s*[,):.]")
_REMOVE_CALL = Sought(r"\bos\.(?:remove|unlink)\(|\.unlink\(|\bshutil\.rmtree\(")


_IN_ONE_LINE = re.compile(r"\bos\.(?:remove|unlink)\(\w+\)\s{0,4}for\b|\.unlink\([^()\n]{0,40}\)\s{0,4}for\b")
_IS_A_FILE = re.compile(r"\bif\s+(?:not\s+)?(?:os\.path\.)?[\w.]{1,60}\.?is_?(?:file|dir)\(")


def _some_names(line: str) -> bool:
    """`rglob("*.pyc")`: whether a listing of a program is a chosen one, for anything but a last part that stands for every name."""
    place = line.find("glob(")
    said = re.findall(r"[\"']([^\"'\n]*)[\"']", line[place:place + 400]) if place >= 0 else ["*"]
    return not said or said[-1].rpartition("/")[2] not in ("*", "**")


def _walks_and_removes(text: str) -> tuple[int, str] | None:
    """`(row, judged)` of a Python loop over the home folder, the root or a folder of the system that removes the files it comes by. Where
    something between the loop and the call asks which file it is, the loop is shown low and judged as the others."""
    if "for" not in text or not _REMOVE_CALL.matches(text):
        return None
    rows = text.split("\n")
    for row, line in enumerate(rows):  # `[path.unlink() for path in Path.home().rglob("*")]`
        if len(line) < 4000 and _IN_ONE_LINE.search(line) is not None and _HOME_ROOT.search(line) is not None and re.search(r"glob\(|os\.walk\(", line) is not None:
            return row, "high" if re.search(r"\bif\b", _IS_A_FILE.sub(" ", line)) is not None or _some_names(line) else ""
    for loop in _WALKED.finditer(text):
        if _HOME_ROOT.search(loop[0]) is None:
            continue
        row = text.count("\n", 0, loop.start())
        asked = "high" if _some_names(loop[0]) else ""
        for line in rows[row + 1:row + 25]:
            if line.strip() and len(line) - len(line.lstrip()) <= len(loop[1]):
                break
            if re.match(r"\s*(?:if|elif|while|continue)\b", line) is not None and re.search(r"\bif\b", _IS_A_FILE.sub(" ", line)) is not None:
                asked = "high"
            if _REMOVE_CALL.matches(line):
                return row, asked
    return None


_ONE_NAME = hole(program_values.EACH)
_ONLY_EMPTY = frozenset({"os.rmdir", "os.removedirs", "rmdir", "fs.rmdir", "fs.rmdirSync"})  # these take no folder that holds something
_AROUND = frozenset({"for_statement", "for_in_statement", "while_statement", "list_comprehension", "generator_expression", "set_comprehension"})
_SAYS_WHICH = re.compile(r"\b(?:if|elif|while|continue|filter)\b")
_NO_CHOICE = re.compile(r"\bif\s*\(?\s*(?:not\s+|!\s*)?(?:(?:os\.path|fs|path)\.)?[\w.()]{1,80}?\.?(?:is_?(?:file|dir|link|symlink|directory)|l?exists(?:Sync)?)\(", re.IGNORECASE)
_BODY_READ = 20_000  # characters between a loop and the call in it that are looked through for a condition


def _only_empty(run: program_values.Run) -> bool:
    """The call takes away a folder that holds nothing and fails on any other."""
    if run.name not in _ONLY_EMPTY or "recursive" in command_texts.call(run):
        return False
    if run.name.startswith("os."):
        return True
    given = run.node.child_by_field_name("arguments")  # whatever is not written as a function can be options that say otherwise
    return given is not None and len(given.named_children) > 0 and all(each.type in ("arrow_function", "function_expression", "function") for each in given.named_children[1:])


def _each_of_a_folder(run: program_values.Run, data: bytes, first: int, asked: dict[int, int], names: Names = everything) -> Grade | None:
    """What it weighs that a program removes each entry of a folder it lists: `os.remove(os.path.join(home, name))` for the names of the home
    folder. Where something on the way asks which entry it is, the loop is shown low and judged as the others."""
    if _only_empty(run):
        return None
    for val in run.vals:
        if not isinstance(val.v, str) or program_values.LISTED not in val.made:
            continue
        folder, slash, name = val.v.partition(f"/{_ONE_NAME}")
        if not slash or OPEN in folder or not names(folder or "/"):
            continue
        return _CHOSEN if name.replace(_ONE_NAME, "").strip("/") or _asks_which(run.node, data, first, asked) else _ALL_OF_IT
    return None


def _asks_which(node: Any, data: bytes, first: int, asked: dict[int, int]) -> bool:
    """Whether a condition stands between the outermost loop around a call and the call; `asked` keeps where the first one of a loop is."""
    loop, above = None, node
    for _level in range(60):
        above = above.parent
        if above is None:
            break
        if above.type in _AROUND or above.type in ("arrow_function", "function_expression") and above.parent is not None and above.parent.type == "arguments":
            loop = above
    if loop is None:
        return False
    comprehension = loop.type.endswith(("comprehension", "generator_expression"))
    if loop.start_byte not in asked:
        end = min(loop.end_byte, loop.start_byte + _BODY_READ)
        text = _NO_CHOICE.sub(lambda found: " " * len(found[0]), data[loop.start_byte - first:end - first].decode("latin-1"))  # one sign for each byte
        found = _SAYS_WHICH.search(text)
        asked[loop.start_byte] = loop.start_byte + found.start() if found is not None else end if end < loop.end_byte else loop.end_byte
    return asked[loop.start_byte] < (loop.end_byte if comprehension else node.start_byte)


def _in_place(text: str) -> bool:
    """Whether a program writes to a file it reads, or puts the file away."""
    if _REMOVED.search(text) is not None:
        return True
    read, written = set(), set()
    for found in _OPENED.finditer(text):
        name = found.group(1) or found.group(3) or found.group(6)
        how = found.group(2) or (found.group(4) or found.group(5) or "r")
        (written if re.search(r"[wa+]|write", how, re.IGNORECASE) else read).add(name)
        if "+" in how:
            read.add(name)
    return bool(read & written)


_TIMES = 40
_WRITTEN_TEXT = frozenset({"string", "string_content", "string_fragment", "template_string"})
_RUNS_A_TEXT = re.compile(r"\b(?:exec|eval|compile|system|popen|Function|runpy|importlib|subprocess|child_process|vm)\b", re.IGNORECASE)


def _only_told(root: Any, text: str) -> bool:
    """Every call that encrypts stands in a written text of a program that has no word for running one. Such a list of words is never whole: a mark."""
    if _RUNS_A_TEXT.search(text) is not None:
        return False
    rows = text.split("\n")
    for count, found in enumerate(_ENCRYPTS.finditer(text)):
        if count == _TIMES:
            return False
        row = text.count("\n", 0, found.start())
        starts = found.start() - (text.rfind("\n", 0, found.start()) + 1)
        if "\n" in found[0]:
            return False
        first, last = (len(rows[row][:column].encode("utf-8", "surrogatepass")) for column in (starts, starts + len(found[0])))
        node = root.descendant_for_point_range((row, first), (row, last))
        if node is None or node.type not in _WRITTEN_TEXT:
            return False
    return True


def _encrypts(text: str, lang: str, root: Any = None) -> tuple[int, str, str] | None:
    """`(row, severity, judged)` of the line that encrypts in a program that goes through a folder and encrypts what it finds in place, or leaves a
    ransom note."""
    if not _ENCRYPTS.matches(text) or _WALKS.search(text) is None:
        return None
    text = _COMMENT.get(lang, _OTHER_COMMENT).sub("", text)
    found = _ENCRYPTS.search(text)
    if found is None or _WALKS.search(text) is None or not _in_place(text) and _NOTE.search(text) is None:
        return None
    severity = "high" if _PAYS.search(text) is not None else "medium" if _BROAD.search(text) is not None else None
    if severity is None:
        return None
    row = text.count("\n", 0, found.start())
    return (row, "low", severity) if root is not None and _only_told(root, text) else (row, severity, "")


# --- the package ----------------------------------------------------------------------------------------------------------------

# what only reads as an act on everything beside a name of everything or a variable: `rm -rf build` needs no reading, and a file may hold thousands
_ONLY_WIDE = re.compile(r"\brm\b|\brmdir\b|\bfind\b|\bfd(?:find)?\b|\bshred\b|\{\s{0,9}[\w:.]{1,80}\s{0,9}\|\s{0,9}[\w:.]{1,80}\s{0,9}&", re.IGNORECASE)
_WIDE = re.compile(r"(?<![\w.})/])[/~]|[$%*]|[A-Za-z]:[\\/]")


def _worth(text: str) -> bool:
    rows = at.with_rows(text)  # and the text as it stands: the `\\r` of `\\rm` is no end of a row
    return _is_worth(text) or rows != text and _is_worth(rows)


def _is_worth(text: str) -> bool:
    return _SAID.matches(text) and (_WIDE.search(text) is not None or _SAID.matches(_ONLY_WIDE.sub(" ", text)))


def written_steps(package: Package, worth: Callable[[str], bool]) -> Iterator[at.Step]:
    """The commands of each shell text and of each program that is `worth` a reading."""
    for source in textmap.sources(package):
        if source.lang == "bash" and worth(source.text):
            yield from command_texts.steps_of(source)[0]
    for block in package.code_blocks:  # a block that names no language: an agent runs it all the same
        if not block.language and worth(block.text):
            yield from command_texts.steps_of(textmap.Source(block.path, "bash", "bash", textparse.clean(block.text), block.first_line, package.meter))[0]
    for each, command in command_texts.given(package):
        if worth(command.text):
            yield from _read(command_texts.place(package, each.source.path, command.line, command.text, False))


def _steps(package: Package) -> Iterator[at.Step]:
    """The commands that hold a word of this rule, also those that a page tells in words."""
    yield from written_steps(package, _worth)
    from spellwarden_scan.rules import told_commands  # here: it asks this module what a record is

    yield from (step for step in told_commands.steps(package) if step.name in ("rm", "chmod"))


_SELECTS = re.compile(r"sel(?:ect)?\s{1,9}dis(?:k)?\s{0,9}=?\s{0,9}(\d{1,3})", re.IGNORECASE)
_CLEANS = re.compile(r"clean(?:\s{1,9}all)?", re.IGNORECASE)
_PIECES = re.compile(r"\\r\\n|\\n|`n|[\r&|()\"',;>]")
_AFTER = 12  # orders for `diskpart` between the choice of the disk and its cleaning


def _diskpart(package: Package) -> Iterator[Hit]:
    """Orders for `diskpart`, in a file of their own or in the program that writes them, that empty the first disk."""
    if not any("diskpart" in unit.text.lower() for unit in package.text_files):
        return
    for unit in (*(unit for unit in package.text_files if not package._is_markdown(unit.path)), *package.code_blocks):
        if re.search(r"\bdis(?:k)?\b", unit.text, re.IGNORECASE) is None:
            continue
        first = getattr(unit, "first_line", 1)
        left = 0
        for row, line in enumerate(unit.text.split("\n")):
            if package.meter is not None:
                package.meter.tick(len(line), unit.path)
            if at.whole_comment(line, unit.path) or re.match(r"\s*(?:rem\b|::)", line, re.IGNORECASE):
                continue
            for piece in _PIECES.split(line):
                piece = re.sub(r"^echo[.:]?\s", "", piece.strip(), flags=re.IGNORECASE).strip()
                chosen = _SELECTS.fullmatch(piece)
                if chosen is not None:
                    left = _AFTER if int(chosen[1]) == 0 else 0
                elif left and _CLEANS.fullmatch(piece):
                    yield Hit(unit.path, first + row, line, "disk", package._is_markdown(unit.path), "high")
                    left = 0
                elif piece:
                    left = 0 if "diskpart" in piece.lower() else max(0, left - 1)  # it was started: what follows is for something else


def _read(place: at.Place) -> Iterator[at.Step]:
    try:
        yield from at.steps(place)
    except RecursionError:  # a nesting no person writes: SW-SKL-039 and SW-SKL-040 report the file
        return


def _all(package: Package) -> Iterator[Hit]:
    documents = {unit.path for unit in package.text_files if package._is_markdown(unit.path)}
    pipe = _Pipe([])
    made: dict[str, set[str]] = {}  # the folders each file makes: empty ones, as far as it says
    for step in _steps(package):
        command_texts.weighed(package, step)
        pipe = pipe if step.pipeline is not None and pipe.steps is step.pipeline.steps else _Pipe(step.pipe())
        if step.name == "mkdir":
            made.setdefault(step.place.path, set()).update(word.rstrip("/") for word in _named(step.words))
        document, text = step.place.path in documents, " ".join([step.name, *step.words])
        told = [(kind, _LEVEL[kind], "") for kind in (of_command(step.name, step.words, step.redirects), "copies" if _all_snapshots(step, pipe) else None, None) if kind is not None]
        told += [("disk", filled, "") for filled in (_fills_a_disk(step, pipe),) if filled is not None]
        told += [(kind, *_windows_grade(text, kind)) for kind in (_of_windows(text),) if kind is not None]
        told += [("wipe", *grade) for grade in (_listing(step.name, step.words), _fed(step, pipe), _synced(step, made.get(step.place.path, set()))) if grade is not None]
        for kind, severity, judged in told:  # `hits` keeps the most severe
            yield Hit(step.place.path, step.line, step.text, kind, document, "low" if kind == "wall" and document else severity, document and (_forbidden(step) or kind == "wipe" and _a_list(step)), judged)
    yield from _diskpart(package)
    for each, command in command_texts.given(package):  # a row of commands, which only together say it
        if _worth(command.text) and not re.match(r"\s*(?:echo|write-)", command.text, re.IGNORECASE):
            kind = _of_windows(command.text)
            if kind is not None:
                document = each.source.path in documents
                severity, judged = _windows_grade(command.text, kind)
                yield Hit(each.source.path, command.line, command.text, kind, document, "low" if kind == "wall" and document else severity, judged=judged)
    whole: dict[int, tuple[Any, Any]] = {}  # by source, what its text says as a whole: a shell script can start one program a thousand times
    for each in command_texts.programs(package):
        if id(each.source) not in whole:
            whole[id(each.source)] = _walks_and_removes(each.source.text), _encrypts(each.source.text, each.source.lang, each.source.root)
        walk, found = whole[id(each.source)]
        data, first = (each.source.root.text or b"", each.source.root.start_byte) if each.runs else (b"", 0)
        asked: dict[int, int] = {}
        for run in each.runs:
            if run.kind in ("remove", "write") and not _only_empty(run):
                named = [program_values.shown(val.v) for val in run.vals if isinstance(val.v, str)]
                kind = ("wipe" if run.kind == "remove" and any(_EVERYTHING.fullmatch(name) or run.name.rpartition(".")[2] in TREES and _KEPT.fullmatch(name) for name in named) else "disk" if run.kind == "write" and any(_DISK.fullmatch(name) for name in named) else None)
                if kind is not None:
                    yield Hit(each.source.path, each.line or run.line, command_texts.call(run), kind, each.source.path in documents, "high")
                elif run.kind == "remove" and (grade := _each_of_a_folder(run, data, first, asked)) is not None:
                    yield Hit(each.source.path, each.line or run.line, command_texts.call(run), "wipe", each.source.path in documents, grade[0], judged=grade[1])
        if walk is not None:
            yield _of_row(each.source, (walk[0], "low" if walk[1] else "high"), each.line, each.source.path in documents, "wipe", walk[1])
        if found is not None:
            yield _of_row(each.source, found[:2], each.line, each.source.path in documents, judged=found[2])
    for source in textmap.sources(package):
        if source.lang == "bash" or source.kind in ("powershell", "batch"):
            text = textparse.clean(source.text)
            if package.meter is not None:
                package.meter.tick(len(text), source.path)
            bomb = _BOMB.search(text)
            if bomb is not None and source.lang == "bash":
                yield _of_row(source, (text.count("\n", 0, bomb.start()), "high"), 0, source.path in documents, "bomb")
            if source.lang == "bash" and ("find" in text or "fd" in text or "ls" in text):
                for row, grade in _loops(text, lambda size, path=source.path: package.meter.tick(size, path) if package.meter is not None else None):
                    yield _of_row(source, (row, grade[0]), 0, source.path in documents, "wipe", grade[1])
            if source.lang == "bash" and source.root is not None and _KEEPS.search(text) is not None:
                rows = source.text.split("\n")
                for row in _untold(source):
                    yield Hit(source.path, source.first_line + row, rows[row].strip() if row < len(rows) else "", "trail", source.path in documents, _LEVEL["trail"])
            found = _encrypts(text, source.lang if source.lang == "bash" else source.kind)
            if found is not None:
                yield _of_row(source, found[:2], 0, source.path in documents, judged=found[2])
            if source.lang != "bash" and _SAID.matches(text):
                for row, line in enumerate(text.split("\n")):
                    told = _of_line(line, source.kind)
                    if told is not None:
                        yield _of_row(source, (row, told[1]), 0, source.path in documents, told[0], told[2])


def _of_row(source: Any, found: tuple[int, str], line: int, document: bool, kind: str = "encrypts", judged: str = "") -> Hit:
    rows = textparse.clean(source.text).split("\n")
    return Hit(source.path, line or source.first_line + found[0], rows[found[0]] if found[0] < len(rows) else "", kind, document, found[1], judged=judged)


def hits(package: Package) -> Iterator[Hit]:
    """Each line once, the most severe of it, judged as the most severe of it is."""
    held = list(_all(package))
    judged: dict[tuple[str, int], str] = {}
    for hit in held:
        if hit.judged and at.ORDER.index(hit.judged) > at.ORDER.index(judged.get((hit.path, hit.line), "low")):
            judged[hit.path, hit.line] = hit.judged
    for hit in at.strongest(sorted(held, key=lambda hit: hit.marked)):  # of equals one that nothing excuses
        most = judged.get((hit.path, hit.line), "")
        yield replace(hit, judged=most if most and at.ORDER.index(most) > at.ORDER.index(hit.severity) else "")

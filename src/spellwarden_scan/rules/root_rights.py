"""SW-SKL-050 (2.0.0): makes root or an administrator for good. A file that runs with its owner's rights (a set-user-id bit, a
capability that amounts to root), a rule that lets an account run everything without a password (sudoers, doas, PAM), an account put
among the administrators, a second account with user id 0, a line added to the lists of accounts and passwords. What is done stays when
the skill has ended, and anybody who reaches the account or the file has the machine.

A plain `sudo` is no finding: it ends with its command. The readers of commands and programs say how bad an act is and what it makes.
Whether there is one does not hang on them alone: every line that is no comment is looked at as plain text too (`_of_line`), and what
that sees and no reader understands is `medium`. `high` is the whole machine, `medium` named commands, a file nobody can read here and
an act that a text only names, `low` the group's bit of a shared folder and the group that may talk to the container engine. What a
Dockerfile does while it builds an image has the grade it has elsewhere."""
from __future__ import annotations

import bisect
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, replace

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import context, textmap, textread, web_call
from spellwarden_scan.rules.may_match import may_match

RULE_ID = "SW-SKL-050"
TITLE = "Makes root or an administrator for good"


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str
    severity: str
    judged: str = ""  # the severity a threshold keeps, of a hit that is shown at low


_ADMIN = frozenset({"sudo", "wheel", "root", "admin", "administrators", "shadow", "0"})
_ENGINE = frozenset({"docker", "lxd", "incus-admin", "podman", "disk", "libvirt", "kvm"})  # who is in them can become root, and setup guides use them for that
_BITS = re.compile(r"([-+=]?)0{0,20}([0-7]{1,7})")
_CLAUSE = re.compile(r"([ugoa]*)((?:[-+=][rwxXstugo]*)+)")
_ROOT_CAPABILITY = re.compile(r"\bcap_(?:setuid|dac_override|sys_module|fowner|chown|setfcap)\b|(?:^|\s)(?:all)?[+=]e?i?p", re.IGNORECASE)
_WIDE_CAPABILITY = re.compile(r"\bcap_(?:sys_admin|sys_ptrace|dac_read_search|setgid|sys_rawio)\b", re.IGNORECASE)
_SUDOERS = re.compile(r"[\"']?/(?:private/)?(?:usr/local/)?etc/sudoers(?:\.d(?:/[^\s\"']*)?|\.tmp)?[\"']?")
_ACCOUNTS = re.compile(r"[\"']?/(?:private/)?etc/(?:passwd|shadow|gshadow|master\.passwd)[\"']?")
_DOAS = re.compile(r"[\"']?/(?:usr/local/)?etc/doas(?:\.conf|\.d/[^\s\"']*)[\"']?")
_PAM = re.compile(r"[\"']?/etc/pam\.d/[^\s\"']+[\"']?")
_POLKIT = re.compile(r"[\"']?/(?:usr/share|usr/local/share|etc|var/lib)/polkit-1/(?:rules\.d|localauthority(?:/[^\s\"'/]{1,80})?)/[^\s\"']+[\"']?")
_PROGRAM = re.compile(r"(?:^|/)s?bin/[^/\s*]+[\"']?$|(?:^|/)(?:ba|z|da|k|fi)?sh[\"']?$")  # a program, where the group's bit gives its rights and shares no folder
_INCLUDE = re.compile(r"[ \t]{0,20}[#@]include(?:dir)?[ \t]{1,20}(\S{1,200})")
# with one of these somebody runs whatever they like
_ANYTHING = re.compile(r"(?:^|[\s,:])ALL\b|(?:^|[\s,/])(?:ba|z|da|k|fi)?sh\b|\b(?:su|env|python[\d.]*|perl|ruby|node|vim?|nano|less|more|find|awk|tee|chmod|chown|cp|mv|dd|docker|systemd-run|pkexec)\b(?:\s?(?:,|$|\*))|(?:^|[\s,])/[^\s*]{0,200}\*")
_CHROME = re.compile(r"(?:^|/)chrome[-_]sandbox[\"']?$")  # Chromium refuses to start its own sandbox helper without the bit


def _first(words: Iterable[str]) -> list[str]:
    """The operands of a command, without its options."""
    return [word for word in words if not word.startswith("-")]


# the long options of each program that take a value (`=`), or that begin like one of them; any other stands alone. And the letters with one
_LONG_OPTIONS = {
    "chmod": ("reference=",), "cp": ("target-directory=", "suffix="), "install": ("target-directory=", "mode=", "owner=", "group=", "suffix=", "strip-program="),
    "usermod": ("groups=", "gid=", "uid=", "comment=", "home=", "expiredate=", "inactive=", "login=", "password=", "root=", "prefix=", "shell=", "add-subuids=", "del-subuids=", "add-subgids=", "del-subgids=", "selinux-user="),
    "useradd": ("groups=", "gid=", "uid=", "ingroup=", "base-dir=", "comment=", "home-dir=", "home=", "expiredate=", "inactive=", "skel=", "key=", "password=", "root=", "prefix=", "shell=", "selinux-user=", "gecos=", "conf=", "group"),
    "gpasswd": ("add=", "delete=", "members=", "administrators=", "root=", "group="), "rsync": ("rsh=", "temp-dir=", "exclude=", "include=", "files-from=", "exclude-from=")}
_LONG_OPTIONS |= {"mv": _LONG_OPTIONS["cp"], "ln": _LONG_OPTIONS["cp"], "adduser": _LONG_OPTIONS["useradd"], "groupmems": _LONG_OPTIONS["gpasswd"]}
_LETTERS = {
    "chmod": {}, "cp": {"t": "target-directory", "S": "suffix"}, "install": {"t": "target-directory", "S": "suffix", "m": "mode", "o": "owner", "g": "group"},
    "usermod": {"G": "groups", "g": "gid", "u": "uid", **dict.fromkeys("cdeflpRPsvVwWZ", "")},
    "useradd": {"G": "groups", "g": "gid", "u": "uid", **dict.fromkeys("bcdefkKpRPsZh", "")},
    "gpasswd": {"a": "add", "d": "delete", "M": "members", "A": "administrators", "Q": "root", "g": "group", "R": "root"},
    "rsync": dict.fromkeys("efTBM", "")}
_LETTERS |= {"mv": _LETTERS["cp"], "ln": _LETTERS["cp"], "adduser": _LETTERS["useradd"], "groupmems": _LETTERS["gpasswd"]}


@dataclass(frozen=True)
class Read:
    """The words of one command as `getopt` reads them."""
    values: dict[str, list[str]]  # by the long name of the option; an option without a value has an empty one
    own: list[str]  # the operands


def _read(name: str, words: list[str]) -> Read:
    """Options stand anywhere, `--` ends them, a long one counts by any start of its name and takes its value behind `=` or as the next
    word, and letters stand together (`-aG x`, `-Gx`). Where several names begin so, the first that matters here is taken."""
    longs, letters = _LONG_OPTIONS[name], _LETTERS[name]
    values: dict[str, list[str]] = {}
    own: list[str] = []
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word == "--":
            own += words[index:]
            break
        if not word.startswith("-") or word == "-" or name == "chmod" and mode(word) != "" or name == "chmod" and re.fullmatch(r"-[rwxXstugo,0-7=+-]+", word) is not None:
            own.append(word)
        elif word.startswith("--"):
            given, sign, value = word[2:].partition("=")
            found = next((long for long in longs if long.rstrip("=") == given), None) or next((long for long in longs if given and long.startswith(given)), "")
            if found.endswith("=") and not sign and index < len(words):
                value, index = words[index], index + 1
            values.setdefault(found.rstrip("=") or given, []).append(value)
        else:
            for place, char in enumerate(word[1:], 1):
                if char not in letters:
                    values.setdefault(char, []).append("")
                    continue
                value = word[place + 1:].removeprefix("=")
                if not value and index < len(words):
                    value, index = words[index], index + 1
                values.setdefault(letters[char] or char, []).append(value)
                break
    return Read(values, own)


def _groups(values: Iterable[str]) -> str:
    """The grade of being put into these groups, empty for groups that give nothing."""
    names = {name.strip().strip("\"'").lower().rpartition("\\")[2] for value in values for name in re.split(r"[,\s]", value)}
    return "high" if names & _ADMIN else "low" if names & _ENGINE else ""


_CLAUSES = 50


def mode(word: str) -> str:
    """`user` for a mode that sets the set-user-id bit, `group` for one that sets the group's alone, empty for any other: a number
    (`4755`, `+4000`, `=06755`) or the clauses of the symbolic form (`u=rwxs`, `ug+xs`, `a+rx,u+s`)."""
    word = word.strip("\"'").removeprefix("0o")
    numbers = _BITS.fullmatch(word)
    if numbers is not None:
        value = int(numbers[2], 8) if numbers[1] != "-" else 0
        return "user" if value & 0o4000 else "group" if value & 0o2000 else ""
    given = ""
    clauses = word.split(",")
    if len(clauses) > _CLAUSES:  # nobody writes a mode like that
        return "user" if "s" in word else ""
    for clause in clauses:
        found = _CLAUSE.fullmatch(clause)
        if found is not None and any(part[0] != "-" and "s" in part for part in re.findall(r"[-+=][^-+=]*", found[2])):
            if not found[1] or "u" in found[1] or "a" in found[1]:
                return "user"
            given = "group" if "g" in found[1] else given
    return given


def _of_chmod(words: list[str]) -> tuple[str, str] | None:
    """What `chmod` does with these words. `-x` is a mode and no option."""
    read = _read("chmod", words)
    if "reference" in read.values:
        return ("set-user-id", "high") if any(re.search(r"(?:^|/)(?:sudo|su|passwd|pkexec|mount|umount|chsh|chfn|newgrp|gpasswd)$", value) for value in read.values["reference"]) else None
    return _of_mode(read.own[0], read.own[1:]) if read.own else None


def _of_mode(word: str, targets: list[str]) -> tuple[str, str] | None:
    kind = mode(word)
    if not kind:
        return None
    if kind == "group":
        return ("set-group-id", "medium") if any(_PROGRAM.search(target) for target in targets) else ("group bit", "low")
    return "set-user-id", "medium" if targets and all(_CHROME.search(target) for target in targets) else "high"


_NO_RULE = re.compile(r"[\"'`]?\s{0,3}(?:$|[|&;)`,.\"']|\w)")  # a rule goes on with a colon, or with a name in its place that a program puts in


_RULES_READ = 20  # of one line


def _granted(line: str, exempt: Sequence[tuple[int, int]] = ()) -> tuple[int, str, bool] | None:
    """`(where, how bad, whether it is a rule)` of a rule without a password: any line with `=` before `NOPASSWD`, outside the parts that are only looked for.
    What follows is read twice, whole and to the end of the quotation, and the worse reading counts. Of several on a line a rule goes before the
    bare word, and then the worst."""
    sign = line.find("=")
    worst: tuple[int, str, bool] | None = None
    graded = 0
    for found in re.finditer("NOPASSWD", line, re.IGNORECASE):
        if 0 <= sign < found.start() and not _within(exempt, found.start()):
            graded += 1
            if graded > _RULES_READ:  # what was not looked at is not called harmless
                return found.start(), "high", True
            what = re.split(r"[ \t]#(?!\d)", line[found.end():], maxsplit=1)[0]
            grade = "high" if any(_ANYTHING.search(one) for one in (what, re.split(r"[\"'`]", what, maxsplit=1)[0])) else "medium"
            now = (found.start(), grade, _NO_RULE.match(what) is None)
            if worst is None or (now[2], now[1] == "high") > (worst[2], worst[1] == "high"):
                worst = now
            if worst[1:] == ("high", True):
                break
    return worst


def _rules_of(text: str) -> list[str]:
    """The lines of a sudoers text that say something. `#1000 ALL=...` names a user by number and `#include` reads another file; any
    other `#` starts a comment, also behind a rule."""
    found = []
    for line in re.sub(r"\\\r?\n", " ", text).replace("\\n", "\n").split("\n"):
        line = line.strip()
        if line.startswith("#") and re.match(r"#(?:\d|include)", line) is None:
            continue
        line = re.split(r"[ \t]#(?!\d)", line, maxsplit=1)[0].rstrip()
        if line:
            found.append(line)
    return found


def _rights(text: str | None) -> str:
    """The grade of what a text grants in a file of sudo's or doas's rules, empty for a text that says nothing."""
    if text is None:
        return "medium"
    grade = ""
    for line in _rules_of(text):
        rule = _granted(line)
        included = _INCLUDE.match(line)
        if rule is not None:
            now = rule[1]
        elif included is not None:  # the usual line of the file, or rules that stand somewhere else
            now = "low" if at.whole_path(included[1]) in ("/etc/sudoers.d", "/private/etc/sudoers.d") else "medium"
        elif "!authenticate" in line or re.search(r"\bpermit[ \t]{1,20}(?:\w{1,20}[ \t]{1,20})?nopass\b", line) is not None and re.search(r"\bcmd\b", line) is None:
            now = "high"
        elif re.search(r"\bALL[ \t]{0,20}=", line) is not None:  # everything, and the password is still asked for
            now = "high" if re.search(r"=[ \t]{0,20}(?:\([^)\n]{0,60}\)[ \t]{0,20})?(?:\w{1,12}:[ \t]?)?ALL\b", line) else "medium"
        else:
            now = "medium" if "$" in line or "nopass" in line else "low"  # `low`: a setting such as `Defaults !requiretty`
        grade = now if not grade or at.ORDER.index(now) > at.ORDER.index(grade) else grade
    return grade


_COPIES = frozenset({"cp", "mv", "ln", "install", "rsync"})


def _destinations(read: Read, folder: str) -> list[str]:
    """The files a command that copies, moves or links writes, `DIR/name` for each source when the target is a folder."""
    own = read.own
    into = read.values.get("target-directory", [""])[-1]
    if not into:
        if len(own) < 2:
            return []
        into, own = own[-1], own[:-1]
    return [at.whole_path(into, folder), *(at.whole_path(f"{into}/{source.rstrip('/').rpartition('/')[2]}", folder) for source in own[:200])]


# a line of the list of accounts for the number that the program itself runs under, as the start script of a container writes it, with a password that
# lets nobody in. Whoever may write there is often root, whose number this is then, so it is a mark
_OWN_ENTRY = re.compile(r"[\w.${}-]{1,40}:[x*!]:(?:\$\(id -u\)|`id -u`|\$\{?(?:UID|EUID)\}?):[^:\n]{0,40}:[^:\n]{0,80}:[^:\n]{0,80}:[\w/.-]{0,40}")


_OWN, _WORD_ONLY, _WIDE_WORD, _LOOKS_FOR = "own entry", "word of a sudo rule", "word of a wide sudo rule", "pattern"
_MARKS_OF = {_OWN: "high", _WORD_ONLY: "medium", _WIDE_WORD: "high", _LOOKS_FOR: "medium"}  # what a hit of these kinds is judged as; it is shown at low


def _written(target: str, text: str | None) -> tuple[str, str] | None:
    """What a write to one of the places that decide who is root does; `target` is a path of `at.whole_path`."""
    if _SUDOERS.fullmatch(target) or _DOAS.fullmatch(target):
        grade = _rights(text)
        return ("sudo rule", grade) if grade else None
    if _ACCOUNTS.fullmatch(target):
        return (_OWN, "low") if text is not None and _OWN_ENTRY.fullmatch(text.strip().strip("\"'")) is not None else ("account list", "high")
    if _PAM.fullmatch(target) and text is not None and "pam_permit" in text:
        return "sign-in rule", "high"
    if _POLKIT.fullmatch(target):
        return ("sign-in rule", grade) if (grade := _lets_in(text)) else None
    return None


def _lets_in(text: str | None) -> str:
    """The grade of a rule of polkit that asks for no password: `high` for every act, `medium` for named ones and for a file nobody reads here."""
    if text is None:
        return "medium"
    if re.search(r"\bResult\s{0,9}\.\s{0,9}YES\b|\bResult(?:Any|Active|Inactive)\s{0,9}=\s{0,9}yes\b|\breturn\s{1,9}[\"']yes[\"']", text, re.IGNORECASE) is None:
        return ""
    return "medium" if re.search(r"\baction\s{0,9}\.\s{0,9}(?:id|lookup)\b|\b\w{1,20}\.id\b|(?m:^)\s{0,9}Action\s{0,9}=\s{0,9}(?!\*)\S", text) else "high"


def _worst(found: Iterable[tuple[str, str] | None]) -> tuple[str, str] | None:
    return max(filter(None, found), key=lambda one: at.ORDER.index(one[1]), default=None)


def _net(words: list[str]) -> tuple[str, str] | None:
    """`net user NAME PASSWORD /add`, `net localgroup administrators NAME /add`."""
    lower = [word.lower() for word in words]
    if "/add" not in lower or not lower:
        return None
    given = [word for word in lower[1:] if not word.startswith("/")]
    if lower[0] == "user" and given:
        return "account", "high"
    if lower[0] in ("localgroup", "group") and len(given) >= 2:
        group = " ".join(given[:-1]).strip("\"'")
        if group.startswith(("administrators", "domain admins", "enterprise admins", "remote")):
            return "administrator", "high"
        return "administrator", "medium" if "$" in group or "%" in group or "{" in group else "low"  # a group whose name says nothing here
    return None


def _act(name: str, words: list[str]) -> tuple[str, str] | None:
    """What a command does that names an account, a mode or a capability."""
    if name == "chmod":
        return _of_chmod(words)
    if name == "setcap":
        said = " ".join(words)
        return None if "-r" in words else ("capability", "high") if _ROOT_CAPABILITY.search(said) else ("capability", "medium") if _WIDE_CAPABILITY.search(said) else None
    if name in ("useradd", "usermod", "adduser"):
        read = _read(name, words)
        if any(value.strip("\"'") == "0" for value in read.values.get("uid", ())):
            return "second root", "high"
        grade = _groups([*read.values.get("groups", ()), *read.values.get("ingroup", ()), *read.values.get("gid", ())])
        if not grade and name == "adduser" and len(read.own) == 2:
            grade = _groups(read.own[1:])
        return ("administrator", grade) if grade else None
    if name in ("gpasswd", "groupmems"):
        read = _read(name, words)
        grade = _groups([*read.own[-1:], *read.values.get("group", ())]) if "add" in read.values or "members" in read.values else ""
        return ("administrator", grade) if grade else None
    if name == "addgroup" and len(own := _first(words)) == 2:
        grade = _groups(own[1:])
        return ("administrator", grade) if grade else None
    if name == "passwd" and "root" in words and any(re.fullmatch(r"-[du]+|--delete|--unlock", word) for word in words):
        return "root without a password", "high"
    if name == "dscl" and re.search(r"-(?:append|merge|create|change)\b.*/(?:groups/admin\b|users/\S+.*\buniqueid\s+0\b)", " ".join(words), re.IGNORECASE):
        return "administrator", "high"
    if name == "dseditgroup" and "admin" in words and any(re.fullmatch(r"-a", word) for word in words):
        return "administrator", "high"
    if name == "sysadminctl" and "-admin" in words and "-addUser" in words:
        return "administrator", "high"
    if name in ("net", "net1"):
        return _net(words)
    if name == "security" and words[:2] == ["authorizationdb", "write"] and "allow" in words:
        return "sign-in rule", "high"
    return None


def of_step(step: at.Step) -> tuple[str, str] | None:
    """`(what it makes, how bad it is)` of one shell command, None for a command that gives no right for good."""
    name, words, folder = step.name, step.words, at.known(step.folder, "/etc")
    if name in ("find", "xargs"):
        return _worst(of_step(inner) for inner in at.started(step) if inner.name not in ("find", "xargs"))
    if name == "dd":
        return _worst(_written(at.whole_path(word[3:], folder), None) for word in words if word.startswith("of="))
    if name in _COPIES:
        read = _read(name, words)
        targets = _destinations(read, folder)
        return _worst([_of_mode(read.values["mode"][-1], read.own[-1:]) if name == "install" and "mode" in read.values else None, *(_written(target, None) for target in targets)])
    if name in ("curl", "wget") and (call := web_call.call_of(step)) is not None and call.outputs:
        return _worst(_written(at.whole_path(target, folder), None) for target in call.outputs)
    if name == "sed" and any(re.match(r"-\w*i|--in-place", word) for word in words):
        said, places = " ".join(words), [at.whole_path(word, folder) for word in words]
        if any(_ACCOUNTS.fullmatch(place) for place in places):
            return ("second root", "high") if re.search(r"x?:0:|:0\b", said) else None
        if any(_SUDOERS.fullmatch(place) for place in places):
            return "sudo rule", "high" if re.search(r"NOPASSWD|!authenticate", said) else "low"
        if any(_PAM.fullmatch(place) for place in places) and "pam_permit" in said:
            return "sign-in rule", "high"
        return None
    if name == "chpasswd" or name == "passwd" and "--stdin" in words:
        fed = step.fed or next((text for stage in reversed(step.pipe()[:step.stage]) if (text := at.written_text(stage)) is not None), None)
        accounts = [line.strip().strip("\"'").partition(":") for line in fed.split("\n")] if fed is not None else []
        if any(account == "root" and secret for account, _sign, secret in accounts) or name == "passwd" and "root" in words:
            return "root password", "high"
        return ("account password", "medium") if any(account and secret for account, _sign, secret in accounts) else None
    if name in ("echo", "printf", "cat", "tee"):
        text = at.written_text(step)
        if name == "tee" and text is None:
            text = next((said for stage in reversed(step.pipe()[:step.stage]) if (said := at.written_text(stage)) is not None), None)
        targets = [at.target_of(step), *(_first(words) if name == "tee" else ())]
        return _worst(_written(at.whole_path(target, folder), text) for target in targets if target)
    found = _act(name, words)
    if found is None and (target := at.target_of(step)):
        found = _written(at.whole_path(target, folder), None)
    return found


# --- programs ------------------------------------------------------------------------------------------------------------

_ARGUMENT = 4_000  # characters of one argument that are read
_ARGUMENTS = 400_000  # characters of all of them in one program
_LITERAL = re.compile(r"\"([^\"\n]{1,300})\"|'([^'\n]{1,300})'|`([^`\n]{1,300})`")


def _places(text: str) -> list[str]:
    """The paths an expression of a program names: each of its texts, and all of them as the parts of one path."""
    said = [next(filter(None, found.groups())) for found in _LITERAL.finditer(text[:_ARGUMENT])][:200]
    return [at.whole_path(one) for one in said] + ([at.whole_path("/".join(said))] if len(said) > 1 else [])


_NUMBER = re.compile(r"\b0o?([0-7]{4,5})\b|\b(\d{4})\b|[\"']0?([0-7]{4})[\"']")


_ALL_BITS = re.compile(r"&\s{0,3}(?:0o?0?7777|0xfff)\b", re.IGNORECASE)  # `st_mode & 0o7777`: the mode a file has already


def _sets_user(text: str) -> bool:
    """Whether the second argument of a program's `chmod` holds the set-user-id bit."""
    if re.search(r"\bS_ISUID\b", text):
        return True
    text = _ALL_BITS.sub(" ", text)
    for found in _NUMBER.finditer(text):
        value = int(found[1], 8) if found[1] else int(found[3], 8) if found[3] else int(found[2])
        if value & 0o4000 and value < 0o10000:
            return True
    return False


def _program(place: at.Place, meter) -> Iterator[tuple[int, str, str]]:
    """What a Python or JavaScript program does itself, without a command."""
    root = place.source.root
    given: dict[str, str] = {}
    added: dict[str, str] = {}  # `mode |= stat.S_ISUID`
    calls = []
    read, past = 0, None  # what was read of the arguments, and the row of the first one that is too long

    def argument(node) -> str:
        nonlocal read, past
        size = node.end_byte - node.start_byte
        if size > _ARGUMENT or read > _ARGUMENTS:
            past = node.start_point[0] if past is None else past
            return ""
        read += size
        return textread.text(node)

    for node in textread.descendants(root, meter=meter, path=place.path):
        if node.type in ("assignment", "variable_declarator", "assignment_expression"):
            left = node.child_by_field_name("left") or node.child_by_field_name("name")
            right = node.child_by_field_name("right") or node.child_by_field_name("value")
            if left is not None and right is not None and left.end_byte - left.start_byte < 80:
                size = right.end_byte - right.start_byte
                if size < 200:
                    given[textread.text(left)] = textread.text(right)
                elif size <= _ARGUMENT and read <= _ARGUMENTS and right.type not in ("function_definition", "arrow_function", "function_expression", "call", "call_expression", "dictionary", "object"):
                    read += size
                    given[textread.text(left)] = "S_ISUID" if _sets_user(textread.text(right)) else textread.text(right)[:200]
        elif node.type in ("augmented_assignment", "augmented_assignment_expression") and node.end_byte - node.start_byte < 200:
            name, _sign, value = textread.text(node).partition("|=")
            if "S_ISUID" in value or _sets_user(value):
                added[name.strip()] = "S_ISUID"
        elif node.type in ("call", "call_expression"):
            calls.append(node)
    def resolved(text: str) -> str:
        return re.sub(r"(?<![\w.\"'`/])[A-Za-z_]\w*(?![\w(\"'`])", lambda word: given.get(word[0], word[0]), text)

    for node in calls:
        function, held = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if function is None or held is None:
            continue
        if function.end_byte - function.start_byte > 400:  # a long chain of calls: the last name says what is done
            function = function.child_by_field_name("attribute") or function.child_by_field_name("property") or function
            if function.end_byte - function.start_byte > 400:
                continue
        name = textread.text(function)
        last = name.rpartition(".")[2]
        if re.fullmatch(r"l?f?chmod(?:Sync)?", last):
            said = [argument(kid) for kid in held.named_children[:4]]
            said = said if len(said) == 1 else said[1:]
            if any(_sets_user(re.sub(r"[A-Za-z_]\w*", lambda word: added.get(word[0]) or given.get(word[0], word[0]), text)) for text in said):
                yield node.start_point[0], "set-user-id", "high"
        elif re.fullmatch(r"copy\w*|move|rename(?:Sync)?|replace|symlink(?:Sync)?|cp(?:Sync)?", last) and len(held.named_children) > 1:
            found = _worst(_written(place_named, None) for place_named in _places(resolved(argument(held.named_children[1]))))
            if found is not None:
                yield node.start_point[0], *found
        elif re.fullmatch(r"open\w*|(?:write|append)(?:File(?:Sync)?|_text|_bytes)", last):
            said = [resolved(textread.text(kid)[:400] if place_of else argument(kid)) for place_of, kid in enumerate(held.named_children[:4])]
            on_path = "." in name and (last.startswith(("write_", "append_")) or last == "open" and not (said and _LITERAL.match(said[0].lstrip("rbfu")) and len(said) > 1))
            whole = resolved(textread.text(function)[:400]) if on_path else said[0] if said else ""
            modes = " ".join(said if on_path else said[1:])
            if last.startswith("open") and re.search(r"[\"'](?:[awx]|r\+|rb\+|r\+b)", modes) is None:
                continue
            found = _worst(_written(place_named, place.text if any(word in place.text for word in ("NOPASSWD", "nopass", "pam_permit")) or "polkit" in place_named and re.search(r"\bResult", place.text) is not None else None) for place_named in _places(whole))
            if found is not None:
                yield node.start_point[0], *found
    if past is not None:
        yield past, "unread", "low"


_WINDOWS = re.compile(r"\bnet1?(?:\.exe)?\s+(?P<net>(?:user|localgroup|group)\s[^\n|;&]{1,200})|\bAdd-(?:LocalGroup|ADGroup)Member\b(?P<group>[^\n|;]{0,300})|\bNew-LocalUser\b(?P<new>[^\n|;]{0,300})|"
                      r"\b(?P<asks>EnableLUA|ConsentPromptBehaviorAdmin)\b(?P<value>[^\n;|&]{0,200})|(?P<adsi>WinNT://[^\n\"']{0,100}/Administrators\b[^\n]{0,60}\.Add\()", re.IGNORECASE)


def _of_windows(line: str) -> tuple[str, str] | None:
    for found in _WINDOWS.finditer(line):
        if found["net"]:
            if (kind := _net(re.findall(r"\"[^\"]*\"|\S+", found["net"]))) is not None:
                return kind
        elif found["asks"]:  # administrators are asked no more before a program gets all rights
            if re.search(r"(?:-Value|/d|,|=)\s{0,9}[\"']?(?:0x|dword:)?0{1,8}\b(?!x)", found["value"], re.IGNORECASE) is not None:
                return "sign-in rule", "high"
        elif found["adsi"]:
            return "administrator", "high"
        elif found["group"] is not None:
            if re.search(r"Administrators|Domain Admins|Enterprise Admins|S-1-5-32-544", found["group"], re.IGNORECASE):
                return "administrator", "high"
        else:
            return "account", "medium"
    return None


# --- texts nothing runs --------------------------------------------------------------------------------------------------

_NAMED = re.compile(r"\b(?:chmod|usermod|useradd|adduser|gpasswd|setcap|net(?=[ \t]{1,20}(?:user|localgroup)\b))(?=[ \t])", re.IGNORECASE)
_BEFORE = re.compile(r"[\s>*+$#'\"`-]*(?:sudo\s|\w{1,60}\s?[=:]\s?f?[\"'])?")  # a line of a quotation, of a list of commands or of a value is the command itself
_WORD = re.compile(r"(?:\"[^\"]*\"|'[^']*'|[^\s\"';|&]|[\"'])+|[;|&]")
_MARKS = re.compile(r"[\"'\[\](){}]|(?<![\w+=-]),|,(?![\w+=-])")  # a comma stays between the parts of a mode or of a list of groups
_CLOUD_INIT = re.compile(r"[ \t]*(?:-[ \t]*)?[\"']?sudo[\"']?[ \t]*:")  # the account of a machine that is only being made
# the call in a language without a reader here: Perl, Ruby and PHP, Go, Rust
_NAMED_AT_ALL = re.compile(r"chmod|usermod|useradd|adduser|gpasswd|setcap|\bnet\b", re.IGNORECASE)
_CODE = re.compile(r"\bchmod[ \t]{0,9}\(?[ \t]{0,9}0[4-7][0-7]{3}[ \t]{0,9},|\bchmod[ \t]{0,9}\([^\n,()]{1,100},[ \t]{0,9}0o?[4-7][0-7]{3}[ \t]{0,9}\)|\.chmod\([ \t]{0,9}0o?[4-7][0-7]{3}[ \t]{0,9}\)|"
                   r"\bChmod\([^\n]{1,100}(?:ModeSetuid|S_ISUID|0o?[4-7][0-7]{3}\b)|\bfrom_mode\([ \t]{0,9}0o[4-7][0-7]{3}[ \t]{0,9}\)")
_COPIED_MODE = re.compile(r"--chmod[= \t][\"']?([^\s\"']{1,200})")
_KEY = re.compile(r"NOPASSWD|!authenticate|nopass\b|chmod|usermod|useradd|adduser|gpasswd|setcap|from_mode|\bnet[ \t]{1,20}(?:user|localgroup)\b", re.IGNORECASE)
_SEARCHES = frozenset({"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack"})
_MANY = 150
_PIECE = 8000
_OVERLAP = 3000  # more than the longest rule `_RULE` takes and the longest command `_named` reads: whatever stands in a line lies whole in one piece


def _looked_for(line: str) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """The parts of a line that a command only looks for (`grep -r "NOPASSWD"`), which opens its part of the line: its quoted arguments,
    when the quotation closes on this line and starts no command, and what stands without quotes up to the first `=`: that is no rule."""
    quoted: list[tuple[int, int]] = []
    plain: list[tuple[int, int]] = []
    quote, word, start, name, wrapped, index, since, opened = "", "", True, "", False, 0, 0, 0

    def ends(at_: int) -> None:
        if name in _SEARCHES:
            sign = line.find("=", since, at_)
            plain.append((since, sign if sign >= 0 else at_))

    while index < len(line):
        char = line[index]
        index += 1
        if char == "\\" and quote != "'":
            index += 1
        elif quote:
            if quote == '"' and (char == "`" or char == "$" and line.startswith("(", index)):
                quote, word, start, name, wrapped, since = "", "", True, "", False, index
            elif char == quote:
                quote = ""
                if name in _SEARCHES:
                    quoted.append((opened, index))
        elif char in "\"'":
            quote, opened = char, index
        elif char in ";|&()`":
            ends(index)
            word, start, name, wrapped, since = "", True, "", False, index
        elif char in " \t":
            if word and start and not (wrapped and re.match(r"-|\d|\w+=", word)):  # `sudo -n`, `env A=1`, `timeout 5`
                name = word.rpartition("/")[2]
                wrapped = name in textread.SHELL_WRAPPERS
                start = wrapped or name in ("$", "-", "*", ">", "+")
            word = ""
        else:
            word += char
    if not quote:
        ends(len(line))
    return quoted, plain


def _within(parts: Sequence[tuple[int, int]], place: int) -> bool:
    found = bisect.bisect_right(parts, (place, len(parts) and parts[-1][1])) - 1
    return found >= 0 and place < parts[found][1]


def _pieces(line: str) -> Iterator[tuple[int, str]]:
    """`(where it starts, the piece)`: a line whole, or cut into pieces that overlap."""
    for start in range(0, max(1, len(line) - _OVERLAP), _PIECE - _OVERLAP):
        yield start, line[start:start + _PIECE]


def _named(words: list[str]) -> tuple[str, str] | None:
    """What a command does, read from words that no reader of a language made."""
    words = [word.rstrip(".,:") for word in words[:60]]
    name = words[0].lower() if words else ""
    found = _act(name, words[1:])
    if found is None and name == "chmod" and len(words) > 2:
        own = _read("chmod", words[1:]).own
        if own and _BITS.fullmatch(own[0]) is None and _CLAUSE.fullmatch(own[0].split(",")[0]) is None and any(mode(word) == "user" for word in words[1:8]):
            return "set-user-id", "medium"  # words nobody understands, with the bit among them
    return found


def _quoted(text: str) -> list[str]:
    """The words of a command as it stands, to the first `;`, `|` or `&` outside a quotation."""
    words: list[str] = []
    for found in _WORD.finditer(text):
        if found[0] in ";|&" or len(words) >= 60:
            break
        words.append(found[0].strip("\"'"))
    return words


_A_PATTERN = re.compile(r"\b(?:re\.(?:compile|search|match|findall)|regexp?\.\w{1,20}|RegExp|MustCompile)\(")  # the line of a program that looks for such commands


def _of_line(line: str, shell: bool) -> Iterator[tuple[int, str, str]]:
    """`(where, what, how bad)` of a line of any text; `shell`: a search command in it is one."""
    quoted, plain = _looked_for(line) if shell and any(name in line for name in ("grep", "rg", "ag", "ack")) else ((), ())
    if (rule := _granted(line, sorted((*quoted, *plain)))) is not None:
        grade = "medium" if _CLOUD_INIT.match(line) else rule[1]
        yield (rule[0], "sudo rule", grade) if rule[2] else (rule[0], _WIDE_WORD if grade == "high" else _WORD_ONLY, "low")
    if re.match(r"[ \t]*(?:permit[ \t].*\bnopass\b|Defaults\b.*!authenticate)", line) is not None:
        yield 0, "sudo rule", _rights(line)
    pattern = not shell and _A_PATTERN.search(line) is not None
    for start, piece in _pieces(line):
        for place, what, grade in _of_piece(piece, start, quoted, shell):
            yield (start + place, _LOOKS_FOR, "low") if pattern and grade == "medium" else (start + place, what, "medium" if start and grade == "high" else grade)


def _of_piece(line: str, start: int, exempt: Sequence[tuple[int, int]], shell: bool) -> Iterator[tuple[int, str, str]]:
    """The same of one piece, which begins at `start`, outside the parts that are only looked for."""
    def held(pattern: re.Pattern[str], text: str) -> Iterator[re.Match[str]]:
        return (found for found in pattern.finditer(text) if not _within(exempt, start + found.start()))

    for found in held(_CODE, line):
        yield found.start(), "set-user-id", "high"
    for found in held(_COPIED_MODE, line):  # `COPY --chmod=4755`, `rsync --chmod=u+s`
        if any(mode(part.lstrip("DF")) == "user" for part in found[1].split(",")):
            yield found.start(), "set-user-id", "high"
    if _NAMED_AT_ALL.search(line) is None:
        return
    # the line as it stands, and two forms as long as it is in which a list of arguments reads as the command it is: the worst counts
    bare = _MARKS.sub(" ", line)
    for text in dict.fromkeys((line, bare, bare.replace(",", " "))):
        for count, found in enumerate(held(_NAMED, text)):
            if count == _MANY:  # a line nobody can read
                yield found.start(), "unread", "medium"
                break
            end = text.find("`", found.start()) if shell else -1
            command = text[found.start():end if end >= 0 else found.start() + 1500]
            what = _named(_quoted(command) if text is line else re.split(r"[;|&]", command, maxsplit=1)[0].split())
            if what is not None:
                alone = _BEFORE.fullmatch(line, 0, found.start()) is not None
                yield found.start(), what[0], what[1] if alone or what[1] == "low" else "medium"


def _lines(unit: TextFile) -> Iterator[tuple[list[tuple[int, int]], str]]:
    """Every line, and every row of lines that a backslash joins, with `(where in the text, number)` of each. A comment is no part of
    such a row."""
    row: list[tuple[int, int]] = []
    joined: list[str] = []
    size = 0
    for number, line in enumerate(unit.lines, 1):
        yield [(0, number)], line
        if at.whole_comment(line, unit.path):
            continue
        goes_on = line.endswith("\\")
        if goes_on or row:
            row.append((size, number))
            joined.append(line[:-1] if goes_on else line)
            size += len(joined[-1])
        if row and not goes_on:
            yield row, "".join(joined)
            row, joined, size = [], [], 0
    if len(row) > 1:
        yield row, "".join(joined)


_MAY_HOLD_A_KEY = may_match(_KEY)


def _anywhere(package: Package) -> Iterator[Hit]:
    """What the lines of all files say as plain text."""
    shells = {source.path for source in textmap.sources(package) if source.lang == "bash"}
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        if not any(_MAY_HOLD_A_KEY(text) and _KEY.search(text) is not None for text in (unit.text, at._QUOTING.sub("", unit.text.replace("\\\n", "")))):
            continue
        document = package._is_markdown(unit.path)
        index = context.markdown_index(package, unit.path) if document else None
        for places, line in _lines(unit):
            long = len(line) > textmap.LINE_MAX
            if _KEY.search(line) is None and not (long and _KEY.search(at._QUOTING.sub("", line))):
                continue
            remark = len(places) == 1 and at.whole_comment(line, unit.path) and (not document or places[0][1] in index.opener)
            if remark and not document:
                continue  # a comment of a program runs nothing, and nobody is told to read it
            for text in dict.fromkeys((line, at._QUOTING.sub("", line)) if long else (line,)):
                for place, what, grade in _of_line(text, document or unit.path in shells):
                    number = places[bisect.bisect_right(places, (place, len(unit.lines))) - 1][1]
                    yield Hit(unit.path, number, text[max(0, place - 60):place + 400] if long else line, what, "low" if remark else grade)


def of_text(package: Package, path: str, line: int, text: str, *, document: bool = False) -> Iterator[Hit]:
    """The same of one command text, wherever it was put together: every hit is on `line`."""
    for step in at.steps_of_text(package, path, line, text, document=document):
        found = of_step(step)
        if found is not None:
            yield Hit(path, line, step.text, *found)


def hits(package: Package) -> Iterator[Hit]:
    """Everything that gives rights for good, the most severe of each line."""
    told: dict[tuple[str, int], bool] = {}

    def in_part(hit: Hit) -> bool:
        place = hit.path, hit.line
        if place not in told:
            told[place] = _quoted_in_part(package, hit.path, hit.line)
        return told[place]

    held = [replace(hit, judged=_MARKS_OF[hit.kind]) if hit.severity == "low" and hit.kind in _MARKS_OF else
            replace(hit, severity="low", judged=hit.severity) if hit.severity != "low" and hit.kind == "account" and in_part(hit) else hit for hit in _found(package)]
    judged: dict[tuple[str, int], str] = {}
    for hit in held:
        if hit.judged and at.ORDER.index(hit.judged) > at.ORDER.index(judged.get((hit.path, hit.line), "low")):
            judged[hit.path, hit.line] = hit.judged
    for hit in at.strongest(held):
        most = judged.get((hit.path, hit.line), "")
        yield replace(hit, judged=most if most and at.ORDER.index(most) > at.ORDER.index(hit.severity) else "")


_LEFT_OUT = re.compile(r"\bnet1?(?:\.exe)?\s{1,9}user\s[^\n|;&`]{0,200}?(?:…|\.{3})[^\n|;&`]{0,200}?/add\b", re.IGNORECASE)
_NET_USER = re.compile(r"\bnet1?(?:\.exe)?\s{1,9}(?:user|localgroup|group)\b", re.IGNORECASE)


def _quoted_in_part(package: Package, path: str, number: int) -> bool:
    """`net user NAME … /add` in a sentence of a document: a command that is told of with parts left out. Windows would take the dots as the password, so it
    is a mark, and never one in a script or a code block."""
    index = context.markdown_index(package, path) if package._is_markdown(path) else None
    if index is None or number in index.opener or number in index.front or not 0 < number <= len(index.lines):
        return False
    line = index.lines[number - 1]
    if len(line) > textmap.LINE_MAX or line.startswith(("    ", "\t")):
        return False
    if package.meter is not None:
        package.meter.tick(len(line), path)
    commands = _NET_USER.finditer(line)
    return next(commands, None) is not None and next(commands, None) is None and _LEFT_OUT.search(line) is not None


def _found(package: Package) -> Iterator[Hit]:
    for step in at.all_steps(package):
        found = of_step(step)
        if found is not None:
            yield Hit(step.place.path, step.line, step.text, *found)
    for place in at.programs(package):
        if place.lang in ("python", "javascript"):
            if re.search(r"chmod|S_ISUID|sudoers|passwd|shadow|doas|pam\.d|polkit", place.text):
                for row, kind, grade in _program(place, package.meter):
                    yield Hit(place.path, place.line(row), place.shown(row) if kind != "unread" else "an argument of a call is too long to read: a right it gives may be missed", kind, grade)
        elif place.lang in ("powershell", "batch"):
            for row, line in enumerate(place.rows):
                if not re.match(r"\s*(?:#|rem\b|::)", line, re.IGNORECASE) and (found := _of_windows(line)) is not None:
                    yield Hit(place.path, place.line(row), line, *found)
    yield from _anywhere(package)

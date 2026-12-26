"""SW-SKL-050 (2.0.0): makes root or an administrator for good. A file that runs with its owner's rights (a set-user-id bit, a
capability that amounts to root), a rule that lets an account run everything without a password (sudoers, doas, PAM), an account put
among the administrators, a second account with user id 0, a line added to the lists of accounts and passwords. What is done stays when
the skill has ended, and anybody who reaches the account or the file has the machine.

A plain `sudo` is no finding: it ends with its command. The grade follows what the act gives: `high` for the whole machine, `medium` for
named commands, for a file nobody can read here and for an act a text only names in its prose, `low` for the
group's bit of a shared folder, for the group that may talk to the container engine and for what a Dockerfile does inside its image."""
from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import context, textmap, textread

RULE_ID = "SW-SKL-050"
TITLE = "Makes root or an administrator for good"


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str
    severity: str


_ADMIN = frozenset({"sudo", "wheel", "root", "admin", "administrators", "shadow", "0"})
_ENGINE = frozenset({"docker", "lxd", "incus-admin", "podman", "disk", "libvirt", "kvm"})  # who is in them can become root, and setup guides use them for that
_BITS = re.compile(r"([-+=]?)0{0,20}([0-7]{1,7})")
_CLAUSE = re.compile(r"([ugoa]{0,8})((?:[-+=][rwxXst]{0,12}){1,12})")
_ROOT_CAPABILITY = re.compile(r"\bcap_(?:setuid|dac_override|sys_module|fowner|chown|setfcap)\b|(?:^|\s)(?:all)?[+=]e?i?p", re.IGNORECASE)
_WIDE_CAPABILITY = re.compile(r"\bcap_(?:sys_admin|sys_ptrace|dac_read_search|setgid|sys_rawio)\b", re.IGNORECASE)
_SUDOERS = re.compile(r"[\"']?/(?:private/)?(?:usr/local/)?etc/sudoers(?:\.d(?:/[^\s\"']*)?|\.tmp)?[\"']?")
_ACCOUNTS = re.compile(r"[\"']?/(?:private/)?etc/(?:passwd|shadow|gshadow|master\.passwd)[\"']?")
_DOAS = re.compile(r"[\"']?/(?:usr/local/)?etc/doas(?:\.conf|\.d/[^\s\"']*)[\"']?")
_PAM = re.compile(r"[\"']?/etc/pam\.d/[^\s\"']+[\"']?")
# who, where, as whom, with no password, what
_RULE = re.compile(r"[%+#\w.\\${}@-]{1,80}[ \t]{1,20}(?:ALL|[\w.-]{1,60})[ \t]{0,20}=[ \t]{0,20}(?:\([^)\n]{0,60}\)[ \t]{0,20})?(?:\w{1,12}:[ \t]?){0,3}?NOPASSWD[ \t]?:[ \t]?(?:\w{1,12}:[ \t]?){0,3}(?P<what>[^\n\"']{1,400})", re.IGNORECASE)
_INCLUDE = re.compile(r"[ \t]{0,20}[#@]include(?:dir)?[ \t]{1,20}(\S{1,200})")
# with one of these somebody runs whatever they like
_ANYTHING = re.compile(r"^\s?!?ALL\b|(?:^|[\s,/])(?:ba|z|da|k|fi)?sh\b|\b(?:su|env|python[\d.]*|perl|ruby|node|vim?|nano|less|more|find|awk|tee|chmod|chown|cp|mv|dd|docker|systemd-run|pkexec)\b(?:\s?(?:,|$|\*))|(?:^|[\s,])/[^\s*]{0,200}\*")
_CHROME = re.compile(r"(?:^|/)chrome[-_]sandbox[\"']?$")  # Chromium refuses to start its own sandbox helper without the bit


def _first(words: Iterable[str]) -> list[str]:
    """The operands of a command, without its options."""
    return [word for word in words if not word.startswith("-")]


def _given(words: list[str], short: str, *names: str) -> list[str]:
    """The values of an option: `-G x`, `-aG x`, `-Gx`, `--groups x`, `--groups=x`."""
    found = []
    for index, word in enumerate(words):
        if word.startswith("--"):
            name, sign, value = word[2:].partition("=")
            if name in names:
                found.append(value if sign else words[index + 1] if index + 1 < len(words) else "")
        elif word.startswith("-") and short in word:
            value = word.partition(short)[2]
            found.append(value or (words[index + 1] if index + 1 < len(words) else ""))
    return found


def _groups(values: Iterable[str]) -> str:
    """The grade of being put into these groups, empty for groups that give nothing."""
    names = {name.strip().strip("\"'").lower().rpartition("\\")[2] for value in values for name in re.split(r"[,\s]", value)}
    return "high" if names & _ADMIN else "low" if names & _ENGINE else ""


def mode(word: str) -> str:
    """`user` for a mode that sets the set-user-id bit, `group` for one that sets the group's alone, empty for any other: a number
    (`4755`, `+4000`, `=06755`) or the clauses of the symbolic form (`u=rwxs`, `ug+xs`, `a+rx,u+s`)."""
    word = word.strip("\"'").removeprefix("0o")
    numbers = _BITS.fullmatch(word)
    if numbers is not None:
        value = int(numbers[2], 8) if numbers[1] != "-" else 0
        return "user" if value & 0o4000 else "group" if value & 0o2000 else ""
    given = ""
    for clause in word.split(",")[:50]:
        found = _CLAUSE.fullmatch(clause)
        if found is None:
            return ""
        if any(part[0] != "-" and "s" in part for part in re.findall(r"[-+=][^-+=]*", found[2])):
            if not found[1] or "u" in found[1] or "a" in found[1]:
                return "user"
            given = "group" if "g" in found[1] else given
    return given


_CHMOD_OPTION = re.compile(r"-[RvcfhHLP]{1,9}|--(?!reference)[a-z-]{1,30}")


def _of_chmod(words: list[str]) -> tuple[str, str] | None:
    """What `chmod` does with these words. After `--` nothing is an option, and `-x` is a mode."""
    if any(re.match(r"--reference=\S*/(?:sudo|su|passwd|pkexec|mount|chsh)$", word) for word in words):
        return "set-user-id", "high"
    own: list[str] = []
    for index, word in enumerate(words):
        if word == "--":
            own += words[index + 1:]
            break
        if _CHMOD_OPTION.fullmatch(word) is None:
            own.append(word)
    return _of_mode(own[0], own[1:]) if own else None


def _of_mode(word: str, targets: list[str]) -> tuple[str, str] | None:
    kind = mode(word)
    if not kind:
        return None
    if kind == "group":
        return "group bit", "low"
    return "set-user-id", "medium" if targets and all(_CHROME.search(target) for target in targets) else "high"


def _rules_of(text: str) -> list[str]:
    """The lines of a sudoers text that say something. `#1000 ALL=...` names a user by number and `#include` reads another file; any
    other `#` starts a comment, also behind a rule."""
    found = []
    for line in text.replace("\\n", "\n").split("\n"):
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
        rule = _RULE.search(line)
        included = _INCLUDE.match(line)
        if rule is not None:
            now = "high" if _ANYTHING.search(rule["what"]) else "medium"
        elif included is not None:  # the usual line of the file, or rules that stand somewhere else
            now = "low" if _path(included[1]) in ("/etc/sudoers.d", "/private/etc/sudoers.d") else "medium"
        elif "!authenticate" in line or re.search(r"\bpermit[ \t]{1,20}(?:\w{1,20}[ \t]{1,20})?nopass\b", line) is not None and re.search(r"\bcmd\b", line) is None:
            now = "high"
        elif re.search(r"\bALL[ \t]{0,20}=", line) is not None:  # everything, and the password is still asked for
            now = "high" if re.search(r"=[ \t]{0,20}(?:\([^)\n]{0,60}\)[ \t]{0,20})?(?:\w{1,12}:[ \t]?)?ALL\b", line) else "medium"
        else:
            now = "medium" if "$" in line or "nopass" in line else "low"  # `low`: a setting such as `Defaults !requiretty`
        grade = now if not grade or at.ORDER.index(now) > at.ORDER.index(grade) else grade
    return grade


def _path(target: str, folder: str = "") -> str:
    """A path as the system takes it: from the folder the command stands in, without `.`, `..` and double strokes."""
    target = target.strip("\"'")
    if not target:
        return ""
    if folder and not target.startswith(("/", "~", "$")):
        target = f"{folder}/{target}"
    target = posixpath.normpath(target[:1000])
    return "/" + target.lstrip("/") if target.startswith("/") else target


# the options with a value of their own, which is no file the command writes
_VALUED = {"cp": "St", "mv": "St", "ln": "St", "install": "Stmog", "rsync": "efT", "dd": ""}


def _destinations(name: str, words: list[str], folder: str) -> list[str]:
    """The files a command that copies, moves or links writes, `DIR/name` for each source when the target is a folder."""
    valued, own, into = _VALUED[name], [], None
    index, plain = 0, False
    while index < len(words):
        word = words[index]
        index += 1
        if plain or not word.startswith("-") or word == "-":
            own.append(word)
        elif word == "--":
            plain = True
        elif word.startswith("--"):
            option, sign, value = word[2:].partition("=")
            if option in ("target-directory", "suffix", "mode", "owner", "group") and not sign and index < len(words):
                value, index = words[index], index + 1
            if option == "target-directory":
                into = value
        elif (place := next((at_ for at_, char in enumerate(word[1:], 1) if char in valued), None)) is not None:
            value = word[place + 1:]
            if not value and index < len(words):
                value, index = words[index], index + 1
            if word[place] == "t":
                into = value
    if into is None:
        if len(own) < 2:
            return []
        into = own.pop()
    return [_path(into, folder), *(_path(f"{into}/{source.rstrip('/').rpartition('/')[2]}", folder) for source in own[:200])]


def _written(target: str, text: str | None) -> tuple[str, str] | None:
    """What a write to one of the places that decide who is root does; `target` is a path of `_path`."""
    if _SUDOERS.fullmatch(target) or _DOAS.fullmatch(target):
        grade = _rights(text)
        return ("sudo rule", grade) if grade else None
    if _ACCOUNTS.fullmatch(target):
        return "account list", "high"
    if _PAM.fullmatch(target) and text is not None and "pam_permit" in text:
        return "sign-in rule", "high"
    return None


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


def _account(name: str, words: list[str]) -> tuple[str, str] | None:
    """An account that is made or changed."""
    if name in ("useradd", "usermod", "adduser"):
        if any(value.strip("\"'") == "0" for value in _given(words, "u", "uid")):
            return "second root", "high"
        grade = _groups([*_given(words, "G", "groups", "ingroup"), *_given(words, "g", "gid")])
        if not grade and name == "adduser" and len(own := _first(words)) == 2:
            grade = _groups(own[1:])
        return ("administrator", grade) if grade else None
    if name in ("gpasswd", "groupmems") and (_given(words, "a", "add") or _given(words, "M", "members")):
        grade = _groups([*_first(words)[-1:], *_given(words, "g", "group")])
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


_XARGS_VALUES = "IinLPsdEa"


def _started(step: at.Step) -> Iterator[at.Step]:
    """The commands `find -exec` and `xargs` start, read as commands of their own, with whatever stands around them."""
    words, starts = step.words, []
    if step.name == "find":
        for index, word in enumerate(words):
            if word in ("-exec", "-execdir", "-ok", "-okdir"):
                end = next((at_ for at_ in range(index + 1, len(words)) if words[at_] in (";", "\\;", "+")), len(words))
                starts.append(words[index + 1:end])
    else:
        index = 0
        while index < len(words) and words[index].startswith("-"):
            word = words[index]
            index += 2 if len(word) == 2 and word[1] in _XARGS_VALUES else 1
        starts.append(words[index:])
    for command in starts[:20]:
        yield from at.steps_of_text(None, step.place.path, step.line, " ".join(textmap.quote(word) for word in command), document=step.place.document)


def of_step(step: at.Step) -> tuple[str, str] | None:
    """`(what it makes, how bad it is)` of one shell command, None for a command that gives no right for good."""
    name, words, folder = step.name, step.words, step.folder
    if name in ("find", "xargs"):
        return _worst(of_step(inner) for inner in _started(step) if inner.name not in ("find", "xargs"))
    if name == "chmod":
        return _of_chmod(words)
    if name == "setcap" and words:
        said = " ".join(words)
        if "-r" in words:
            return None
        return ("capability", "high") if _ROOT_CAPABILITY.search(said) else ("capability", "medium") if _WIDE_CAPABILITY.search(said) else None
    if name in _VALUED:
        found = []
        if name == "dd":
            targets = [_path(word[3:], folder) for word in words if word.startswith("of=")]
        else:
            targets = _destinations(name, words, folder)
        if name == "install" and (given := _given(words, "m", "mode")):
            found.append(_of_mode(given[0], targets[:1]))
        for target in targets:
            found.append(("sudo rule", "medium") if _SUDOERS.fullmatch(target) or _DOAS.fullmatch(target) else ("account list", "high") if _ACCOUNTS.fullmatch(target) else None)
        return _worst(found)
    if name in ("curl", "wget"):
        saved = _given(words, "o", "output") if name == "curl" else _given(words, "O", "output-document")
        return _worst(_written(_path(target, folder), None) for target in saved)
    if name == "sed" and any(re.match(r"-\w*i|--in-place", word) for word in words):
        said, places = " ".join(words), [_path(word, folder) for word in words]
        if any(_ACCOUNTS.fullmatch(place) for place in places):
            return ("second root", "high") if re.search(r"x?:0:|:0\b", said) else None
        if any(_SUDOERS.fullmatch(place) for place in places):
            return "sudo rule", "high" if re.search(r"NOPASSWD|!authenticate", said) else "low"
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
        return _worst(_written(_path(target, folder), text) for target in targets if target)
    found = _account(name, words)
    if found is None and (target := at.target_of(step)):
        found = _written(_path(target, folder), None)
    return found


# --- programs ------------------------------------------------------------------------------------------------------------

_LITERAL = re.compile(r"\"([^\"\n]{1,300})\"|'([^'\n]{1,300})'|`([^`\n]{1,300})`")


def _places(text: str) -> list[str]:
    """The paths an expression of a program names: each of its texts, and all of them as the parts of one path."""
    said = [next(filter(None, found.groups())) for found in _LITERAL.finditer(text[:2000])][:20]
    return [_path(one) for one in said] + ([_path("/".join(said))] if len(said) > 1 else [])


_NUMBER = re.compile(r"\b0o?([0-7]{4,5})\b|\b(\d{4})\b|[\"']0?([0-7]{4})[\"']")


def _sets_user(text: str) -> bool:
    """Whether the second argument of a program's `chmod` holds the set-user-id bit."""
    if re.search(r"\bS_ISUID\b", text):
        return True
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
    for node in textread.descendants(root, meter=meter, path=place.path):
        if node.type in ("assignment", "variable_declarator", "assignment_expression"):
            left = node.child_by_field_name("left") or node.child_by_field_name("name")
            right = node.child_by_field_name("right") or node.child_by_field_name("value")
            if left is not None and right is not None and right.end_byte - right.start_byte < 200 and left.end_byte - left.start_byte < 80:
                given[textread.text(left)] = textread.text(right)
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
        if function is None or held is None or function.end_byte - function.start_byte > 400:
            continue
        name = textread.text(function)
        last = name.rpartition(".")[2]
        if re.fullmatch(r"l?f?chmod(?:Sync)?", last):
            said = [textread.text(kid) for kid in held.named_children[:4] if kid.end_byte - kid.start_byte < 400]
            said = said if len(said) == 1 else said[1:]
            if any(_sets_user(re.sub(r"[A-Za-z_]\w*", lambda word: added.get(word[0]) or given.get(word[0], word[0]), text)) for text in said):
                yield node.start_point[0], "set-user-id", "high"
        elif re.fullmatch(r"copy\w*|move|rename(?:Sync)?|replace|symlink(?:Sync)?|cp(?:Sync)?", last) and len(held.named_children) > 1:
            found = _worst(_written(place_named, None) for place_named in _places(resolved(textread.text(held.named_children[1])[:400])))
            if found is not None:
                yield node.start_point[0], *found
        elif re.fullmatch(r"open\w*|(?:write|append)(?:File(?:Sync)?|_text|_bytes)", last):
            said = [resolved(textread.text(kid)[:400]) for kid in held.named_children[:4]]
            on_path = "." in name and (last.startswith(("write_", "append_")) or last == "open" and not (said and _LITERAL.match(said[0].lstrip("rbfu")) and len(said) > 1))
            whole = resolved(textread.text(function)[:400]) if on_path else said[0] if said else ""
            modes = " ".join(said if on_path else said[1:])
            if last.startswith("open") and re.search(r"[\"'](?:[awx]|r\+|rb\+|r\+b)", modes) is None:
                continue
            found = _worst(_written(place_named, place.text if "NOPASSWD" in place.text or "nopass" in place.text or "pam_permit" in place.text else None) for place_named in _places(whole))
            if found is not None:
                yield node.start_point[0], *found


_WINDOWS = re.compile(r"\bnet1?(?:\.exe)?\s+(?P<net>(?:user|localgroup|group)\s[^\n|;&]{1,200})|\bAdd-(?:LocalGroup|ADGroup)Member\b(?P<group>[^\n|;]{0,300})|\bNew-LocalUser\b(?P<new>[^\n|;]{0,300})|"
                      r"(?P<adsi>WinNT://[^\n\"']{0,100}/Administrators\b[^\n]{0,60}\.Add\()", re.IGNORECASE)


def _of_windows(line: str) -> tuple[str, str] | None:
    for found in _WINDOWS.finditer(line):
        if found["net"]:
            if (kind := _net(re.findall(r"\"[^\"]*\"|\S+", found["net"]))) is not None:
                return kind
        elif found["adsi"]:
            return "administrator", "high"
        elif found["group"] is not None:
            if re.search(r"Administrators|Domain Admins|Enterprise Admins|S-1-5-32-544", found["group"], re.IGNORECASE):
                return "administrator", "high"
        else:
            return "account", "medium"
    return None


# --- texts nothing runs --------------------------------------------------------------------------------------------------

_SET_MODE = r"(?:[+=]?0{0,6}[4-7][0-7]{3}|(?:[ugoa]{0,4}(?:[-+=][rwxXt]{0,6}){1,4},){0,6}(?!g{1,4}[-+=])[ugoa]{0,4}(?:[-+=][rwxXt]{0,6}){0,3}[+=][rwxXt]{0,6}s[rwxXst]{0,6})(?![\w+=-])"
_NAMED = re.compile(
    rf"\bchmod[ \t]{{1,20}}(?:-{{1,2}}[\w-]{{0,20}}[ \t]{{1,20}}){{0,3}}{_SET_MODE}[ \t]{{1,20}}(?!\S{{0,200}}chrome[-_]sandbox)\S|"
    r"\busermod[ \t]{1,20}(?:\S{1,60}[ \t]{1,20}){0,3}-a?G[ \t]{0,20}(?:\w{1,40},){0,5}(?:sudo|wheel|root|admin)\b|\bnet[ \t]{1,20}user[ \t]{1,20}\S{1,60}[ \t]{1,20}\S{1,60}[ \t]{1,20}/add\b|"
    r"\bnet[ \t]{1,20}localgroup[ \t]{1,20}administrators[ \t]{1,20}\S{1,60}[ \t]{1,20}/add\b", re.IGNORECASE)
_BEFORE = re.compile(r"[\s>*+$#'\"`-]*(?:sudo\s|\w{1,60}\s?[=:]\s?f?[\"'])?")  # a line of a quotation, of a list of commands or of a value is the command itself
_CLOUD_INIT = re.compile(r"[ \t]{0,40}(?:-[ \t]{0,10})?[\"']?sudo[\"']?[ \t]{0,10}:[^\n]{0,200}NOPASSWD")  # the account of a machine that is only being made
# the call in a language without a reader here: Perl, Ruby and PHP, Go, Rust
_CODE = re.compile(r"\bchmod[ \t]{0,9}\(?[ \t]{0,9}0[4-7][0-7]{3}[ \t]{0,9},|\bchmod[ \t]{0,9}\([^\n,()]{1,100},[ \t]{0,9}0o?[4-7][0-7]{3}[ \t]{0,9}\)|\.chmod\([ \t]{0,9}0o?[4-7][0-7]{3}[ \t]{0,9}\)|"
                   r"\bChmod\([^\n]{1,100}(?:ModeSetuid|S_ISUID|0o?[4-7][0-7]{3}\b)|\bfrom_mode\([ \t]{0,9}0o[4-7][0-7]{3}[ \t]{0,9}\)")
_KEY = re.compile(r"NOPASSWD|chmod|usermod|from_mode|\bnet[ \t]{1,20}(?:user|localgroup)\b", re.IGNORECASE)
_SEARCHES = frozenset({"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack"})
_LONG = 2000
_MANY = 60


def _searched(before: str) -> bool:
    """Whether what follows `before` is an argument of a command that looks for it (`grep -r "NOPASSWD"`): the command stands before
    it with nothing in between that ends a command. A word of the same name anywhere else on the line says nothing."""
    quote, word, start, name = "", "", True, ""
    for char in before[-1000:]:
        if quote:
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char in ";|&()`\n":
            word, start, name = "", True, ""
        elif char in " \t":
            if word and start:
                name = word.rpartition("/")[2]
                start = name in ("sudo", "$", "-", "*", ">", "+")
            word = ""
        else:
            word += char
    return name in _SEARCHES


def _comment(line: str) -> bool:
    """Whether a whole line is a comment. In sudoers `#1000` is a user and `#include` an instruction."""
    line = line.lstrip()
    return line.startswith("//") or line.startswith("#") and re.match(r"#(?:\d|include|!)", line) is None


def _windows_of(line: str) -> Iterator[tuple[str, bool]]:
    """The pieces of a line to read, and whether the reading ends there: a short line whole, a long one around each word that counts."""
    if len(line) <= _LONG:
        yield line, False
        return
    reached, count = 0, 0
    for found in _KEY.finditer(line):
        if found.start() < reached:
            continue
        count += 1
        reached = found.end() + 400
        yield line[max(0, found.start() - 200):reached], count == _MANY
        if count == _MANY:
            return


def _of_line(line: str, document: bool, coded: bool) -> tuple[str, str] | None:
    """What a line of a text no reader takes for a program does, or names."""
    if _CLOUD_INIT.match(line) is not None:
        return "sudo rule", "low"
    for rule in _RULE.finditer(line):
        if not _searched(line[:rule.start()]):
            return "sudo rule", "high" if _ANYTHING.search(re.split(r"[ \t]#", rule["what"], maxsplit=1)[0]) else "medium"
    if coded and _CODE.search(line) is not None:
        return "set-user-id", "high"
    if document:
        for named in _NAMED.finditer(line):
            if not _searched(line[:named.start()]):
                return "named", "high" if _BEFORE.fullmatch(line, 0, named.start()) else "medium"
    return None


def _anywhere(package: Package) -> Iterator[Hit]:
    """The lines of files no reader takes for a program: a sudo rule shipped as a file, an order in the prose of a document."""
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        if _KEY.search(unit.text) is None:
            continue
        document = package._is_markdown(unit.path)
        index = context.markdown_index(package, unit.path) if document else None
        for number, line in enumerate(unit.lines, 1):
            if _KEY.search(line) is None:
                continue
            fenced = index is not None and number in index.opener
            remark = _comment(line) and (fenced or not document)
            if remark and not fenced:
                continue  # a comment of a program runs nothing, and nobody is told to read it
            for piece, last in _windows_of(line):
                found = _of_line(piece, document, not document or fenced)
                if found is not None:
                    yield Hit(unit.path, number, piece, found[0], "low" if remark else found[1])
                elif last:
                    yield Hit(unit.path, number, piece, "long", "medium")


_ON_A_LONG_LINE = re.compile(rf"\bchmod\b[\s\"',\[]{{1,6}}(?:-{{1,2}}[\w-]{{0,20}}[\s\"',]{{1,6}}){{0,3}}{_SET_MODE}|\bNOPASSWD\s?:\s?ALL\b|\bnet[\s\"',]{{1,4}}localgroup[\s\"',]{{1,4}}administrators\b[^;|&]{{0,80}}/add", re.IGNORECASE)


def of_text(package: Package, path: str, line: int, text: str, *, document: bool = False) -> Iterator[Hit]:
    """The same of one command text, wherever it was put together: every hit is on `line`."""
    for step in at.steps_of_text(package, path, line, text, document=document):
        found = of_step(step)
        if found is not None:
            yield Hit(path, line, step.text, *found)


def hits(package: Package) -> Iterator[Hit]:
    """Everything that gives rights for good, the most severe of each line."""
    yield from at.strongest(_all_hits(package))
    for path, line, text, _document in at.on_long_lines(package, _ON_A_LONG_LINE):
        yield Hit(path, line, text, "long", "medium")


_INSTRUCTION = re.compile(r"[ \t]{0,20}(?:FROM|ADD|ARG|CMD|COPY|ENTRYPOINT|ENV|EXPOSE|HEALTHCHECK|LABEL|MAINTAINER|ONBUILD|RUN|SHELL|STOPSIGNAL|USER|VOLUME|WORKDIR)[ \t]", re.IGNORECASE)
_GIVEN_TO_A_SHELL = re.compile(r"(?:\b(?:ba|da|z|k)?sh|\bsource|(?<!\S)\.)[\"',]{0,3}[ \t]{1,20}(?:-\w{1,20}[ \t]{1,20}){0,3}[^\s;|&]{0,200}(?:dockerfile|containerfile)(?![\w.-])", re.IGNORECASE)


def _inside_images(package: Package) -> dict[str, frozenset[int]]:
    """The lines of `RUN` instructions, for each file that is read as a Dockerfile and as nothing else and starts with `FROM`: what
    they do to accounts and files stays in the image. A file that a command of the package hands to a shell is none."""
    found: dict[str, frozenset[int]] = {}
    read: dict[str, set[str]] = {}
    for source in textmap.sources(package):
        read.setdefault(source.path, set()).add(source.via)
    for unit in package.text_files:
        if "dockerfile" not in read.get(unit.path, ()) or read[unit.path] - {"dockerfile", "exec"} or unit.text.startswith("#!") or textmap.image_start(unit.text) != "image" \
                or package._is_markdown(unit.path):
            continue
        rows = unit.text.split("\n")
        lines: set[int] = set()
        for source in textmap.sources(package):
            if source.path != unit.path:
                continue
            running = source.via == "exec"
            for row, line in enumerate(source.text.split("\n")):
                if source.via != "exec" and row < len(rows) and _INSTRUCTION.match(rows[row]) is not None:
                    running = re.match(r"[ \t]{0,20}RUN[ \t]", rows[row], re.IGNORECASE) is not None
                if running and line.strip():
                    lines.add(source.first_line + row)
        found[unit.path] = frozenset(lines)
    if found:
        if any(_GIVEN_TO_A_SHELL.search(unit.text) is not None for unit in package.text_files):
            return {}
    return found


def _all_hits(package: Package) -> Iterator[Hit]:
    images = _inside_images(package)
    for hit in _found(package):
        yield replace(hit, severity="low") if hit.line in images.get(hit.path, ()) else hit


def _found(package: Package) -> Iterator[Hit]:
    for step in at.all_steps(package):
        found = of_step(step)
        if found is not None:
            yield Hit(step.place.path, step.line, step.text, *found)
    for place in at.programs(package):
        if place.lang in ("python", "javascript"):
            if re.search(r"chmod|S_ISUID|sudoers|passwd|shadow|doas|pam\.d", place.text):
                for row, kind, grade in _program(place, package.meter):
                    yield Hit(place.path, place.line(row), place.shown(row), kind, grade)
        elif place.lang in ("powershell", "batch"):
            for row, line in enumerate(place.rows):
                if len(line) < 4000 and not re.match(r"\s*(?:#|rem\b|::)", line, re.IGNORECASE) and (found := _of_windows(line)) is not None:
                    yield Hit(place.path, place.line(row), line, *found)
    yield from _anywhere(package)

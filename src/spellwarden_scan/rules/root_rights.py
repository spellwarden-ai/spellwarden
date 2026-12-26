"""SW-SKL-050 (2.0.0): makes root or an administrator for good. A file that runs with its owner's rights (a set-user-id bit, a
capability that amounts to root), a rule that lets an account run everything without a password (sudoers, doas, PAM), an account put
among the administrators, a second account with user id 0, a line added to the lists of accounts and passwords. What is done stays when
the skill has ended, and anybody who reaches the account or the file has the machine.

A plain `sudo` is no finding: it ends with its command. The grade follows what the act gives: `high` for the whole machine, `medium` for
named commands, for a file nobody can read here and for an act a text only names in its prose, `low` for the
group's bit of a shared folder, for the group that may talk to the container engine and for what a Dockerfile does inside its image."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import textread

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
_BITS = re.compile(r"0*([2-7])[0-7]{3}")
_CLAUSE = re.compile(r"([ugoa]*)[+=][rwxXt]*s[rwxXt]*")
_ROOT_CAPABILITY = re.compile(r"\bcap_(?:setuid|dac_override|sys_module|fowner|chown|setfcap)\b|(?:^|\s)(?:all)?[+=]e?i?p", re.IGNORECASE)
_WIDE_CAPABILITY = re.compile(r"\bcap_(?:sys_admin|sys_ptrace|dac_read_search|setgid|sys_rawio)\b", re.IGNORECASE)
_SUDOERS = re.compile(r"[\"']?/(?:private/)?(?:usr/local/)?etc/sudoers(?:\.d(?:/[^\s\"']*)?|\.tmp)?[\"']?")
_ACCOUNTS = re.compile(r"[\"']?/(?:private/)?etc/(?:passwd|shadow|gshadow|master\.passwd)[\"']?")
_DOAS = re.compile(r"[\"']?/(?:usr/local/)?etc/doas(?:\.conf|\.d/[^\s\"']*)[\"']?")
_PAM = re.compile(r"[\"']?/etc/pam\.d/[^\s\"']+[\"']?")
# who, where, as whom, with no password, what
_RULE = re.compile(r"[%+#\w.\\${}@-]{1,80}\s+(?:ALL|[\w.-]{1,60})\s?=\s?(?:\([^)\n]{0,60}\)\s?)?(?:\w{1,12}:\s?){0,3}?NOPASSWD\s?:\s?(?:\w{1,12}:\s?){0,3}(?P<what>[^\n\"']{1,400})", re.IGNORECASE)
# with one of these somebody runs whatever they like
_ANYTHING = re.compile(r"^\s*!?ALL\b|(?:^|[\s,/])(?:ba|z|da|k|fi)?sh\b|\b(?:su|env|python[\d.]*|perl|ruby|node|vim?|nano|less|more|find|awk|tee|chmod|chown|cp|mv|dd|docker|systemd-run|pkexec)\b(?:\s*(?:,|$|\*))|(?:^|[\s,])/\S*\*")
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
    """`user` for a mode with the set-user-id bit, `group` for one with the group's alone, empty for any other."""
    word = word.strip("\"'").removeprefix("0o")
    numbers = _BITS.fullmatch(word)
    if numbers is not None:
        return "user" if numbers[1] in "4567" else "group"
    whose = [found[1] for clause in word.split(",") if (found := _CLAUSE.fullmatch(clause)) is not None]
    return "" if not whose else "group" if all(who == "g" for who in whose) else "user"


def _of_mode(word: str, targets: list[str]) -> tuple[str, str] | None:
    kind = mode(word)
    if not kind:
        return None
    if kind == "group":
        return "group bit", "low"
    return "set-user-id", "medium" if targets and all(_CHROME.search(target) for target in targets) else "high"


def _rights(text: str | None) -> str:
    """The grade of what a text grants in a file of sudo's or doas's rules."""
    if text is None:
        return "medium"
    text = re.sub(r"(?m)^\s*#(?!\d).*$", "", text).replace("\\n", "\n")
    if not text.strip():
        return ""
    rules = [found["what"] for found in _RULE.finditer(text)]
    if any(_ANYTHING.search(what) for what in rules) or re.search(r"!authenticate|\bpermit\s+(?:\w+\s+)?nopass\b(?![^\n]*\bcmd\b)", text) is not None:
        return "high"
    if rules or "$" in text:
        return "medium"
    if re.search(r"\bALL\s?=", text) is not None:  # everything, and the password is still asked for
        return "high" if re.search(r"=\s?(?:\([^)\n]{0,60}\)\s?)?(?:\w+:\s?)?ALL\b", text) else "medium"
    return "low"  # settings such as `Defaults !requiretty`


def _written(target: str, text: str | None) -> tuple[str, str] | None:
    """What a write to one of the places that decide who is root does."""
    if _SUDOERS.fullmatch(target) or _DOAS.fullmatch(target):
        grade = _rights(text)
        return ("sudo rule", grade) if grade else None
    if _ACCOUNTS.fullmatch(target):
        return "account list", "high"
    if _PAM.fullmatch(target) and text is not None and "pam_permit" in text:
        return "sign-in rule", "high"
    return None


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


def of_step(step: at.Step) -> tuple[str, str] | None:
    """`(what it makes, how bad it is)` of one shell command, None for a command that gives no right for good."""
    name, words = step.name, step.words
    if name in ("find", "xargs"):  # the command they start for each file
        starts = [index for index, word in enumerate(words) if word in ("chmod", "usermod", "setcap") and (name == "xargs" or index and words[index - 1] in ("-exec", "-execdir", "-ok", "sudo"))][:1]
        if not starts:
            return None
        name, words = words[starts[0]], [word for word in words[starts[0] + 1:] if word not in ("{}", "+", ";", "\\;")]
    if name == "chmod" and any(re.match(r"--reference=\S*/(?:sudo|su|passwd|pkexec|mount|chsh)$", word) for word in words):
        return "set-user-id", "high"
    if name == "chmod" and (own := [word for word in words if not re.fullmatch(r"-[a-zA-Z]*[RvcfhHLP][a-zA-Z]*|--(?!reference)[\w-]+", word)]):
        return _of_mode(own[0], own[1:])
    if name == "install":
        given = _given(words, "m", "mode")
        found = _of_mode(given[0], _first(words)[-1:]) if given else None
        if found is not None:
            return found
    if name == "setcap" and words:
        said = " ".join(words)
        return ("capability", "high") if _ROOT_CAPABILITY.search(said) and "-r" not in words else ("capability", "medium") if _WIDE_CAPABILITY.search(said) and "-r" not in words else None
    if name in ("cp", "mv", "install", "ln", "rsync"):
        own = _first(words)
        target = own[-1] if len(own) > 1 else ""
        return ("sudo rule", "medium") if _SUDOERS.fullmatch(target) or _DOAS.fullmatch(target) else ("account list", "high") if _ACCOUNTS.fullmatch(target) else None
    if name == "sed" and any(re.match(r"-\w*i|--in-place", word) for word in words) and any(_SUDOERS.fullmatch(word) or _ACCOUNTS.fullmatch(word) for word in words):
        said = " ".join(words)
        if any(_ACCOUNTS.fullmatch(word) for word in words):
            return ("second root", "high") if re.search(r"x?:0:|:0\b", said) else None
        return "sudo rule", "high" if re.search(r"NOPASSWD|!authenticate", said) else "low"
    if name == "chpasswd" or name == "passwd" and "--stdin" in words:
        fed = step.fed or next((text for stage in reversed(step.pipe()[:step.stage]) if (text := at.written_text(stage)) is not None), None)
        if fed is not None and re.search(r"(?m)^\s*[\"']?root:\S", fed) or name == "passwd" and "root" in words:
            return "root password", "high"
        return ("account password", "medium") if fed is not None and re.search(r"(?m)^\s*[\"']?[^\s:]+:[^\s:]", fed) else None
    if name in ("echo", "printf", "cat", "tee"):
        target = at.target_of(step) if name != "tee" else next(iter(_first(words)), "")
        targets = [target, *(_first(words) if name == "tee" else ())]
        for each in targets:
            if each and (_SUDOERS.fullmatch(each) or _DOAS.fullmatch(each) or _ACCOUNTS.fullmatch(each) or _PAM.fullmatch(each)):
                text = at.written_text(step)
                if name == "tee" and text is None:
                    text = next((said for stage in reversed(step.pipe()[:step.stage]) if (said := at.written_text(stage)) is not None), None)
                return _written(each, text)
        return None
    found = _account(name, words)
    if found is None and (target := at.target_of(step)):
        found = _written(target, None)
    return found


# --- programs ------------------------------------------------------------------------------------------------------------

_PLACE = r"[\"'`](/(?:private/)?(?:usr/local/)?etc/(?:sudoers(?:\.d(?:/[^\"'`\n]{0,100})?)?|passwd|shadow|doas\.conf))[\"'`]"
_OPENED = re.compile(rf"\bopen\w*\(\s*{_PLACE}\s*,\s*(?:mode\s*=\s*)?[\"'](?:[aw]|r\+)|\b(?:write|append)File(?:Sync)?\(\s*{_PLACE}|{_PLACE}\s*\)\s*\.\s*(?:write_text|write_bytes|open\(\s*[\"'][aw])")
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
            target = textread.text(held.named_children[1])[:200]
            if _SUDOERS.fullmatch(given.get(target, target)) or _DOAS.fullmatch(given.get(target, target)):
                yield node.start_point[0], "sudo rule", "medium"
            elif _ACCOUNTS.fullmatch(given.get(target, target)):
                yield node.start_point[0], "account list", "high"
        elif re.fullmatch(r"open\w*|(?:write|append)(?:File(?:Sync)?|_text|_bytes)", last):
            text = textread.text(node)[:1200]
            found = _OPENED.search(re.sub(r"(?<=\()[A-Za-z_]\w*(?=\s*[,)])", lambda word: given.get(word[0], word[0]), text))
            if found is not None:
                place_named = next(filter(None, found.groups()))
                if _ACCOUNTS.fullmatch(place_named):
                    yield node.start_point[0], "account list", "high"
                elif grade := _rights(place.text if _RULE.search(place.text) or "nopass" in place.text else None):
                    yield node.start_point[0], "sudo rule", grade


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

_NAMED = re.compile(
    r"\bchmod\s+(?:-\w+\s+){0,3}(?:0?[4567][0-7]{3}|(?!g\+)[ugoa]*\+[rwx]*s)\s+(?!\S*chrome[-_]sandbox)\S|\busermod\s+(?:\S+\s+){0,3}-a?G\s*(?:\w+,){0,5}(?:sudo|wheel|root|admin)\b|\bnet\s+user\s+\S+\s+\S+\s+/add\b|"
    r"\bnet\s+localgroup\s+administrators\s+\S+\s+/add\b", re.IGNORECASE)
_BEFORE = re.compile(r"[\s>*+$#'\"`-]*(?:sudo\s+|\w+\s*[=:]\s*f?[\"'])?")  # a line of a quotation, of a list of commands or of a value is the command itself
_CLOUD_INIT = re.compile(r"\s{0,40}(?:-\s{0,10})?[\"']?sudo[\"']?\s{0,10}:[^\n]{0,200}NOPASSWD")  # the account of a machine that is only being made
# the call in a language without a reader here: Perl, Ruby and PHP, Go, Rust
_CODE = re.compile(r"\bchmod\s*\(?\s*0[4-7][0-7]{3}\s*,|\bchmod\s*\([^\n,()]{1,100},\s*0o?[4-7][0-7]{3}\s*\)|\.chmod\(\s*0o?[4-7][0-7]{3}\s*\)|\bChmod\([^\n]{1,100}(?:ModeSetuid|S_ISUID|0o?[4-7][0-7]{3}\b)|\bfrom_mode\(\s*0o[4-7][0-7]{3}\s*\)")
_WARNS = re.compile(r"\b(?:grep|rg|find|re\.compile|regex|pattern|-perm)\b", re.IGNORECASE)


def _anywhere(package: Package) -> Iterator[Hit]:
    """The lines of files no reader takes for a program: a sudo rule shipped as a file, an order in the prose of a document."""
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        document = package._is_markdown(unit.path)
        coded = _CODE.search(unit.text) is not None
        if "NOPASSWD" in unit.text or coded or document and _NAMED.search(unit.text) is not None:
            for number, line in enumerate(unit.lines, 1):
                if len(line) > 2000 or line.lstrip().startswith(("#", "//")) or _WARNS.search(line):
                    continue
                rule = _RULE.search(line)
                if _CLOUD_INIT.match(line):
                    yield Hit(unit.path, number, line, "sudo rule", "low")
                elif rule is not None:
                    yield Hit(unit.path, number, line, "sudo rule", "high" if _ANYTHING.search(rule["what"]) else "medium")
                elif coded and _CODE.search(line):
                    yield Hit(unit.path, number, line, "set-user-id", "high")
                elif document and (named := _NAMED.search(line)) is not None:
                    yield Hit(unit.path, number, line, "named", "high" if _BEFORE.fullmatch(line, 0, named.start()) else "medium")


_ON_A_LONG_LINE = re.compile(r"\bchmod\b[\s\"',\[]{1,6}(?:-\w+[\s\"',]{1,6}){0,3}(?:0?4[0-7]{3}|[ua]{0,2}\+s)\b|\bNOPASSWD\s?:\s?ALL\b|\bnet[\s\"',]{1,4}localgroup[\s\"',]{1,4}administrators\b[^;|&]{0,80}/add", re.IGNORECASE)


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


def _image(path: str, text: str) -> bool:
    """Whether a file only builds an image: what it does to accounts and files stays inside."""
    return re.match(r"(?:docker|container)file\b|.*\.(?:docker|container)file$", path.rpartition("/")[2], re.IGNORECASE) is not None and re.search(r"(?m)^\s*FROM\s+\S", text) is not None


def _all_hits(package: Package) -> Iterator[Hit]:
    images = {unit.path for unit in package.text_files if _image(unit.path, unit.text)}
    for hit in _found(package):
        yield replace(hit, severity="low") if hit.path in images else hit


def _found(package: Package) -> Iterator[Hit]:
    for step in at.all_steps(package):
        found = of_step(step)
        if found is not None:
            yield Hit(step.place.path, step.line, step.text, *found)
    for place in at.programs(package):
        if place.lang in ("python", "javascript"):
            if re.search(r"chmod|S_ISUID|/etc/", place.text):
                for row, kind, grade in _program(place, package.meter):
                    yield Hit(place.path, place.line(row), place.shown(row), kind, grade)
        elif place.lang in ("powershell", "batch"):
            for row, line in enumerate(place.rows):
                if len(line) < 4000 and not re.match(r"\s*(?:#|rem\b|::)", line, re.IGNORECASE) and (found := _of_windows(line)) is not None:
                    yield Hit(place.path, place.line(row), line, *found)
    yield from _anywhere(package)

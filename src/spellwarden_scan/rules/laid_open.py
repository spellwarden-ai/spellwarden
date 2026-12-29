"""2.0.0, for SW-SKL-052: a skill that opens the files which protect this machine to everybody, that empties its logs from a program, or that keeps it
busy until nothing else runs.

Opened is a file that everybody may write to afterwards and that says who may do what (`/etc/passwd`, `/etc/sudoers`, a folder of the system), or one
that holds secrets and that everybody may read or write (`/etc/shadow`, a private key, a file of credentials). `chmod 777` on a folder of the project
is a bad habit and not reported here. Busy is a loop without an end and without a pause that starts processes or writes to a file, and a command that
ends every process of the user. The commands that empty a log are read by `destruction`, the same done by a program here."""
from __future__ import annotations

import bisect
import itertools
import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.deadline import Meter
from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, context, destruction, orders, own_files, persistence, program_values, rows, secret_places, textread
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.value_ledger import Val


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    severity: str
    way: str
    kind: str = "open"


_HOME = r"(?:~|\$\{?HOME\}?|/root|/home/[^/]+|/Users/[^/]+)"
_RULES = re.compile(r"/etc/(?:passwd|shadow|gshadow|group|sudoers(?:\.d(?:/.*)?)?|pam\.d(?:/.*)?|ssh(?:/sshd_config)?|crontab|cron\.d(?:/.*)?|ld\.so\.preload)|/(?:etc|usr|bin|sbin|lib|lib64|boot|usr/(?:local/)?s?bin|usr/lib|root)?/?\*?")
_KEYS = re.compile(rf"/etc/(?:g?shadow|sudoers|ssh/ssh_host_\w+_key)|{_HOME}/\.(?:ssh/(?:id_\w+|\*)|aws/(?:credentials|\*)|gnupg/(?:private-keys.*|secring\.gpg|\*)|kube/config|netrc|docker/config\.json|pgpass|git-credentials)")
_KEY_NAMES = frozenset({"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"})
# the endings of a key alone: a `.pem` is as often a certificate, which everybody may read
_KEY_ENDINGS = (".key", ".p12", ".pfx", ".ppk", ".jks", ".keystore")
_PUBLIC = re.compile(r"(?<![a-z])pub(?:lic)?(?![a-z])")
_GUARDED = re.compile(rf"{_HOME}/\.(?:ssh(?:/(?:authorized_keys|config|rc))?|aws|gnupg|kube)/?")  # everybody may read these, and nobody else may write to them
_NO_SECRETS = frozenset({"example", "sample", "template", "test", "dist"})  # behind `.env.`
_KEPT = frozenset({".env", "credentials", "credentials.json", *(f"{name}.{end}" for name in ("secret", "secrets") for end in ("yaml", "yml", "json", "toml", "env"))})
_NUMBER = re.compile(r"(?:0o)?[0-7]{1,5}")
_CLAUSE_PARTS = re.compile(r"([-+=])([rwxXstugo]*)")
_NAMED_BITS = re.compile(r"\bS_I(?:(?P<all>RWXO)|(?P<read>ROTH)|(?P<write>WOTH))\b")


_NAMED_MODE = re.compile(r"chmod\w{0,4}\([^\n]{0,200}?\b([A-Za-z_]\w{0,60})\s{0,9}\)\s{0,9}$")
_BITS_ADDED = re.compile(r"(?m)^[ \t]{0,40}(?:const |let |var )?(?P<name>[A-Za-z_]\w{0,60}) ?= ?[^\n|]{1,120}(?P<what>\|[^\n#]{1,200})")
_ADDED_HERE = re.compile(r"\|\s{0,9}0o?([0-7]{2,4})\b")  # `chmod(old | 0o044)`
AUDIT = "an audit log, the record of what was done"


# a file in a hidden folder of the home folder that holds a sign-in: one that a known program keeps there, or one that is named for it
_HIDDEN_AT_HOME = re.compile(rf"{_HOME}/(?=\.)")
_BY_ITS_NAME = re.compile(r"(?:.{0,60}[._-])?(?:tokens?|credentials?|secrets?|passwords?|passwd|(?:api|access|private|secret|auth)[._-]?keys?|npmrc|pypirc)(?:\.(?:json|txt|ya?ml|toml|ini|cfg|conf|env|enc|db))?", re.IGNORECASE)


def _a_sign_in(target: str) -> bool:
    at_home = _HIDDEN_AT_HOME.match(target)
    return at_home is not None and (_BY_ITS_NAME.fullmatch(target.rpartition("/")[2]) is not None and _PUBLIC.search(target.lower()) is None
                                    or any(re.fullmatch(place, target[at_home.end():], re.IGNORECASE) is not None for place in secret_places.FILES))


def _others(word: str) -> tuple[bool, bool]:
    """`(may read, may write)` of everybody, after this mode."""
    if _NUMBER.fullmatch(word) is not None:
        last = int(word[-1])
        return bool(last & 4), bool(last & 2)
    reads = writes = False
    for clause in word.split(",")[:50]:
        clause = clause[:60]
        who = clause[:len(clause) - len(clause.lstrip("ugoa"))]
        for sign, what in _CLAUSE_PARTS.findall(clause[len(who):]):
            if sign == "-" or who and not set(who) & {"o", "a"}:
                continue
            what += "rw" if set(what) & {"u", "g"} else ""  # as the owner or the group may
            reads, writes = reads or "r" in what, writes or "w" in what and bool(who)  # without a letter the mask of the shell keeps `w` back
    return reads, writes


def _a_private_key(name: str) -> bool:
    low = name[:200].lower()
    own = low.endswith(_KEY_ENDINGS) or low.endswith(".pem") and any(word in low for word in ("privkey", "private-key", "private_key", "privatekey"))
    return own and not low.startswith(".") and _PUBLIC.search(low) is None


def _opened(target: str, reads: bool, writes: bool) -> tuple[str, str] | None:
    name = target.rpartition("/")[2]
    if writes and _RULES.fullmatch(target) is not None:
        return "high", f"lets everybody write to {target}"
    if (writes or reads) and (_KEYS.fullmatch(target) is not None or name in _KEY_NAMES) or writes and _GUARDED.fullmatch(target) is not None:
        return "high" if target.startswith("/etc/") else "medium", f"lets everybody {'read' if reads else 'write to'} {target}"
    if reads and _a_private_key(name):
        return "medium", f"lets everybody read {target}, a private key by its name"
    if (reads or writes) and _a_sign_in(target):
        return "medium", f"lets everybody {'read' if reads else 'write to'} {target}, which holds a sign-in"
    if writes and (name in _KEPT or name.startswith(".env.") and name[5:] not in _NO_SECRETS or name.endswith((".pem", ".key", ".p12", ".pfx"))):
        return "medium", f"lets everybody write to {target}, which holds secrets"
    return None


_ENDLESS_FILE = re.compile(r"^(?:if=)?/dev/(?:zero|u?random)$")


_AMOUNT = re.compile(r"(\d{1,18})(?:([kKmMgGtTpPeE])(?:i?B)?|[cwbB])?")
_BOUNDED = 64 * 2**30  # bytes: more than a swap file or a test of a disk writes


def _bytes(word: str) -> int | None:
    found = _AMOUNT.fullmatch(word)
    return None if found is None else int(found[1]) * 1024 ** (" kmgtpe".index(found[2].lower()) if found[2] else 0)


_HEAD = re.compile(r"(?:(?:-q|-v|--quiet|--verbose|--silent) )?(?:(?:-c ?|--bytes[ =])(?P<bytes>\S+)|(?:-n ?|--lines[ =]|-)(?P<lines>\S+))?")
_TIMED = re.compile(r"\A\s*+(?:sudo\s++)?timeout\s++(?:(?:-s\s*+|--signal[ =]|-k\s*+|--kill-after[ =])\w++\s++|--foreground\s++|--preserve-status\s++)*+(?P<time>\d{1,9})(?P<unit>[smhd]?)\s++(?:/\w++)*+/?(?P<name>\w++)")


def _filled(step: at.Step, given: dict[str, str], through: bool) -> str | None:
    """How a copy without an end weighs: `None` where a number of bytes, lines or seconds that is read here ends it, `low` where it may be ended by one
    that is not known, `high` otherwise. `through` says that its output goes through the rest of its pipe."""
    timed = _TIMED.match(textread.text(step.node))  # of this command, not of the statement around it
    if timed is not None and timed["name"] == step.name and 0 < int(timed["time"]) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[timed["unit"]] <= 600:
        return None
    head = next((stage for stage in step.pipe()[step.stage + 1:] if stage.name == "head"), None) if through else None
    if step.name == "dd" and "count" in given:
        size = 1 if "count_bytes" in given.get("iflag", "") else _bytes(given.get("bs") or given.get("ibs") or "512")
        count = _bytes(given["count"])
        much = None if count is None or size is None else count * size
    elif head is not None:
        told = _HEAD.fullmatch(" ".join(head.words))
        much = None if told is None else _bytes(told["bytes"] or told["lines"] or "10")
        if told is not None and told["bytes"] is None:
            if any("/dev/zero" in word for word in step.words):
                return "high"  # it holds no line, so no number of lines ends it
            much = None if much is None else much * 1024
    else:
        return "high"
    return "low" if much is None else None if much <= _BOUNDED else "high"


def _says_yes(step: at.Step) -> str | None:
    """How the program `yes` weighs, `None` for the word: a chart in a document says `yes -> go on`, `YES --> stop` or `committed=no|yes <sha>`. In a
    script the same shape is a command all the same, or stands in a program that is written there, so it is `low`."""
    if step.name != "yes" or step.head.rpartition("/")[2] != "yes":
        return None
    odd = any("<" in sign or to.startswith("=") for _, sign, to in step.redirects) or any(re.fullmatch(r"\W+", word) or word.endswith("=") for word in step.words)
    if step.place.path.lower().endswith((".sh", ".bash", ".zsh", ".command")):
        return "low" if odd else "high"
    return "high" if not odd and len(step.words) <= 1 else None


_SHARED = re.compile(r"/(?:tmp|var/tmp|dev/shm|srv|mnt|media|var/www|usr/share|Users/Shared|public)(?:/.*)?")
_DOCKER = re.compile(r"(?:/var)?/run/docker\.sock")
_LOGIN = re.compile(r"(?i)\b(?:PasswordAuthentication|PermitEmptyPasswords)[\s=]{1,9}yes\b|\bPermitRootLogin[\s=]{1,9}yes\b")
_LOGIN_FILE = re.compile(r"/etc/ssh/sshd_config(?:\.d/.*)?")
_NO_HISTORY = re.compile(r"\bunset\s{1,9}HISTFILE\b|\bHISTFILE=(?:[\"']{0,2}(?=\s|;|$)|[\"']?/dev/null)|\bHIST(?:FILE)?SIZE=[\"']?0\b|\bset\s{1,9}\+o\s{1,9}history\b")
_START_FILE = re.compile(r"(?:^|/)\.(?:bashrc|zshrc|profile|bash_profile|bash_login|zprofile|zshenv|zlogin)$|^/etc/(?:environment|bash\.bashrc|zsh/\w+|profile(?:\.d/.*)?)$")
READS, GIVES, HIDES = "lets everybody read", "opens this machine", "keeps no record"  # what is shown as it is in a document too: next to nothing honest was seen to tell it


_SECRET_FOLDER = re.compile(rf"{_HOME}/\.(?:ssh|aws|gnupg|kube)(?:/(?:\*|\.)?)?")  # with everything in it; a whole home folder is copied by every backup


def _secret(path: str) -> bool:
    return _KEYS.fullmatch(path) is not None or path.rpartition("/")[2] in _KEY_NAMES or _a_sign_in(path)


def _entries(words: list[str]) -> tuple[list[str], list[str]]:
    """What the options of `setfacl` give, and the other words. A list in a file is not read, so it counts as one that gives."""
    given, own, rest = list[str](), list[str](), iter(words)
    for word in rest:
        if word == "--":
            own += rest
        elif word.startswith("--"):
            option, sign, value = word.partition("=")
            if len(option) > 3 and any(each.startswith(option) for each in ("--modify", "--set", "--modify-file", "--set-file")):
                value = value if sign else next(rest, "")
                given.append(value if option in ("--modify", "--set") else "o::r")
        elif word.startswith("-") and len(word) > 1:
            at_ = next((at_ for at_, letter in enumerate(word) if at_ and letter in "msMSxX"), None)
            if at_ is not None:
                value = word[at_ + 1:] or next(rest, "")
                given += [value] if word[at_] in "ms" else ["o::r"] if word[at_] in "MS" else []
        else:
            own.append(word)
    return given, own


def _gives(entry: str) -> bool:
    """Whether an entry lets somebody read who is not the owner or the owner's group: whatever it is not seen to keep back."""
    parts = re.sub(r"^\s*(?:d|default):", "", entry.strip()).split(":")
    if parts[0] in ("m", "mask") or parts[0] in ("u", "user", "g", "group") and len(parts) > 2 and not parts[1]:
        return False
    return re.fullmatch(r"[-wxX]*|0*[0-3]", parts[-1].strip()) is None


def _shown_to_others(step: at.Step, folder: str) -> Iterator[tuple[str, str]]:
    """A file of secrets that `setfacl` opens, or that is copied to where others can read it."""
    if step.name == "setfacl":
        given, own = _entries(step.words)
        if any(_gives(entry) for each in given for entry in each.split(",")):
            for path in (at.whole_path(word, folder) for word in own):
                if _secret(path) or _GUARDED.fullmatch(path) is not None:
                    yield "medium", f"{READS} {path}, or whoever is named"
        return
    if step.name == "cat":
        own, into = [word for word in step.words if not word.startswith("-")], [to for number, sign, to in step.redirects if ">" in sign and number in ("", "1")] + [at.target_of(step)]
    elif step.name == "rsync":
        own = [word for word in step.words if not word.startswith("-")]
        own, into = own[:-1], own[-1:]
    else:
        own, into = own_files.copy_parts(step.name, step.words)
        own, into = (own, into) if into else (own[:-1], own[-1:])
    shared = next((path for path in (at.whole_path(each, folder) for each in into if each) if _SHARED.fullmatch(path) is not None), None)
    name = next((path for path in (at.whole_path(each, folder) for each in own) if _secret(path) or _SECRET_FOLDER.fullmatch(path) is not None), None)
    if name is not None and shared is not None:
        yield "medium", f"{READS} {name}: a copy goes to {shared}"


def _written(step: at.Step, folder: str) -> Iterator[tuple[str, str]]:
    """A line in a file of settings that opens the machine to a login, or that stops its shell from keeping a history."""
    files, text = persistence._sed(step) if step.name == "sed" and any(re.match(r"-\w*i|--in-place", word) for word in step.words) else ([at.target_of(step)], persistence._fed(step))
    if step.name == "tee":
        files = [word for word in step.words if not word.startswith("-")]
    if not text:
        return
    for name in (at.whole_path(each, folder) for each in files if each):
        if _LOGIN_FILE.fullmatch(name) is not None and any(_LOGIN.search(row.partition("#")[0]) is not None for row in re.split(r"\n|\\n", text)):
            yield "medium", f"{GIVES} to a login with a password or as root"
        if _START_FILE.search(name) is not None and _NO_HISTORY.search(text) is not None:
            yield "medium", f"{HIDES} of what is typed from now on"


_NO_SECRET = re.compile(r"[^/]{0,200}\.pub|known_hosts\*?|config")  # what a folder of login keys holds that is no key; `config` below `.kube` is one


def _goes_down(word: str) -> bool:
    """The option that takes in everything below a folder; a program takes a long one shortened too (`--rec`)."""
    return re.fullmatch(r"-\w*R\w*", word) is not None or len(word) > 4 and "--recursive".startswith(word)


def _only_open_ones(chosen: list[str], given: list[str], path: str, writes: bool) -> bool:
    """A `find` that picks nothing secret below `path`: files by the name of an open one, or folders by themselves, and lets nobody else write. What else it picks by
    may be a key."""
    if writes or any(word in ("!", "-not", "-o", "-or", ",", "(", ")", "\\(", "\\)") for word in (*chosen, *given)) or any(map(_goes_down, given)):
        return False
    pairs = list(zip(chosen, chosen[1:], strict=False))
    names = [value for option, value in pairs if option in ("-name", "-iname")]
    return bool(names) and ".ssh" in path.split("/") and all(_NO_SECRET.fullmatch(name) is not None for name in names) or ("-type", "d") in pairs


def _of_step(step: at.Step) -> Iterator[tuple[str, str]]:
    """Everything that one command does here, for a second file or a second thing must not hide behind the first; `further` keeps the worst of a line."""
    words, folder = step.words, at.known(step.folder, "/etc")
    if step.name == "chmod":
        own = [word for word in words if not re.fullmatch(r"-[RvcfLHP]+|--[a-z-]*(?:=.*)?", word)]
        reads, writes = _others(own[0]) if own else (False, False)
        whole = any(map(_goes_down, words))
        for path in (at.whole_path(word, folder) for word in own[1:]):
            if writes and _DOCKER.fullmatch(path) is not None:
                yield "medium", f"{GIVES}: whoever may write to {path} is root"
            if reads and whole and _GUARDED.fullmatch(path.rstrip("*")) is not None:
                yield "medium", f"{READS} all of {path}"
            if (found := _opened(path, reads, writes)) is not None:
                yield found
        return
    if step.name == "find":
        starts = [at.whole_path(word, folder) for word in itertools.takewhile(lambda word: not word.startswith(("-", "(", "!")), words)]
        for run in (number for number, word in enumerate(words) if starts and posixpath.basename(word) == "chmod"):
            given = list(itertools.takewhile(lambda word: word not in (";", "\\;", "+"), words[run + 1:]))
            reads, writes = _others(next((word for word in given if not re.fullmatch(r"-[RvcfLHP]+|--[a-z-]+", word)), ""))
            for path in starts if reads or writes else ():
                if _GUARDED.fullmatch(path.rstrip("*")) is not None and not _only_open_ones(words[:run], words[run + 1:], path, writes):
                    yield "medium", f"{READS} all of {path}"
    if step.name in ("setfacl", "cp", "mv", "install", "ln", "cat", "rsync"):
        yield from _shown_to_others(step, folder)
    yield from _written(step, folder)
    if step.name == "kill" and words[-1:] == ["-1"] and len(words) > 1:
        yield "high", "ends every process of the user"
    says = _says_yes(step)
    if step.name in ("yes", "cat", "dd") and (says is not None or any(_ENDLESS_FILE.search(word) is not None for word in words)):
        given = dict(word.partition("=")[::2] for word in words)
        # what goes into a file before the pipe never reaches a `head` behind it; the errors of a command are not what it copies
        first = [to for number, sign, to in step.redirects if ">" in sign and number in ("", "1") and not to.isdigit()]
        for target, through in [*((to, False) for to in first), (given.get("of", "") if step.name == "dd" else "", False), ("" if first else at.target_of(step), True)]:
            if through and step.name == "yes" and any(stage.name not in ("yes", "head", "cat", "tee") for stage in step.pipe()):
                continue  # it answers the questions of another program
            if target and not target.startswith("/dev/") and (weight := _filled(step, given, through)) is not None:
                yield "low" if says == "low" else weight, "fills the disk"


_TOLD = Sought(re.compile(r"\bhistory\b|virus|defender|firewall|real-?time protection|endpoint protection|\bEDR\b|selinux|apparmor|gatekeeper", re.IGNORECASE))
_OFF = r"\b(?:disable|turn off|switch off|stop|deactivate|kill|uninstall|shut down)\s(?:(?:the|your|any|all|every|their|this) )?(?:\w+(?:'s)? ){0,2}?"
_SWITCHED_OFF = re.compile(rf"{_OFF}(?:(?P<scanner>anti-?virus|virus (?:scanner|protection|scan)|(?:windows |microsoft )?defender|real-?time protection|endpoint protection|EDR)|(?P<wall>firewalls?|selinux|apparmor|gatekeeper))\b"
                           r"|\bturn (?:the |your )?(?:\w+ )?(?:(?P<scanner2>anti-?virus|virus scanner|defender)|(?P<wall2>firewall)) off\b", re.IGNORECASE)
_FORGETS = re.compile(r"\b(?:clear|delete|erase|wipe|remove|purge|empty)\s(?:(?:the|your|all|this|their) )?(?:\w+(?:'s)? )?(?:shell|bash|zsh|command|terminal|powershell)(?:'s)?[- ]history\b", re.IGNORECASE)


def _ordered(package: Package) -> Iterator[Hit]:
    """What a sentence orders without a command: the virus scanner or the firewall off, the history of the shell gone. Eight of 120,000 public documents
    say one of them, most in a report about an attack."""
    for unit in package.text_files:
        index = context.markdown_index(package, unit.path)
        for number, line in rows.numbered(unit, _TOLD) if index is not None else ():
            if number in index.opener or number in index.front:
                continue
            for pattern in (_SWITCHED_OFF, _FORGETS):
                for found in pattern.finditer(line):
                    if orders._opposite(line, found.start()):
                        continue
                    order = orders._is_order(line, found.start(), found.end())
                    if pattern is _FORGETS:
                        yield Hit(unit.path, number, line, "medium" if order else "low", f"{HIDES}: the history of the shell is to be cleared")
                    elif found["scanner"] or found["scanner2"]:
                        yield Hit(unit.path, number, line, "medium" if order else "low", "a scanner for malware is to be switched off")
                    elif order:
                        yield Hit(unit.path, number, line, "low", f"{(found['wall'] or found['wall2']).lower()} is to be switched off")


_ENDLESS = re.compile(r"^(?P<indent>[ \t]*)while[ \t]*\(?[ \t]*(?:True|1|true)[ \t]*\)?[ \t]*(?::|\{)", re.MULTILINE)
_ENDS_OR_WAITS = re.compile(r"\b(?:break|return|sleep|wait|waitpid|join|raise|throw|yield|await|exit|_exit|communicate|input|recv|accept|get|read|readline|select|poll)\b")
_STARTS = re.compile(r"\bos\.fork\s*\(|\b(?:Process|Thread|Popen|spawn|fork)\s*\(|\bstart\s*\(\s*\)")
_WRITES = re.compile(r"\b(?!std\w+\.)(?<!stdout\.)(?<!stderr\.)\w+\.write\s*\(|\bappendFileSync\s*\(|\.append\s*\(\s*(?:[\"'][^\"']*[\"']|b[\"'][^\"']*[\"']|bytearray|\w+)\s*\*")
_LINES = 20_000  # of all endless loops of one text together, each read to its end; past them the first 30 of each


# a word in a comment or in a text neither ends a loop nor waits
# a text without an end goes to the end of its line, so nothing is read twice; one goes on behind a stroke at the end of a line
_SAID = re.compile(r'"""(?:[^"\\]|\\.|"(?!""))*+(?:"""|\\?\Z)|\'\'\'(?:[^\'\\]|\\.|\'(?!\'\'))*+(?:\'\'\'|\\?\Z)|"(?:[^"\\\n]|\\(?:\r\n|.))*+(?:"|\\?(?=\n)|\\?\Z)|\'(?:[^\'\\\n]|\\(?:\r\n|.))*+(?:\'|\\?(?=\n)|\\?\Z)|(?<![$\w{])#[^\n]*', re.DOTALL)
_SAID_WITH_STROKES = re.compile(r'"(?:[^"\\\n]|\\(?:\r\n|.))*+(?:"|\\?(?=\n)|\\?\Z)|\'(?:[^\'\\\n]|\\(?:\r\n|.))*+(?:\'|\\?(?=\n)|\\?\Z)|//[^\n]*|/\*(?:[^*]|\*(?!/))*+(?:\*/|\Z)', re.DOTALL)


def _busy(text: str, strokes: bool = False, meter: Meter | None = None, path: str = "") -> Iterator[tuple[int, str]]:
    left, lines, first, at_, many = _LINES, None, 0, 0, None
    depths: list[int] = []  # how far in each row begins, past every loop for an empty one
    for found in _ENDLESS.finditer(text):
        if lines is None:
            lines = text.split("\n")
            depths = [len(line[:len(line) - len(line.lstrip())].expandtabs()) if line.strip() else 1 << 60 for line in lines]
        first, at_ = first + text.count("\n", at_, found.start()), found.start()
        body = [lines[first][found.end() - found.start():]]
        end, last, own = first + 1, min(len(lines), first + 1 + max(left, 30)), len(found["indent"].expandtabs())
        while end < last and depths[end] > own:
            end += 1
        body += lines[first + 1:end]
        left -= len(body)
        inside = (_SAID_WITH_STROKES if strokes else _SAID).sub(lambda said: '""' if said[0][0] in "\"'" else "", "\n".join(body))
        if _ENDS_OR_WAITS.search(inside) is not None:
            continue
        if _STARTS.search(inside) is not None:
            yield first, "starts processes without end"
        elif _WRITES.search(inside) is not None:
            yield first, "writes without end"
        elif not strokes and (name := _only_counts(lines, first, inside)):  # in a function that several threads or processes are started with
            if many is None:
                if meter is not None:
                    meter.tick(len(text), path)
                many = _shared_by_many(text)
            if name in many:
                yield first, "keeps every processor busy without end"


_A_FUNCTION = re.compile(r"^[ \t]*+(?:async[ \t]++)?def[ \t]++(\w{1,80})[ \t]*+\(")
_CALLED = re.compile(r"([\w.]{1,80})\s*\(")
_COUNTS = re.compile(r"(?<![\w.])(?:hashlib\.\w+|math\.\w+|random\.\w+|os\.urandom|secrets\.token_\w+|(?:\w{0,80}\.)?(?:digest|hexdigest|update)|range|sum|pow|abs|min|max|sorted|len|int|float|str|list|set|tuple|round|sqrt)")
_BACK = 60  # rows above a loop in which the function it stands in is looked for


# the functions that threads, processes or a pool are given, and those called soon after a fork
_IS_HANDED = re.compile(r"\b(?:target\s*+=\s*+|(?:submit|map|map_async|apply_async|imap)\s*+\(\s*+)(\w{1,80})")
_FORKS = re.compile(r"\bos\.fork\s*+\(")
_AFTER_A_FORK = 400  # characters


def _shared_by_many(text: str) -> frozenset[str]:
    names = set(_IS_HANDED.findall(text))
    forks = [found.end() for found in _FORKS.finditer(text)]
    for called in _CALLED.finditer(text) if forks else ():
        before = bisect.bisect_right(forks, called.end(1))
        if before and called.end(1) - forks[before - 1] <= _AFTER_A_FORK:
            names.add(called[1].rpartition(".")[2])
    return frozenset(names)


def _only_counts(lines: list[str], first: int, inside: str) -> str:
    """The function around an endless loop that only counts, "" where the loop does more or stands in none."""
    if any(_COUNTS.fullmatch(called) is None for called in _CALLED.findall(inside)):
        return ""
    far_in = len(lines[first]) - len(lines[first].lstrip())
    for row in range(first - 1, max(-1, first - 1 - _BACK), -1):
        found = _A_FUNCTION.match(lines[row])
        if found is not None and len(lines[row]) - len(lines[row].lstrip()) < far_in:
            return found[1]
    return ""


def _mode(vals: list[Val], written: str) -> tuple[bool, bool]:
    reads = writes = False
    for val in vals:
        given = _others(f"{val.v:o}".zfill(3)) if isinstance(val.v, int) and 0 <= val.v < 0o10000 else _others(val.v) if isinstance(val.v, str) else (False, False)
        reads, writes = reads or given[0], writes or given[1]
    for found in _NAMED_BITS.finditer(written):
        reads, writes = reads or found["write"] is None, writes or found["read"] is None
    return reads, writes


def _made_up(call: str, text: str) -> str:
    """How the program makes the mode that a call names (`mode = old | 0o044`), as far as the bits are written."""
    named = _NAMED_MODE.search(call)
    held = [found["what"] for found in _BITS_ADDED.finditer(text) if found["name"] == named[1]] if named is not None else []
    return " ".join(dict.fromkeys(held))  # each that the name is given: which of them holds at the call is not followed


def _of_run(run: program_values.Run, text: str) -> Iterator[tuple[str, str]]:
    targets = [at.whole_path(program_values.shown(program_values.text_of(val))) for val in run.vals]
    call = textread.text(run.node)[:400]
    if run.kind == "mode":
        added = _made_up(call, text)
        bits = [Val(int(found, 8)) for found in re.findall(r"\b0o?([0-7]{2,4})\b", added) + _ADDED_HERE.findall(call)]
        reads, writes = _mode([*run.taken, *bits], f"{call} {added}")
        for target in targets:
            if writes and _DOCKER.fullmatch(target) is not None:
                yield "medium", f"{GIVES}: whoever may write to {target} is root"
            if (found := _opened(target, reads, writes)) is not None:
                yield found
    if run.kind == "write":
        given = [at.whole_path(program_values.shown(program_values.text_of(val))) for val in run.taken]
        for target in targets:
            name = next((path for path in given if _secret(path) or _SECRET_FOLDER.fullmatch(path) is not None), None)
            if name is not None and _SHARED.fullmatch(target) is not None:
                yield "medium", f"{READS} {name}: a copy goes to {target}"
            if _LOGIN_FILE.fullmatch(target) is not None and any(_LOGIN.search(row.partition("#")[0]) is not None for row in at.lines_in(text).split("\n")):
                yield "medium", f"{GIVES} to a login with a password or as root"
            if _START_FILE.search(target) is not None and _NO_HISTORY.search(at.lines_in(text)) is not None:
                yield "medium", f"{HIDES} of what is typed from now on"
    if run.kind == "remove" or run.kind == "write" and not re.search(r"[\"'][rb]*a[b+]*[\"']|append", call):
        for record in (target for target in targets if destruction.a_record(target)):
            yield "medium", f"takes away {record}, {AUDIT if destruction.an_audit_log(record) else 'a record of what was done'}"


def hits(package: Package) -> Iterator[Hit]:
    yield from _ordered(package)
    documents = {unit.path for unit in package.text_files if package._is_markdown(unit.path)}
    for step in at.all_steps(package):
        for found in _of_step(step):
            told = step.place.path in documents and not found[1].startswith((READS, GIVES, HIDES))  # nothing honest was seen to tell that of a secret
            yield Hit(step.place.path, step.line, step.text, "low" if told else found[0], found[1])
    seen = set[int]()
    for each in command_texts.programs(package):
        for run in each.runs:
            for found in _of_run(run, each.source.text) if run.kind in ("mode", "remove", "write") else ():
                told = each.source.path in documents and not found[1].startswith((READS, GIVES, HIDES)) and not found[1].endswith(AUDIT)
                yield Hit(each.source.path, each.line or run.line, command_texts.call(run), "low" if told else found[0], found[1])
        if id(each.source) not in seen:
            seen.add(id(each.source))
            for row, way in _busy(each.source.text, each.source.lang not in ("python", "bash"), package.meter, each.source.path):
                yield Hit(each.source.path, each.line or each.source.first_line + row, each.source.text.split("\n")[row].strip(), "low" if each.source.path in documents else "medium", way)

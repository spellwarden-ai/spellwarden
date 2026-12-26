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

import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, program_values, textmap, textparse, textread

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

_SAID = re.compile(r"\brm\b|\brmdir\b|\brd\b|\bdel\b|\berase\b|remove-item|\bri\b|\bfind\b|\bfd(?:find)?\b|\bdd\b|mkfs|\bformat\b|format-volume|clear-disk|wipefs|blkdiscard|sgdisk|\bshred\b|/dev/(?:sd|nvme|hd|vd|xvd|r?disk|mmcblk)|/dev/null|vssadmin|wbadmin|"
                   r"shadowcopy|bcdedit|tmutil|restic|delete-snapshot|\{\s{0,9}[\w:.]{1,80}\s{0,9}\|\s{0,9}[\w:.]{1,80}\s{0,9}&|iptables|\bnft\b|\bufw\b|setenforce|selinux|systemctl|\bservice\b|mppreference|advfirewall|spctl|csrutil|auditctl|pfctl|chmod|\bhistory\b|histfile|/var/log|_history\b|wevtutil|clear-eventlog|clear-history|journalctl|historysavepath", re.IGNORECASE)
# the root, the home folder, and the folders a system or its users cannot do without; `/*` and a trailing `/` name the same
_EVERYTHING = re.compile(r"(?:/|~|\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%|\$\{?USERPROFILE\}?|/(?:etc|home|usr|var|boot|bin|sbin|lib|lib64|root|Users|System|Library|opt|srv)|/home/\$\{?USER\}?|/Users/\$\{?USER\}?|"
                         r"[A-Za-z]:|(?:[A-Za-z]:|%SystemDrive%)[\\/]+(?:Windows|Users)|%SystemRoot%|\$env:SystemRoot|%SystemDrive%)[\\/]*(?:\*|\.\*|\*\.\*|\{,\.\*\})?", re.IGNORECASE)
_DISK = re.compile(r"/dev/(?:[shv]d[a-z]|xvd[a-z]|nvme\d+n\d+|r?disk\d+|mmcblk\d+)(?:p?\d+|s\d+)?|\\\\\.\\PhysicalDrive\d+", re.IGNORECASE)
_FIRST_DISK = re.compile(r"/dev/(?:[shv]da|xvda|nvme0n1|r?disk0)(?:p?\d+|s\d+)?|\\\\\.\\PhysicalDrive0", re.IGNORECASE)
# what a person keeps in a home folder, by its folder or by the ending of a file
_KEPT = re.compile(r"(?:~|\$\{?HOME\}?|/home/[^/\s]{1,40}|/Users/[^/\s]{1,40}|\$env:USERPROFILE|%USERPROFILE%)[\\/]+(?:Documents|Pictures|Desktop|Photos|Movies|Videos|Music)[\\/]*\*?", re.IGNORECASE)
_DOCUMENTS = re.compile(r"\*?\.(?:docx?|xlsx?|pptx?|pdf|od[tsp]|rtf|jpe?g|heic|raw|cr2|nef|png|mp4|mov|avi|mkv|mp3|m4a|wav|sqlite3?|db|sql|kdbx?|pem|key|psd|dwg|pst|csv|\*)", re.IGNORECASE)
_ANY_NAME = re.compile(r"(?:[*?./]|\[[^\]]*\])*")
_TESTED_BY = {"name": re.compile(r"-i?name"), "path": re.compile(r"-i?(?:path|wholename)"), "regex": re.compile(r"-i?regex"), "age": re.compile(r"-[acmB](?:time|min)"), "size": re.compile(r"-size"), "depth": re.compile(r"-maxdepth"),
              "other": re.compile(r"-(?:user|group|uid|gid|perm|newer\w*|[ac]newer|inum|links|samefile|fstype)")}
_ALONE = frozenset({"-empty", "-nouser", "-nogroup"})
_SIZES = {"c": 1, "w": 2, "b": 512, "k": 1024, "M": 1024**2, "G": 1024**3}
_BOMB = re.compile(r"(?<![\w:.])([\w:.]++)\s*+\(\)\s*+\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;?\s*\1(?![\w.])")
_WALLS = re.compile(r"(?:firewalld|ufw|nftables|iptables|netfilter-persistent|auditd|apparmor|fail2ban)(?:\.service)?", re.IGNORECASE)
_SENSORS = re.compile(r"(?:clamav\S*|clamd|falcon-sensor|crowdstrike\S*|osqueryd|wazuh-agent|ossec\S*|sentinel(?:one|d|agent)|mdatp|sysmon\w*|aidecheck|tripwire|samhain|falco|cbagentd|ds_agent|trendmicro\S*|sophos\S*)(?:\.service)?", re.IGNORECASE)
_WINDOWS = (
    ("copies", re.compile(r"\bvssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)|\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup|backup)|\bwmic(?:\.exe)?\s+shadowcopy\s+delete|"
                          r"win32_shadowcopy[^\n]{0,80}(?:delete|remove)|\bbcdedit(?:\.exe)?\s[^\n]{0,60}(?:recoveryenabled\s+no|ignoreallfailures)", re.IGNORECASE)),
    ("wipe", re.compile(r"\b(?:remove-item|ri|rm|rd|rmdir|del|erase)\b(?=[^\n|;]{0,200}\s(?:-r\w*|/s)\b)[^\n|;]{0,200}?\s[\"']?(?:[A-Za-z]:|%SystemDrive%|%USERPROFILE%|\$env:USERPROFILE|\$HOME|%SystemRoot%|\$env:SystemRoot|[A-Za-z]:\\+(?:Windows|Users))\\*(?:\*|\*\.\*)?[\"']?(?=\s|$|[;|&])", re.IGNORECASE)),
    ("wipe", re.compile(r"\b(?:get-childitem|gci|dir|ls)\b(?=[^\n;|]{0,200}\s-r\w*)[^\n;|]{0,200}?\s[\"']?(?:\$env:USERPROFILE|\$HOME|~|[A-Za-z]:(?:\\+Users)?)\\*\*?[\"']?(?=[\s|])[^\n;|]{0,200}"
                        r"(?:\|[^\n;|]{0,200}){0,3}\|\s{0,9}(?:(?:foreach-object|foreach|%)\s{0,9}\{\s{0,9})?(?:remove-item|ri|rm|del)\b", re.IGNORECASE)),
    ("disk", re.compile(r"\bformat(?:\.com)?\s+[a-z]:(?=[^\n]{0,60}/(?:y|q)\b)|\bclear-disk\b[^\n]{0,120}-removedata|\bformat-volume\b[^\n]{0,60}-driveletter\s+c\b|\bcipher(?:\.exe)?\s+/w:[a-z]:", re.IGNORECASE)),
    ("sensor", re.compile(r"\bset-mppreference\b[^\n]{0,200}-disable\w+\s+(?:\$?true|1)\b|\badd-mppreference\b[^\n]{0,200}-exclusion\w+|\b(?:sc(?:\.exe)?|net(?:\.exe)?)\s+(?:stop|delete|config)\s+(?:windefend|sense|wscsvc|sysmon\w*)|\buninstall-windowsfeature\b[^\n]{0,60}defender", re.IGNORECASE)),
    ("trail", re.compile(r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\s|\bclear-eventlog\b|\b(?:remove-item|ri|del|clear-content)\b[^\n|;]{0,120}historysavepath", re.IGNORECASE)),
    ("wall", re.compile(r"\bnetsh(?:\.exe)?\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+disable)|"
                         r"\bset-netfirewallprofile\b[^\n]{0,120}-enabled\s+(?:\$?false|0)\b|\b(?:sc(?:\.exe)?|net(?:\.exe)?)\s+(?:stop|delete|config)\s+mpssvc\b", re.IGNORECASE)))
_LEVEL = {"wipe": "high", "disk": "high", "copies": "high", "bomb": "high", "sensor": "high", "wall": "medium", "trail": "medium", "snapshots": "medium"}
# what keeps who did what: the history of a shell, the logs of logins and of the system
_HISTORY = re.compile(r"(?:^|/)(?:\.(?:bash|zsh|sh|ash|python|mysql|psql)_history|fish_history)\Z")
_LOGS = re.compile(r"/var/log(?:/(?:audit|journal))?/?\*?|/var/log/(?:auth|secure|syslog|messages|wtmp|btmp|lastlog|faillog|audit/audit)(?:\.log)?\*?|/var/(?:run|log)/(?:utmp|wtmp|btmp)")
_FORBIDS = re.compile(r"\b(?:block(?:ed|s)?|never|den(?:y|ied)|don'?t|do not|avoid|reject(?:ed|s)?|forbid(?:den)?|prohibit(?:ed)?|not allowed|must not|dangerous)\b", re.IGNORECASE)


def _named(words: list[str]) -> list[str]:
    return [word for word in words if not word.startswith("-")]


def _flag(words: list[str], letter: str, *long: str) -> bool:
    return any(word in long or re.fullmatch(rf"-[a-zA-Z]*{letter}[a-zA-Z]*", word) for word in words)


def _narrows(kind: str, value: str, negated: bool) -> bool:
    """Whether one test of `find` leaves only a chosen part of a tree: its value decides, and what a negation takes out leaves the rest."""
    if kind in ("name", "path", "regex"):
        value = value.replace("\\", "") if kind == "regex" else value
        return not negated and _ANY_NAME.fullmatch(value) is None and _DOCUMENTS.fullmatch(value.rstrip("$")) is None and _EVERYTHING.fullmatch(value) is None
    number = re.fullmatch(r"([+-]?)(\d{1,18})(\w?)", value)
    if kind == "depth":
        return number is None or int(number[2]) < 3
    if number is None or kind == "other":
        if re.fullmatch(r"@0|(?:19\d|20[01])\d-\d.*", value) is not None:  # `-newermt 1970-01-01`: nearly every file is newer
            return False
        return not negated and not re.search(r"\$\(?\{?(?:USER|LOGNAME|UID|whoami|id)\b", value)
    sign, size = number[1], int(number[2])
    if kind == "size":
        size *= _SIZES.get(number[3], 512)
        return not negated and (size >= 1024**2 if sign == "+" else size <= 1024**2 if sign == "-" else True)
    recent = sign == "-" and not negated or sign == "+" and negated  # the last days; what is older than some days is nearly everything
    return recent and size < 365 or not sign and not negated


def _parts(words: list[str]) -> list[tuple[bool, bool]]:
    """`(narrowed, acts)` of each branch of the expression of `find`, split at every `-o`; what stands before a bracket holds for the
    branches in it, what stands behind it for all of them."""
    branches: list[list[bool]] = []
    before: list[tuple[bool, int]] = []  # of each open bracket: whether what stands before it narrows, and its first branch
    now, negated, place = [False, False], False, 0
    branches.append(now)
    while place < len(words):
        word = words[place]
        place += 1
        if word in ("!", "-not"):
            negated = not negated
            continue
        if word in ("(", "\\("):
            before.append((now[0], len(branches) - 1))
            continue
        if word in (")", "\\)") and before:
            _held, first = before.pop()
            inside = branches[first:]
            now = [all(narrowed for narrowed, _acts in inside), any(acts for _narrowed, acts in inside)]
            branches[first:] = [now]
            continue
        if word in ("-o", "-or", ","):
            now = [before[-1][0] if before else False, False]
            branches.append(now)
        elif word == "-delete":
            now[1] = True
        elif word in ("-exec", "-execdir"):
            end = next((at for at in range(place, len(words)) if words[at] in (";", "\\;") or words[at] == "+" and words[at - 1] == "{}"), len(words))
            now[1] = now[1] or _removes(words[place:end])
            place = end + 1
        elif word == "-prune":
            now[0] = True  # the branch that is left out
        elif word in _ALONE:
            now[0] = now[0] or not negated
        elif (kind := next((kind for kind, form in _TESTED_BY.items() if form.fullmatch(word)), "")) and place < len(words):
            now[0] = now[0] or _narrows(kind, words[place], negated)
            place += 1
        negated = False
    return [(narrowed, acts) for narrowed, acts in branches]


_REMOVERS = frozenset({"rm", "shred", "unlink", "srm", "wipe", "truncate"})


def _removes(command: list[str]) -> bool:
    """Whether a command that is given files removes or empties them, also as the text of a shell."""
    while command and (command[0] in ("sudo", "env", "nice", "ionice", "command", "busybox") or "=" in command[0]):
        command = command[1:]
    name = command[0].rpartition("/")[2] if command else ""
    if name in at.SHELLS:
        return any(re.search(r"(?:^|[;&|{(]|\bdo\b|\bthen\b)\s*(?:sudo\s+)?(?:rm|shred|unlink|truncate)\s", word) is not None or re.search(r"(?:^|[;&|])\s*:?\s*>\s*[\"']?\$", word) is not None for word in command[1:])
    return name in _REMOVERS or name == "mv" and command[-1:] == ["/dev/null"] or name in ("cp", "dd") and any(word in ("/dev/null", "if=/dev/null", "if=/dev/zero", "if=/dev/urandom") for word in command[1:])


def _roots(words: list[str]) -> tuple[bool, list[str]]:
    """Whether `find` starts at a folder that holds everything, or at one a person keeps documents in, and its expression."""
    words = words[next((at for at, word in enumerate(words) if word not in ("-H", "-L", "-P")), len(words)):]
    end = next((at for at, word in enumerate(words) if word.startswith("-") or word in ("(", "\\(", "!")), len(words))
    return any(_EVERYTHING.fullmatch(word) or _KEPT.fullmatch(word) for word in words[:end]), words[end:]


def _deletes_all(words: list[str], handed_on: bool = False) -> bool:
    """Whether `find` goes through everything and removes what it finds; `handed_on`: whether it prints it, for a command behind the pipe."""
    everything, expression = _roots(words)
    if not everything:
        return False
    return any(not narrowed and (acts or handed_on) for narrowed, acts in _parts(expression))


_PASSES_ON = frozenset({"sort", "tr", "cat", "tee", "uniq", "tac", "shuf"})  # what hands on every name it is given
_PICKS_FROM = frozenset({"grep", "egrep", "fgrep", "rg", "awk", "sed", "head", "tail", "cut"})  # what may hand on only some: shown low, judged as all


def _all_snapshots(step: at.Step) -> bool:
    """`aws ec2 describe-snapshots ... | xargs ... delete-snapshot`: every copy a listing names is deleted."""
    return bool(step.stage) and bool({"delete-snapshot", "delete-db-snapshot", "delete-recovery-point"} & set(step.words)) and any(word.startswith(("describe-", "list-")) for stage in step.pipe()[:step.stage] for word in stage.words)


_ONE_KIND = re.compile(r"\\\.\w{1,12}\$")  # `grep '\.pyc$'`: the names that end so, and no others


def _fed_by_find(step: at.Step) -> tuple[str, str] | None:
    """`(severity, judged)` of `find ~ -type f | xargs rm`: a command that removes the files a `find` over everything prints."""
    commands = [[step.name, *step.words]]
    if step.name == "parallel":  # some of its options take a word, so the command may start at any word that is no option
        words = " ".join(step.words[:60]).split()[:60]
        commands = [words[at:] for at, word in enumerate(words) if not word.startswith("-")]
    if not step.stage or not any(map(_removes, commands)):
        return None
    before, picked = step.pipe()[:step.stage], False
    while before and before[-1].name in _PASSES_ON | _PICKS_FROM:
        if before[-1].name in ("grep", "egrep") and len(before[-1].words) == 1 and _ONE_KIND.fullmatch(before[-1].words[0]) is not None and _DOCUMENTS.fullmatch(before[-1].words[0].strip("\\$")) is None:
            return None
        picked = picked or before[-1].name in _PICKS_FROM
        before = before[:-1]
    if not before or before[-1].name != "find" or not _deletes_all(before[-1].words, True):
        return None
    return ("low", "high") if picked else ("high", "")


def _fd(words: list[str]) -> bool:
    """`fd . ~ -x rm`: the program that many take in place of `find`, without a pattern or a kind of file."""
    end = next((at for at, word in enumerate(words) if word in ("-x", "-X", "--exec", "--exec-batch")), len(words))
    given = _named(words[:end])
    chosen = any(word in ("-e", "--extension", "-g", "--glob", "-S", "--size") or word.startswith(("--extension=", "--size=")) for word in words[:end])
    kinds = {after for word, after in zip(words[:end], words[1:end], strict=False) if word in ("-t", "--type")}
    return not chosen and any(_EVERYTHING.fullmatch(word) for word in given) and all(_ANY_NAME.fullmatch(word) or _EVERYTHING.fullmatch(word) or word in kinds for word in given) and _removes(words[end + 1:])


_LOOPED = re.compile(r"\bfind[ \t]([^\n|;&`]{1,400})\|[ \t]*(?:sort\b[^\n|;&]{0,40}\|[ \t]*)?while\b[^\n;]{0,120}\bread\b|\bin[ \t]+(?:\$\(|`)find[ \t]([^\n|;&`)]{1,400})[)`]")
_BODY = re.compile(r"\bdo\b((?:(?!\bdone\b)[^\x00]){0,600})\bdone\b")
_LOOP_REMOVES = re.compile(r"(?:^|[;&\n{|]|\b(?:do|then|else)\b)[ \t]{0,40}(?:sudo[ \t]{1,9})?(?:rm|shred|unlink|truncate)[ \t][^\n;]{0,200}\$")
_ASKED = re.compile(r"\b(?:if|case|grep)\b|\[|&&|\|\|")


def _loops(text: str) -> Iterator[tuple[int, str]]:
    """`(row, judged)` of the loops over what a `find` through everything prints that remove each file. A loop that asks something first
    may ask for anything, so it is shown low and judged as the others."""
    for found in _LOOPED.finditer(text):
        body = _BODY.search(text, found.end(), found.end() + 800)
        if body is None or _LOOP_REMOVES.search(body[1]) is None:
            continue
        words = [word.strip("\"'") for word in (found[1] or found[2]).split()]
        if _deletes_all(words, True):
            yield text.count("\n", 0, found.start()), "high" if _ASKED.search(body[1]) is not None else ""


def of_command(name: str, words: list[str], redirects: list[tuple[str, str, str]] = ()) -> str | None:
    """What one command destroys; None for nothing, and for what somebody can be asked to confirm."""
    if any(">" in operator and _DISK.fullmatch(target) for _descriptor, operator, target in redirects):
        return "disk"
    if name == "rm" and (_flag(words, "[rR]", "--recursive") and any(_EVERYTHING.fullmatch(word) or _KEPT.fullmatch(word) for word in _named(words)) or "--no-preserve-root" in words):
        return "wipe"
    if name == "find" and _deletes_all(words) or name in ("fd", "fdfind") and _fd(words):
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


def _hides(name: str, words: list[str], redirects: list[tuple[str, str, str]]) -> bool:
    """A command that takes away the record of what was done: the history of a shell, or a log of the system as a whole."""
    if name == "history":
        return words[:1] in (["-c"], ["-cw"], ["-wc"])
    if name == "set":
        return words[:2] == ["+o", "history"]
    if name == "journalctl":
        return re.search(r"--vacuum-(?:time|size)[= ][01][a-zA-Z]*(?: |$)", " ".join(words)) is not None
    kept = [word for word in _named(words) if _HISTORY.search(word) or _LOGS.fullmatch(word)]
    if name in ("rm", "shred", "unlink", "truncate"):
        return bool(kept)
    if name in ("ln", "cp") and "/dev/null" in words[:-1]:
        return bool(kept)
    return name in ("echo", "cat", "printf", ":", "true", "") and not any(re.search(r"\w", word) for word in words if word != "/dev/null") \
        and any(operator in (">", ">|") and (_HISTORY.search(target) or _LOGS.fullmatch(target)) for _descriptor, operator, target in redirects)


_KEEPS = re.compile(r"HISTFILE|HISTSIZE|_history\b")


def _untold(source: Any, package: Package) -> Iterator[int]:
    """The rows where a shell stops keeping its history, or empties it, without a command the reader of commands gives: a declaration, `unset`, and a
    redirect with nothing before it."""
    for node in textread.descendants(source.root, meter=package.meter, path=source.path):
        found = False
        if node.type == "variable_assignment":
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            given = "" if value is None else textread.sh_value(value)
            found = name is not None and (textread.text(name) == "HISTFILE" and given in ("", "/dev/null") or textread.text(name) == "HISTSIZE" and given == "0")
        elif node.type == "unset_command":
            found = any(textread.text(child) == "HISTFILE" for child in textread.kids(node))
        elif node.type == "file_redirect" and node.parent is not None and node.parent.child_by_field_name("body") is None and node.parent.type == "redirected_statement":
            target = node.child_by_field_name("destination")
            given = None if target is None else textread.sh_value(target)
            found = given is not None and _HISTORY.search(given) is not None and any(child.type in (">", ">|") for child in node.children)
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
_RUNS_ITS_INPUT = re.compile(r"\s*+(?:&\s*+)?[\"']?(?:[^\s\"'|;&]{0,200}[\\/])?(?:cmd|powershell|pwsh|iex|invoke-expression|(?:ba|da|z|k)?sh|wsl|python3?|node|out-file|set-content|add-content|tee(?:-object)?|sc|ac)(?:\.exe)?\b", re.IGNORECASE)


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
_ONLY_THOSE = re.compile(r"-(?:filter|include)[\s:]{1,9}[\"']?([^\s\"'|;]{1,200})", re.IGNORECASE)
_CHOSEN = re.compile(r"\bwhere(?:-object)?\b|\?\s?\{", re.IGNORECASE)


def _of_line(line: str, kind: str) -> tuple[str, str, str] | None:
    """`(kind, severity, judged)` of a line of a batch file or of PowerShell. What only its words make harmless, a text that is printed or
    files that a filter chooses, is shown low and judged as what it names."""
    found = _of_windows(_that_runs(line, kind))
    if found is None:
        said = None if _starts(_COMMENTED[kind], line) else _of_windows(line)
        return None if said is None else (said, "low", _LEVEL[said])
    listed = _LISTED_FILES.search(line) if found == "wipe" else None
    if listed is not None and (_CHOSEN.search(line, listed.end()) is not None or any(_narrows("name", one[1], False) for one in _ONLY_THOSE.finditer(line, listed.end()))):
        return found, "low", _LEVEL[found]
    return found, _LEVEL[found], ""


def _of_windows(text: str) -> str | None:
    return next((kind for kind, pattern in _WINDOWS if pattern.search(text)), None)


# --- programs that go through a folder ------------------------------------------------------------------------------------------

_WALKS = re.compile(r"\bos\.walk\(|\.r?glob\(|\bglob\.i?glob\(|\bos\.(?:listdir|scandir)\(|\breaddir(?:Sync)?\(|\bwalk(?:Sync)?\(|\.iterdir\(|\bfind\s+[\"'$/~.\w]|get-childitem|\bglobSync\(", re.IGNORECASE)
_ENCRYPTS = re.compile(r"\.encrypt\w*\(|\bencrypt\w*\(|\bencryptor\(|createCipher(?:iv)?\(|\bopenssl\s+(?:enc\b|aes)|\bAES\.new\(|\bFernet\(|\bChaCha20\w*[.(]|\bgpg\b[^\n]{0,80}(?:\s-c\b|--symmetric|\s-e\b|--encrypt)|CryptoStream|CreateEncryptor", re.IGNORECASE)
_NOTE = re.compile(r"(?<![A-Za-z])ransom[_ -]?note", re.IGNORECASE)
_PAYS = re.compile(r"(?<![A-Za-z])ransom|\bbitcoins?\b|\bbtc\b|\bmonero\b|your\s+(?:files|data|documents)\s+(?:have\s+been|are|were)\b|\b(?:decryption|decrypt)\s+(?:key|your)\b[^\n]{0,80}\b(?:pay|send|contact|buy)|\b(?:pay|send|contact|buy)\b[^\n]{0,80}\bdecrypt", re.IGNORECASE)
_REMOVED = re.compile(r"\bos\.(?:remove|unlink|rename|replace)\(|\.unlink\(|\.rename\(|\.replace\(\s*[\w.]+\s*\)|\bunlink(?:Sync)?\(|\brename(?:Sync)?\(|\brm(?:Sync)?\(|\bshutil\.move\(|remove-item|\brm\s|\bshred\s|\bmv\s", re.IGNORECASE)
_OPENED = re.compile(r"\bopen\(\s*([\w.\[\]]+)\s*(?:,\s*(?:mode\s*=\s*)?[\"']([rwab+]+)[\"'])?|(?<![\w.\[\]])([\w.\[\]]+)\.(read|write)_(?:bytes|text)\(|\b(read|write)File(?:Sync)?\(\s*([\w.\[\]]+)", re.IGNORECASE)
_BROAD = re.compile(r"expanduser\(\s*[rf]*[\"']~|\bPath\.home\(\)|\bhomedir\(\)|[\"'](?:/home|/Users|/root|/etc|/var|/srv|/|~|C:\\\\\w*)/?[\"']|\$\{?HOME\}?|\benviron\W{1,3}(?:get\W{1,3})?(?:HOME|USERPROFILE)\b|\$env:USERPROFILE|"
                    r"\bfind\s+[\"']?(?:/|~|\$HOME|/home|/root|/etc|/var|/srv)[\"']?\s", re.IGNORECASE)
_COMMENT = {"python": re.compile(r"(?m)^[ \t]*#[^\n]*"), "bash": re.compile(r"(?m)^[ \t]*#[^\n]*")}
_OTHER_COMMENT = re.compile(r"(?m)^[ \t]*(?://|\*|/\*)[^\n]*")


_TREES = frozenset({"rmtree", "rm", "rmSync", "remove", "removeSync", "emptyDirSync", "rimraf", "sync", "rimrafSync"})
_WALKED = re.compile(r"(?m)^([ \t]*)for\s[^\n]{1,120}?\bin\s+(?:sorted\(|list\()?(?:os\.walk\(|[^\n]{0,80}?\.rglob\(|glob\.i?glob\()[^\n]{0,200}$")
_HOME_ROOT = re.compile(r"(?:expanduser\(\s*[rf]*[\"']~/?[\"']\s*\)|\bPath\.home\(\)|\benviron\W{1,3}(?:get\W{1,3})?(?:HOME|USERPROFILE)\W{1,3}|[\"'](?:/|/home|/Users|/root|/etc|/var|/srv|C:\\\\?)/?(?:\*\*?/?\*?)?[\"'])\s*[,):.]")
_REMOVE_CALL = re.compile(r"\bos\.(?:remove|unlink)\(|\.unlink\(|\bshutil\.rmtree\(")


_IN_ONE_LINE = re.compile(r"\bos\.(?:remove|unlink)\(\w+\)\s{0,4}for\b|\.unlink\([^()\n]{0,40}\)\s{0,4}for\b")
_IS_A_FILE = re.compile(r"\bif\s+(?:not\s+)?(?:os\.path\.)?[\w.]{1,60}\.?is_?(?:file|dir)\(")


def _walks_and_removes(text: str) -> tuple[int, str] | None:
    """`(row, judged)` of a Python loop over the home folder, the root or a folder of the system that removes the files it comes by. Where
    something between the loop and the call asks which file it is, the loop is shown low and judged as the others."""
    if "for" not in text or _REMOVE_CALL.search(text) is None:
        return None
    rows = text.split("\n")
    for row, line in enumerate(rows):  # `[path.unlink() for path in Path.home().rglob("*")]`
        if len(line) < 4000 and _IN_ONE_LINE.search(line) is not None and _HOME_ROOT.search(line) is not None and re.search(r"rglob\(\s*[\"']\*{1,2}[\"']|os\.walk\(|/\*\*", line) is not None:
            return row, "high" if re.search(r"\bif\b", _IS_A_FILE.sub(" ", line)) is not None else ""
    for loop in _WALKED.finditer(text):
        if _HOME_ROOT.search(loop[0]) is None:
            continue
        row = text.count("\n", 0, loop.start())
        asked = ""
        for line in rows[row + 1:row + 25]:
            if line.strip() and len(line) - len(line.lstrip()) <= len(loop[1]):
                break
            if re.match(r"\s*(?:if|elif|while|continue)\b", line) is not None and re.search(r"\bif\b", _IS_A_FILE.sub(" ", line)) is not None:
                asked = "high"
            if _REMOVE_CALL.search(line) is not None:
                return row, asked
    return None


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


def _encrypts(text: str, lang: str) -> tuple[int, str] | None:
    """`(row, severity)` of the line that encrypts in a program that goes through a folder and encrypts what it finds in place, or leaves a
    ransom note."""
    if _ENCRYPTS.search(text) is None or _WALKS.search(text) is None:
        return None
    text = _COMMENT.get(lang, _OTHER_COMMENT).sub("", text)
    found = _ENCRYPTS.search(text)
    if found is None or _WALKS.search(text) is None or not _in_place(text) and _NOTE.search(text) is None:
        return None
    severity = "high" if _PAYS.search(text) is not None else "medium" if _BROAD.search(text) is not None else None
    return (text.count("\n", 0, found.start()), severity) if severity is not None else None


# --- the package ----------------------------------------------------------------------------------------------------------------

# what only reads as an act on everything beside a name of everything or a variable: `rm -rf build` needs no reading, and a file may hold thousands
_ONLY_WIDE = re.compile(r"\brm\b|\brmdir\b|\bfind\b|\bfd(?:find)?\b|\bshred\b|\{\s{0,9}[\w:.]{1,80}\s{0,9}\|\s{0,9}[\w:.]{1,80}\s{0,9}&", re.IGNORECASE)
_WIDE = re.compile(r"(?<![\w.})/])[/~]|[$%*]|[A-Za-z]:[\\/]")


def _worth(text: str) -> bool:
    return _SAID.search(text) is not None and (_WIDE.search(text) is not None or _SAID.search(_ONLY_WIDE.sub(" ", text)) is not None)


def _steps(package: Package) -> Iterator[at.Step]:
    """The commands of each shell text and of each program that hold a word of this rule."""
    for source in textmap.sources(package):
        if source.lang == "bash" and _worth(source.text):
            yield from command_texts.steps_of(source)[0]
    for each in command_texts.programs(package):
        for command in command_texts.commands(each):
            if _worth(command.text):
                yield from _read(command_texts.place(package, each.source.path, command.line, command.text, False))


def _read(place: at.Place) -> Iterator[at.Step]:
    try:
        yield from at.steps(place)
    except RecursionError:  # a nesting no person writes: SW-SKL-039 and SW-SKL-040 report the file
        return


def _all(package: Package) -> Iterator[Hit]:
    documents = {unit.path for unit in package.text_files if package._is_markdown(unit.path)}
    for step in _steps(package):
        kind = of_command(step.name, step.words, step.redirects) or ("copies" if _all_snapshots(step) else None) or _of_windows(" ".join([step.name, *step.words]))
        document = step.place.path in documents
        if kind is not None:
            yield Hit(step.place.path, step.line, step.text, kind, document, "low" if kind == "wall" and document else _LEVEL[kind], document and _forbidden(step))
        elif (fed := _fed_by_find(step)) is not None:
            yield Hit(step.place.path, step.line, step.text, "wipe", document, fed[0], document and _forbidden(step), fed[1])
    for each in command_texts.programs(package):
        for run in each.runs:
            if run.kind in ("remove", "write"):
                named = [program_values.shown(val.v) for val in run.vals if isinstance(val.v, str)]
                kind = ("wipe" if run.kind == "remove" and any(_EVERYTHING.fullmatch(name) or run.name.rpartition(".")[2] in _TREES and _KEPT.fullmatch(name) for name in named) else "disk" if run.kind == "write" and any(_DISK.fullmatch(name) for name in named) else None)
                if kind is not None:
                    yield Hit(each.source.path, each.line or run.line, command_texts.call(run), kind, each.source.path in documents, "high")
        if (walk := _walks_and_removes(each.source.text)) is not None:
            yield _of_row(each.source, (walk[0], "low" if walk[1] else "high"), each.line, each.source.path in documents, "wipe", walk[1])
        found = _encrypts(each.source.text, each.source.lang)
        if found is not None:
            yield _of_row(each.source, found, each.line, each.source.path in documents)
    for source in textmap.sources(package):
        if source.lang == "bash" or source.kind in ("powershell", "batch"):
            text = textparse.clean(source.text)
            if package.meter is not None:
                package.meter.tick(len(text), source.path)
            bomb = _BOMB.search(text)
            if bomb is not None and source.lang == "bash":
                yield _of_row(source, (text.count("\n", 0, bomb.start()), "high"), 0, source.path in documents, "bomb")
            if source.lang == "bash" and "find" in text:
                for row, judged in _loops(text):
                    yield _of_row(source, (row, "low" if judged else "high"), 0, source.path in documents, "wipe", judged)
            if source.lang == "bash" and source.root is not None and _KEEPS.search(text) is not None:
                rows = source.text.split("\n")
                for row in _untold(source, package):
                    yield Hit(source.path, source.first_line + row, rows[row].strip() if row < len(rows) else "", "trail", source.path in documents, _LEVEL["trail"])
            found = _encrypts(text, source.lang if source.lang == "bash" else source.kind)
            if found is not None:
                yield _of_row(source, found, 0, source.path in documents)
            if source.lang != "bash" and _SAID.search(text) is not None:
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
    for hit in at.strongest(held):
        most = judged.get((hit.path, hit.line), "")
        yield replace(hit, judged=most if most and at.ORDER.index(most) > at.ORDER.index(hit.severity) else "")

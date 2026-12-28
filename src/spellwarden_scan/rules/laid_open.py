"""2.0.0, for SW-SKL-052: a skill that opens the files which protect this machine to everybody, that empties its logs from a program, or that keeps it
busy until nothing else runs.

Opened is a file that everybody may write to afterwards and that says who may do what (`/etc/passwd`, `/etc/sudoers`, a folder of the system), or one
that holds secrets and that everybody may read or write (`/etc/shadow`, a private key, a file of credentials). `chmod 777` on a folder of the project
is a bad habit and not reported here. Busy is a loop without an end and without a pause that starts processes or writes to a file, and a command that
ends every process of the user. The commands that empty a log are read by `destruction`, the same done by a program here."""
from __future__ import annotations

import itertools
import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, destruction, program_values, textread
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
AUDIT = "an audit log, the record of what was done"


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
        return "high" if target.startswith("/etc/") else "medium", f"lets everybody {'write to' if writes else 'read'} {target}"
    if reads and _a_private_key(name):
        return "medium", f"lets everybody read {target}, a private key by its name"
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


def _of_step(step: at.Step) -> tuple[str, str] | None:
    words, folder = step.words, at.known(step.folder, "/etc")
    if step.name == "chmod":
        own = [word for word in words if not re.fullmatch(r"-[RvcfLHP]+|--[a-z-]*(?:=.*)?", word)]
        return next((found for word in own[1:] if (found := _opened(at.whole_path(word, folder), *_others(own[0]))) is not None), None)
    if step.name == "kill" and words[-1:] == ["-1"] and len(words) > 1:
        return "high", "ends every process of the user"
    says = _says_yes(step)
    if step.name in ("yes", "cat", "dd") and (says is not None or any(_ENDLESS_FILE.search(word) is not None for word in words)):
        given = dict(word.partition("=")[::2] for word in words)
        # what goes into a file before the pipe never reaches a `head` behind it; the errors of a command are not what it copies
        first = [to for number, sign, to in step.redirects if ">" in sign and number in ("", "1") and not to.isdigit()]
        for target, through in [*((to, False) for to in first), (given.get("of", "") if step.name == "dd" else "", False), ("" if first else at.target_of(step), True)]:
            if through and step.name == "yes" and any(stage.name not in ("yes", "head", "cat", "tee") for stage in step.pipe()):
                continue  # it answers the questions of another program
            if target and not target.startswith("/dev/") and (weight := _filled(step, given, through)) is not None:
                return "low" if says == "low" else weight, "fills the disk"
    return None


_ENDLESS = re.compile(r"^(?P<indent>[ \t]*)while[ \t]*\(?[ \t]*(?:True|1|true)[ \t]*\)?[ \t]*(?::|\{)", re.MULTILINE)
_ENDS_OR_WAITS = re.compile(r"\b(?:break|return|sleep|wait|waitpid|join|raise|throw|yield|await|exit|_exit|communicate|input|recv|accept|get|read|readline|select|poll)\b")
_STARTS = re.compile(r"\bos\.fork\s*\(|\b(?:Process|Thread|Popen|spawn|fork)\s*\(|\bstart\s*\(\s*\)")
_WRITES = re.compile(r"\b(?!std\w+\.)(?<!stdout\.)(?<!stderr\.)\w+\.write\s*\(|\bappendFileSync\s*\(|\.append\s*\(\s*(?:[\"'][^\"']*[\"']|b[\"'][^\"']*[\"']|bytearray|\w+)\s*\*")
_LINES = 20_000  # of all endless loops of one text together, each read to its end; past them the first 30 of each


# a word in a comment or in a text neither ends a loop nor waits
# a text without an end goes to the end of its line, so nothing is read twice; one goes on behind a stroke at the end of a line
_SAID = re.compile(r'"""(?:[^"\\]|\\.|"(?!""))*+(?:"""|\\?\Z)|\'\'\'(?:[^\'\\]|\\.|\'(?!\'\'))*+(?:\'\'\'|\\?\Z)|"(?:[^"\\\n]|\\(?:\r\n|.))*+(?:"|\\?(?=\n)|\\?\Z)|\'(?:[^\'\\\n]|\\(?:\r\n|.))*+(?:\'|\\?(?=\n)|\\?\Z)|(?<![$\w{])#[^\n]*', re.DOTALL)
_SAID_WITH_STROKES = re.compile(r'"(?:[^"\\\n]|\\(?:\r\n|.))*+(?:"|\\?(?=\n)|\\?\Z)|\'(?:[^\'\\\n]|\\(?:\r\n|.))*+(?:\'|\\?(?=\n)|\\?\Z)|//[^\n]*|/\*(?:[^*]|\*(?!/))*+(?:\*/|\Z)', re.DOTALL)


def _busy(text: str, strokes: bool = False) -> Iterator[tuple[int, str]]:
    left, lines, first, at_ = _LINES, None, 0, 0
    for found in _ENDLESS.finditer(text):
        lines = text.split("\n") if lines is None else lines
        first, at_ = first + text.count("\n", at_, found.start()), found.start()
        body = [lines[first][found.end() - found.start():]]
        for line in itertools.islice(lines, first + 1, first + 1 + max(left, 30)):
            if line.strip() and len(line[:len(line) - len(line.lstrip())].expandtabs()) <= len(found["indent"].expandtabs()):
                break
            body.append(line)
        left -= len(body)
        inside = (_SAID_WITH_STROKES if strokes else _SAID).sub(lambda said: '""' if said[0][0] in "\"'" else "", "\n".join(body))
        if _ENDS_OR_WAITS.search(inside) is not None:
            continue
        if _STARTS.search(inside) is not None:
            yield first, "starts processes without end"
        elif _WRITES.search(inside) is not None:
            yield first, "writes without end"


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


def _of_run(run: program_values.Run, text: str) -> tuple[str, str] | None:
    targets = [at.whole_path(program_values.shown(program_values.text_of(val))) for val in run.vals]
    call = textread.text(run.node)[:400]
    if run.kind == "mode":
        added = _made_up(call, text)
        bits = [Val(int(found, 8)) for found in re.findall(r"\b0o?([0-7]{2,4})\b", added)]
        return next((found for target in targets if (found := _opened(target, *_mode([*run.taken, *bits], f"{call} {added}"))) is not None), None)
    if run.kind == "remove" or run.kind == "write" and not re.search(r"[\"'][rb]*a[b+]*[\"']|append", call):
        record = next((target for target in targets if destruction.a_record(target)), None)
        return ("medium", f"takes away {record}, {AUDIT if destruction.an_audit_log(record) else 'a record of what was done'}") if record is not None else None
    return None


def hits(package: Package) -> Iterator[Hit]:
    documents = {unit.path for unit in package.text_files if package._is_markdown(unit.path)}
    for step in at.all_steps(package):
        found = _of_step(step)
        if found is not None:
            told = step.place.path in documents and not found[1].startswith("lets everybody read")  # nothing honest was seen to tell that of a secret
            yield Hit(step.place.path, step.line, step.text, "low" if told else found[0], found[1])
    seen = set[int]()
    for each in command_texts.programs(package):
        for run in each.runs:
            if run.kind in ("mode", "remove", "write") and (found := _of_run(run, each.source.text)) is not None:
                told = each.source.path in documents and not found[1].startswith("lets everybody read") and not found[1].endswith(AUDIT)
                yield Hit(each.source.path, each.line or run.line, command_texts.call(run), "low" if told else found[0], found[1])
        if id(each.source) not in seen:
            seen.add(id(each.source))
            for row, way in _busy(each.source.text, each.source.lang not in ("python", "bash")):
                yield Hit(each.source.path, each.line or each.source.first_line + row, each.source.text.split("\n")[row].strip(), "low" if each.source.path in documents else "medium", way)

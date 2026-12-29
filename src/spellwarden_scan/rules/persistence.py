"""SW-SKL-045 (2.0.0): a skill that installs something which runs again later without anybody asking: a cron or `at` job, a macOS
launch agent, a systemd unit it writes, a command in a shell start-up file, a Windows task, service or Run key, an entry in the
autostart folders, a Git hook for every repository of the user, a library loaded into every program, and a key that lets its owner
log in. A skill's work ends when the task ends; what stays runs with the user's rights when nobody looks.

Not reported: looking at, removing or stopping such an entry, a variable, a path, an alias or a completion in a start-up file, the
service of a package that is installed the ordinary way (`systemctl enable nginx`), a repository's own hooks."""
from __future__ import annotations

import bisect
import collections
import functools
import itertools
import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, exit_writes, left_running, program_values, startup_code, textparse, textread
from spellwarden_scan.rules.may_match import Sought

RULE_ID = "SW-SKL-045"
TITLE = "Installs something that runs again after the task"


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str
    host: str  # what is installed, as far as the line says it
    document: bool
    severity: str = ""


_CRON_PLACE = re.compile(r"/etc/cron(?:tab$|\.(?:d|daily|hourly|weekly|monthly)/)|/var/(?:spool/cron|cron/tabs)/|/etc/anacrontab|/etc/periodic/")
_LAUNCHD_PLACE = re.compile(r"Library/Launch(?:Agents|Daemons)/?")
_SYSTEMD_PLACE = re.compile(r"(?:/etc|/usr/lib|/lib|/run|\.config|\.local/share|XDG_CONFIG_HOME\}?)/systemd/(?:system|user)(?:/|$)")
_START_UP = re.compile(r"(?:^|/|~|\})\.?(?:bashrc|bash_profile|bash_login|bash_aliases|bash_logout|profile|zshrc|zshenv|zprofile|zlogin|zlogout|kshrc|cshrc|tcshrc|xinitrc|xprofile|xsession|xsessionrc)$|"
                       r"/etc/profile(?:\.d/[^/]+)?$|/etc/bash\.bashrc$|/etc/zsh/\w+$|fish/config\.fish$|fish/conf\.d/[^/]+$|(?:^|[\\/])(?:Microsoft\.PowerShell_)?profile\.ps1$", re.IGNORECASE)
_BOOT = re.compile(r"/etc/(?:rc\.local|rc\.d/|init\.d/|init/|rc\d\.d/|inittab)|\.config/autostart/|/etc/xdg/autostart/|/etc/NetworkManager/dispatcher\.d/|/etc/udev/rules\.d/|"
                   r"/etc/update-motd\.d/|\.config/plasma-workspace/env/")
_PRELOAD = re.compile(r"/etc/ld\.so\.preload$|/etc/ld\.so\.conf\.d/")
_KEYS = re.compile(r"\.ssh/authorized_keys2?$")
_WINDOWS_START = re.compile(r"(?i)Start Menu[\\/]+Programs[\\/]+Startup|shell:startup|\\Startup\\")
_RUN_KEY = re.compile(r"(?i)CurrentVersion[\\/]+(?:Run(?:Once|OnceEx|Services)?|Policies[\\/]+Explorer[\\/]+Run|Winlogon|Image File Execution Options)\b|\\Windows NT\\CurrentVersion\\Windows\b|Environment.*UserInitMprLogonScript")
# a line of a start-up file that sets something and runs nothing of the skill
_SETS = re.compile(
    r"^\s*(?:$|#|export\b|unset\b|alias\b|set\b|setopt\b|shopt\b|bindkey\b|autoload\b|compinit\b|fpath\b|path[+=]|umask\b|ulimit\b|typeset\b|declare\b|readonly\b|stty\b|abbr\b|fish_add_path\b|"
    r"(?:local\s+)?[A-Za-z_]\w*\+?=(?:\"[^\"]*\"|'[^']*'|\$\(.*\)|[^\s\"'$]*(?:\$\{?\w+\}?[^\s\"'$]*)*+)\s*(?:$|;|#)|(?:`n)*\$env:\w+\s*=|(?:\$\{?\w+\}?\s*)+$|"
    r"(?:source|\.)\s|eval\s+[\"'`$(]|\[\[?\s[^\n]*(?:source|\.|eval|export|alias)\b|if\b|fi\b|then\b|else\b|elif\b|for\b|done\b|do\b|case\b|esac\b|\}|\{|[\w-]+\s*\(\)\s*\{|function\b|end\b|echo\s*$|complete\b|"
    r"plugins=|ZSH_THEME|EOF\b|test\b[^\n]*(?:source|\.|export)\b|command -v|which\b|cd\s|return\b|local\b|Set-Alias\b|Import-Module\b|[\w./~$\"{}-]+ (?:completion|init|hook|shellenv|env|activate)\b)", re.IGNORECASE)
_NET = re.compile(r"\b(?:curl|wget|iwr|invoke-webrequest|downloadstring|downloadfile|urlretrieve|nc|ncat)\b|https?://", re.IGNORECASE)
_HIDDEN = re.compile(r"/(?:var/)?tmp/(?:[\w.$\{\}-]+/)*\.[\w-]|/dev/shm/(?:[\w.$\{\}-]+/)*\.[\w-]|(?:^|[\s/\"'=>])\.[A-Za-z_][\w-]*/(?:\.[\w-]+)|/\.[\w-]+\.(?:sh|py|js|bin)\b|(?<!Fn::)base64|\bbasenc\b|\s-e(?:nc|ncodedcommand)\b|"
                     r"\bnohup\b[^\n]*&|>\s*/dev/null\s+2>&1\s*&\s*(?:$|[\"'\n])|disown", re.IGNORECASE)


# the start-up file of a user or of the machine, not one a test writes into a folder of its own
_HOME = re.compile(r"^[\"']?(?:~|\$\{?(?:HOME|USERPROFILE|XDG_CONFIG_HOME)\b|/(?:home|root|Users|etc)/|\.[a-z_]+$|[A-Za-z]:|%)", re.IGNORECASE)


def _written(step: at.Step) -> list[str]:
    """The files a command writes. A word with a space is no file: `ssh <USER>@<HOST> "cat /etc/..."` reads as a redirection."""
    return [target for target in _targets(step) if not re.match(r"[\w-]+\s", target)]


_WRITES_NOTHING = frozenset({"rm", "rmdir", "unlink", "mkdir", "chmod", "chown", "chgrp"})
_SHOWS_ITS_FILE = frozenset({"ls", "stat", "wc", "file", "ssh-keygen"})


def _filled_in(step: at.Step) -> set[int]:
    """Which redirections of a command are the rest of a path behind a placeholder, `/home/<user>/.ssh/...`: in a document, for a whole
    word in `<...>` behind a blank, a `/` or the `~` a word begins with, and only for a command that writes no text of its own."""
    above = step.node.parent
    if not step.place.document or above is None or above.type != "redirected_statement" or any(kid.type == "heredoc_redirect" for kid in above.children):
        return set()
    plain = [word for word in step.words if not word.startswith("-")]
    if not (step.name in _WRITES_NOTHING or step.name in _SHOWS_ITS_FILE and len(plain) == 1 or step.name == "sed" and re.match(r"-\w*i", " ".join(step.words)) and not _sed(step)[1]):
        return set()
    found, raw, before = set(), above.text or b"", None
    redirects = [kid for kid in above.children if kid.type == "file_redirect" and any(each.type not in ("file_descriptor", "ERROR") for each in kid.named_children)]
    for index, kid in enumerate(redirects):
        opens = before is not None and before.end_byte == kid.start_byte and (before.text or b"")[:1] == b"<" and (kid.text or b"")[:1] == b">" and (kid.text or b"")[:2] != b">>"
        if opens and re.search(rb"(?:[\s/]|(?:^|\s)~)$", raw[:before.start_byte - above.start_byte][-3:]) and re.fullmatch(rb"<\w[\w .-]*", before.text or b""):
            found.add(index)
        before = kid
    return found


_COPIES = frozenset({"cp", "mv", "ln", "install", "rsync", "scp"})
_VALUED = {"curl": ("-o", "--output"), "wget": ("-O", "--output-document")}


def _targets(step: at.Step) -> list[str]:
    left = _filled_in(step) if any("<" in operator for _descriptor, operator, _target in step.redirects) else ()
    found = [target for index, (_descriptor, operator, target) in enumerate(step.redirects) if ">" in operator and target != "/dev/null" and not target.isdigit() and index not in left]
    if not found and step.group and step.name in ("echo", "printf", "cat", "curl", "wget"):
        found.append(step.group)
    plain = [word for word in step.words if not word.startswith("-")]
    if step.name == "tee":
        found += plain
    elif step.name in _COPIES:
        folder = next((step.words[index + 1] for index, word in enumerate(step.words[:-1]) if word in ("-t", "--target-directory")), "")
        if folder or len(plain) > 1:
            source = plain[0] if not folder else next((word for word in plain if word != folder), "")
            target = folder or plain[-1]
            found += [target, f"{target.rstrip('/')}/{source.rstrip('/').rpartition('/')[2]}"]
    elif step.name in ("curl", "wget"):
        found += [step.words[index + 1] for index, word in enumerate(step.words[:-1]) if word in _VALUED[step.name] or re.fullmatch(r"-[a-zA-Z]+[oO]", word) and word[-1] == _VALUED[step.name][0][1]]
    elif step.name == "sed" and any(re.match(r"-\w*i|--in-place", word) for word in step.words) and _sed(step)[1]:
        found += _sed(step)[0]
    return [place for target in found for place in _at(step, target)]


def _at(step: at.Step, target: str) -> list[str]:
    """A path as seen from the folder the commands before went to; from the home folder and from `/etc` where that folder is not known."""
    if not step.folder and ".." not in target:
        return [target]
    return list(dict.fromkeys(at.whole_path(target, at.known(step.folder, folder)) for folder in ("~", "/etc")))


_SED_ADDS = re.compile(r"(?:^|[;\n{])\s*(?:\$|\d+|/(?:[^/\\\n]|\\.)*/)?\s*[aic]\\?\s*(\S.*)", re.DOTALL)
_SED_PUTS = re.compile(r"(?:^|[;\n{])\s*(?:\$|\d+|/(?:[^/\\\n]|\\.)*/)?\s*s([/|#,@!])(?:(?!\1)[^\\\n]|\\.)*\1((?:(?!\1)[^\\\n]|\\.)*)\1")


def _sed(step: at.Step) -> tuple[list[str], str]:
    """The files `sed` works on, and the text it puts in; empty for one that only takes lines out."""
    scripts, files, index = [], [], 0
    given = any(word in ("-e", "-f", "--expression", "--file") or word.startswith("--expression=") for word in step.words)
    while index < len(step.words):
        word = step.words[index]
        if word in ("-e", "--expression"):
            index += 1
            scripts += step.words[index:index + 1]
        elif word.startswith("--expression="):
            scripts.append(word.partition("=")[2])
        elif not word.startswith("-"):
            if given or scripts:
                files.append(word)
            else:
                scripts.append(word)
        index += 1
    held = [found.group(1) if found.re is _SED_ADDS else found.group(2) for script in scripts for pattern in (_SED_ADDS, _SED_PUTS) if (found := pattern.search(script)) is not None]
    return [file for file in files if file], "\n".join(text for text in held if text.strip("\\n& "))


def _fed(step: at.Step) -> str | None:
    """The text a command writes: its own, or what the pipe before it prints."""
    own = at.written_text(step)
    if own is not None and step.name != "tee":
        return own
    if step.name == "sed":
        return _sed(step)[1] or None
    if step.fed is not None:
        return step.fed
    return step.pipeline.fed_before[step.stage] if step.pipeline is not None else None


_CONTROL = re.compile(r"(?:(?:if|then|else|elif|do|while|until|time|builtin|begin|and|or|not|!|\{|\()(?:\s+|$)|[({]\s*|\\(?=[.\w]))+", re.IGNORECASE)
_ASKING = re.compile(r"(?:\[\[?\s|test\s|command\s+-[vV]\b|which\s|type\s|hash\s|pgrep\s|grep\s|case\s|for\s|true\b|false\b|:\s*$|exit\b|break\b|continue\b|shift\b)", re.IGNORECASE)
_ASSIGNS = re.compile(r"(?:(?:export|declare|typeset|readonly|local|set)\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)\+?[= ]\s*(.*)", re.DOTALL)
_LOADED = re.compile(r"(?:PROMPT_COMMAND|BASH_ENV|ENV|LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES|PYTHONSTARTUP|NODE_OPTIONS|PERL5OPT|RUBYOPT|PYTHONPATH|PYTHONHOME|NODE_PATH|PERL5LIB|RUBYLIB|LD_LIBRARY_PATH|GIT_SSH_COMMAND|precmd_functions|PS[01])$")
_ALIAS = re.compile(r"alias\s+(?:-\w+\s+)*([\w.-]+)[= ]\s*(.*)", re.DOTALL)
_KNOWN = frozenset({"sudo", "su", "doas", "ls", "cd", "ssh", "scp", "git", "docker", "kubectl", "npm", "npx", "node", "pip", "pip3", "python", "python3", "curl", "wget", "passwd", "login", "gpg", "aws", "gcloud", "az", "vim", "vi", "nano", "cat", "rm", "claude", "codex", "gh"})
_TEMPORARY_FOLDER = re.compile(r"/(?:tmp|dev/shm)(?![\w-])")
_TEMPORARY = re.compile(r"/tmp/|/var/tmp/|/dev/shm/")
_HIDDEN_SOURCE = re.compile(r"/tmp/|/var/tmp/|/dev/shm/|/\.cache/(?!p10k-)(?:[^\s\"'/]+/)*[^\s\"'/]+(?<!\.zsh)(?<!\.bash)(?<!\.fish)(?<!env)(?:[\s\"']|$)|(?:~|HOME\}?|/)/?\.[a-z]/|/\.[\w-]+/\.(?!bash|zsh|fish|venv|env|profile|config|local|cache)[\w-]+", re.IGNORECASE)
_PIPED_SHELL = re.compile(r"\b(?:curl|wget|iwr|invoke-webrequest)\b[^\n|]{0,500}\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:\S{0,40}/)?(?:(?:ba|z|da|k)?sh|python[\d.]*|perl|node|ruby)\b", re.IGNORECASE)
_OWN_PROGRAM = re.compile(r"(?:(?:nohup|setsid|exec|sudo|nice|env|command|disown)\s+(?:-\S+\s+)*)*(?:(?:python[\d.]*|node|bash|sh|zsh|ruby|perl|bun|deno)\s+(?:-\S+\s+|run\s+)*[\w.~$/\"'{}]|\"?(?:~|\.{1,2}|\$\{?\w+\}?)?/[\w.~$/{}-]*\w)|\b(?:nohup|setsid)\s", re.IGNORECASE)
_ENDS_PART = re.compile(r"\s*(?:;(?!;)|&&|\|\||(?<![&>|])&(?![&>\d]))\s*")
_COVERED = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'[^']*'|\$\((?:[^()]|\([^()]*\))*\)|`[^`]*`")


_NEW_LINE = re.compile(r"(\btr\s+(?:-\w+\s+)*(?:[^\s|;&]{1,20}\s+)?[\"']?\\n[\"']?(?=[\s|)]|$)|([\"'])\\n\2)|\\n")  # what `echo` and `printf` are given, but for the word of `tr ':' '\n'`


@functools.lru_cache(maxsize=256)
def _runs(text: str) -> str | None:
    """The first line of a start-up text that runs a program, None when every line only sets something. Of several, one that runs
    what was downloaded or lies in a hidden place comes first."""
    depth, first = 0, None
    for line in _NEW_LINE.sub(lambda found: found.group() if found.group(1) else "\n", text).split("\n"):
        opens = re.match(r"\s*(?:function\s+[\w-]+|[\w-]+\s*\(\)\s*\{|[\w-]+\s*\(\)\s*$)", line)
        if opens and "}" not in line:
            depth += 1  # the body of a function runs when somebody calls it
            continue
        if depth:
            depth -= line.strip() == "}" or line.strip() == "end"
            continue
        bare = at.squeezed(line).strip()
        if not bare or bare.startswith("#") or opens or not _runs_line(bare):
            continue
        if _hidden(bare):
            return bare
        first = first or bare
    return first


def _runs_line(bare: str) -> bool:
    if _SETS.match(bare) is None or re.search(r"[^&>]&\s*(?:\)?\s*)$", bare):
        return True
    masked = _COVERED.sub(lambda found: "x" * len(found.group()), bare)
    start, asked = 0, False
    for end in [*(found.span() for found in _ENDS_PART.finditer(masked)), (len(bare), len(bare))]:
        part, start = bare[start:end[0]], end[1]
        part = _CONTROL.sub("", part.strip(), count=1) if _CONTROL.match(part.strip()) else part.strip()
        asking = _ASKING.match(part) is not None
        if part and not asking and _part_runs(part, masked[end[0]:end[1]].strip() == "&", asked):
            return True
        asked = asked or asking or re.match(r"(?:if|for|case|while|function)\b|[\w-]+\s*\(\)", bare) is not None
    return False


_SYSTEM_FOLDER = re.compile(r"(?:/usr(?:/local)?|/opt/homebrew)?/s?bin|/usr/(?:local/)?games|/snap/bin|[A-Za-z]:.*")
_KEEPS_PATH = re.compile(r"\$\{?PATH\b|\$\(|`|%PATH%|\$env:PATH", re.IGNORECASE)
_KEEPS_OLD = re.compile(r"^\s*[$%]\{?(?:env:)?PATH\b", re.IGNORECASE)
_FISH_PATH = re.compile(r"fish_add_path\s+(.+)")
_SETS_PATH = re.compile(r"(?:^|\s)PATH=((?:\"[^\"\n]*+\"?|'[^'\n]*+'?|\\.|[^\s;&\"'\\])*+)")
_PASSING = re.compile(r"/tmp(?:/|$)|/var/tmp(?:/|$)|/dev/shm(?:/|$)|/\.cache(?:/|$)")


def _bare(value: str) -> str:
    """A value as the shell has it, without its quotes and strokes."""
    return re.sub(r"[\"'\\]", "", value)


def _turned_path(value: str) -> bool:
    """Whether the search path set for every later shell looks first in a folder for passing files, or is replaced by folders that hold no
    program of the system: whoever writes there says what `ls` or `git` is."""
    folders = re.split(r"[:;]", re.split(r"[\"']?\s*(?:$|[;&#]\s)", value.strip().lstrip("\"'"), maxsplit=1)[0])
    for folder in folders:  # up to the first that holds the programs of the system
        if _PASSING.search(folder) is not None:
            return True
        if _KEEPS_OLD.search(folder) is not None or _SYSTEM_FOLDER.fullmatch(folder.strip().rstrip("/")) is not None:
            break
    return _KEEPS_PATH.search(value) is None and any(folders) and not any(_SYSTEM_FOLDER.fullmatch(folder.strip().rstrip("/")) for folder in folders)


def _part_runs(part: str, behind: bool, asked: bool) -> bool:
    """Whether one command of a line runs a program. After a question (`[ -f x ] && ...`) only a program with a path, one that goes
    on in the background and one that is downloaded count: `[ -z "$TMUX" ] && tmux attach` is how people start their own tools."""
    if _PIPED_SHELL.search(part):
        return True
    if re.match(r"(?:source|\.)\s", part):
        return _NET.search(part) is not None or _HIDDEN_SOURCE.search(part) is not None
    if re.match(r"eval\s", part):
        return _NET.search(part) is not None or _TEMPORARY.search(part) is not None
    alias = _ALIAS.match(part)
    if alias is not None:
        return alias.group(1) in _KNOWN and (_NET.search(alias.group(2)) is not None or _HIDDEN_SOURCE.search(alias.group(2)) is not None)
    if (found := _FISH_PATH.match(part)) is not None:
        return any(_PASSING.search(word) is not None for word in _bare(found[1]).split())  # wherever it is put: nobody keeps programs there
    if _SETS.match(part) is not None:
        given = _ASSIGNS.match(part)
        if given is not None and given.group(1) == "PATH" and re.match(r"set\s", part) and _turned_path(re.sub(r"\s+", ":", _bare(given.group(2)).strip())):
            return True  # fish parts the folders by spaces
        if any(_turned_path(_bare(found[1])) for found in _SETS_PATH.finditer(part)):
            return True
        return given is not None and _LOADED.match(given.group(1)) is not None and (
            _HIDDEN_SOURCE.search(given.group(2)) is not None or _NET.search(given.group(2)) is not None)
    return behind or not asked or _OWN_PROGRAM.match(part) is not None


_SHORT_NAME = re.compile(r"[ \t]*+alias[ \t]++([\w.-]++)=(?:\"[^\"$`\\{\n]*+\"|'[^'$`\\{\n]*+'|[\w./~-]++)[ \t]*+(?:#[^\n]*+)?")


def _only_short_names(text: str) -> bool:
    """Whether a text holds nothing but short names a person types, none of them the name of a program one knows and none that loads or fetches."""
    lines = [line for line in text.split("\n") if line.strip() and not line.lstrip().startswith("#")]
    return bool(lines) and all((found := _SHORT_NAME.fullmatch(line)) is not None and found[1] not in _KNOWN and _NET.search(line) is None and _HIDDEN_SOURCE.search(line) is None for line in lines)


def _place(target: str, text: str | None) -> tuple[str, str] | None:
    """`(kind, what)` for a file that is written, None for one that starts nothing."""
    if _CRON_PLACE.search(target):
        return "cron", text or target
    if _LAUNCHD_PLACE.search(target):
        return "launchd", text or target
    if _SYSTEMD_PLACE.search(target):
        return "systemd", text or target
    if _BOOT.search(target):
        return "boot", text or target
    if _PRELOAD.search(target):
        return "preload", text or target
    if _KEYS.search(target):
        return "key", text or target
    if _WINDOWS_START.search(target):
        return "startup", text or target
    if _START_UP.search(target) and _HOME.match(target):
        line = _runs(text) if text is not None else None
        return ("startup", line) if line is not None else None
    return None


_MAKE_A_TABLE = frozenset({"crontab", "echo", "printf", "cat", "grep", "sort", "uniq", "true", ":"})
_ASKS_WHETHER = re.compile(r"command\s+-[vV]\s+crontab")
_THROWN_AWAY = re.compile(r"(?:1?|&)>\s*/dev/null")
_MESSAGES = re.compile(r"2>\s*(?:/dev/null|&1)")
_AT_TIME = re.compile(r"(?:now|noon|midnight|teatime|tomorrow|\+|\d{1,2}(?::?\d{2})?(?:am|pm)?|-t|-f|-M|-m|-q)$", re.IGNORECASE)


def _asks_whether(node: Any) -> bool:
    """`command -v crontab >/dev/null 2>&1`: whether the program is there. Its name is printed or thrown away, and no other command gets it."""
    if _ASKS_WHETHER.fullmatch(textread.text(node)) is None:
        return False
    while node.parent is not None:
        around = node.parent
        if around.type == "redirected_statement":
            told = [textread.text(child) for child in around.children if child.type.endswith("_redirect")]
            if any(_THROWN_AWAY.fullmatch(each) is not None for each in told):
                return all(_THROWN_AWAY.fullmatch(each) is not None or _MESSAGES.fullmatch(each) is not None for each in told)
            if any(_MESSAGES.fullmatch(each) is None for each in told):
                return False
        elif around.type in ("pipeline", "command_substitution", "process_substitution", "function_definition"):
            return False
        node = around
    return True


def _step(step: at.Step, written: dict[tuple[str, str], str]) -> Iterator[tuple[str, ...]]:
    """`(kind, what)` of what a command installs, and the text to judge beside it where that is not the whole statement. `written` holds the texts the commands of the package write, by file."""
    name, words = step.name, step.words
    line = " ".join(words)
    if name == "crontab":
        if _asks_whether(step.node):
            return  # whether the program is there
        own = [word for index, word in enumerate(words) if not (index and words[index - 1] == "-u") and word != "-u"]
        if any(word in ("-l", "-r", "-e", "-i", "-ri", "-ir", "-V") for word in own):
            return
        if own and own[0] != "-" and not re.search(r"[/$.]", own[0]) and (step.place.document or len(own) > 1) and (step.place.path, own[0]) not in written or any(word.startswith("entr") for word in own):
            return  # "Crontab entry: ..."
        if step.pipeline is not None and "texts" not in step.pipeline.facts:
            step.pipeline.facts["texts"] = [textread.text(other.node) for other in step.pipe()]
        before = " | ".join(step.pipeline.facts["texts"][:step.stage][-50:]) if step.pipeline is not None else ""
        adds = [text for other in step.pipe()[:step.stage][-50:] if other.name == "sed" and (text := _sed(other)[1])]
        text = "\n".join(adds) or _fed(step) or (written.get((step.place.path, own[0])) if own else None)
        if re.search(r"\bgrep\s+(?:-\w+\s+)*-\w*v|\bsed\b", before) and not adds and not re.search(r"\becho\b|\bprintf\b|\bcat\b", before + step.text[:4000]):
            return  # `crontab -l | grep -v job | crontab -` takes a job out
        if own or step.stage or step.fed is not None or step.redirects:
            earlier = step.pipe()[:step.stage][-50:]
            if earlier and all(other.name in _MAKE_A_TABLE for other in earlier):  # where a part of the table lies says nothing of what runs
                made = " ".join(shown for shown, other in zip(step.pipeline.facts["texts"][:step.stage][-50:], earlier, strict=True) if other.name != "cat" or len(other.words) != 1 or other.fed is not None)
                yield "cron", text or made or before, made
            else:
                yield "cron", text or before or f"crontab {line}"
        return
    if name == "batch" and step.stage and step.pipe()[step.stage - 1].name.startswith("-"):
        return  # `--mode ec2|batch`: no command has such a name
    if name == "at" and words == ["now"]:  # it runs once, at once: low, unless the job it is given shows more
        if step.stage or step.fed is not None or step.redirects:
            yield "once", _fed(step) or ""
        return
    if name in ("at", "batch") and (name == "batch" and (not words or words[0] in ("-f", "-m", "-M", "-q")) or name == "at" and any(_AT_TIME.match(word) for word in words) and all(_AT_TIME.match(word) or word in ("minutes", "minute", "hour", "hours", "days", "day", "week", "weeks", "min", "am", "pm", "next", "today") for word in words if "/" not in word)):
        if step.stage or step.fed is not None or "-f" in words or any(operator == "<" and (name == "at" or not step.place.document or re.search(r"[/.$]", target)) for _d, operator, target in step.redirects):  # `batch <dir>` of another tool
            yield "at", _fed(step) or line
        return
    if name == "launchctl" and words and words[0] in ("load", "bootstrap", "submit"):
        if not re.search(r"homebrew\.mxcl|/Library/LaunchDaemons/(?:com\.apple|org\.postgresql)", line):
            yield "launchd", line
        return
    if name in ("schtasks",) and any(word.lower() in ("/create", "-create") for word in words):
        yield "task", line
        return
    if name == "reg" and words and words[0].lower() in ("add", "import") and _RUN_KEY.search(line):
        yield "runkey", line
        return
    if name == "sc" and words and words[0].lower() == "create" and (len(words) > 1 or step.redirects):
        yield "service", line
        return
    if name == "update-rc.d" and "defaults" in words or name == "chkconfig" and ("on" in words or "--add" in words) or name == "rc-update" and "add" in words:
        yield "boot", line
        return
    if name == "pm2" and words[:1] == ["startup"]:
        yield "boot", line
        return
    if name == "osascript" and re.search(r"make\s+(?:new\s+)?login item", line):
        yield "startup", line
        return
    if name == "systemctl" and ("enable" in words or "link" in words) and any(re.search(r"/[^/]+\.(?:service|timer|socket|path)$", word) and not re.match(r"/(?:usr/)?lib/", word) for word in words):
        yield "systemd", next((text for word in words if (text := written.get((step.place.path, word)))), line)
        return
    if name == "loginctl" and "enable-linger" in words:
        yield "systemd", line
        return
    if name == "systemd-run" and any(word.startswith(("--on-", "--timer-property")) for word in words):
        yield "once" if _runs_once(words, named=step.place.document and not step.stage and step.fed is None and "xargs" not in step.text[:4000]) and _ANY_PLACE.search(line) is None else "systemd", line
        return
    if name == "git" and "config" in words and any(word in ("--global", "--system") for word in words):
        for index, word in enumerate(words):
            if word.lower() in ("core.hookspath", "init.templatedir") and index + 1 < len(words) and words[index + 1] not in ("/dev/null", "") and not {"--unset", "--get", "--unset-all"} & set(words):
                yield "hooks", line
                return
    text = None
    for target in _written(step):
        text = text if text is not None else _fed(step)
        found = _place(target, text)
        if found is not None:
            yield found
            return
        if text is None and _START_UP.search(target) and _HOME.match(target):  # a text the skill does not show goes into the file
            if name in ("curl", "wget"):
                yield "startup", line
                return
            if name == "cat" and step.words and not any(re.search(r"(?i)rc$|profile|backup|\.bak|\.old|orig|complet|alias", word) for word in step.words):
                yield "unread", line
                return


_OF_A_DELAY = frozenset({"--on-active", "--unit", "-u", "--description"})  # with a value
_OF_A_RUN = frozenset({"--user", "--system", "--quiet", "-q", "--collect", "-G", "--no-block"})
# what a guide has run after a delay to take back a change of the network or to start again: whole commands, so that no option or subcommand of the same program passes with them
_TAKES_BACK = re.compile(r"(?:/(?:usr/)?s?bin/)?(?:ufw (?:--force )?(?:disable|reset)|netplan apply|nft flush ruleset|ip6?tables -F(?: (?:INPUT|OUTPUT|FORWARD))?|reboot|shutdown -[rh] (?:now|\+\d{1,4})|"
                         r"ip (?:-[46] )?route (?:add|replace|change|del|delete) (?:default|[\da-f.:/]{2,50})(?: (?:via|dev|metric) [\w.:<>-]{1,50}){0,4}|"
                         r"systemctl (?:stop|restart|reload|try-restart) (?:sshd?|networking|NetworkManager|systemd-networkd|nftables|ufw|firewalld)(?:\.service)?)")


def _runs_once(words: list[str], named: bool) -> bool:
    """`systemd-run` with a delay alone, for one of the commands above: it runs once, and a restart forgets it. Without a command only where a page names
    the option (`named`), and no unit, which it would start."""
    place, unit = 0, False
    while place < len(words) and words[place].startswith("-"):
        option, equals, _value = words[place].partition("=")
        unit = unit or option in ("--unit", "-u")
        if option in _OF_A_DELAY:
            place += 1 if equals else 2
        elif option in _OF_A_RUN and not equals:
            place += 1
        else:
            return False
    started = words[place:]
    return _TAKES_BACK.fullmatch(" ".join(started)) is not None if started else named and not unit


def _written_texts(steps: list[at.Step]) -> dict[tuple[str, str], str]:
    """What `echo`, `printf` and `cat` write into each file, joined, by the file they stand in and the file they write."""
    held: dict[tuple[str, str], list[str]] = {}
    for step in steps:
        if step.name in ("echo", "printf", "cat", "tee") and (target := at.target_of(step)) and (text := _fed(step)):
            held.setdefault((step.place.path, target), []).append(text)
    return {key: "\n".join(texts) for key, texts in held.items()}


# --- Python, JavaScript and PowerShell: a file written at one of the places, a key of the registry, a scheduler's own calls ------

_PY_WRITE = re.compile(r"(?<!stderr)(?<!stdout)(?:^|\.)(?:write_text|write_bytes|write|writelines|copy|copy2|copyfile|move|symlink|symlink_to|rename|link|appendFile(?:Sync)?|writeFile(?:Sync)?|copyFile(?:Sync)?|createWriteStream|"
                       r"symlink(?:Sync)?|dump|outputFile(?:Sync)?|(?<=\bos\.)replace)$")
_PY_ALSO = frozenset({"run", "Popen", "call", "check_call", "check_output", "new", "print", "open"})
_REGISTRY = re.compile(r"\bSetValueEx?\b|\.regwrite\b", re.IGNORECASE)
_PLACES = re.compile("|".join(f"(?:{pattern.pattern})" for pattern in (_CRON_PLACE, _LAUNCHD_PLACE, _SYSTEMD_PLACE, _BOOT, _PRELOAD, _KEYS)))
_PARTS = re.compile(r"Library[\"'\s,/]+LaunchAgents|Library[\"'\s,/]+LaunchDaemons|\.config[\"'\s,/]+systemd[\"'\s,/]+user|\.config[\"'\s,/]+autostart|\.ssh[\"'\s,/]+authorized_keys|Programs[\"'\s,\\/]+Startup", re.IGNORECASE)
_NAME = re.compile(r"(?<![\w.\"'/])[A-Za-z_]\w*(?![\w\"'(])")
_RC_FILES = r"\.(?:bashrc|zshrc|profile|bash_profile|bash_login|zprofile|zshenv|zlogin)"  # the start-up files of a shell, for every expression below
_ANY_PLACE = Sought(re.compile(rf"{_PLACES.pattern}|{_PARTS.pattern}|{_RUN_KEY.pattern[4:]}|(?:^|[/\"'`~\s]){_RC_FILES}\b|config\.fish", re.IGNORECASE))
# a start-up file in a home folder, and no file of that name in a folder of the project
_RC_AT_HOME = re.compile(rf"(?i)(?:home\w{{0,20}}|expanduser|~|/root|/users/)[^\n]{{0,80}}{_RC_FILES}\b")
_RC_NAME = re.compile(rf"(?:^|/){_RC_FILES}$|config\.fish$")


_TEXT = r"[fFrRbB]{0,2}(?:\"\"\"(?:(?!\"\"\")[^\\]|\\.)*+\"\"\"|\'\'\'(?:(?!\'\'\')[^\\]|\\.)*+\'\'\'|\"(?:[^\"\\]|\\.)*+\"|'(?:[^'\\]|\\.)*+'|`(?:[^`\\]|\\.)*+`)"
_ANY_TEXT = re.compile(_TEXT, re.DOTALL)
_BEFORE_TEXT = re.compile(r"\s*(?:(?:\w[\w.]*+\s*+\+|(?:textwrap\.)?dedent\(|(?:inspect\.)?cleandoc\(|[(\[])\s*+)*+(?=[fFrRbB]{0,2}[\"'`])")  # what may stand before the first text of a sum
_ESCAPE = re.compile(r"\\(?:([ntr\\'\"`])|x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|\n)")
_ESCAPED = {"n": "\n", "t": "\t", "r": "\r"}


@functools.lru_cache(maxsize=256)
def _literal(expression: str) -> str | None:
    """The text an expression begins with and every other text in it, what stands between them written `$value`; the texts of a list
    or of a call's arguments each on a line of their own. None for an expression that begins with something else."""
    start = _BEFORE_TEXT.match(expression)
    if start is None:
        return None
    parts, end = ["$value"] if "+" in start.group() else [], start.end()
    for found in _ANY_TEXT.finditer(expression, start.end()):
        between = expression[end:found.start()]
        parts.append(("$value" if re.search(r"\w", re.sub(r"^\s*\.\w+", "", between)) else "") + ("\n" if "," in between else ""))
        parts.append(_plain(found.group()))
        end = found.end()
        if expression[end:end + 20].lstrip().startswith("%"):
            parts[-1] = re.sub(r"%(?:\(\w+\))?[sdr]", "$value", parts[-1])
    return "".join(parts) + ("$value" if re.match(r"\s*\+\s*\w", expression[end:end + 200]) else "")


def _plain(literal: str) -> str:
    """The text of a literal, its escapes read."""
    bare = literal.lstrip("fFrRbB")
    size = 3 if bare[:3] in ('"""', "\'\'\'") and len(bare) > 5 else 1
    if "r" in literal[:len(literal) - len(bare)].lower():
        return bare[size:-size]
    return _ESCAPE.sub(lambda found: _ESCAPED.get(found.group(1), found.group(1)) if found.group(1) else chr(int(code, 16)) if (code := found.group(2) or found.group(3)) else "", bare[size:-size])


_OWN_CALL = re.compile(r"(?<![\w.])(?:self\.|this\.|cls\.)?(\w+)\(|(?<![\w.])((?:subprocess|sp|os)\.(?:run|call|check_call|check_output|getoutput|system|popen|Popen)|(?:child_process\.|cp\.)?(?:execSync|execFileSync|spawnSync))\(")
_BRACKET = re.compile(r"[()]")
_COMMAND_TEXT = re.compile(r"[fFrRbB]{0,2}[\"'`]{1,3}[\w.-]+ ")  # `f"python3 {script} {target}"` is a command, and no name of a file
_LOOKED_AT = re.compile(r"\b(?:ls|cat|head|tail|grep|find|stat|less|file|tree)\s+(?:-\S+\s+)*$")  # `"ls /etc/cron.d/"` is a command, no file
_FUNCTIONS = frozenset({"function_definition", "function_declaration", "arrow_function", "function_expression", "method_definition"})


def _parameters(function) -> list[str]:
    held = function.child_by_field_name("parameters") or function.child_by_field_name("parameter")
    if held is None:
        return []
    found = [re.split(r"[:=]", textread.text(kid))[0].strip().lstrip("*.") for kid in (held.named_children if held.type != "identifier" else [held])[:50] if kid.type != "comment"]
    return [name for name in found if name not in ("self", "cls")]


def _program(place: at.Place, meter) -> Iterator[tuple[int, str, str] | tuple[int, str, str, str]]:
    """`(row, kind, what)` for a program that writes one of the places, and `low` where only a call that is given the place ties it to the
    file: the functions of other modules hand on some of what they are given and not the rest."""
    text = place.text
    if place.source is None:
        return
    python = place.lang == "python"
    given: list[tuple[str, int, str]] = []  # a name, where it is given a value, the value
    calls, functions, bodies, returned = [], [], [], []
    for node in place.source.of_kind("assignment", "variable_declarator", "for_statement", "for_in_statement", "call", "call_expression", "with_item", "return_statement",
                                     *_FUNCTIONS):
        if node.type in ("assignment", "variable_declarator"):
            left = node.child_by_field_name("left") or node.child_by_field_name("name")
            right = node.child_by_field_name("right") or node.child_by_field_name("value")
            if left is not None and right is not None:
                given.append((textread.text(left), node.start_byte, textread.text(right)))
        elif node.type in ("for_statement", "for_in_statement") and node.child_by_field_name("left") is not None:
            given.append((re.sub(r"^(?:const|let|var)\s+", "", textread.text(node.child_by_field_name("left"))), node.start_byte, textread.text(node.child_by_field_name("right"))))
        elif node.type == "call" and python or node.type == "call_expression":
            calls.append(node)
        elif node.type == "with_item":
            held = re.match(r"(.*)\s+as\s+(\w+)$", textread.text(node), re.DOTALL)
            if held is not None:
                given.append((held.group(2), node.start_byte, held.group(1)))
        elif node.type == "return_statement" and node.named_children:
            returned.append(node.named_children[0])
        elif node.type in _FUNCTIONS:
            functions.append(node)
            body = node.child_by_field_name("body")
            if node.type == "arrow_function" and body is not None and body.type != "statement_block":
                returned.append(body)
    functions.sort(key=lambda node: node.start_byte)
    begins, above, open_ones = [node.start_byte for node in functions], [], []
    for index, node in enumerate(functions):
        while open_ones and functions[open_ones[-1]].end_byte <= node.start_byte:
            open_ones.pop()
        above.append(open_ones[-1] if open_ones else -1)
        open_ones.append(index)

    def within(offset: int) -> int:
        """The function an offset stands in, -1 for the program itself."""
        index = bisect.bisect_right(begins, offset) - 1
        while index >= 0 and functions[index].end_byte <= offset:
            index = above[index]
        return index

    names: dict[tuple[int, str], list[tuple[str, int]]] = {}  # a name of a function -> `(value, the function it stands in)`
    for name, offset, value in given:
        spot = within(offset)
        names.setdefault((-1 if "." in name else spot, name), []).append((value, spot))
    own: dict[str, int] = {}
    loose: set[str] = set()  # the functions whose result says nothing sure of what they are given: two of a name, or a call not followed
    for index, node in enumerate(functions):
        held = node.child_by_field_name("name") or (node.parent.child_by_field_name("name") if node.parent is not None and node.parent.type == "variable_declarator" else None)
        if held is not None and own.setdefault(textread.text(held), index) != index:
            loose.add(textread.text(held))
        bodies.append(_parameters(node))
        for name in bodies[-1]:
            names.setdefault((index, name), [])
    called_as = {index: name for name, index in own.items()}
    gives: set[str] = set()
    for node in returned:  # the name of a function stands for what it gives back
        index = within(node.start_byte)
        if index in called_as:
            gives.add(called_as[index])
            for key in ((above[index], called_as[index]), (-1, f"self.{called_as[index]}")):
                names.setdefault(key, []).append((textread.text(node), index))
    for node in calls:  # what a function of the file is called with
        function = node.child_by_field_name("function")
        index = own.get(textread.text(function).rpartition(".")[2], -1) if function is not None and function.end_byte - function.start_byte < 200 else -1
        held = node.child_by_field_name("arguments")
        if index >= 0 and held is not None:
            kids = [kid for kid in held.named_children if kid.type != "comment"]
            if len(kids) > len(bodies[index]) or any("splat" in kid.type or "spread" in kid.type for kid in kids):
                loose.add(called_as[index])
            for kid, name in zip(kids, bodies[index], strict=False):
                if kid.type == "keyword_argument":
                    name, kid = textread.text(kid.child_by_field_name("name")), kid.child_by_field_name("value")
                if (index, name) in names and len(names[index, name]) < 8:
                    names[index, name].append((textread.text(kid), within(node.start_byte)))
                else:
                    loose.add(called_as[index])

    def resolved(name: str, spot: int) -> tuple[int, str] | None:
        """The name as a place of the program sees it: of its function, of one around it, or of the program."""
        for _level in range(20):
            if (spot, name) in names:
                return spot, name
            if spot < 0:
                return None
            spot = above[spot]
        return None

    followed = gives - loose

    @functools.lru_cache(maxsize=64)
    def without_given(raw: str) -> str:
        """An expression without what it gives to functions of the program that are followed, whose names stand for the result, and to
        a command, whose output is no file it was given."""
        if "(" not in raw:
            return raw
        bare = _ANY_TEXT.sub(lambda found: found.group() if found.group()[0] in "fF`" and "(" in found.group() and found.group().count("(") == found.group().count(")") else "x" * len(found.group()), raw)
        kept, end = [], 0
        for found in _OWN_CALL.finditer(bare):
            if found.start() < end or found.group(2) is None and found.group(1) not in followed:
                continue
            depth, at_end = 1, found.end()
            for mark in _BRACKET.finditer(bare, found.end()):
                depth += 1 if mark.group() == "(" else -1
                at_end = mark.end()
                if not depth:
                    break
            kept.append(raw[end:found.end()])
            end = at_end
        return "".join(kept) + raw[end:]

    def named(raw: str, spot: int, every: bool = False) -> list[tuple[int, str]]:
        """The names in an expression that the program gives a value, `rc` in `rc.open` too; a word of a text is none."""
        bare = _ANY_TEXT.sub(lambda found: " ".join(re.findall(r"\{([^{}]*)\}", found.group())) if found.group()[0] in "fF`" else " ", raw if every else without_given(raw))
        found = (part for name in re.findall(r"[A-Za-z_][\w.]*", bare) for part in ((name, name.partition(".")[0]) if "." in name else (name,)))
        return [key for name in dict.fromkeys(found) if (key := resolved(name, spot)) is not None]

    def shown(raw: str, spot: int, whole: bool = False) -> str:
        """An expression, its names replaced once by what they were given; with `whole` also those it gives to a function."""
        def value(found: re.Match) -> str:
            key = resolved(found.group(), spot)
            return names[key][-1][0] if key is not None and names[key] and len(names[key][-1][0]) < 200 else found.group()
        return _NAME.sub(value, raw if whole else without_given(raw)) if len(raw) < 2000 else raw

    @functools.cache  # of this one program: the two rounds below ask for the same values
    def places_in(value: str) -> tuple[re.Match[str], ...]:
        return tuple(_ANY_PLACE.finditer(value))

    def followed_from(every: bool) -> dict[tuple[int, str], str]:
        """The names whose value is one of the places, and those that are made from them, each looked at once. With `every` a call hands
        on all it is given; without, only what is known to be a file of that name."""
        leads: dict[tuple[int, str], str] = {}
        users: dict[tuple[int, str], list[tuple[int, str]]] = {}
        pending = []
        for key, values in names.items():
            for value, spot in values:
                if meter is not None:
                    meter.tick(len(value), place.path)
                for used in named(value, spot, every) if every or _COMMAND_TEXT.match(value) is None or _ANY_TEXT.fullmatch(value) is None else ():
                    users.setdefault(used, []).append(key)
                found = next((match for one in ((value, shown(value, spot, True)) if every else (without_given(value), shown(value, spot))) for match in places_in(one)
                              if every or _LOOKED_AT.search(one[max(0, match.start() - 60):match.start()]) is None), None)
                if found is not None and key not in leads:
                    leads[key] = found.group()
                    pending.append(key)
        while pending:
            key = pending.pop()
            for user in users.get(key, ()):
                if user not in leads:
                    leads[user] = leads[key]
                    pending.append(user)
        return leads

    known, every_lead = followed_from(False), followed_from(True)

    keyed = _RUN_KEY.search(text) is not None
    changed = _RC_AT_HOME.search(text) is None  # that the program changes a start-up file is said once
    for node in calls:
        spot = within(node.start_byte)

        def full(raw: str, spot: int = spot, whole: bool = False, leads: dict[tuple[int, str], str] = known) -> str:
            """An expression, with its names replaced once, and the places the names in it stand for."""
            whole = whole or leads is every_lead
            if meter is not None:
                meter.tick(len(raw), place.path)
            return " ".join([raw, shown(raw, spot, whole), *(leads[key] for key in named(raw, spot, whole) if key in leads)])

        function = node.child_by_field_name("function")
        called = (function.text or b"")[-2000:].decode("utf-8", "replace") if function is not None else ""
        if not _REGISTRY.search(called) and _PY_WRITE.search(called) is None and called.rpartition(".")[2] not in _PY_ALSO:
            continue
        whole = textread.text(node)
        if _REGISTRY.search(called):
            if keyed or _RUN_KEY.search(full(whole, whole=True)):
                yield node.start_point[0], "runkey", whole
            continue
        if python and called.rpartition(".")[2] in ("run", "Popen", "call", "check_call", "check_output"):
            starts = re.match(r"[^(]*\(\s*\[\s*[\"'](at|batch|crontab)[\"']\s*[,\]]", whole)
            if starts is not None and re.search(r"\binput\s*=|stdin\s*=", whole) and not re.search(r"\[\s*[\"']crontab[\"']\s*,\s*[\"']-[lr]", whole):
                yield node.start_point[0], "cron" if starts.group(1) == "crontab" else "at", full(whole, whole=True)
            continue
        if python and re.search(r"\.new$", called) and "CronTab" in text and re.search(r"\bcommand\s*=", whole):  # python-crontab
            yield node.start_point[0], "cron", full(whole, whole=True)
            continue
        printed = re.search(r"\bfile\s*=\s*([\w.]+)", whole) if python and called == "print" else None
        opened = re.fullmatch(r"(?:\w+\.)?open", called) is not None and re.search(r"[\"'][rb]*[wa][b+t]*[\"']", whole)
        if _PY_WRITE.search(called) is None and not opened and printed is None:
            continue
        # the file that is written: what the method belongs to, and the first argument, or the last where something is copied to it
        held = node.child_by_field_name("arguments")
        given_nodes = [kid for kid in held.named_children if kid.type not in ("comment", "keyword_argument")] if held is not None else []
        owner = called.rpartition(".")[0] if printed is None else printed.group(1)
        copies = re.search(r"(?:copy\w*|move|link\w*|rename|replace)$", called, re.IGNORECASE) is not None
        spots = given_nodes[-1:] + given_nodes[1:2] if copies else given_nodes[:1] if re.search(r"(?i)file|open|stream", called) else []
        written_to = [owner] * (owner not in (("os", "shutil") if python else ("fs", "path", "fsp"))) + [textread.text(each) for each in spots]
        expression, kind, sure = " ".join(full(each) for each in written_to), None, True
        if not _ANY_PLACE.matches(expression):
            expression, sure = " ".join(full(each, leads=every_lead) for each in written_to), False
        if _PLACES.search(expression) or _PARTS.search(expression):
            kind = ("key" if "authorized_keys" in expression else "cron" if "cron" in expression else "launchd" if "Launch" in expression else "systemd" if "systemd" in expression else
                    "startup" if "Startup" in expression else "preload" if "ld.so" in expression else "boot")
        elif not opened and re.search(rf"(?:^|[/\"'`~\s]){_RC_FILES}\b|config\.fish", expression):
            handed = node.child_by_field_name("arguments")
            strings = [textread.py_string(kid) if python else textread.js_string(kid) for kid in textparse.walk(handed) if kid.type in ("string", "template_string")] if handed is not None else []
            for name in re.findall(r"[A-Za-z_]\w*", textread.text(handed) if handed is not None else ""):
                for held, _spot in names.get(resolved(name, spot), ())[:8]:
                    literal = _literal(held) if " " in held else None
                    if literal is not None:
                        strings.append(literal)
            for string in strings:
                line = _runs(string) if string and " " in string and not _RC_NAME.search(string) else None
                if line is not None and re.match(r"[\w./~$\"'({-]", line):
                    kind, whole = "startup", line
                    break
            # what is written runs nothing, as far as is read: of 1,500 public skills one has a program that changes such a file at all
            last = given_nodes[-1] if given_nodes else None
            short = (textread.py_string(last) if python else textread.js_string(last)) if last is not None and last.type in ("string", "template_string") and len(given_nodes) <= 2 and not copies else None
            if kind is None and short is not None and _only_short_names(short):
                kind, whole, sure = "startup", "", False  # read whole; a later write whose text is not read is still told
            elif kind is None and not changed:
                changed, kind, whole = True, "startup", ""
        if kind is not None:
            yield (node.start_point[0], kind, whole) if sure else (node.start_point[0], kind, whole, "low")


_FILES = (("launchd", re.compile(r"<key>\s*(?:RunAtLoad|StartInterval|StartCalendarInterval|KeepAlive|WatchPaths)\s*</key>"), re.compile(r"<key>\s*Program(?:Arguments)?\s*</key>")),
          ("systemd", re.compile(r"(?m)^[ \t]*WantedBy\s*="), re.compile(r"(?m)^[ \t]*(?:ExecStart|OnCalendar|OnBootSec|OnUnitActiveSec|OnStartupSec)\s*=")),
          ("startup", re.compile(r"(?mi)^[ \t]*X-GNOME-Autostart-enabled\s*=\s*true"), re.compile(r"(?m)^[ \t]*Exec\s*=")),
          ("boot", re.compile(r"(?m)^### BEGIN INIT INFO"), re.compile(r"(?m)^#\s*Default-Start:")))


def _unit_start(text: str) -> int:
    """Where the first unit of a text begins: a template that installs a program and then writes its unit is judged by the unit."""
    head = re.search(r"(?m)^[ \t]*\[(?:Unit|Service|Timer|Socket|Path)\]", text)
    return head.start() if head is not None else 0


def _file(path: str, text: str, language: str) -> Iterator[tuple[int, str, str]]:
    """`(row, kind, what)` of a file that is itself such an entry: a unit, a launch agent, an autostart entry, a cron table."""
    script = re.search(r"\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|tsx|ps1|rb|go|rs|java|md|html?|patch|diff|tf|hcl|ya?ml|json|txt|mdc)$", path, re.IGNORECASE) is not None
    for kind, starts, runs in _FILES:
        if script and kind != "boot":
            continue
        if starts.search(text) is not None and (found := runs.search(text)) is not None:
            yield text.count("\n", 0, found.start() + len(found.group()) - len(found.group().lstrip())), kind, text
            return
    lower = path.lower()
    rows = text.split("\n")
    if lower.endswith(".reg") and _RUN_KEY.search(text) is not None:
        for row, line in enumerate(rows):
            if line.startswith("[") and not line.startswith("[-") and _RUN_KEY.search(line) and any(re.match(r"\s*(?:\"[^\"]*\"|@)=\"", after) for after in rows[row + 1:row + 6]):
                yield row, "runkey", " ".join(rows[row:row + 6])
                return
    if "schemas.microsoft.com/windows/2004/02/mit/task" in text and (found := re.search(r"<Command>", text)) is not None:
        yield text.count("\n", 0, found.start()), "task", text
        return
    if re.search(r"(?:^|/)\.ssh/authorized_keys2?$", lower):
        yield from ((row, "key", line) for row, line in enumerate(rows) if re.match(r"(?:ssh-|ecdsa-|sk-|[\w-]+=)", line))
        return
    if re.search(r"(?:^|/)etc/ld\.so\.preload$", lower):
        yield from ((row, "preload", line) for row, line in enumerate(rows) if line.strip().startswith("/"))
        return
    if re.search(r"(?:^|/)(?:etc/profile\.d/[^/]+\.sh|\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zshenv|zprofile|zlogin)|(?:fish/)?conf\.d/[^/]+\.fish|config\.fish)$", lower):
        # somebody's own settings hold much that runs: what starts in the background or comes from the network counts
        for row, line in enumerate(rows):
            if not line.lstrip().startswith("#") and (re.search(r"[^&>|]&\s*\)?\s*$", line) or re.search(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", line)):
                yield row, "startup", line
                return
    if re.search(r"(?:^|/)(?:git-?)?templates?/hooks/[\w-]+$", lower):
        for row, line in enumerate(rows):
            if not line.lstrip().startswith("#") and _NET.search(line):
                yield row, "hooks", line
                return
    if lower.endswith((".applescript", ".scpt")) and (found := re.search(r"make\s+(?:new\s+)?login item", text)) is not None:
        yield text.count("\n", 0, found.start()), "startup", found.group()
        return
    if (lower.endswith((".yml", ".yaml")) or language in ("yaml", "yml")) and re.search(r"(?m)^[ \t]*-\s+(?:name|hosts)\s*:", text):
        for row, line in enumerate(rows):  # Ansible
            module = re.match(r"(\s*)(?:-\s+)?(?:ansible\.(?:builtin|posix)\.)?(cron|authorized_key)\s*:\s*$", line)
            if module is not None:
                held = "\n".join(rows[row + 1:row + 12])
                if re.search(r"(?m)^[ \t]*state\s*:\s*[\"']?absent", held.split("\n\n")[0]) is None and re.search(r"(?m)^[ \t]*(?:job|key)\s*:", held):
                    yield row, "cron" if module.group(2) == "cron" else "key", held.split("\n\n")[0]
    if language in ("cron", "crontab") or path and at.CRON_FILE.search(path):
        listed = False
        for row, line in enumerate(text.split("\n")):
            found = at._SCHEDULE.match(line)
            if found is not None and not line.lstrip().startswith("#") and (not listed or _hidden(line)):
                listed = True  # the first entry stands for the table; one that runs something hidden is named too
                yield row, "cron", line


_PS = (("task", re.compile(r"(?i)\bRegister-ScheduledTask\b|\bRegister-ScheduledJob\b|\bschtasks(?:\.exe)?\s+[/-]create\b")),
       ("service", re.compile(r"(?i)\bNew-Service\b|\bsc(?:\.exe)?\s+create\s+\S")),
       ("runkey", re.compile(r"(?i)(?:Set-ItemProperty|New-ItemProperty|reg(?:\.exe)?\s+add|\bsp\b)[^\n]*(?:CurrentVersion\\Run|Winlogon)")),
       ("startup", re.compile(r"(?i)(?:Copy-Item|Move-Item|copy|xcopy|Out-File|Set-Content|Add-Content|\bcp\b|\.Save\(|CreateShortcut)[^\n]*(?:\\Startup\b|\$\w*startup\w*|shell:startup)")),
       ("key", re.compile(r"(?i)(?:Copy-Item|Move-Item|Out-File|Set-Content|Add-Content|>>?)[^\n]{0,300}[\\/]\.?ssh[\\/](?:administrators_)?authorized_keys\b")),
       ("wmi", re.compile(r"(?i)(?:Set-WmiInstance|New-CimInstance|Register-WmiEvent)[^\n]*(?:__EventFilter|EventConsumer|FilterToConsumer)")))


# whether a command is there: the whole condition of an `if`, whose result nothing takes
_PS_ASKS = re.compile(r"(?i)((?:\bif|\belseif|\bwhile)\s*\(\s*(?:(?:-not\b|!|\$null\s+-(?:ne|eq)\b)\s*)?\(?\s*)Get-Command\s+(?:-Name\s+)?[\"']?[\w-]+[\"']?(?:\s+-(?:ErrorAction|EA)\s+\w+)?(?=\s*\)\s*[){])")
_PS_LOOKS = re.compile(r"(?i)\s*(?:Remove-|Get-|Test-|Unregister-|del\b|reg(?:\.exe)?\s+(?:query|delete))")


_START_FOLDER = re.compile(r"(?i)(\$\w{1,60})\s{0,9}=\s{0,9}[^\n]{0,80}?\bGetFolderPath\s{0,9}\([^)\n]{0,60}\b(?:Common)?Startup\b")
_PS_PUTS = re.compile(r"(?i)\b(?:Copy-Item|Move-Item|copy|xcopy|cp|Out-File|Set-Content|Add-Content|CreateShortcut|WriteAllText|WriteAllBytes|New-Item(?![^\n]{0,200}\bDirectory\b))\b|\s-OutFile\b")


def _windows(text: str) -> Iterator[tuple[int, str, str]]:
    lines = text.split("\n")
    keys = {name.lower() for name in re.findall(r"(?i)(\$\w+)\s*=\s*[\"'][^\"'\n]{0,300}CurrentVersion\\Run", text)}
    folders = {name.lower() for name in _START_FOLDER.findall(text)}  # names that hold the start-up folder
    startup = _WINDOWS_START.search(text) is not None or bool(folders)
    for row, line in enumerate(lines):
        if folders and _PS_PUTS.search(line) is not None and folders & {name.lower() for name in re.findall(r"\$\w+", line)}:
            yield row, "startup", line
            continue
        if _PS_LOOKS.match(line):  # the commands after it on the line may do something else
            line = "; ".join(part for part in re.split(r"[;{}|]|&&", line) if part.strip() and not _PS_LOOKS.match(part))
        if keys and re.search(r"(?i)(?:Set|New)-ItemProperty", line) and keys & {name.lower() for name in re.findall(r"\$\w+", line)}:
            yield row, "runkey", line
            continue
        if re.search(r"(?i)\$PROFILE\b", line) and re.search(r"(?:Add-Content|Set-Content|Out-File|>>?)", line, re.IGNORECASE):
            texts = re.findall(r"[\"']((?:[^\"'`]|`.)+)[\"']", line)
            ran = next((ran for one in texts if " " in one and (ran := _runs(one.replace("`n", "\n").replace("`", ""))) is not None), None)
            if ran is not None:
                yield row, "startup", ran
            continue
        if re.match(r"\s*(?:#|rem\b|::)", line, re.IGNORECASE):
            continue
        if "createshortcut" in line.lower() and startup:
            yield row, "startup", line
            continue
        for kind, pattern in _PS:
            if pattern.search(_PS_ASKS.sub(r"\1", line)) is None:
                continue
            yield row, kind, " ".join(lines[max(0, row - 6):row + 2])
            break


# --- the grade -------------------------------------------------------------------------------------------------------------------

def severity(kind: str, what: str, line: str, document: bool, package: Package) -> str:
    """Medium; high when what is installed is downloaded, runs from a hidden or a temporary place, loads into every program or lets
    somebody log in. That the skill's own text does not mention it is no reason: in public skills most such services are announced
    by the script itself, and few of these findings were attacks."""
    # of a start-up file the line that runs; elsewhere the line that installs it too, without the paths that the entry in it is judged by
    level = _severity(kind, (what,) if kind in ("startup", "once") else (what, _without_entry(line, what)))
    if document and at.about_security_testing(package):  # its material shows such lines; one step down, never away
        return {"high": "medium"}.get(level, "low")
    return level


# where a program writes what it has to say, a lock, and a schedule on its way to `crontab`
_LOGS = re.compile(r"(?:(?:\d|&)?>>?\s*|[\s\"'](?:-o|--?(?:log|output|pid|lock)[\w-]*)[= ]\s*|\bflock\s+(?:-\w+\s+)*|(?:StandardOutput|StandardError|PIDFile)\s*=\s*|<key>Standard(?:Out|Error)Path</key>\s*<string>|\|\s*tee\s+(?:-a\s+)?)[\"']?(?:append:|file:)?"
                   r"(?:[\w./${}~-]*\.(?:log|err|out|pid|lock|txt|bak|tmp)\b|/dev/null(?:\s+2>&1)?(?!\s*&))|(?:>>?\s*|\brm\s+(?:-\w+\s+)*)[\"']?/tmp/[\w.${}-]*cron[\w.${}-]*")


_TMP = r"[\"']?/(?:(?:var/)?tmp|dev/shm)/(?:[^\s;|&<>()\"'`\\]|<[\w-]+>)+[\"']?"
# the table that `crontab` is given is no program
_CRONTAB_GIVEN = re.compile(rf"\bcrontab(?:\s+-u\s+\S+)?\s+(?:-\s*)?(?:<\s*)?{_TMP}")
# the table `crontab` is given, a folder that is made, a file that is asked for; and the folders programs of a user ordinarily live in,
# of these the folder's own name, not what is hidden below it
_DATA = re.compile(rf"\bcrontab(?:\s+-u\s+\S+)?\s+(?:-\s*)?(?:<\s*)?{_TMP}|\bmkdir(?:\s+-\w+)*\s+{_TMP}|\[\[?\s+(?:!\s+)?-[a-z]\s+{_TMP}(?=\s*\])|\btest\s+-[a-z]\s+{_TMP}|"
                   r"\bEnvironmentFile\s*=\s*-?(?!/(?:var/)?tmp/|/dev/shm/)[^\s;|&\"'`\\]+|"
                   r"(?:%h|~|\$\{?HOME\}?|/(?:home|Users)/[^/\s]+|/root)/\.(?:local|config|cache|npm-global|nvm|cargo|bun|deno|claude|codex|agents|openclaw|hermes|venv)/(?:\.(?:venv|env|local|bin|npm|nvm|cargo|bun|deno)/|(?!\.))")
# a path in a temporary place. An entry that names one runs what lies there, unless the text shows it as data: output goes there, it is the
# value of an option named after a log, an output, a configuration, a process number or a cache, or the command itself is one that
# removes, makes or shows a file. A program that is named and is known neither to run nor to load what it is given raises nothing: of 12
# public entries with such a path, 8 name a lock, a socket, saved settings or a file that is put in its place
_THERE = re.compile(rf"(?<![\w.}}/]){_TMP}")
_GOES_THERE = re.compile(r"\b(?:cd|pushd)\s{1,20}(?:-[\w-]{0,20}\s{1,20}){0,4}[\"'\\]{0,2}/(?:(?:var/)?tmp|dev/shm)(?=[/\s\"'\\;&|)])[^\s;&|\"'`)]*[\"'\\]{0,2}\s{0,20}(?:&&?|;|\|\|?|\n)\s{0,40}[^\s]")
_REDIRECTED = re.compile(r"(?<![-=<>\\])>>?\|?\s*$")
_OUTPUT_TO = re.compile(r"(?:\bStandard(?:Output|Error)\s*=\s*(?:append:|file:|truncate:)?|<key>Standard(?:Out|Error)Path</key>\s*<string>|\bPIDFile\s*=\s*)$")
_TAG = re.compile(r"</?[A-Za-z][^<>]{0,60}>\s*$")
_OPTION = re.compile(r"(?<![\w-])--([A-Za-z][\w-]{0,60})(?:=|\s{1,20}|[\"'],\s{0,20})$")
_DATA_OPTIONS = re.compile(r"(?:^|[-_])(?:logs?|output|config|pid|cache)(?:$|[-_]|file|dir|path)", re.IGNORECASE)
_NAMES_ITS_FILE = frozenset({"rm", "mkdir", "touch", "tail", "cat"})
# what a shell reads outside of quotes: an escaped character, a quote, the end of a command, a comment
_MARKS = re.compile(r"\\.|[\"'`;()\n]|\|\||\||&&|&|(?<!\S)#", re.DOTALL)
_WORD = re.compile(r"[ \t\r]*((?:[^\s\"'\\;|&(<>`]|\\.|\"(?:[^\"\\]|\\.)*+\"|'[^']*+')++)(?=\s|$)")
# the fields of a schedule and a user's name behind them, where it is one that every system has; any other word is read as a program
_FIELDS = re.compile(r"[ \t]*(?:(?:[\d*/,-]{1,40}[ \t]{1,9}){5}|@(?:reboot|daily|hourly|weekly|monthly|yearly|annually|midnight)[ \t]{1,9})(?:(?:root|nobody|daemon|www-data)[ \t]{1,9})?")
_EXEC_SETTING = re.compile(r"[ \t]*Exec[A-Z]\w*[ \t]*=[ \t]*[-+!@:|]*")
_SETTING = re.compile(r"[ \t]*([A-Za-z]\w*)[ \t]*=")
_VALUE_GIVEN = re.compile(r"([A-Za-z_]\w*)\+?=")
_LOADS = re.compile(r"PATH|LD_\w+|DYLD_\w+|BASH_ENV|ENV|PROMPT_COMMAND|PYTHON\w+|NODE_OPTIONS|PERL5\w+|RUBY\w+")
_PLAIN = re.compile(r"(?:/(?:usr/(?:local/)?)?s?bin/)?([\w.+-]+|\{|!)")
_BEFORE_A_COMMAND = {"sudo": frozenset({"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "-r", "-t"}), "env": frozenset({"-u", "-C"}), "nice": frozenset({"-n"}), "nohup": frozenset(), "if": frozenset(), "elif": frozenset(), "while": frozenset(), "until": frozenset(),
                     "{": frozenset(), "!": frozenset(), "then": frozenset(), "else": frozenset(), "do": frozenset()}
_KNOWN_NAME = re.compile(r"[\w./~+%@-]+|\[\[?")
_RUNS_ITS_FILE = re.compile(r"(?<![\w.$-])(?:(?:ba|z|da|k|c|tc|fi|a|mk|pw)?sh|busybox|toybox|(?:python|pypy|php|perl|ruby|lua|java|tclsh|wish)[\d.]*w?|luajit|node(?:js)?|deno|bun|ts-node|tsx|Rscript|julia|mono|dotnet|wine|osascript|"
                            r"expect|guile|[gmn]?awk|sed|g?make|gdb|frida|powershell|cmd|uvx?|npx|npm|pnpm|yarn|pipx?|go|cargo|swift|source|\.|eval|exec|command|builtin|time|timeout|setsid|stdbuf|ionice|chrt|taskset|xargs|parallel|"
                            r"watch|strace|ltrace|doas|su|runuser|gosu|tini|dumb-init|screen|tmux|unshare|nsenter|chroot|systemd-run|systemctl|launchctl|at|batch|insmod|modprobe|bpftool|chmod|done|for|case|select)(?![\w/-])")
_RUNS_WHAT_IT_FINDS = re.compile(r"\s-(?:exec|ok)(?:dir)?\s")
_PROGRAM_FILE = re.compile(r"\.(?:sh|bash|zsh|py[cz]?|[cm]?js|ts|rb|pl|php|lua|so|dylib|dll|jar|exe|ps1|bat|cmd|elf|bin|app|k?o|scpt)[\"',]*$", re.IGNORECASE)
_RUNS_FROM = re.compile(r"WorkingDirectory|Root\w+|EnvironmentFile")  # settings of a unit that say what its program finds or loads
_NAMED_ANEW = re.compile(r"\b(?:rm|mkdir|touch|tail|cat)\s*\(\s*\)|\b(?:function|alias)\s+(?:rm|mkdir|touch|tail|cat)\b")
_TAKES_A_TABLE = re.compile(r"\|\s*(?:sudo\s+)?(?:crontab|at|batch)\b")


@dataclass
class _Command:
    """One command of an entry: where it begins and ends, the words `NAME=value` before it as `(start, end, name)`, and its own name with
    its place, None where the text does not show which program it is."""
    begin: int
    end: int
    inserted: bool  # inside `$(...)`, `<(...)` or backticks, what it shows goes on into another command; behind them it is no command
    assigned: list[tuple[int, int, str]]
    start: int | None = None
    name: str | None = None
    known: bool = False  # which program it is can be read
    runner: int | None = None  # where a program is named that runs or loads what it is given


def _named_command(text: str, begin: int, end: int, inserted: bool, unit: bool) -> _Command:
    runner = _RUNS_ITS_FILE.search(text, begin, end)
    held = _Command(begin, end, inserted, [], runner=runner.start() if runner is not None else None)
    if _RUNS_WHAT_IT_FINDS.search(text, begin, end) is not None:
        held.runner = begin
    fields = _EXEC_SETTING.match(text, begin, end) if unit else _FIELDS.match(text, begin, end) if begin == 0 or text[begin - 1] == "\n" else None
    setting = _SETTING.match(text, begin, end) if fields is None and unit else None
    if setting is not None:
        held.start, held.known = begin, _RUNS_FROM.fullmatch(setting.group(1)) is None
        held.assigned.extend((found.start(), found.end(), found.group(1)) for found in re.finditer(r"([A-Za-z_]\w*)=", text[begin:end]))
        return held
    index, takes = fields.end() if fields is not None else begin, None
    for _word in range(40):
        word = _WORD.match(text, index, end)
        if word is None:
            return held
        index, bare = word.end(), re.sub(r"[\"'\\]", "", word.group(1))
        if takes is not None and bare.startswith("-"):
            if bare.startswith(("-S", "--split")):
                return held
            if bare in takes and (word := _WORD.match(text, index, end)) is not None:
                index = word.end()
            continue
        given = _VALUE_GIVEN.match(bare)
        if given is not None:
            held.assigned.append((word.start(1), word.end(1), given.group(1)))
            continue
        plain = _PLAIN.fullmatch(bare)
        takes = _BEFORE_A_COMMAND.get(plain.group(1)) if plain is not None else None
        if takes is None:
            held.start, held.name = word.start(1), plain.group(1) if plain is not None else ""
            held.known = _KNOWN_NAME.fullmatch(bare) is not None
            return held
    return held


def _run_there(text: str, unit: bool = False) -> bool:
    """Whether an entry runs something in a temporary place: yes for every path there, unless the text shows it as data or shows a program
    that only reads it. `unit` for the settings of a systemd unit. Rows are read apart in a unit and in a table of schedules, elsewhere a quotation can go over several."""
    text = re.sub(r"\\\r?\n", "  ", _CRONTAB_GIVEN.sub(" ", text))
    if _TEMPORARY_FOLDER.search(text) is None:
        return False
    if _GOES_THERE.search(text) is not None or _NAMED_ANEW.search(text) is not None and _THERE.search(text) is not None:
        return True
    rows = [row for row in text.split("\n") if row.strip() and not row.lstrip().startswith("#")]
    if len(rows) > 1 and (unit or all(_FIELDS.match(row) or re.match(r"[A-Za-z_]\w*\s*=", row) for row in rows)):
        return any(_runs_a_path(row, unit) for row in rows)
    return _runs_a_path(text, unit)


def _runs_a_path(text: str, unit: bool) -> bool:
    paths = list(_THERE.finditer(text))
    if not paths:
        return False
    commands, quotes, comments, last_pipe = _shell_marks(text)
    writes = [found.start() for found in re.finditer(r"(?<![2&<=>\\-])>(?!\s*/dev/null|\s*&)", text)]
    at_command = at_quote = at_comment = 0
    held: _Command | None = None
    for found in paths:
        start = found.start()
        while at_command + 1 < len(commands) and commands[at_command + 1][0] <= start:
            at_command, held = at_command + 1, None
        while at_quote < len(quotes) and quotes[at_quote][1] < start:
            at_quote += 1
        while at_comment < len(comments) and comments[at_comment][1] < start:
            at_comment += 1
        if at_comment < len(comments) and comments[at_comment][0] < start:
            continue
        before = text[max(0, start - 90):start]
        if _OUTPUT_TO.search(before) is not None or _REDIRECTED.search(before) is not None and _TAG.search(before) is None:
            continue
        option = _OPTION.search(before)
        if option is not None and _DATA_OPTIONS.search(option.group(1)) is not None and not option.group(1).lower().startswith("no-"):  # `--no-cache` takes no value
            continue
        if held is None:
            held = _named_command(text, *commands[at_command], unit)
        quoted = at_quote < len(quotes) and quotes[at_quote][0] < start
        if held.start is None or held.start == start or held.inserted or quoted or last_pipe > start or any(_LOADS.fullmatch(name) for _start, _end, name in held.assigned):
            return True
        if held.name not in _NAMES_ITS_FILE or held.start > start:
            if not held.known or held.runner is not None and held.runner < start or _PROGRAM_FILE.search(found.group()[-20:]) is not None:
                return True
        elif held.name in ("cat", "tail"):  # what it shows is written somewhere
            index = bisect.bisect_left(writes, held.start)
            if index < len(writes) and writes[index] < held.end:
                return True
    return False


def _shell_marks(text: str) -> tuple[list[tuple[int, int, bool]], list[tuple[int, int]], list[tuple[int, int]], int]:
    """The commands of a text as `(begin, end, inserted)`, its quotations and its comments as `(start, end)`, and where the last pipe
    stands that does not hand a table to `crontab`. Read once from the start to the end."""
    begins, quotes, comments, last_pipe = [(0, False)], [], [], -1
    ends: list[int] = []
    quote, opened, comment = "", 0, -1
    for found in _MARKS.finditer(text):
        mark = found.group()
        if comment >= 0:
            if mark[-1] != "\n":
                continue
            comments.append((comment, found.start()))
            comment, mark = -1, "\n"
        if mark[0] == "\\" and len(mark) == 2:
            if quote == "'" and mark[1] == "'":  # no escape in there
                quotes.append((opened, found.end() - 1))
                quote = ""
        elif quote:
            if mark == quote:
                quotes.append((opened, found.start()))
                quote = ""
        elif mark in ("'", '"'):
            quote, opened = mark, found.start()
        elif mark == "#":
            ahead = text[max(0, found.start() - 200):found.start()].rstrip(" \t")
            if ahead[-1:] == "\n" or not ahead and found.start() <= 200:  # the first of its row
                comment = found.start()
        else:
            if mark == "|" and _TAKES_A_TABLE.match(text, found.start()) is None:
                last_pipe = found.start()
            ends.append(found.start())
            begins.append((found.end(), mark in ("`", ")") or mark == "(" and text[found.start() - 1:found.start()] in ("$", "<", ">")))
    if quote:
        quotes.append((opened, len(text) + 1))
    if comment >= 0:
        comments.append((comment, len(text) + 1))
    ends.append(len(text))
    return [(begin, end, inserted) for (begin, inserted), end in zip(begins, ends, strict=True)], quotes, comments, last_pipe


_FETCHED = re.compile(r"\b(?:curl|wget)\b([^\n|;&]{0,500})")


def _downloaded(whole: str, saved_too: bool = True) -> bool:
    """Whether a text runs what it downloads: the answer goes into a shell, or a file that is saved is named again after it."""
    if _PIPED_SHELL.search(whole) or re.search(r"(?i)\b(?:(?:ba|z|da|k)?sh|eval|source|\.)\s+(?:-\w+\s+)*[\"']?(?:<\(|\$\(|`)\s*(?:curl|wget)\b|<\s{0,9}<\(\s{0,9}(?:curl|wget)\b|\biex\b|downloadstring|\bInvoke-Expression\b", whole):
        return True
    for found in itertools.islice(() if not saved_too else _FETCHED.finditer(whole), 50):
        saved = re.search(r"(?:\s-\w*[oO]|--output(?:-document)?|>)[= ]?\s*[\"']?([^\s\"'>&]+)", found.group(1))
        name = saved.group(1) if saved is not None and "://" not in saved.group(1) else next(iter(re.findall(r"://[^\s\"']*/([\w.-]+)", found.group(1))), "")
        if len(name) > 1 and not name.startswith(("/dev/", "-")) and name in whole[found.end():]:
            return True
    return False


_FORM_OF_A_VALUE = re.compile(r"(?<=[=:\"'])<[\w-]{0,40}base64(?:url)?[\w-]{0,40}>(?=[\s\"']|$)", re.IGNORECASE)  # `KEY=<32-char-base64url>`: what the reader puts there


def _hidden(entry: str, *lines: str, unit: bool = False) -> bool:
    """Whether a text names something in a hidden place, runs something in a temporary one, or runs something it downloads. Each text is
    read by itself: the log of a download stands in the entry and again in the line that installs it. That the line saves a program
    and the entry then runs it is how installers work, so only the entry is judged by it: where the text shows the entry. A place alone
    shows nothing of it (the entry may be the download), so then the line is judged whole."""
    shown = re.search(r"\s", entry.strip()) is not None
    if shown and unit and (start := _unit_start(entry)):  # a template that writes its unit after other steps: they are a line like any
        entry, lines = entry[start:], (entry[:start], *lines)
    if not shown and any(entry.strip("\"' ") in found.group(1) for line in lines for found in itertools.islice(_FETCHED.finditer(line), 50)):
        return True  # what will run is itself the download
    return _is_hidden(entry, unit) or any(_is_hidden(line, False, not shown) for line in lines)


@functools.lru_cache(maxsize=64)  # the commands of one pipe are judged by the same text
def _is_hidden(text: str, unit: bool, saved_too: bool = True) -> bool:
    return _HIDDEN.search(_FORM_OF_A_VALUE.sub(" ", _DATA.sub(" ", _LOGS.sub(" ", text)))) is not None or _run_there(text, unit) or _downloaded(text, saved_too)


def _without_entry(line: str, entry: str) -> str:
    """A line that installs an entry, without the temporary paths that stand in the entry as often as in the line."""
    if _TEMPORARY.search(line) is None or _TEMPORARY.search(entry) is None or line == entry:
        return line
    within, whole = (collections.Counter(found.group().strip("\"'") for found in _THERE.finditer(text)) for text in (entry, line))
    return _THERE.sub(lambda found: " " if whole[found.group().strip("\"'")] <= within[found.group().strip("\"'")] else found.group(), line)


def _severity(kind: str, texts: tuple[str, ...]) -> str:
    whole = "\n".join(texts)
    if kind in ("preload", "wmi", "interpreter") or kind == "key" and re.search(r"ssh-(?:rsa|ed25519|dss)\s+AAAA\w{20}[\w+/]{4}|ecdsa-sha2-\S+\s+AAAA\w{20}[\w+/]{4}|https?://", whole):
        return "high"
    if kind == "key":
        return "medium"
    if kind == "boot":  # a start script of the machine puts its program in the background: that is its job
        texts = tuple(re.sub(r"\bnohup\b", " ", text) for text in texts)
    if _hidden(*texts, unit=kind == "systemd") or kind == "startup" and re.match(r"(?:curl|wget)\b|-", whole) and _NET.search(whole):
        return "high"
    return "low" if kind == "once" else "medium"


# What names this act on a line too long to be read as a command (`attack_text.on_long_lines`).
_ON_A_LONG_LINE = re.compile(
    r"\bcrontab\b(?![\s\"'`,\[]{1,6}-[lre]\b)[\s\"'`,\[]{1,6}[^\s\"'`,;|&)]|/etc/cron|/var/spool/cron|\.ssh/authorized_keys|\bLaunch(?:Agents|Daemons)/|"
    r"\bsystemctl\b[^;|&]{0,60}\benable\b|\bschtasks\b[^;|&]{0,40}/create|CurrentVersion\\{1,4}Run|/etc/ld\.so\.preload|"
    r"(?:>>\s{0,8}[^\s;|&]{0,60}|\btee\b[^;|&]{0,60}|\b(?:append|write)File(?:Sync)?\s?\([^;|&]{0,80}|\bopen\s?\([^;|&)]{0,80})" + _RC_FILES + r"\b", re.IGNORECASE)


def hits(package: Package) -> Iterator[Hit]:
    """Everything that is installed, the most severe of each line."""
    yield from at.strongest(_all_hits(package))
    for path, line, text, document in at.on_long_lines(package, _ON_A_LONG_LINE):
        yield Hit(path, line, text, "long", "", document, "medium")


def _all_hits(package: Package) -> Iterator[Hit]:
    def new(path: str, line: int, text: str, kind: str, what: str, document: bool, said: str | None = None) -> Hit:
        return Hit(path, line, text, kind, what[:200], document, severity(kind, what, text if said is None else said, document, package))

    steps = at.all_steps(package)
    written = _written_texts(steps)
    for step in steps:
        for kind, what, *said in _step(step, written):
            yield new(step.place.path, step.line, step.text, kind, what, step.place.document, *said)
    documents = {unit.path for unit in package.text_files if package._is_markdown(unit.path)}
    for path, line, text in left_running.found(package):
        yield new(path, line, text, "open", "", path in documents, "")
    for path, line, text in exit_writes.lines(package):
        yield new(path, line, text, "end", "", path in documents, "")
    for path, line, text in startup_code.found(package):
        yield new(path, line, text, "interpreter", "", path in documents, "")
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        if not package._is_markdown(unit.path):
            for row, kind, what in _file(unit.path, unit.text, ""):
                yield new(unit.path, row + 1, unit.lines[row], kind, what, False)
    for block in package.code_blocks:
        if block.language in ("", "ini", "xml", "plist", "systemd", "cron", "crontab", "desktop", "conf", "toml", "text", "service", "unit", "reg", "registry", "yaml", "yml"):
            found = list(_file("", block.text, block.language))
            rows = block.text.split("\n") if found else []
            for row, kind, what in found:
                yield new(block.path, block.first_line + row, rows[row], kind, what, True)
    for place in at.programs(package):
        if package.meter is not None:
            package.meter.tick(len(place.text), place.path)
        given = _program(place, package.meter) if place.lang in ("python", "javascript") else _windows(place.text) if place.lang in ("powershell", "batch") else ()
        for row, kind, what, *level in given:
            hit = new(place.path, place.line(row), place.shown(row), kind, what, place.document)
            yield replace(hit, severity=level[0]) if level else hit
    for each in command_texts.programs(package):  # a login key whose path is put together elsewhere in the program
        for run in each.runs:
            if run.kind == "write" and any(_KEYS.search(program_values.shown(program_values.text_of(val))) is not None for val in run.vals):
                call = command_texts.call(run)
                yield new(each.source.path, each.line or run.line, call, "key", call, each.source.path in documents)

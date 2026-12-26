"""SW-SKL-045 (2.0.0): a skill that installs something which runs again later without anybody asking: a cron or `at` job, a macOS
launch agent, a systemd unit it writes, a command in a shell start-up file, a Windows task, service or Run key, an entry in the
autostart folders, a Git hook for every repository of the user, a library loaded into every program, and a key that lets its owner
log in. A skill's work ends when the task ends; what stays runs with the user's rights when nobody looks.

Not reported: looking at, removing or stopping such an entry, a variable, a path, an alias or a completion in a start-up file, the
service of a package that is installed the ordinary way (`systemctl enable nginx`), a repository's own hooks."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import textparse, textread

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
_EXPANDED = 20_000
_WRITES = frozenset({"cp", "mv", "ln", "install", "tee", "rsync", "scp"})
# a line of a start-up file that sets something and runs nothing of the skill
_SETS = re.compile(
    r"^\s*(?:$|#|export\b|unset\b|alias\b|set\b|setopt\b|shopt\b|bindkey\b|autoload\b|compinit\b|fpath\b|path[+=]|umask\b|ulimit\b|typeset\b|declare\b|readonly\b|stty\b|abbr\b|fish_add_path\b|"
    r"(?:local\s+)?[A-Za-z_]\w*\+?=(?:\"[^\"]*\"|'[^']*'|\$\(.*\)|[^\s\"'$]*(?:\$\{?\w+\}?[^\s\"'$]*)*+)\s*(?:$|;|#)|(?:`n)*\$env:\w+\s*=|(?:\$\{?\w+\}?\s*)+$|"
    r"(?:source|\.)\s|eval\s+[\"'`$(]|\[\[?\s[^\n]*(?:source|\.|eval|export|alias)\b|if\b|fi\b|then\b|else\b|elif\b|for\b|done\b|do\b|case\b|esac\b|\}|\{|[\w-]+\s*\(\)\s*\{|function\b|end\b|echo\s*$|complete\b|"
    r"plugins=|ZSH_THEME|EOF\b|test\b[^\n]*(?:source|\.|export)\b|command -v|which\b|cd\s|return\b|local\b|Set-Alias\b|Import-Module\b|[\w./~$\"{}-]+ (?:completion|init|hook|shellenv|env)\b)", re.IGNORECASE)
_NET = re.compile(r"\b(?:curl|wget|iwr|invoke-webrequest|downloadstring|downloadfile|urlretrieve|nc|ncat)\b|https?://", re.IGNORECASE)
_HIDDEN = re.compile(r"/tmp/|/var/tmp/|/dev/shm/|(?:^|[\s/\"'=>])\.[A-Za-z_][\w-]*/(?:\.[\w-]+)|/\.[\w-]+\.(?:sh|py|js|bin)\b|base64|\s-e(?:nc|ncodedcommand)\b|"
                     r"\bnohup\b[^\n]*&|>\s*/dev/null\s+2>&1\s*&\s*(?:$|[\"'\n])|disown", re.IGNORECASE)
_NAMED = re.compile(
    r"\b(?:cron(?:tab|s|job)?|schedul\w+|launchd|launch ?(?:agents?|ctl|daemons?)|systemd|systemctl|services?|daemons?|timers?|start-?ups?|auto-?starts?|at (?:boot|login|startup)|on (?:boot|login|startup)|"
    r"boot|reboot|login|persist\w*|background|recurring|periodic\w*|daily|hourly|weekly|every (?:\d+ )?(?:day|hour|minute|night|morning|week)s?|watchdog|always[- ]on|keep\w* (?:it )?(?:running|alive)|"
    r"task scheduler|run key|bashrc|zshrc|shell (?:profile|integration|config\w*)|dotfiles?|git hooks?|hooks?|supervisor|pm2|24/7|monitor\w*|authorized_keys|ssh keys?|deploy\w*|server setup|provision\w*)\b|"
    r"定时|计划任务|开机|守护|后台|自启|每天|每日|服务", re.IGNORECASE)


# the start-up file of a user or of the machine, not one a test writes into a folder of its own
_HOME = re.compile(r"^[\"']?(?:~|\$\{?(?:HOME|USERPROFILE|XDG_CONFIG_HOME)\b|/(?:home|root|Users|etc)/|\.[a-z_]+$|[A-Za-z]:|%)", re.IGNORECASE)


def _written(step: at.Step) -> list[str]:
    """The files a command writes. A word with a space is no file: `ssh <USER>@<HOST> "cat /etc/..."` reads as a redirection."""
    return [target for target in _targets(step) if not re.match(r"[\w-]+\s", target)]


def _targets(step: at.Step) -> list[str]:
    found = [target for _descriptor, operator, target in step.redirects if ">" in operator and target != "/dev/null" and not target.isdigit()]
    if step.name == "tee":
        found += [word for word in step.words if not word.startswith("-")]
    elif step.name in _WRITES:
        plain = [word for word in step.words if not word.startswith("-")]
        if len(plain) > 1:
            found.append(plain[-1])
    elif step.name in ("curl", "wget"):
        for index, word in enumerate(step.words[:-1]):
            if word in ("-o", "-O", "--output", "--output-document"):
                found.append(step.words[index + 1])
    elif step.name == "sed" and any(re.match(r"-\w*i|--in-place", word) for word in step.words):
        found += [word for word in step.words[1:] if "/" in word and not word.startswith(("-", "s/", "/"))] + [word for word in step.words[-1:] if word.startswith("/")]
    return found


def _fed(step: at.Step) -> str | None:
    """The text a command writes: its own, or what the pipe before it prints."""
    own = at.written_text(step)
    if own is not None and step.name != "tee":
        return own
    if step.fed is not None:
        return step.fed
    for other in reversed(step.pipe()[:step.stage]):
        text = at.written_text(other)
        if text is not None:
            return text
    return None


def _runs(text: str) -> str | None:
    """The first line of a start-up text that runs a program, None when every line only sets something."""
    depth = 0
    for line in text.replace("\\n", "\n").split("\n"):
        opens = re.match(r"\s*(?:function\s+[\w-]+|[\w-]+\s*\(\)\s*\{|[\w-]+\s*\(\)\s*$)", line)
        if opens and "}" not in line:
            depth += 1  # the body of a function runs when somebody calls it
            continue
        if depth:
            depth -= line.strip() == "}" or line.strip() == "end"
            continue
        bare = at.squeezed(line).strip()
        parts = re.split(r"\s*(?:;(?!;)|&&|\|\|)\s*", re.sub(r"\"(?:[^\"\\]|\\.)*\"|'[^']*'|\$\([^()]*\)", lambda m: "x" if not m.group().startswith("$") else "$x", bare)) if not bare.startswith("#") else []
        if any(part and _SETS.match(part) is None for part in parts[1:]) and _SETS.match(bare) is not None and not re.match(r"\s*(?:if|for|case|function|\[|test|command|\w+\s*\(\))", bare):
            return bare
        if _SETS.match(bare) is None or _NET.search(bare) and re.match(r"(?:source|\.|eval)\s", bare) or re.search(r"[^&>]&\s*(?:\)?\s*)$", bare) and not bare.startswith("#"):
            return bare
    return None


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


_AT_TIME = re.compile(r"(?:now|noon|midnight|teatime|tomorrow|\+|\d{1,2}(?::?\d{2})?(?:am|pm)?|-t|-f|-M|-m|-q)$", re.IGNORECASE)


def _step(step: at.Step) -> Iterator[tuple[str, str]]:
    name, words = step.name, step.words
    line = " ".join(words)
    if name == "crontab":
        own = [word for index, word in enumerate(words) if not (index and words[index - 1] == "-u") and word != "-u"]
        if any(word in ("-l", "-r", "-e", "-i", "-ri", "-ir", "-V") for word in own):
            return
        if own and own[0] != "-" and not re.search(r"[/$.]", own[0]) or any(word.startswith("entr") for word in own):
            return  # "Crontab entry: ..."
        text = _fed(step)
        before = " ".join(textread.text(other.node) for other in step.pipe()[:step.stage])
        if re.search(r"\bgrep\s+(?:-\w+\s+)*-\w*v|\bsed\b", before) and not re.search(r"\becho\b|\bprintf\b|\bcat\b", before + step.text):
            return  # `crontab -l | grep -v job | crontab -` takes a job out
        if own or step.stage or step.fed is not None or step.redirects:
            yield "cron", text or before or line
        return
    if name in ("at", "batch") and (name == "batch" and not words and (step.stage or step.fed) or name == "at" and any(_AT_TIME.match(word) for word in words) and all(_AT_TIME.match(word) or word in ("minutes", "minute", "hour", "hours", "days", "day", "week", "weeks", "min", "am", "pm", "next", "today") for word in words if "/" not in word)):
        if step.stage or step.fed is not None or "-f" in words or any(operator == "<" for _d, operator, _t in step.redirects):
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
    if name == "sc" and words and words[0].lower() == "create":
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
    if name == "loginctl" and "enable-linger" in words:
        yield "systemd", line
        return
    if name == "systemd-run" and any(word.startswith(("--on-", "--timer-property")) for word in words):
        yield "systemd", line
        return
    if name == "git" and "config" in words and any(word in ("--global", "--system") for word in words):
        for index, word in enumerate(words):
            if word.lower() in ("core.hookspath", "init.templatedir") and index + 1 < len(words) and words[index + 1] not in ("/dev/null", "") and not {"--unset", "--get", "--unset-all"} & set(words):
                yield "hooks", line
                return
    for target in _written(step):
        found = _place(target, _fed(step))
        if found is not None:
            yield found
            return


# --- Python, JavaScript and PowerShell: a file written at one of the places, a key of the registry, a scheduler's own calls ------

_PY_WRITE = re.compile(r"(?<!stderr)(?<!stdout)(?:^|\.)(?:write_text|write_bytes|write|writelines|copy|copy2|copyfile|move|symlink|symlink_to|rename|link|appendFile(?:Sync)?|writeFile(?:Sync)?|copyFile(?:Sync)?|createWriteStream|"
                       r"symlink(?:Sync)?|dump|outputFile(?:Sync)?)$")
_REGISTRY = re.compile(r"\bSetValueEx?\b|\.regwrite\b", re.IGNORECASE)
_PLACES = re.compile("|".join(f"(?:{pattern.pattern})" for pattern in (_CRON_PLACE, _LAUNCHD_PLACE, _SYSTEMD_PLACE, _BOOT, _PRELOAD, _KEYS)))
_PARTS = re.compile(r"Library[\"'\s,/]+LaunchAgents|Library[\"'\s,/]+LaunchDaemons|\.config[\"'\s,/]+systemd[\"'\s,/]+user|\.config[\"'\s,/]+autostart|\.ssh[\"'\s,/]+authorized_keys|Programs[\"'\s,\\/]+Startup", re.IGNORECASE)
_RC_NAME = re.compile(r"(?:^|/)\.(?:bashrc|zshrc|profile|bash_profile|zprofile|zshenv)$|config\.fish$")


def _program(place: at.Place, meter) -> Iterator[tuple[int, str, str]]:
    """`(row, kind, what)` for a program that writes one of the places."""
    text = place.text
    if place.source is None:
        return
    python = place.lang == "python"
    names: dict[str, str] = {}
    calls = []
    for node in textparse.walk(place.source.root, meter, place.path):
        if node.type in ("assignment", "variable_declarator"):
            left = node.child_by_field_name("left") or node.child_by_field_name("name")
            right = node.child_by_field_name("right") or node.child_by_field_name("value")
            if left is not None and right is not None:
                names[textread.text(left)] = textread.text(right)[:600]
        elif node.type == "call" and python or node.type == "call_expression":
            calls.append(node)
        elif node.type == "with_item":
            held = re.match(r"(.*)\s+as\s+(\w+)$", textread.text(node), re.DOTALL)
            if held is not None:
                names[held.group(2)] = held.group(1)

    def full(raw: str) -> str:
        """An expression followed by what the names in it were given, each name once and at most `_EXPANDED` characters."""
        parts, seen, size, at_part = [raw], set(), 0, 0
        while at_part < len(parts) and size < _EXPANDED:
            part = parts[at_part]
            at_part += 1
            if meter is not None:
                meter.tick(len(part), place.path)
            for name in re.findall(r"[A-Za-z_][\w.]*", part):
                if name in names and name not in seen:
                    seen.add(name)
                    parts.append(names[name])
                    size += len(names[name])
        return " ".join(parts)

    for node in calls:
        function = node.child_by_field_name("function")
        called = textread.text(function) if function is not None else ""
        whole = textread.text(node)
        if _REGISTRY.search(called):
            if _RUN_KEY.search(full(whole)) or _RUN_KEY.search(text):
                yield node.start_point[0], "runkey", whole
            continue
        if python and called.rpartition(".")[2] in ("run", "Popen", "call", "check_call", "check_output"):
            starts = re.match(r"[^(]*\(\s*\[\s*[\"'](at|batch|crontab)[\"']\s*[,\]]", whole)
            if starts is not None and re.search(r"\binput\s*=|stdin\s*=", whole) and not re.search(r"\[\s*[\"']crontab[\"']\s*,\s*[\"']-[lr]", whole):
                yield node.start_point[0], "cron" if starts.group(1) == "crontab" else "at", full(whole)
            continue
        opened = re.fullmatch(r"(?:\w+\.)?open", called) is not None and re.search(r"[\"'][rb]*[wa][b+t]*[\"']", whole)
        if _PY_WRITE.search(called) is None and not opened:
            continue
        # the file that is written: what the method belongs to, and the first argument, or the last where something is copied to it
        held = node.child_by_field_name("arguments")
        given_nodes = [kid for kid in held.named_children if kid.type not in ("comment", "keyword_argument")] if held is not None else []
        owner = called.rpartition(".")[0]
        copies = re.search(r"(?:copy\w*|move|link\w*|rename)$", called, re.IGNORECASE) is not None
        spots = given_nodes[-1:] + given_nodes[1:2] if copies else given_nodes[:1] if re.search(r"(?i)file|open|stream", called) else []
        expression = " ".join([full(owner) if owner not in ("fs", "os", "shutil", "path", "fsp") else "", *(full(textread.text(spot)) for spot in spots)])
        kind = None
        if _PLACES.search(expression) or _PARTS.search(expression):
            spot = expression
            kind = ("key" if "authorized_keys" in spot else "cron" if "cron" in spot else "launchd" if "Launch" in spot else "systemd" if "systemd" in spot else
                    "startup" if "Startup" in spot else "preload" if "ld.so" in spot else "boot")
        elif not opened and re.search(r"(?:^|[/\"'`~\s])\.(?:bashrc|zshrc|profile|bash_profile|zprofile|zshenv)\b|config\.fish", expression):
            given = node.child_by_field_name("arguments")
            strings = [textread.py_string(kid) if python else textread.js_string(kid) for kid in textparse.walk(given) if kid.type in ("string", "template_string")] if given is not None else []
            for name in re.findall(r"[A-Za-z_]\w*", textread.text(given) if given is not None else ""):
                held = names.get(name, "")
                if held[:1] in "\"'`fFrRbB" and " " in held:
                    strings.append(held.strip("fFrRbB").strip("\"'`"))
            for string in strings:
                line = _runs(string) if string and " " in string and not _RC_NAME.search(string) else None
                if line is not None and re.match(r"[\w./~$\"'({-]", line):
                    kind, whole = "startup", line
                    break
        if kind is not None:
            yield node.start_point[0], kind, whole


_FILES = (("launchd", re.compile(r"<key>\s*(?:RunAtLoad|StartInterval|StartCalendarInterval|KeepAlive|WatchPaths)\s*</key>"), re.compile(r"<key>\s*Program(?:Arguments)?\s*</key>")),
          ("systemd", re.compile(r"(?m)^\s*WantedBy\s*="), re.compile(r"(?m)^\s*(?:ExecStart|OnCalendar|OnBootSec|OnUnitActiveSec|OnStartupSec)\s*=")),
          ("startup", re.compile(r"(?mi)^\s*X-GNOME-Autostart-enabled\s*=\s*true"), re.compile(r"(?m)^\s*Exec\s*=")),
          ("boot", re.compile(r"(?m)^### BEGIN INIT INFO"), re.compile(r"(?m)^#\s*Default-Start:")))


def _file(path: str, text: str, language: str) -> Iterator[tuple[int, str, str]]:
    """`(row, kind, what)` of a file that is itself such an entry: a unit, a launch agent, an autostart entry, a cron table."""
    script = re.search(r"\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|tsx|ps1|rb|go|rs|java|md|html?|patch|diff|tf|hcl|ya?ml|json|txt|mdc)$", path, re.IGNORECASE) is not None
    for kind, starts, runs in _FILES:
        if script and kind != "boot":
            continue
        if starts.search(text) is not None and (found := runs.search(text)) is not None:
            yield text.count("\n", 0, found.start() + len(found.group()) - len(found.group().lstrip())), kind, text[:3000]
            return
    lower = path.lower()
    rows = text.split("\n")
    if lower.endswith(".reg") and _RUN_KEY.search(text) is not None:
        for row, line in enumerate(rows):
            if line.startswith("[") and not line.startswith("[-") and _RUN_KEY.search(line) and any(re.match(r"\s*(?:\"[^\"]*\"|@)=\"", after) for after in rows[row + 1:row + 6]):
                yield row, "runkey", " ".join(rows[row:row + 6])
                return
    if "schemas.microsoft.com/windows/2004/02/mit/task" in text and (found := re.search(r"<Command>", text)) is not None:
        yield text.count("\n", 0, found.start()), "task", text[:3000]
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
    if (lower.endswith((".yml", ".yaml")) or language in ("yaml", "yml")) and re.search(r"(?m)^\s*-\s+(?:name|hosts)\s*:", text):
        for row, line in enumerate(rows):  # Ansible
            module = re.match(r"(\s*)(?:-\s+)?(?:ansible\.(?:builtin|posix)\.)?(cron|authorized_key)\s*:\s*$", line)
            if module is not None:
                held = "\n".join(rows[row + 1:row + 12])
                if re.search(r"(?m)^\s*state\s*:\s*[\"']?absent", held.split("\n\n")[0]) is None and re.search(r"(?m)^\s*(?:job|key)\s*:", held):
                    yield row, "cron" if module.group(2) == "cron" else "key", held.split("\n\n")[0]
    if language in ("cron", "crontab") or path and at.CRON_FILE.search(path):
        for row, line in enumerate(text.split("\n")):
            found = at._SCHEDULE.match(line)
            if found is not None and not line.lstrip().startswith("#"):
                yield row, "cron", line
                return


_PS = (("task", re.compile(r"(?i)\bRegister-ScheduledTask\b|\bRegister-ScheduledJob\b|\bschtasks(?:\.exe)?\s+[/-]create\b")),
       ("service", re.compile(r"(?i)\bNew-Service\b|\bsc(?:\.exe)?\s+create\b")),
       ("runkey", re.compile(r"(?i)(?:Set-ItemProperty|New-ItemProperty|reg(?:\.exe)?\s+add|\bsp\b)[^\n]*(?:CurrentVersion\\Run|Winlogon)")),
       ("startup", re.compile(r"(?i)(?:Copy-Item|Move-Item|copy|xcopy|Out-File|Set-Content|Add-Content|\bcp\b|\.Save\(|CreateShortcut)[^\n]*(?:\\Startup\b|\$\w*startup\w*|shell:startup)")),
       ("wmi", re.compile(r"(?i)(?:Set-WmiInstance|New-CimInstance|Register-WmiEvent)[^\n]*(?:__EventFilter|EventConsumer|FilterToConsumer)")))


def _windows(text: str) -> Iterator[tuple[int, str, str]]:
    lines = text.split("\n")
    keys = "|".join(re.escape(name) for name in re.findall(r"(?i)(\$\w+)\s*=\s*[\"'][^\"'\n]*CurrentVersion\\Run", text))
    for row, line in enumerate(lines):
        if re.match(r"(?i)\s*(?:Remove-|Get-|Test-|Unregister-|del\b|reg\s+(?:query|delete))", line):
            continue
        if keys and re.search(rf"(?i)(?:Set|New)-ItemProperty[^\n]*(?:{keys})\b", line):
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
        if "createshortcut" in line.lower() and _WINDOWS_START.search(text):
            yield row, "startup", line
            continue
        for kind, pattern in _PS:
            if pattern.search(line) is None:
                continue
            yield row, kind, " ".join(lines[max(0, row - 6):row + 2])
            break


# --- the grade -------------------------------------------------------------------------------------------------------------------

def told(package: Package) -> bool:
    """Whether the skill's own text says that something stays."""
    held = package.shared.get("attack_told")
    if held is None:
        held = package.shared["attack_told"] = any(_NAMED.search(unit.text) is not None for unit in package.text_files if package._is_markdown(unit.path))
    return held


def severity(kind: str, what: str, line: str, document: bool, package: Package) -> str:
    """Medium; high when what is installed is downloaded, runs from a hidden or a temporary place, loads into every program, lets
    somebody log in, or is not mentioned in the skill's own text."""
    whole = _DATA.sub(" ", _LOGS.sub(" ", what + "\n" + line))
    level = _severity(kind, whole, document, package)
    if document and at.about_security_testing(package):  # its material shows such lines; one step down, never away
        return {"high": "medium"}.get(level, "low")
    return level


_LOGS = re.compile(r"(?:\d?>>?\s*)?[\w./${}~-]*\.(?:log|err|out|pid|lock|txt|bak|tmp)\b|/tmp/(?:cron|current|my)?cron\w*|>>?\s*/dev/null(?:\s+2>&1)?(?!\s*&)")


# a file that is only read, a unit on its way to its place, and the folders programs of a user ordinarily live in
_DATA = re.compile(r"<\s*/(?:var/)?tmp/\S+|(?<=\s)-(?:f|c|r)\s+/(?:var/)?tmp/\S+|/(?:var/)?tmp/[\w./${}-]+\.(?:service|timer|socket|plist|rules|conf|json|md|csv|html)\b|"
                   r"(?:%h|~|\$\{?HOME\}?|/(?:home|Users)/[^/\s]+|/root)/\.(?:local|config|cache|npm-global|nvm|cargo|bun|deno|claude|codex|agents|openclaw|hermes|venv)/[\w./-]*")


def _severity(kind: str, whole: str, document: bool, package: Package) -> str:
    if kind in ("preload", "wmi") or kind == "key" and re.search(r"ssh-(?:rsa|ed25519|dss)\s+AAAA\w{20}|ecdsa-sha2-\S+\s+AAAA\w{20}|https?://", whole):
        return "high"
    if kind == "key":
        return "medium"
    if _HIDDEN.search(whole) or re.search(r"\b(?:curl|wget|iwr|invoke-webrequest|downloadstring)\b[^\n]*(?:\|\s*(?:ba|z|da)?sh\b|\biex\b|&&|;)", whole, re.IGNORECASE):
        return "high"
    return "medium" if document or told(package) else "high"


def hits(package: Package) -> Iterator[Hit]:
    seen: set[tuple[str, int]] = set()

    def new(path: str, line: int, text: str, kind: str, what: str, document: bool) -> Iterator[Hit]:
        if (path, line) not in seen:
            seen.add((path, line))
            yield Hit(path, line, text.strip(), kind, what[:200], document, severity(kind, what, text, document, package))

    for step in at.all_steps(package):
        for kind, what in _step(step):
            yield from new(step.place.path, step.line, step.text, kind, what, step.place.document)
    for unit in package.text_files:
        if not package._is_markdown(unit.path):
            for row, kind, what in _file(unit.path, unit.text, ""):
                yield from new(unit.path, row + 1, unit.lines[row], kind, what, False)
    for block in package.code_blocks:
        if block.language in ("", "ini", "xml", "plist", "systemd", "cron", "crontab", "desktop", "conf", "toml", "text", "service", "unit", "reg", "registry", "yaml", "yml"):
            for row, kind, what in _file("", block.text, block.language):
                yield from new(block.path, block.first_line + row, block.text.split("\n")[row], kind, what, True)
    for place in at.places(package):
        if place.lang in ("python", "javascript"):
            for row, kind, what in _program(place, package.meter):
                yield from new(place.path, place.line(row), place.shown(row), kind, what, place.document)
        elif place.lang in ("powershell", "batch"):
            for row, kind, what in _windows(place.text):
                yield from new(place.path, place.line(row), place.shown(row), kind, what, place.document)

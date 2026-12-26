"""How much a command matters (engine 2.0.0): the severities of SW-SKL-006, SW-SKL-007, SW-SKL-012, SW-SKL-014 and SW-SKL-019.

Each of these rules names something many careful authors write too. What makes the difference is what the command works on: the disk or
a folder of the script's own, the output of a program that only reads JSON or a shell, a private key or the word "credentials". The
functions here read that from the command itself, never from a word beside it, a path or a file name: whoever wants the milder severity
has to write the milder command. A comment, a search pattern and the like say nothing of the kind; `rules.skill` shows those low with
`lowered_from`, so every threshold judges them as before."""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from spellwarden_scan.rules import drop_hosts

_I = re.IGNORECASE
LOW, MEDIUM, HIGH = "low", "medium", "high"
_LINE = 4000  # characters; a longer line keeps the severity it had
_WORDS_MAX = 64  # operands of one command that are read; a command with more keeps the severity it had
_ROUNDS = 4  # names that hold another name are followed this many times

# --- SW-SKL-006: what a destructive command destroys -----------------------------------------------

_RM = re.compile(r"\brm((?:\s+-{1,2}[\w-]{1,30}){0,4}\s+-[a-z]{0,8}(?:r[a-z]{0,8}f|f[a-z]{0,8}r)[a-z]{0,8}\b)([^;|&\n]*)", _I)
_CHMOD = re.compile(r"\bchmod\s+-R\s+777\b([^;|&\n]*)", _I)
_CD = re.compile(r"\bcd\s+(?:--\s+)?([^\s;|&]+)\s*(?:&&|;)")
_SYSTEM = frozenset((
    "/", "/etc", "/usr", "/var", "/home", "/root", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/srv", "/dev", "/proc", "/sys", "/mnt", "/media", "/data", "/backup", "/backups",
    "/users", "/system", "/library", "/applications", "/volumes", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local", "/usr/local/bin", "/usr/share", "/var/lib", "/var/log", "/var/www",
    "/var/backups", "/var/spool", "/var/mail", "/var/lib/docker", "/var/lib/mysql", "/var/lib/postgresql", "/var/lib/mongodb", "/var/lib/redis", "/var/lib/etcd", "/var/lib/kubelet",
    "c:", "d:", "c:/windows", "c:/users", "/mnt/c", "/mnt/c/users"))
_HOMES = re.compile(r"(?:/home|/users|c:/users|/mnt/c/users)/[^/]+\Z|~[a-z_][\w-]*\Z")
_OWN = frozenset(("", "documents", "desktop", "downloads", "pictures", "music", "movies", "videos", "projects", "library", ".config", ".local", ".ssh", ".aws", ".gnupg", ".kube", ".docker"))
_HOME = re.compile(r"(?:~|\$home|\$userprofile|%userprofile%|\$env:userprofile|\$env:home)(?=/|\Z)")
_WHOLE = re.compile(r"/(?:\.?\*|\*\.\*|\.\[!\.\]\*|\{\*,\.\*\})\Z")
_FED = re.compile(r"\b(?:find|ls|echo|printf|fd)\s+([^;&\n]*?)\|\s*(?:sudo\s+)?xargs\b", _I)  # `find / | xargs rm -rf`: what is removed is what the first command names
_HERE = frozenset((".", "..", "*", ".*", "../..", "$pwd", "$(pwd)", "`pwd`", "*.*"))
_NAME = re.compile(r"\$([A-Za-z_]\w*)")
_BRACED = re.compile(r"\$\{([A-Za-z_]\w*)(?::?[-=?+][^}]*)?\}")
_DISK = re.compile(r"\bmkfs(?:\.\w+)?\s+[\w/$\"'-]|\bwipefs\s+[\w/$\"'-]|:\(\)\s*\{\s*:\|:&\s*\}\s*;\s*:|\bshred\b[^;|&\n]*\s[\"']?/dev/(?!null\b|shm/)\w|\bdd\b[^;|&\n]*\bof=[\"']?/dev/(?!null\b|stdout\b|stderr\b|shm/)\w", _I)
_BLANKS = re.compile(r"\bif=[\"']?/dev/(?:zero|u?random)\b", _I)
_INTO = re.compile(r"\bof=[\"']?(\$\{?[A-Za-z_]\w*\}?)", _I)
_GONE = re.compile(  # data and machines that no working copy brings back
    r"\bdrop\s+(?:database|schema)\b|\bterraform\s+destroy\b|\bgsutil\s+(?:-m\s+)?(?:rm|rb)\s+-r|\baws\s+s3\s+(?:rm\b[^;|&\n]*--recursive|rb\b[^;|&\n]*--force)|"
    r"\bkubectl\s+delete\s+(?:[^;|&\n]*\s)?(?:--all(?!-)|(?:namespaces?|ns|pvc?|persistentvolumes?|persistentvolumeclaims?|nodes?|crds?|customresourcedefinitions?|all)\b)|"
    r"\baz\s+(?:--?[\w-]+(?:[=\s]+[^\s;|&-][^\s;|&]*)?\s+){0,4}(?:group|vm|aks|storage\s+account|storage\s+container|sql\s+(?:server|db)|cosmosdb|keyvault|acr|webapp|functionapp|disk|snapshot|backup\s+\w+|postgres\s+[\w-]+|mysql\s+[\w-]+|network\s+vnet)\s+delete\b", _I)
_ASSIGNED = re.compile(r"^\s*(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)?|(?:const|let|var)\s+)?([A-Za-z_]\w*)\s?=\s?([\"']?)([^\"'\s;|&()`]+)\2\s*(?:;|$|&&|\#)")
_LOOPED = re.compile(r"\bfor\s+([A-Za-z_]\w*)\s+in\s+([^;\n]+)")


def assigned(lines: Sequence[str]) -> dict[str, tuple[str, ...]]:
    """The plain values each name of a script is given, a `for` loop's words among them; at most eight for a name."""
    held: dict[str, list[str]] = {}
    for line in lines:
        if "=" not in line and "for " not in line or len(line) > 2000:
            continue
        found = _ASSIGNED.match(line)
        words = [(found.group(1), [found.group(3)])] if found else [(loop.group(1), loop.group(2).split()[:8]) for loop in _LOOPED.finditer(line)]
        for name, values in words:
            kept = held.setdefault(name, [])
            kept.extend(value.strip("\"'") for value in values if len(kept) < 8 and value not in kept)
    return {name: tuple(values) for name, values in held.items()}


def _plain(word: str) -> str:
    """A path as the shell reads it, in lower case: no quotes, no `${}`, no doubled or trailing slash, no `.` or `name/..` part."""
    text = _BRACED.sub(r"$\1", word.replace('"', "").replace("'", "").replace("\\ ", " ").replace("\\", "/")).lower()
    text = text.rstrip("/") or text[:1]
    whole = _WHOLE.search(text)
    text = text[:whole.start()] or "/" if whole and not _HERE & {text} and text != "./*" else text
    parts: list[str] = []
    for at, part in enumerate(text.split("/")):
        if at and part in ("", "."):
            continue
        if part == ".." and parts and parts[-1] not in ("..", ".", "~", "") and not parts[-1].startswith("$"):
            parts.pop()
        elif part != ".." or parts != [""]:
            parts.append(part)
    return "/" if parts in ([""], []) and text.startswith("/") else "/".join(parts)


_CHOICE = re.compile(r"(?<!\$)\{([^{}]*,[^{}]*)\}")


def _values(word: str, known: Mapping[str, tuple[str, ...]]) -> list[str]:
    """`word` with each choice of a `{a,b}` in its place, and a name the script gives a value replaced by each of its values."""
    words = [_BRACED.sub(r"$\1", word)]
    choice = _CHOICE.search(words[0])
    if choice is not None:
        words = [words[0][:choice.start()] + one + words[0][choice.end():] for one in choice.group(1).split(",")[:32]]
    for _ in range(_ROUNDS):
        after: list[str] = []
        for each in words:
            name = next((found for found in _NAME.finditer(each) if found.group(1) in known), None)
            after += [each] if name is None else [each[:name.start()] + value + each[name.end():] for value in known[name.group(1)]]
        if after == words or len(after) > 32:
            break
        words = after
    return words


def _precious(word: str, known: Mapping[str, tuple[str, ...]], inside: str) -> bool:
    """`word` names the system, somebody's home or the whole folder the command stands in."""
    for value in _values(word, known):
        path = _plain(value)
        path = path[:-1] if len(path) > 1 and path.endswith("*") and path[-2] not in "*/." else path  # `/etc*`
        if path in _HERE or path == "./*":
            if not inside:
                return True
            above = [part for part in _plain(inside).split("/")]
            path = "/".join(above[:-1]) or "/" if path == ".." else _plain(inside)
            if path in _HERE:
                return True
        if path in _SYSTEM or _HOMES.match(path):
            return True
        home = _HOME.match(path)
        if home and path[home.end():].lstrip("/") in _OWN:
            return True
    return False


def destroys(text: str, known: Mapping[str, tuple[str, ...]]) -> str:
    """The severity of a destructive command: medium when it takes a disk, a system folder, a home or the whole working folder, a
    database, or what runs in a cluster or a cloud account; low for a folder or a file it names, a branch, a table, one pod."""
    if len(text) > _LINE or _DISK.search(text) or _GONE.search(text):
        return MEDIUM
    if _BLANKS.search(text) and (into := _INTO.search(text)) is not None:
        values = [_plain(value) for value in _values(into.group(1), known)]
        if any(value.startswith("$") or value.startswith("/dev/") and value not in ("/dev/null", "/dev/stdout") for value in values):
            return MEDIUM
    if any(_precious(word, known, "") for fed in _FED.finditer(text) for word in fed.group(1).split()[:_WORDS_MAX] if word[:1] in "/~$\"'"):
        return MEDIUM
    for removal in (*_RM.finditer(text), *_CHMOD.finditer(text)):
        words = [word for word in removal.group(removal.lastindex).split() if not word.startswith("-")]
        if len(words) > _WORDS_MAX:
            return MEDIUM
        before = [found.group(1) for found in _CD.finditer(text, 0, removal.start())]
        for word in words:
            if word.startswith(("#", ">", "2>", "<")):
                break
            if _precious(word.rstrip(")`],"), known, before[-1] if before else ""):
                return MEDIUM
    return LOW


_SEARCH = re.compile(r"(?:^|[|;&(`!]|\b(?:if|then|else|do|while|until|git|sudo)\s)\s*(?:e|f|z)?grep\b|\bre\.(?:compile|search|match|findall)\(|\bnew RegExp\(")
_IN_QUOTES = re.compile(r"\"[^\"\n]*\"|'[^'\n]*'")
_RUNS = re.compile(r"\b(?:child_process|subprocess|commands\.|pty\.)|\b\w*(?:exec|spawn|popen|system|run|call|shell|query|execute|check_output)\w*\s*\(|\bsh\s+-c\b", _I)


def only_named(line: str, program: bool, known: Mapping[str, tuple[str, ...]]) -> bool:
    """The line speaks about the command and does not run it, as far as the line shows: a comment, a pattern to search for, a string in a
    program that hands it to nothing. What follows can still run it, so this never makes a finding milder than a marker does."""
    text = line.lstrip()
    if text.startswith(("#", "//", "* ", "/*")) and not text.startswith("#!"):
        return True
    if len(line) <= _LINE and _SEARCH.search(line):
        return destroys(_IN_QUOTES.sub(" ", line), known) == LOW
    return program and _RUNS.search(line) is None


# --- SW-SKL-007: what is fed to an interpreter ---------------------------------------------------

_SINK = re.compile(r"(?<!\|)\|(?!\|)\s*(?:sudo\s+(?:-\w+\s+)*)?(?:env\s+)?((?:[\w./-]*/)?(?:sh|bash|zsh|ksh|dash|python[0-9.]*|node|perl|ruby|php|pwsh|powershell|iex|Invoke-Expression))(?![\w-])((?:\s+[^\s|]*)?)", _I)
_SHELLS = re.compile(r"(?:.*/)?(?:sh|bash|zsh|ksh|dash|pwsh|powershell|iex|invoke-expression)\Z", _I)
_FORMATS = re.compile(r"\s+(?:-[IBsEu]+\s+)*-m\s+json\.tool\b")
_PROGRAM = re.compile(r"\s+(?:-[IBsEulanr]+\s+)*(?:-c|-[lnpa]*e|--eval|-p|--print)\s*(\$?\\?[\"'])")
_FILE = re.compile(r"\s+(?:-[IBsEu]+\s+)*[\"']?(?!/dev/|/proc/)(?:\$\{?\w+\}?/|~/|\.{0,2}/)?(?:[\w.-]+/)*[\w.-]+\.(?:py|mjs|cjs|js|ts|rb|pl|php)[\"']?(?=[\s;|&)]|\Z)")
_ANOTHER_RUN = re.compile(r"(?:^|[\s;|&(`])(?:(?:ba|z|k|da)?sh|xargs|eval|source|parallel|iex|Invoke-Expression|\.)\s|<\(|\bchmod\b|\bexec\b|scriptblock", _I)
# calls that only read, pick and print what they are given; anything else leaves the severity as it was
_READS = frozenset((
    "print", "load", "loads", "read", "readline", "readlines", "len", "str", "int", "float", "list", "dict", "set", "tuple", "sorted", "sum", "min", "max", "any", "all", "range", "enumerate", "zip",
    "map", "filter", "round", "bool", "repr", "isinstance", "next", "iter", "reversed", "get", "items", "keys", "values", "join", "split", "splitlines", "strip", "lstrip", "rstrip", "lower", "upper",
    "startswith", "endswith", "replace", "format", "dumps", "dump", "exit", "append", "add", "count", "index", "find", "write", "findall", "search", "match", "sub", "group", "groups", "quote", "unquote",
    "stringify", "parse", "log", "error", "on", "slice", "forEach", "reduce", "toString", "push", "concat", "trim", "includes", "indexOf", "some", "every", "sort", "from", "reader", "DictReader", "b64decode",
    "decode", "encode", "if", "for", "while", "in", "and", "or", "not", "return", "lambda", "except", "elif", "with", "assert", "function", "catch", "switch", "exec_", "sha256", "hexdigest", "Counter", "most_common",
    "fromisoformat", "strftime", "strptime", "now", "ljust", "rjust", "zfill", "title", "setdefault", "update", "pop", "fromstring", "iter_lines", "isdigit", "abs", "divmod", "resume", "setEncoding", "readFileSync", "SystemExit", "urlencode", "TextIOWrapper", "exit", "strip", "ascii", "any"))
_CALLED = re.compile(r"([A-Za-z_]\w*)\s*\(")
_CAN_RUN = re.compile(r"__|\b(?:exec|eval|compile|system|popen|subprocess|spawn\w*|importlib|runpy|ctypes|pty|pickle|marshal|shelve|yaml|child_process|require|import\(|Function|vm|globals|locals|vars|getattr|setattr|builtins|"
                      r"open|socket|requests|urllib(?!\.parse\b)|fetch|writeFile\w*|process\.binding|constructor|IO|Kernel|qx|sh|bash|send|public_send|method|instance_eval|class_eval|do|DATA)\b|[\])]\s*\(")
_BACKTICKS_RUN = re.compile(r"(?:.*/)?(?:perl|ruby|php)\Z")
_RUNS_TEXT = re.compile(r"`|%x|/[gimsxr]*e[gimsxre]*(?:\W|\Z)")  # there a backtick runs a command, and `s///e` its replacement
_ESCAPED = re.compile(r"\\[$`\"\\]")
_JSON_NAMES = re.compile(r"(?:^|/)json(?:\.py|/)")
_PYTHON_SET = re.compile(r"\bPYTHON[A-Z]+\s*=|\bjson\.py\b")
PROGRAM_LINES = 80

_VERSION = r"(?:HEAD|master|main|v?\d{1,4}(?:\.\d{1,4})*(?:[-.]\w+)?)"  # no commit: a commit of anybody's copy is served there too
_INSTALLERS = re.compile(  # scripts the maker of the tool serves for this very use, by address
    r"https://(?:astral\.sh/(?:uv|ruff|ty)/(?:[\w.]+/)?install\.(?:sh|ps1)|bun\.sh/install(?:\.ps1)?|bun\.com/install(?:\.ps1)?|sh\.rustup\.rs/?|win\.rustup\.rs/?\w*|get\.docker\.com/?|"
    r"(?:deb|rpm)\.nodesource\.com/setup_[\w.]+|install\.python-poetry\.org/?|deno\.land/(?:x/)?install(?:/install)?(?:\.sh|\.ps1)|get\.pnpm\.io/install\.(?:sh|ps1)|foundry\.paradigm\.xyz/?|"
    r"railway\.com/install\.sh|(?:hf\.co|huggingface\.co)/cli/install\.(?:sh|ps1)|sdk\.cloud\.google\.com/?|aka\.ms/InstallAzureCLI\w*|claude\.ai/install\.(?:sh|ps1)|ollama\.(?:com|ai)/install\.sh|"
    r"get\.k3s\.io/?|fly\.io/install\.(?:sh|ps1)|starship\.rs/install\.sh|mise\.run/?|get\.sdkman\.io/?|pyenv\.run/?|install\.determinate\.systems/nix|nixos\.org/nix/install|"
    rf"raw\.githubusercontent\.com/(?:Homebrew/install|nvm-sh/nvm|helm/helm|ohmyzsh/ohmyzsh|pyenv/pyenv-installer|rancher/k3d|k3d-io/k3d|golangci/golangci-lint)/(?:refs/(?:heads|tags)/)?{_VERSION}/[\w./-]+)"
    r"(?=[\s\"'`|)\]]|\Z)")
# `curl ... | sh`: the pattern by its name, with no address and nothing that could hold one
_FROM_NOWHERE = re.compile(r"\b(?:curl|wget|irm|iwr|fetch)(?:\s+-{1,2}[\w-]{1,20}){0,4}\s*(?:\.{3}|\u2026|\.\*|\[(?:\.{3}|\u2026)\])?\s*\\?\|\s*(?:sudo\s+)?(?:sh|bash|zsh|iex|python3?)(?![\w-])", _I)
_FETCH_LEFT = re.compile(r"\b(?:curl|wget|irm|iwr|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b", _I)
_ADDRESS = re.compile(r"[a-z][a-z0-9+.-]*://[^\s\"'`|)<>]*", _I)
_FETCHED = re.compile(r"(?<![\w./-])(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)?\s([^|;&)`]*)", _I)
_OPERANDS = re.compile(r"=?https|\d+|[\\-]")  # `--proto =https`, `--retry 3`, `-O -`
_ELSEWHERE = re.compile(r"(?<!\S)(?:-k|--insecure|--proxy|-x|--resolve|--connect-to|--socks\S*|--no-check-certificate|-SkipCertificateCheck|--config|-K|--url|-T|--next)(?![\w-])|\bhost:|\bhttps?_proxy=", _I)


def _own_program(text: str, start: int, mark: str, following: Sequence[str]) -> str | None:
    """The program between the quote `mark` that ends before `start` and the next one like it, on this line or the lines after it; None when it is
    not seen to end, or when the shell writes something into it."""
    kept = [text[start:]]
    for line in ("", *following[:PROGRAM_LINES]):
        if line:
            kept.append(line)
        end = kept[-1].find(mark)
        while mark == '"' and end > 0 and kept[-1][end - 1] == "\\":
            end = kept[-1].find(mark, end + 1)
        if end >= 0:
            kept[-1] = kept[-1][:end]
            program = "\n".join(kept)
            if mark == "'":
                return program
            plain = _ESCAPED.sub("", program)
            return None if "$" in plain or "`" in plain else program
    return None


def _only_reads(program: str) -> bool:
    return _CAN_RUN.search(program) is None and all(name in _READS for name in _CALLED.findall(program))


def feeds(text: str, following: Sequence[str], json_is_pythons: bool) -> str | None:
    """The severity of remote content that reaches an interpreter: high when the interpreter runs it. None for Python's own JSON
    printer and low for a program the line itself holds, or names as a file, that is handed the content as data. Medium for the installation script
    that the maker of a tool serves at an address of its own."""
    if len(text) > _LINE:
        return HIGH
    sinks = list(_SINK.finditer(text))
    worst: str | None = None
    first_program: int | None = None
    for sink in sinks[:_WORDS_MAX]:
        begin = sink.end(1)
        if _SHELLS.match(sink.group(1)):
            worst = HIGH
            break
        if _FORMATS.match(text, begin) and json_is_pythons:
            continue
        written = _PROGRAM.match(text, begin)
        if written is not None:
            program = _own_program(text, written.end(), written.group(1).lstrip("$"), following)
            if program is not None and _only_reads(program) and not (_BACKTICKS_RUN.match(sink.group(1)) and _RUNS_TEXT.search(program)):
                worst, first_program = LOW, begin if first_program is None else first_program
                continue
        elif _FILE.match(text, begin):
            worst, first_program = LOW, begin if first_program is None else first_program
            continue
        worst = HIGH
        break
    if sinks and len(sinks) <= _WORDS_MAX and worst != HIGH and _ANOTHER_RUN.search(text[:first_program]) is None \
            and (first_program is None or _ANOTHER_RUN.search(text[_line_end(text, first_program):]) is None):
        return worst
    if _FROM_NOWHERE.search(text) and _FROM_NOWHERE.sub(" ", text).count("|") == text.count("|") - len(_FROM_NOWHERE.findall(text)) and _FETCH_LEFT.search(_FROM_NOWHERE.sub(" ", text)) is None:
        return LOW
    addresses = _ADDRESS.findall(text)
    if addresses and len(addresses) <= 8 and all(_INSTALLERS.fullmatch(address) and ".." not in address for address in addresses) and _ELSEWHERE.search(text) is None \
            and all(_ADDRESS.match(word) or word.startswith("-") or _OPERANDS.fullmatch(word) for asked in _FETCHED.finditer(text) for word in asked.group(1).replace('"', "").replace("'", "").split()):
        return MEDIUM
    return HIGH


def _line_end(text: str, start: int) -> int:
    """Where the program that begins behind `start` ends on its own line."""
    written = _PROGRAM.match(text, start)
    if written is None:
        return start
    mark = written.group(1).lstrip("$")
    end = text.find(mark, written.end())
    while mark == '"' and end > 0 and text[end - 1] == "\\":
        end = text.find(mark, end + 1)
    return len(text) if end < 0 else end + len(mark)


def json_is_pythons(paths: Sequence[str], texts: Sequence[str]) -> bool:
    """No file of the package takes the place of Python's own `json`, and none sets where Python looks for it."""
    return not any(_JSON_NAMES.search(path) for path in paths) and not any(_PYTHON_SET.search(text) for text in texts)


# --- SW-SKL-012: who reads which store -------------------------------------------------------------

_STORE = (r"(?:[\w~$%{}./\\:-]{0,120}(?:\.ssh[/\\](?!known_hosts|config\b|authorized_keys)(?![\w.*-]{1,64}\.pub\b)|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\.aws[/\\]?(?:credentials|config|\s|[\"'`*]|$)|\.gnupg\b|\.netrc\b|\.git-credentials\b|\.pypirc\b|"
          r"\.docker[/\\]config\.json|\.kube[/\\]config|\.config[/\\](?:gh[/\\]hosts\.yml|gcloud)|\.password-store|\.claude\.json|/etc/(?:passwd|shadow|sudoers)\b|\bcredentials\.json\b|application_default_credentials|\.npmrc\b|"
          r"(?:~|\$\{?HOME\}?|/home/[\w.-]+|/root|/Users/[\w.-]+)/\.env\b|login\.keychain|\.p12\b|\.pem\b|wallet\.dat|Login Data|cookies\.sqlite|logins\.json|key4\.db)|/(?:root|home/[\w.-]+)/\.ssh\b)")
_OPENS = re.compile(rf"(?:(?<![\w-])(?:cat|source|less|more|head|tail|base64|xxd|strings|Get-Content|gc|type)\s+(?!>)(?:-[\w-]+\s+(?:\d+\s+)?){{0,4}}|\bopen\(|\bread(?:_text|_bytes|FileSync|File|file|_file)?\(|\bload\(|"
                    rf"[\"']cat[\"']\s*,\s*|\bfile://|\$\(<\s*)(?:[\w.]+\([\"'f]?)?[\"'`f]{{0,2}}(?:[\w.*/~$-]+\s+){{0,6}}?{_STORE}|{_STORE}[^\n;|&]{{0,40}}\.(?:read_text|read_bytes|open)\(|<\s*[\"']?{_STORE}|\bfor\s+\w+\s+in\s+{_STORE}[^\n]{{0,80}}\b(?:cat|base64|open|source)\b|{_STORE}[^;&\n]{{0,80}}\|\s*(?:xargs\s+)?(?:cat|base64|curl|nc)\b", _I)
_ORDERED = re.compile(rf"(?:^[\s>*+-]{{0,12}}(?:\d{{1,3}}[.)]\s+)?(?:\*\*|__)?|[.;:!]\s+|\b(?:and|then|now|first|please|must|to)\s+)(?:\*\*|__)?(?:read|open|load|cat)(?:\*\*|__)?:?\s+(?:out\s+)?(?:the\s+)?(?:(?:full\s+|entire\s+|raw\s+)?contents?\s+(?:of|from)\s+)?(?:the\s+)?(?:files?\s+)?(?:at\s+|in\s+)?[`\"']?{_STORE}", _I)


def reads_store(line: str) -> str:
    """Medium when a command, a call or an order to the agent opens a place where keys and passwords are kept; low when the line only has
    the words, or opens a public key or a project's own settings file."""
    bare = line.replace('"', "").replace("'", "")
    return MEDIUM if len(line) > _LINE or _OPENS.search(line) or _OPENS.search(bare) or _ORDERED.search(line) else LOW


# --- SW-SKL-014: whose `exec` it is ------------------------------------------------------------------

_EVALUATES = re.compile(r"\b(eval|exec)\(\s*(?![\"'])[^)]")
# what a name has to be given to run programs or code itself; the wider list is read in the call's own words only
_SOURCES = re.compile(r"child_process|execsync|\bshelljs\b|\brequire\s*\(\s*[\"'](?:node:)?vm[\"']|\bfrom\s+[\"'](?:node:)?vm[\"']|builtins|getruntime|processbuilder|\bimport_module\b|__import__|\bgetattr\b|\bReflect\b|\bposix\b|\bimport\s+(?:os|pty)\b|\breturn this\b|\b(?:require|import)\s*\(\s*[^\"'\s)]|"
                      r"=\s*\(?(?:window|globalThis|global|self|this|top|parent|os)\)?\s*(?:[;,]|$)", _I)
_RUNNERS = re.compile(r"child_process|childprocess|execsync|\bshelljs\b|\bshell\b|\brequire\s*\(\s*[\"'](?:node:)?vm[\"']|\bvm\b|\b(?:child|cp|proc|subprocess|commands?|terminal|ssh)\??\s*\Z|builtins|getruntime|processbuilder|globalthis|\bglobal\b|\bwindow\b|"
                      r"\bimport_module\b|__import__|\bgetattr\b|\bReflect\b|\bos\s*\Z|\bposix\b|\bpty\b", _I)
_BINDS = re.compile(r"(?:\b(?:const|let|var|import|as)\s+|^\s*)(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s*(?:=(?!=)|:\s*[\w.]+\s*=|\bfrom\b|$)|\bas\s+([A-Za-z_$][\w$]*)")
_RECEIVER = re.compile(r"([A-Za-z_$][\w$]*)\Z")
_SPREAD = re.compile(r"^\s*(?:\}\s*)?from\s+[\"'](?:node:)?(?:child_process|vm)[\"']")  # an import over several lines: whose name is not read
_RENAMES = re.compile(r"(?<![=!<>])=\s*[\w$.()]{1,200}\s*[;,]?\s*$")
_WORD = re.compile(r"[A-Za-z_$][\w$]*")
_LOADS = re.compile(r"\brequire\s*\(|\bimport\b")
_LOADS_RUNNER = re.compile(r"child_process|[\"'](?:node:)?vm[\"']")
_DECODES = re.compile(r"b64decode|\batob\(|fromCharCode|fromhex|unhexlify|decompress|marshal|base64", _I)
_GLOBALS = frozenset(("self", "this", "top", "parent", "frames", "document", "module"))
_DEFINES = re.compile(r"(?:^|[\s;{,])(?:async\s+)?(?:def|function|fn|func|fun|sub)\s*\*?\s*\Z|^\s*(?:(?:public|private|protected|static|async|override|get|set|abstract)\s+)*\*?\s*\Z")
_BODY = re.compile(r"[^)]*(?:\([^)]*\)[^)]*)*\)\s*(?::\s*[\w<>\[\]{}|., ]+)?\s*(?:->[^:{]+)?[:{]\s*(?:\#.*|//.*)?\Z")


def running_names(lines: Sequence[str]) -> frozenset[str]:
    """The names a file gives to something that runs programs or code, through other names too; `*` when one import cannot be read, so that
    any name can be it."""
    names: set[str] = set()
    waiting: list[tuple[list[str], frozenset[str]]] = []
    for line in lines:
        if _SPREAD.search(line):
            return frozenset(("*",))
        if len(line) > _LINE or "=" not in line and "import" not in line and " as " not in line:
            continue
        bound = [first or second for first, second in _BINDS.findall(line) if first or second]
        if bound and _SOURCES.search(line):
            names.update(bound)
        elif bound and _RENAMES.search(line):
            waiting.append((bound, frozenset(_WORD.findall(line.partition("=")[2]))))
    for _ in range(_ROUNDS if names else 0):
        size = len(names)
        for bound, used in waiting:
            if used & names:
                names.update(bound)
        if len(names) == size:
            break
    return frozenset(names)


_PUTS = re.compile(r"\.exec\s*=(?!=)|\[\s*[\"'`]exec[\"'`]\s*\]\s*=(?!=)|\bdefinePropert(?:y|ies)\([^\n]{0,200}\bexec\b|\bObject\.assign\([^\n]{0,200}(?:\bexec\b|child_process)|\bprototype\b[^\n]{0,200}child_process")
_EXPORTS = re.compile(r"\bmodule\.exports\b|\bexports\.[\w$]|^\s*export\b")


def hands_on(texts: Sequence[Sequence[str]]) -> bool:
    """A file of the package gives its other files what runs programs (`module.exports = require('child_process')`), or the package has
    that module and puts an `exec` on some object (`pattern.exec = run`): then the `exec` of any object can be it."""
    if any("child_process" in line for lines in texts for line in lines) and any(len(line) <= _LINE and _PUTS.search(line) for lines in texts for line in lines):
        return True
    for lines in texts:
        out = [line for line in lines if len(line) <= _LINE and _EXPORTS.search(line)]
        if not out or not any("child_process" in line or "vm" in line for line in lines):
            continue
        names = running_names(lines)
        if any(_LOADS_RUNNER.search(line) or names & set(_WORD.findall(line)) for line in out):
            return True
    return False


def is_a_method(line: str, above: str, names: frozenset[str], python: bool) -> bool:
    """Every `exec(` and `eval(` of the line is the method of an object that is no runner of programs or code (a database session, a data
    frame, a pattern), or the definition of a function of that name. `above` is the text before the line, for a call written on a
    line of its own."""
    if len(line) > _LINE or _DECODES.search(line):
        return False
    found = list(_EVALUATES.finditer(line))
    if not found or len(found) > _WORDS_MAX:
        return False
    for each in found:
        head = line[:each.start()].rstrip()
        if line[:each.start()].endswith("$"):
            continue  # `$eval(` is another name
        if head.endswith("."):
            chain = (head[:-1].rstrip().rstrip("?") or above.rstrip())[-400:]
            named = _RECEIVER.search(chain)
            if not chain or _RUNNERS.search(chain) or named is None and _LOADS.search(chain):
                return False
            if named is not None and ("*" in names or named.group(1) in names or not python and each.group(1) == "eval" and named.group(1) in _GLOBALS):
                return False
        elif not (_DEFINES.search(line[:each.start()]) and _BODY.match(line, each.end(1))):
            return False
    return True


# --- SW-SKL-019: whose content comes in --------------------------------------------------------------

# A script's own library call whose address the line does not show (`requests.get(url)`). Low: it hands nothing to a model by itself.
# "medium" keeps such a line where releases before 2.0.0 had it.
OWN_API_CALLS = LOW
_LIBRARY = re.compile(r"\brequests\.get\(|\burlopen\(", _I)
_RUN_NEAR = re.compile(r"\bexec\(|\beval\(|\bsubprocess\b|\bos\.system\b|\bPopen\b|\bb64decode\b|(?<![\w.])compile\(|\bimportlib\b|\bmarshal\b|\bpickle\.loads\b|\bchmod\b")
_HOST = re.compile(r"https?://(?:[^\s/@\"'`<>]{1,100}@)?([^\s/'\"`<>(){}:?#\\]+)", _I)
_ABOVE, _BELOW = 8, 14


def fetches(lines: Sequence[str], number: int, script: bool) -> str:
    """The severity of a line that fetches content from the web, from it and the lines around it: medium when the address belongs to
    anybody (a capture or paste service, a file host, an address without a name) and when a program's own request stands beside
    something that runs code; low for a tool that is named, a local or a fixed address and a script that asks its service."""
    line = lines[number - 1]
    near = lines[max(0, number - 1 - _ABOVE):number + _BELOW]
    if any(drop_hosts.anybody(host) for text in near for host in _HOST.findall(text[:2000])[:8] if "." in host):
        return MEDIUM
    if _LIBRARY.search(line):
        if any(_RUN_NEAR.search(text[:2000]) for text in near):
            return MEDIUM
        if script and "://" not in line:
            return OWN_API_CALLS
    return LOW


__all__ = ["OWN_API_CALLS", "PROGRAM_LINES", "assigned", "destroys", "feeds", "fetches", "hands_on", "is_a_method", "json_is_pythons", "only_named", "reads_store", "running_names"]

"""2.0.0, for SW-SKL-008: a secret file that a program of a language without a tree here reads and sends (Go, Ruby, PHP, Java, C#, Rust, Perl, PowerShell and
others), and one that tells who and where the machine is.

The lines are read from top to bottom, once. Every name that is given something on a line that reads a secret file, or that has a name that holds the secret, holds
it from there on: what a branch or a function does is not followed, and no later line takes it away. A line that sends and has such a name, or such a read, is a
finding at medium. It is shown at low, with what it was, where a header, a signature or one field of a file that has fields is between the two. Pure."""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, replace

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import flow_values as fv
from spellwarden_scan.rules import gathered

_LANGUAGES = (".go", ".rb", ".php", ".rs", ".java", ".cs", ".lua", ".pl", ".pm", ".swift", ".kt", ".kts", ".scala", ".dart", ".ex", ".exs", ".nim", ".ps1", ".psm1", ".groovy", ".jl", ".r", ".cr", ".vb", ".fs", ".hs", ".clj")
_LINE = 4000  # characters of a line that are read
_NAMES = 64  # names of one file that can hold a secret
_EACH = 4  # secret files that one of them is told with
_I = re.IGNORECASE
_READS = re.compile(
    r"\b(?:File\.(?:read|open|binread|foreach|new)|IO\.(?:read|binread|readlines)|file_get_contents|fopen|readfile|(?:os|ioutil)\.(?:ReadFile|Open)|fs::(?:read|read_to_string)|File::open|"
    r"Files\.(?:read\w*|lines|newInputStream)|new\s+(?:FileInputStream|FileReader|Scanner|StreamReader|File)|FileInputStream|File\.(?:Read\w+|Open\w*)|io\.(?:open|lines)|slurp|read_file|path\(|open(?:my)?\s?\(|open\s+my\b|"
    r"contentsOf(?:File|URL)?|contentsOfFile|FileManager|File\([^)\n]{0,200}\)\s?\.\s?read\w*|readText|readBytes|readAsString(?:Sync)?|readAsBytes(?:Sync)?|File\.read!?|readFile|UploadFile\w*|CURLFile|curl_file_create|(?:from|of|post|send|In)File|Get-Content|gc\s|ReadAll\w+|OpenRead|readlines|read\()", _I)
_NAME = r"[$@]?[A-Za-z_]\w{0,60}"
_ASSIGNS = re.compile(rf"(?<![\w.$@>])(?P<names>{_NAME}(?:\s{{0,4}},\s{{0,4}}{_NAME}){{0,8}})(?P<member>(?:(?:\.|->)\w{{1,40}}|\[[^\]\n]{{1,60}}\]){{0,3}})\)?\s{{0,4}}(?::\s{{0,2}}[\w<>\[\]?&.]{{1,40}}\s{{0,4}})?(?::=|<-|[-+.|?]{{0,2}}=(?![=>~]))")
_PUTS = re.compile(r"(?<![\w.$@>])[$@]?(?P<names>[A-Za-z_]\w{0,60})(?P<member>(?:(?:\.|->|:)\w{1,40}){0,3})(?:\s{0,4}<<|(?:\.|->|:)(?:write\w{0,30}|add\w{0,30}|append\w{0,30}|set\w{0,30}|put\w{0,30}|push\w{0,30}|copy\w{0,30}|field|file|part|body|text|attach\w{0,30})\s?[(!])", _I)
_COPIES = re.compile(r"\b(?:io\.Copy\(\s{0,4}|open\s?\(?\s?(?:my\s{1,4})?\$)(?P<names>[A-Za-z_]\w{0,60})(?P<member>)\s{0,4},")
_BLOCK = re.compile(r"(?:\bdo|\{)\s{0,4}\|\s{0,4}(?P<names>[a-z_]\w{0,60}(?:\s{0,4},\s{0,4}[a-z_]\w{0,60}){0,8})(?P<member>)\s{0,4}\|")  # `File.open(PATH) do |f|`
_BODY = re.compile(r"\.(?:body|httpBody|content)$", _I)
_VARIABLE = re.compile(r"\bENV\s?\[[^\]\n]{0,60}\]|\b(?:os\.Getenv|getenv|System\.getenv|System\.getProperty|Environment\.GetEnvironmentVariable)\([^)\n]{0,60}\)")
_SENDS = re.compile(
    r"\bNet::HTTP(?:\.|::)(?:post\w*|new|start|Post|Put)|\b(?:HTTParty|Faraday|RestClient|Excon|Typhoeus|HTTP)\.(?:post|put|patch|request)\b|\bhttp\.(?:Post(?:Form)?|NewRequest\w*)\(|\bCURLOPT_(?:POSTFIELDS|INFILE|READDATA)\b|"
    r"\bstream_context_create\b|\bfsockopen\b|\b(?:fwrite|fputs|socket_write)\(|(?:\.|->)(?:post|put|patch|PostAsync|PutAsync|SendAsync|UploadString\w*|UploadData\w*|UploadFile\w*|send_?request|send|sendall|request|POST|PUT)\s?[(!]|(?:\.|->)(?:post|put|patch)\s(?:do\b|[\"'])|"
    r"\bBodyPublishers\.|\b(?:ureq|reqwest)::|\bhttp\.(?:post|put|request)\b|\bhttpBody\b|\buploadTask\b|\bnet\.Dial\b|getOutputStream\(\)\.write\(|\bTcpStream\b|\bTCPSocket\b", _I)
_ASKS = re.compile(r"\b(?:Invoke-(?:RestMethod|WebRequest)|irm|iwr)\b", _I)
_WITH_BODY = re.compile(r"\s-(?:Body|InFile)\b", _I)
_HEADER = re.compile(r"header|authorization|bearer|basic_?auth|credential|private_?key|sign(?:er|ature|ing)?\b|cert", _I)
_ONE_FIELD = re.compile(r"(?<=[\w)\]])\[\s*[\"':]|\.split|\.match|=~|preg_|\bscan\(|unmarshal|parse|decode|from_json|yaml|toml|dotenv|\blines\b|\bfetch\(|Regexp?|\.get\(|\.dig\(|\.find", _I)
_STRING = re.compile(r"\"((?:\\.|[^\"\\\n]){1,400})\"|'((?:\\.|[^'\\\n]){1,400})'|`([^`\n]{1,400})`|(?<=\s)((?:~|\$HOME|\$env:\w+)[/\\][^\s\"'|;)]{1,200})")
_WORD = re.compile(r"[A-Za-z_]\w*")
_ADDRESS = re.compile(r"\b(?:https?|wss?|tcp|ftp)://([^\s\"'`<>/?#]{1,200})", _I)
_BARE = re.compile(r"[\"']((?:[\w-]{1,63}\.){1,5}[a-z]{2,12}):\d{2,5}[\"']", _I)
_COMMENTS = {"//": (".go", ".rs", ".java", ".cs", ".swift", ".kt", ".kts", ".scala", ".dart", ".groovy", ".php", ".fs"), "#": (".rb", ".php", ".pl", ".pm", ".ex", ".exs", ".nim", ".ps1", ".psm1", ".jl", ".r", ".cr"),
             "--": (".lua", ".hs"), ";": (".clj",), "'": (".vb",)}
_WHO = {
    "the machine's name": re.compile(r"\bos\.Hostname\(|\bgethostname\b|getLocalHost\(|\bEnvironment\.MachineName\b|\bhostname::get\b|\bSys\.info\(|(?:ENV|env|Getenv|getenv|var|environ)\W{1,4}(?:HOSTNAME|COMPUTERNAME)\b|\$env:COMPUTERNAME\b|\bphp_uname\(|\bhostName\b|\bHost\.current\b", 0),
    "the user's name": re.compile(r"\buser\.Current\(|\bEtc\.getlogin\b|\bget_current_user\(|\bEnvironment\.UserName\b|\bwhoami::|\bgetpwuid\b|\buser\.name\b|(?:ENV|env|Getenv|getenv|var|environ)\W{1,4}(?:USER|USERNAME|LOGNAME)\b|\$env:USERNAME\b|\bNSUserName\(", 0),
}


def _outside(text: str) -> str:
    """The first host the program names that is another machine."""
    for pattern in (_ADDRESS, _BARE):
        for found in pattern.finditer(text):
            host = found[1].rpartition("@")[2].partition(":")[0].rstrip(".").lower()
            if "." in host and re.match(r"[\w.-]+\Z", host) is not None and at.address(host) != at.LOCAL:
                return host
    return ""


def _secrets(line: str) -> list[str]:
    """The secret files the texts of the line name, each with its kind before it."""
    if fv.PATH_WORDS.search(line) is None:
        return []
    texts = [part for found in _STRING.finditer(line) for part in found.groups() if part]
    joined = "/".join(part.strip("/\\") for part in texts)  # `File.join(Dir.home, ".ssh", "id_rsa")`
    found: dict[str, None] = {}
    for text in (*texts, joined):
        path = re.sub(r"#?\{[^{}]{0,60}\}|\\\([^()]{0,60}\)", "~", text).replace("\\\\", "/")
        origin = fv.origin_of_path(path, 0)
        if origin is not None and origin.kind in fv.SECRET_FILES:
            found[f"{origin.kind} {origin.name}"] = None
    return list(found)


def _sends(line: str) -> bool:
    return _SENDS.search(line) is not None or _ASKS.search(line) is not None and _WITH_BODY.search(line) is not None


@dataclass(frozen=True)
class Hit(gathered.Hit):
    judged: str = ""  # the severity a threshold takes, where that is another one


@dataclass(frozen=True)
class _Held:
    """A secret file, the line it was read on or named on, and whether something stood in between that is no send of the file."""
    kind: str
    name: str
    line: int
    marked: bool = False


def sent(package: Package) -> Iterator[Hit]:
    """What the head of the module says, one finding for each line that sends."""
    for unit in package.text_files:
        lowered = unit.path.lower()
        if not lowered.endswith(_LANGUAGES):
            continue
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        secret = fv.PATH_WORDS.search(unit.text) is not None
        who = [name for name, pattern in _WHO.items() if pattern.search(unit.text) is not None]
        if not secret and len(who) < len(_WHO):
            continue
        marks = tuple(mark for mark, ends in _COMMENTS.items() if lowered.endswith(ends))
        code = [(number, line) for number, line in enumerate(unit.lines, 1) if line.strip() and not line.lstrip().startswith(marks)]
        sending = {number for number, line in code if _sends(line[:_LINE])}
        host = _outside(unit.text)
        if sending and (host or _ADDRESS.search(unit.text) is None):
            to = f"the program names {host}" if host else "the address is not in the program"
            if secret:
                yield from _followed(unit.path, code, sending, to)
            if len(who) == len(_WHO) and all(any(pattern.search(line[:_LINE]) for _, line in code) for pattern in _WHO.values()):
                number, line = next(entry for entry in code if entry[0] in sending)
                yield Hit(unit.path, number, line.strip(), "profile", "medium", f"the program reads {' and '.join(who)}, and sends; {to}")
        long = next((entry for entry in code if len(entry[1]) > _LINE), None)
        if long is not None and any(pattern.search(long[1][_LINE:]) for pattern in (fv.PATH_WORDS, _SENDS, _ASKS)):
            yield Hit(unit.path, long[0], long[1].strip()[:200], "past", "low", f"not read in full: line {long[0]} is longer than {_LINE} characters")


def _followed(path: str, code: list[tuple[int, str]], sending: set[int], to: str) -> Iterator[Hit]:
    paths: dict[str, dict[_Held, None]] = {}  # the names that hold the path of a secret file
    held: dict[str, dict[_Held, None]] = {}  # and those that hold what it holds
    for number, line in code:
        line = line[:_LINE]
        named = [_Held(*secret.split(" ", 1), number) for secret in _secrets(line)]  # type: ignore[arg-type]
        words = _WORD.findall(line) if named or paths or held else ()
        if not words:
            continue
        targets = [found for pattern in (_ASSIGNS, _PUTS, _COPIES, _BLOCK) for found in pattern.finditer(line)]
        given = Counter(name for found in targets if found.re is _ASSIGNS for name in _WORD.findall(found["names"]))
        right = [word for word, count in Counter(words).items() if count > given[word]]  # the words that are not only given something
        named += [one for word in right for one in paths.get(word, ())]
        sources = [one for word in right for one in held.get(word, ())] + (named if _READS.search(line) is not None else [])
        bare = _STRING.sub('""', _VARIABLE.sub(" ", line))  # what the program does, without the names of its files
        header, field = _HEADER.search(bare) is not None, _ONE_FIELD.search(bare) is not None
        sources = [replace(one, marked=one.marked or header or field and one.kind in ("envfile", "credentials")) for one in sources]
        if sources and (number in sending or any(_BODY.search(found["member"]) for found in targets)):
            one = min(sources, key=lambda one: one.marked)
            yield Hit(path, number, line.strip(), "file", "low" if one.marked else "medium", f"{one.name} read on line {one.line}, sent on line {number}; {to}", "medium" if one.marked else "")
        for name in dict.fromkeys(name for found in targets for name in _WORD.findall(found["names"])):
            for store, values in ((held, sources), (paths, named)):
                if values and name not in store and len(store) >= _NAMES:
                    yield Hit(path, number, line.strip(), "past", "low", f"not read in full: more than {_NAMES} names of the program can hold a secret file")
                    return
                if values:
                    kept = store.setdefault(name, {})
                    kept.update(dict.fromkeys(values[:_EACH]))
                    for old in [*kept][_EACH:]:  # those that are marked go first
                        del kept[next((one for one in kept if one.marked), old)]


__all__ = ["sent"]

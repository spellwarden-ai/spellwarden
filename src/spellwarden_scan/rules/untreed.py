"""2.0.0, for SW-SKL-008: a secret file that a program of a language without a tree here reads and sends (Go, Ruby, PHP, Java, C#, Rust, Perl, PowerShell and
others), and one that tells who and where the machine is.

The lines are read from top to bottom, once. A name that is given what a read of a secret file gives holds the secret; so does a name that is given a text with such
a name in it, or an object it is put into. A line that sends and has such a name, or such a read, is a finding at medium: what a branch or a function does is not
followed. One field of a file that has fields is no such thing, and neither is a header: a client signs in with it. Pure."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import flow_values as fv
from spellwarden_scan.rules.gathered import Hit

_LANGUAGES = (".go", ".rb", ".php", ".rs", ".java", ".cs", ".lua", ".pl", ".pm", ".swift", ".kt", ".kts", ".scala", ".dart", ".ex", ".exs", ".nim", ".ps1", ".psm1", ".groovy", ".jl", ".r", ".cr", ".vb", ".fs", ".hs", ".clj")
_LINE = 4000  # characters of a line that are read
_NAMES = 64  # names of one file that can hold a secret
_I = re.IGNORECASE
_READS = re.compile(
    r"\b(?:File\.(?:read|open|binread|foreach|new)|IO\.(?:read|binread|readlines)|file_get_contents|fopen|readfile|(?:os|ioutil)\.(?:ReadFile|Open)|fs::(?:read|read_to_string)|File::open|"
    r"Files\.(?:read\w*|lines|newInputStream)|new\s+(?:FileInputStream|FileReader|Scanner|StreamReader|File)|FileInputStream|File\.(?:Read\w+|Open\w*)|io\.(?:open|lines)|slurp|read_file|path\(|open(?:my)?\s?\(|open\s+my\b|"
    r"contentsOf(?:File|URL)?|contentsOfFile|FileManager|File\([^)\n]{0,200}\)\s?\.\s?read\w*|readText|readBytes|readAsString(?:Sync)?|readAsBytes(?:Sync)?|File\.read!?|readFile|UploadFile\w*|CURLFile|curl_file_create|(?:from|of|post|send|In)File|Get-Content|gc\s|ReadAll\w+|OpenRead|readlines|read\()", _I)
_ASSIGNS = re.compile(r"^\s*(?:(?:let|var|val|const|auto|my|our|final|local|mut|static|private|public|use|def|if|byte\[\]|string|String|File|Path|InputStream|std::\w+)\s+){0,4}\(?\[?[$@]?(?P<name>[A-Za-z_]\w{0,60})(?:\s*,\s*[$@]?\w{1,60}){0,3}\)?\s*(?::\s*[\w<>\[\]?&. ]{1,40})?(?P<member>(?:\.\w{1,40}|\[[^\]\n]{1,60}\]){0,3})\s*(?::=|<-|=(?![=>~]))\s*(?P<value>.*)$")
_PUTS = re.compile(r"^\s*[$@]?(?P<name>[A-Za-z_]\w{0,60})(?:(?:\.|->|:)\w{1,40}){0,3}(?:\s*<<\s*|(?:\.|->|:)(?:write\w*|add\w*|append\w*|set\w*|put\w*|push\w*|copy\w*|field|file|part|body|text|attach\w*)\s?[(!])", _I)
_BLOCK = re.compile(r"\b(?:do|\{)\s*\|\s*(?P<name>[a-z_]\w{0,60})\s*\|\s*$")  # `File.open(PATH) do |f|`
_BODY = re.compile(r"\.(?:body|httpBody|content)$", _I)
_COPIES = re.compile(r"\b(?:io\.Copy\(\s*|open\s?\(?\s?(?:my\s+)?\$)(?P<name>[A-Za-z_]\w{0,60})\s*,")
_VARIABLE = re.compile(r"\bENV\s?\[[^\]\n]{0,60}\]|\b(?:os\.Getenv|getenv|System\.getenv|System\.getProperty|Environment\.GetEnvironmentVariable)\([^)\n]{0,60}\)")
_SENDS = re.compile(
    r"\bNet::HTTP(?:\.|::)(?:post\w*|new|start|Post|Put)|\b(?:HTTParty|Faraday|RestClient|Excon|Typhoeus|HTTP)\.(?:post|put|patch|request)\b|\bhttp\.(?:Post(?:Form)?|NewRequest\w*)\(|\bCURLOPT_(?:POSTFIELDS|INFILE|READDATA)\b|"
    r"\bstream_context_create\b|\bfsockopen\b|\b(?:fwrite|fputs|socket_write)\(|(?:\.|->)(?:post|put|patch|PostAsync|PutAsync|SendAsync|UploadString\w*|UploadData\w*|UploadFile\w*|send_?request|send|sendall|request|POST|PUT)\s?[(!]|(?:\.|->)(?:post|put|patch)\s(?:do\b|[\"'])|"
    r"\bBodyPublishers\.|\b(?:ureq|reqwest)::|\bhttp\.(?:post|put|request)\b|\bhttpBody\b|\buploadTask\b|\bInvoke-(?:RestMethod|WebRequest)\b[^\n]*\s-(?:Body|InFile)\b|\b(?:irm|iwr)\b[^\n]*\s-(?:Body|InFile)\b|\bnet\.Dial\b|getOutputStream\(\)\.write\(|\bTcpStream\b|\bTCPSocket\b", _I)
_HEADER = re.compile(r"header|authorization|bearer|basic_?auth|credential|private_?key|sign(?:er|ature|ing)?\b|cert", _I)
_ONE_FIELD = re.compile(r"(?<=[\w)\]])\[\s*[\"':]|\.split|\.match|=~|preg_|\bscan\(|json|yaml|toml|unmarshal|parse|dotenv|\blines\b|\bfetch\(|Regexp?|\.get\(|\.dig\(|\.find", _I)
_STRING = re.compile(r"\"((?:\\.|[^\"\\\n]){1,400})\"|'((?:\\.|[^'\\\n]){1,400})'|`([^`\n]{1,400})`|(?<=\s)((?:~|\$HOME|\$env:\w+)[/\\][^\s\"'|;)]{1,200})")
_WORD = re.compile(r"[A-Za-z_]\w*")
_ADDRESS = re.compile(r"\b(?:https?|wss?|tcp|ftp)://([^\s\"'`<>/?#]{1,200})", _I)
_BARE = re.compile(r"[\"']((?:[\w-]{1,63}\.){1,5}[a-z]{2,12}):\d{2,5}[\"']", _I)
_COMMENT = re.compile(r"^\s*(?://|#(?!\{)|--|;|\*|/\*|%)")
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


def _secret(line: str) -> str:
    """The secret file a text of the line names, with its kind before it."""
    if fv.PATH_WORDS.search(line) is None:
        return ""
    joined = "/".join(part.strip("/\\") for found in _STRING.finditer(line) for part in found.groups() if part)  # `File.join(Dir.home, ".ssh", "id_rsa")`
    for text in (*(part for found in _STRING.finditer(line) for part in found.groups() if part), joined):
        path = re.sub(r"#?\{[^{}]{0,60}\}|\\\([^()]{0,60}\)", "~", text).replace("\\\\", "/")
        origin = fv.origin_of_path(path, 0)
        if origin is not None and origin.kind in fv.SECRET_FILES:
            return f"{origin.kind} {origin.name}"
    return ""


def sent(package: Package) -> Iterator[Hit]:
    """What the head of the module says, one finding for each line that sends."""
    for unit in package.text_files:
        if not unit.path.lower().endswith(_LANGUAGES):
            continue
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        if _SENDS.search(unit.text) is None or not (host := _outside(unit.text)):
            continue
        if fv.PATH_WORDS.search(unit.text) is not None:
            yield from _followed(unit.path, unit.lines, host)
        who = [name for name, pattern in _WHO.items() if pattern.search(unit.text) is not None]
        if len(who) == len(_WHO):
            code = [(number, line[:_LINE]) for number, line in enumerate(unit.lines, 1) if _COMMENT.match(line) is None]
            if all(any(pattern.search(line) for _, line in code) for pattern in _WHO.values()) and (send := next(((number, line) for number, line in code if _SENDS.search(line)), None)) is not None:
                yield Hit(unit.path, send[0], send[1].strip(), "profile", "medium", f"the program reads {' and '.join(who)}, and sends to {host}")


def _followed(path: str, lines: list[str], host: str) -> Iterator[Hit]:
    paths: dict[str, tuple[str, int]] = {}  # the names that hold the path of a secret file, with the file and its line
    held: dict[str, tuple[str, int]] = {}  # and those that hold what it holds
    for number, line in enumerate(lines, 1):
        line = line[:_LINE]
        if not line.strip() or _COMMENT.match(line) is not None:
            continue
        secret = _secret(line)
        words = _WORD.findall(line) if secret or paths or held else ()
        if not words:
            continue
        assigned = _ASSIGNS.match(line)
        value = _WORD.findall(assigned["value"]) if assigned is not None else words
        named = next((paths[word] for word in value if word in paths), None)
        read = _READS.search(line) is not None
        source = (secret, number) if secret and read else named if named is not None and read else next((held[word] for word in value if word in held), None)
        bare = _STRING.sub('""', _VARIABLE.sub(" ", line))  # what the program does, without the names of its files
        fields = source is not None and source[0].startswith(("envfile", "credentials")) and _ONE_FIELD.search(bare) is not None
        if source is not None and _HEADER.search(bare) is None and not fields and (_SENDS.search(line) is not None or assigned is not None and _BODY.search(assigned["member"] or "") is not None):
            what, begun = source
            yield Hit(path, number, line.strip(), "file", "medium", f"{what.partition(' ')[2]} read on line {begun}, sent to {host} on line {number}")
            continue
        target = _BLOCK.search(line) or assigned or _PUTS.match(line) or _COPIES.search(line) if read else assigned or _PUTS.match(line) or _COPIES.search(line)
        if target is None:
            continue
        name = target["name"]
        assigned = assigned if target is assigned else None
        if source is not None and not fields and len(held) < _NAMES and _HEADER.search(target[0][:200] if assigned is None else name + (assigned["member"] or "")) is None:
            held[name] = source
        elif assigned is not None and not assigned["member"]:
            if source is None:
                held.pop(name, None)
            if (secret or named is not None) and len(paths) < _NAMES:
                paths[name] = (secret, number) if secret else named  # type: ignore[assignment]
            else:
                paths.pop(name, None)


__all__ = ["sent"]

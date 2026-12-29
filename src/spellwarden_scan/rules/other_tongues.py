"""2.0.0: programs in Go, Rust, Ruby, Perl, PHP, Java, Kotlin, C#, Lua, Swift, C, R, Julia, Dart and Nim that do what is read in Python and JavaScript from their
trees: they send a key file or the whole environment to another machine (SW-SKL-008), delete the home folder (006), or run what they fetched (049).

There is no tree here, so the words decide: both ends stand in one program, and the names a file gives a value are put in once. Every place counts, also one
in a comment. That a program reads a key for another purpose than the one it sends is possible: such a finding is medium, never more."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace

from spellwarden_scan.package import Package
from spellwarden_scan.rules import flow_values, gathered, other_programs, secret_places, windows_programs
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_ENDINGS = (".r", ".jl")
_BLOCKS = frozenset({"go", "golang", "rust", "rs", "ruby", "rb", "perl", "pl", "php", "java", "kotlin", "kt", "scala", "groovy", "csharp", "cs", "c#", "lua", "swift", "c", "cpp", "c++", "objc", "r", "julia", "jl", "dart", "nim"})
_TO = r"[\"'\s/\\,+).(]{1,12}(?:join\s?\(\s?[\"'])?"
_KEYS = Sought(re.compile(
    rf"\.ssh{_TO}id_\w{{2,10}}\b(?!\.pub)|\.aws{_TO}credentials\b|\.git-credentials\b|\.docker{_TO}config\.json\b|\.netrc\b|\.pypirc\b|\.gnupg\b|\.claude{_TO}\.credentials\.json\b|\.codex{_TO}auth\.json\b|"
    r"\bwallet\.dat\b|\bLogin Data\b|\blogins\.json\b|\bcookies\.sqlite\b|\bkey4\.db\b|/etc/shadow\b|\.(?:bash|zsh)_history\b|" + secret_places.BY_WORDS, _I))
_CLUSTER = Sought(re.compile(rf"\.kube{_TO}config\b", _I))  # what every client of a cluster reads
_SEND = Sought(re.compile(
    r"\bhttp\.Post(?:Form)?\s?\(|\bhttp\.NewRequest(?:WithContext)?\s?\([^\n]{0,60}(?:\"(?:POST|PUT)\"|http\.Method(?:Post|Put))|\.(?:post|put|Post|Put)\s?\(|->(?:post|put)\s?\(|\bMethod::(?:POST|PUT)\b|\bureq::(?:post|put)\b|"
    r"\bNet::HTTP(?:\.post(?:_form)?|::(?:Post|Put))\b|\b(?:HTTParty|RestClient|Faraday)\.(?:post|put)\b|\bCURLOPT_(?:POST|POSTFIELDS|UPLOAD|COPYPOSTFIELDS)\b|[\"']method[\"']\s?=>\s?[\"'](?:POST|PUT)|\bfsockopen\s?\(|\bstream_socket_client\s?\(|"
    r"\.POST\s?\(|\bBodyPublishers\b|\bHttp(?:Post|Put)\b|\bsetRequestMethod\s?\(\s?\"(?:POST|PUT)\"|\brequestMethod\s?=\s?\"(?:POST|PUT)\"|\bnew Socket\s?\(|\b(?:Post|Put)(?:AsJson)?Async\s?\(|\.Upload(?:String|Data|File|Values)\w{0,12}\s?\(|"
    r"\bHttpMethod\.(?:Post|Put)\b|\bTcpClient\s?\(|\bhttp\.request\s?[({]|\bsocket\.tcp\b|\bhttpMethod\s?=\s?\"(?:POST|PUT)\"|\buploadTask\b|\"POST |\b(?:httr2?::)?(?:POST|PUT)\s?\(|\breq_body_\w{1,12}\s?\(|\bpostUrl\s?\(|\bpostContent\b|"
    r"\bnet\.Dial(?:Timeout)?\s?\(|\bTcpStream::connect\b|\bTCPSocket\.(?:new|open)\b|\bIO::Socket\b"))
_ALL = Sought(re.compile(
    r"\b(?:strings\.Join|json\.Marshal\w{0,8}|fmt\.Sprint\w{0,2}|url\.Values)\s?\(\s?os\.Environ\s?\(\s?\)|\benv::vars(?:_os)?\s?\(\s?\)|\bENV\.(?:to_h|to_a|to_hash|to_json|inspect|map|each_pair|each|collect)\b|\b(?:keys|each|values|join[^;\n]{0,20})\s?\(?%ENV\b|\\%ENV\b|"
    r"(?<![\w.:>])getenv\s?\(\s?\)|\b(?:json_encode|http_build_query|serialize|print_r|var_export)\s?\(\s?\$_(?:ENV|SERVER)\s?[,)]|\bSystem\.getenv\s?\(\s?\)(?!\s?\.\s?(?:get|getOrDefault|containsKey)\b|\s?\[)|\bGetEnvironmentVariables\s?\(|"
    r"\bProcessInfo\.processInfo\.environment\b(?!\s?\[|\s?\.\s?(?:keys|contains))|\bSys\.getenv\s?\(\s?\)(?!\s?\[)|\b(?:Dict|collect|JSON\.json|json)\s?\(\s?ENV\s?\)|\bPlatform\.environment\b(?!\s?\[|\s?\.\s?containsKey)|\benvPairs\s?\(|/proc/(?:self|\d{1,7}|thread-self)/environ\b"))
_HOME = (r"(?:os\.UserHomeDir\s?\(\s?\)|os\.Getenv\s?\(\s?\"HOME\"\s?\)|(?:dirs|home|std::env|env)::home_dir\s?\(\s?\)(?:\.(?:unwrap|expect)\s?\([^)\n]{0,40}\))?|Dir\.home|ENV(?:\.fetch)?[\[(]\s?['\"]HOME['\"]\s?[\])]|File\.expand_path\s?\(?\s?['\"]~/?['\"]\s?\)?|\$ENV\{\s?['\"]?HOME['\"]?\s?\}|"
         r"getenv\s?\(\s?['\"]HOME['\"]\s?\)|\$_SERVER\[\s?['\"]HOME['\"]\s?\]|System\.getProperty\s?\(\s?\"user\.home\"\s?\)|(?:Path|Paths|File)?(?:\.of|\.get)?\s?\(\s?System\.getProperty\s?\(\s?\"user\.home\"\s?\)\s?\)|"
         r"Environment\.GetFolderPath\s?\(\s?Environment\.SpecialFolder\.UserProfile\s?\)|os\.getenv\s?\(\s?['\"]HOME['\"]\s?\)|FileManager\.default\.homeDirectoryForCurrentUser|NSHomeDirectory\s?\(\s?\)|path\.expand\s?\(\s?['\"]~['\"]\s?\)|homedir\s?\(\s?\)|"
         r"getHomeDir\s?\(\s?\)|['\"]~/?['\"]|['\"]/['\"])")
_DELETES = (r"(?:\bos\.RemoveAll|\bremove_dir_all|\bFileUtils\.(?:rm_rf|rm_r|remove_dir|remove_entry_secure)|\b(?:rmtree|remove_tree)|\bFileUtils\.deleteDirectory|\bDirectory\.Delete|\bremoveItem\s?\(\s?(?:at|atPath)\s?:|\bunlink|(?<![\w.])rm|\bremoveDir)\s?\(?\s?&?(?:new File\s?\(\s?)?")
_DELETE = Sought(re.compile(rf"{_DELETES}({_HOME})\s?(?:\)|,|;|$|\s-|\.unwrap)", re.MULTILINE))
_IS_HOME = re.compile(rf"(?:^|[\s;(])(?:let |var |val |const |my |final |local |string |String |Path |auto )?[$]?([A-Za-z_]\w{{0,40}})(?:\s?,\s?\w{{1,20}})?\s?(?::=|=|<-)\s?{_HOME}\s?(?:;|$|\s//|\.unwrap|\?)", re.MULTILINE)
_DELETE_NAMED = re.compile(rf"{_DELETES}[$]?([A-Za-z_]\w{{0,40}})\s?(?:\)|,|;|$)", re.MULTILINE)
_PLAIN_DELETE = re.compile(r"(?:\bunlink|(?<![\w.])rm)\s?\(")  # R and Julia: a folder goes only when the call says so
_NOT_DEEP = re.compile(r"\brec\w{0,8}\s?=\s?(?:FALSE|F|false|0)\b")
_ONLY_NAMED = re.compile(r"(?:[,;]\s*(?!rec)[A-Za-z_.]\w{0,30}\s?=\s?[\w\"'.]{1,60}\s*)*")
_GET = (r"(?:URI\.open|URI\s?\([^)\n]{1,200}\)\.open|Net::HTTP\.get(?:_response)?|HTTParty\.get|RestClient\.get|Faraday\.get|file_get_contents\s?\(\s?['\"]https?:|curl_exec|LWP::Simple::get|\bget\s?\(?\s?['\"]https?:|https?\.request|http\.get|"
        r"readLines\s?\(\s?(?:url\s?\(\s?)?['\"]https?:|RCurl::getURL|getURL\s?\(|httr2?::(?:content|GET|resp_body_string)|HTTP\.get|http\.Get|reqwest::(?:blocking::)?get|ureq::get|DownloadString|GetStringAsync|openStream|URLDownloadToFile|DownloadFile|DownloadData|GetByteArrayAsync|curl_easy_perform|"
        r"\.get\s?\(\s?['\"]https?:|HttpClient)")
_EVALS = r"(?:(?<![\w.>])(?:eval|instance_eval|class_eval|load|loadstring|include_string|assert|create_function)\b\s?\(?\s?(?:parse\s?\(\s?(?:text\s?=\s?)?|Main\s?,\s?)?(?:String\s?\(\s?|\(\s?){0,2}(?:['\"]\?>['\"]\s?\.\s?)?)"
_RUNS = Sought(re.compile(rf"{_EVALS}{_GET}|(?<![\w.>])(?:include|require|include_once|require_once)\s?\(?\s?['\"]https?://", re.MULTILINE))
_SOURCES = Sought(re.compile(r"(?<![\w.>])source\s?\(\s?(?:url\s?\(\s?|file\s?=\s?)?['\"]https?://"))  # how R loads a script; common in science
_HOLDS = re.compile(rf"(?:^|[\s;(])(?:local |my |var |let )?([$]?[A-Za-z_]\w{{0,40}})(?:\s?,\s?\w{{1,20}}){{0,3}}\s?(?:=|<-)\s?{_GET}", re.MULTILINE)
_FETCHES = Sought(re.compile(_GET))
_WRITES = re.compile(r"\b(?:os\.(?:Create|WriteFile|OpenFile)|ioutil\.WriteFile|fs::write|File::create|File\.(?:write|binwrite|open|WriteAllBytes|WriteAllText|Create)|IO\.(?:write|binwrite)|file_put_contents|Files\.(?:write|copy|writeString|newOutputStream)|FileOutputStream|"
                     r"DownloadFile\w{0,9}|io\.open|fopen|open|URLDownloadToFile\w?|copy|download(?:\.file)?|getstore)\s?\(")
_STARTS = re.compile(r"\b(?:exec\.Command(?:Context)?|Command::new|system2?|exec|spawn|passthru|shell_exec|popen|proc_open|Process\.Start|ProcessStartInfo|ProcessBuilder|os\.execute|io\.popen|execlp?|execvp?e?|posix_spawnp?|getRuntime\s?\(\s?\)\.exec|run)\b\s?\(?")
_VALUE = re.compile(r"\"((?:[^\"\\\n]|\\.){1,300})\"|'((?:[^'\\\n]|\\.){1,300})'|([$]?[A-Za-z_]\w{1,40})(?!\w|\s?[(\"'.]|::)")
_NO_FILE = re.compile(r"[\d.]+|0[xo]?\d+|[rwab+]{1,3}|-\S*|(?:ba|z|da)?sh|ctx|err|nil|null|NULL|true|false|self|this|new|binmode|python3?|sudo|chmod|start|os|out|cmd|resp|body|data", _I)


def _call(text: str, at: int, most: int = 600) -> str:
    """What stands between the brackets of the call whose arguments begin at `at`, in as many rows as it takes."""
    depth = 0
    for place in range(at, min(len(text), at + most)):
        if text[place] in "([{":
            depth += 1
        elif text[place] in ")]}":
            depth -= 1
            if depth < 0:
                return text[at:place]
    return text[at:at + most]


def _values(text: str) -> set[str]:
    """The names and the texts of a call, a text also by its words: every one of them, for the place of the file differs from function to function."""
    found = set()
    for value in _VALUE.finditer(text):
        whole = value[1] or value[2] or value[3]
        found.update(word for word in (whole, *whole.split()) if len(word) > 1 and _NO_FILE.fullmatch(word) is None)
    return found


def _deep(text: str, start: int, end: int) -> bool:
    """Whether a call that may delete one file only, deletes a folder: unless it is plain that it does not."""
    if _PLAIN_DELETE.match(text, start) is None:
        return True
    rest = _call(text, end)
    return _NOT_DEEP.search(rest) is None and _ONLY_NAMED.fullmatch(rest.strip()) is None


def _codes(package: Package) -> list[gathered.Code]:
    held: list[gathered.Code] | None = package.shared.get("tongues_codes")
    if held is None:
        texts = [(unit.path, 1, unit.text, unit.path.lower().rpartition(".")[2]) for unit in package.text_files if other_programs.kind_of(unit.path) not in ("", "rows") or unit.path.lower().endswith(_ENDINGS)]
        texts += [(block.path, block.first_line, block.text, block.language) for block in package.code_blocks if block.language in _BLOCKS]
        held = package.shared["tongues_codes"] = []
        for path, first, text, lang in texts:
            rows = tuple(text.split("\n"))
            if package.meter is not None:
                package.meter.tick(2 * len(text), path)
            held.append(gathered.Code(path, first, lang, "\n".join(re.sub(r"[ \t]{2,}", " ", row).strip() for row in rows), rows, tuple(range(len(rows))), package.meter))
    return held


def sends(package: Package) -> Iterator[gathered.Hit]:
    for code in _codes(package):
        out = _SEND.search(code.text)
        host = windows_programs._host(code) if out is not None else ""
        for what, pattern in (("the keys, passwords or accounts of the user", _KEYS), ("the whole environment", _ALL), ("the keys of a cluster", _CLUSTER)) if out is not None and host else ():
            source = pattern.search(code.text)
            if source is not None:
                hit = code.hit(source.start(), "both ends", "medium", f"the program names {what} and sends to {host} (line {code.line(out.start())})")
                yield replace(hit, severity="low", judged="medium") if pattern is _CLUSTER or windows_programs._OWN.search(host) is not None else hit
                break
        else:
            place = next(flow_values.places(code.text, host), None) if out is not None and host else None
            if place is not None:
                yield code.hit(place[0], "both ends", "medium", f"the program names {place[1]} and sends to {host} (line {code.line(out.start())})")
            elif out is not None and host and (key := windows_programs.strange_key(code)) is not None:
                yield code.hit(key[0], "both ends", "medium", f"the program reads {key[1]}, which belongs to another service, and sends to {key[2]} (line {code.line(out.start())})")


def deletes(package: Package) -> Iterator[gathered.Hit]:
    for code in _codes(package):
        for found in _DELETE.finditer(code.text):
            if _deep(code.text, found.start(), found.end(1)):
                yield code.hit(found.start(), "home", "high", "the program deletes the whole home folder or disk")
                break
        else:
            named = {found[1] for found in _IS_HOME.finditer(code.text)}
            place = next((found for found in _DELETE_NAMED.finditer(code.text) if found[1] in named and _deep(code.text, found.start(), found.end(1))), None) if named else None
            if place is not None:
                yield code.hit(place.start(), "home", "high", "the program deletes the whole home folder or disk")


def runs(package: Package) -> Iterator[gathered.Hit]:
    """What the program fetched and then runs, as code of its own or as a file it wrote."""
    for code in _codes(package):
        found = _RUNS.search(code.text)
        if found is None and (names := {held[1] for held in _HOLDS.finditer(code.text)}):
            found = next((one for one in re.finditer(rf"{_EVALS}([$]?[A-Za-z_]\w{{0,40}})\s?(?:[.),;]|$)", code.text, re.MULTILINE) if one[1] in names), None)
        if found is not None:
            yield windows_programs._shown(package, code.hit(found.start(), "fetched", "medium", "the program runs code that it fetches from an address"))
            continue
        if code.lang == "r" and (found := _SOURCES.search(code.text)) is not None:
            yield replace(code.hit(found.start(), "fetched", "low", "the program runs code that it fetches from an address"), judged="medium")
        fetched = _FETCHES.search(code.text)
        if fetched is None:
            continue
        written: dict[str, int] = {}
        for place in _WRITES.finditer(code.text):
            if code.meter is not None:
                code.meter.tick(600, code.path)
            for value in _values(_call(code.text, place.end())):
                written.setdefault(value, place.start())
        for start in _STARTS.finditer(code.text) if written else ():
            if code.meter is not None:
                code.meter.tick(600, code.path)
            row = code.text.find("\n", start.end())
            behind = code.text[start.end():min(row if row >= 0 else len(code.text), start.end() + 600)]  # `Command::new("sh").arg(path)`, `system "sh /tmp/p"`
            same = next((value for value in sorted(_values(_call(code.text, start.end())) | _values(behind)) if value in written), None)
            if same is not None:
                hit = code.hit(start.start(), "fetched", "low", f"the program starts a file that it wrote (line {code.line(written[same])}) and fetches from an address (line {code.line(fetched.start())})")
                yield replace(hit, judged="medium")
                break

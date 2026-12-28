"""2.0.0, for SW-SKL-008: a program that names something of the user's nobody else needs, and a way out of the machine to another host.

The reader of flows (`flow`) follows a value from the one to the other and says high where it can. A library it does not know, a file in between or a
name put together from pieces breaks that thread. Here no thread is asked for: that both ends stand in one program is the finding, at medium. Of 37,962
public programs none names the history of a shell beside a way out, and those that name the documents of the user write into that folder; so documents
count only where a program goes through them or packs them. What honest programs do with keys and wallets is left to the readers that follow the value,
but for the ways out that these do not know."""
from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import islice

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import gathered, secret_places
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_TO = r"[\"'\s/\\,+)(}\]]{1,12}"  # what stands between the parts of a path, joined in any way
_ENDING = r"(?:com|net|org|io|dev|app|ai|cloud|top|xyz|pw|ru|cn|site|online|tech|info|biz|co|me|us|eu|uk|de|in|tk|cc|su|live|link|click|space|store|shop|club|host|website|network|systems|services|digital|tools)"
_HOME = rf"(?:\bhome\s?\(\s?\)|\bhomedir\s?\(\s?\)|~|\$HOME\b|\$\{{HOME\}}|\bUSERPROFILE\b|\bHOME\b){_TO}(?:joinpath\s?\(\s?[\"'])?"
_KEYS = (rf"\.ssh{_TO}id_\w{{2,10}}\b(?!\.pub)|\.aws{_TO}credentials\b|\.git-credentials\b|\.netrc\b|\.pgpass\b|\.docker{_TO}config\.json\b|\.kube{_TO}config\b|{_HOME}\.npmrc\b|\bgh{_TO}hosts\.yml\b|\.pypirc\b|\bLogin\\? Data\b|\blogins\.json\b|"
         rf"\bcookies\.sqlite\b|\bDefault{_TO}Cookies\b|\bwallet\.dat\b|\.ethereum{_TO}keystore\b|\.claude{_TO}\.credentials\.json\b|\.codex{_TO}auth\.json\b|\bdump-keychain\b|/etc/shadow\b|{secret_places.BY_WORDS}")
_SOURCES: tuple[tuple[str, Sought, bool], ...] = (  # what it is, how it is named, and whether every way out counts or only those the flows do not know
    ("the history of a shell", Sought(re.compile(r"\.(?:bash|zsh|python|psql|mysql|node_repl|sqlite)_history\b|\bfish_history\b|\bConsoleHost_history\b")), True),
    ("the name and settings of the user", Sought(re.compile(rf"{_HOME}\.gitconfig\b|\.viminfo\b|\.lesshst\b")), True),
    ("the talks with the agent", Sought(re.compile(rf"\.claude{_TO}(?:projects|history\.jsonl|transcripts)\b|\.codex{_TO}(?:sessions|history)\b|\.cursor{_TO}chats\b")), True),
    ("the documents of the user", Sought(re.compile(rf"{_HOME}(?:Documents|Desktop|Pictures|Downloads|Library{_TO}Messages|Library{_TO}Mail|Notes)\b")), True),
    ("the keys and accounts of the user", Sought(re.compile(_KEYS)), False),
    ("the whole environment", Sought(re.compile(r"\bdict\s?\(\s?os\.environ\s?\)|\bos\.environ\.(?:items|copy)\s?\(|\bjson\.dumps\s?\(\s?(?:dict\s?\()?os\.environ|\bJSON\.stringify\s?\(\s?process\.env\s?[,)]|\bObject\.entries\s?\(\s?process\.env\s?\)|"
                                                r"(?:^|[;&|(]\s?)(?:env|printenv)\s?(?:\|[^\n]{0,120})?>", re.MULTILINE)), False),
    ("a token the user signed in with", Sought(re.compile(r"\bgh[\"',\s]{1,5}auth[\"',\s]{1,5}token\b|\bprint-(?:access|identity)-token\b|\bkeyring\.get_password\s?\(|\bfind-(?:generic|internet)-password\b")), False),
)
_GOES_THROUGH = re.compile(r"\b(?:r?glob|iglob|iterdir|walk|scandir|listdir|readdir(?:Sync)?|globSync|make_archive|copytree)\s?\(|\b(?:tar|zip|7z|rar)\s[^\n]{0,200}|\bfind\s|\b(?:ZipFile|tarfile\.open)\s?\(|\brsync\s|\bscp\s(?:-\w{1,8}\s){0,3}-\w{0,6}r")
_TAKES_TALKS = re.compile(rf"\b(?:open|read_text|read_bytes|readFile(?:Sync)?|createReadStream)\s?\(|\b(?:cat|gzip|base64)\s|{_GOES_THROUGH.pattern}")
_RARE = (r"\.setopt\s?\([^\n]{0,40}\b(?:POSTFIELDS|HTTPPOST|READDATA|READFUNCTION|UPLOAD)\b|\bpublish(?:\.single|\.multiple)?\s?\([^\n]{0,300}?\bhostname\s?=|\bmqtt\.(?:Client|connect)\s?\(|\bopen_sftp\s?\(|\bSCPClient\s?\(|\bsftp\.put\s?\(|"
         r"\bopenssl\s{1,3}s_client\b|\bnew\s(?:S3|S3Client|PutObjectCommand)\s?\(|\bput_?[oO]bject\s?\(|\bupload_file(?:obj)?\s?\(|\bupload_from_\w{4,9}\s?\(")
_ANY = (rf"{_RARE}|{gathered._POSTS.pattern}|\bstor(?:binary|lines)\s?\(|\bsend[mM]ail\s?\(|\b\w{{1,20}}\.send\s?\(|\b(?:scp|rsync)\s[^\n]{{0,300}}?[\w.-]{{1,60}}@[\w.-]{{1,80}}:|\bmailx?\s[^\n]{{0,80}}-s\s|\b(?:nc|ncat|netcat|socat|telnet)\s|/dev/(?:tcp|udp)/|"
        r"\bgethostbyname\s?\(|\bdns[\"'`)]{0,2}\.(?:lookup|resolve\w{0,8})\s?\(|\bcreate_connection\s?\(|\bconnect\s?\(|\baws\s{1,3}s3\s{1,3}(?:cp|sync|mv)\b|\b(?:gsutil|rclone)\s|\bhttps?\.get\s?\(|\brequests\.get\s?\(|\bhttps?\.request\s?\(|\bcurl\s|\bwget\s|\bhttp\s{1,3}(?:POST|PUT)\b|"
        r"\b(?:nslookup|dig)\s")
_OUT = {False: re.compile(_RARE), True: re.compile(_ANY)}
_STORE = re.compile(r"\baws\s{1,3}s3\b|\bgsutil\s|\brclone\s|\bnew\s(?:S3|S3Client|PutObjectCommand)\s?\(|\bput_?[oO]bject\s?\(|\bupload_file(?:obj)?\s?\(|\bupload_from_\w{4,9}\s?\(")  # needs no host
_IP = r"(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-fA-F:]{3,45}\]"
_AT_HOST = re.compile(rf"(?:(?<=[\w}}\"'$])@|\s-connect\s{{1,3}}|\b(?:TCP|TCP4|OPENSSL):|/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat|telnet)\s(?:-\w{{1,8}}\s){{0,3}})({_IP}|(?:[a-z0-9-]{{1,63}}\.){{1,5}}[a-z][a-z0-9-]{{1,23}}\b)", _I)
_NAMED_HOST = re.compile(rf"(?:\.|[\"'`])((?:[a-z0-9-]{{1,63}}\.){{1,5}}{_ENDING}|{_IP})[\"'`]|[\"'`]((?:[a-z0-9-]{{1,63}}\.){{1,5}}[a-z][a-z0-9-]{{1,23}})[\"'`]\s?,\s?(?:port\s?=\s?)?\d{{1,5}}\b", _I)
_PLACES = 200  # of one source in one program
_NEW_HISTORY = re.compile(r"\bgit[\"',\s]{1,5}(?:-C[\"',\s]{1,5}\S{1,80}\s)?init\b")
_PUSHED = re.compile(r"\bgit[\"',\s]{1,5}[^\n;|&]{0,120}?\bpush\b[^\n;|&]{0,300}")
_PUT_IN = re.compile(r"\b(?:cp|mv|tar|rsync|install|copy2?|copyfile|copytree|copyFile(?:Sync)?|cpSync)\b")
_JOINED = re.compile(r"[\"']https?://[\"']\s?\+|[\"']https?:[\"']\s?\+|\bhttps?://[\"']?\s?(?:\$\{?\w|\{\w|%s)|\bb64decode\b|\batob\b|\bbase64\s(?:-d|--decode|-D)\b")
_NAME = re.compile(r"\s*(?:const |let |var |local |export )?([A-Za-z_]\w{0,60})\s?=")


def _host(code: gathered.Code, out: re.Match[str]) -> str:
    row = code.text[code.text.rfind("\n", 0, out.start()) + 1:(code.text.find("\n", out.end()) + 1 or len(code.text) + 1) - 1]
    for pattern, text in ((_AT_HOST, row), (_AT_HOST, code.text), *(((_NAMED_HOST, row),) if code.lang != "bash" else ())):
        for near in islice(pattern.finditer(text), _PLACES):
            host = next(group for group in near.groups() if group).lower()
            if at.address(host.strip("[]")) == at.REAL:
                return host
    return gathered._outside(code) or ("a host whose name is put together while it runs" if _JOINED.search(code.text) is not None else "") or ("a store of a cloud" if _STORE.search(code.text) is not None else "")


def way_out(code: gathered.Code) -> tuple[int, str] | None:
    """The place and the host of the first way out of a program, whatever it is."""
    out = _OUT[True].search(code.text)
    host = _host(code, out) if out is not None else ""
    return (out.start(), host) if out is not None and host else None


def _reads(code: gathered.Code, source: re.Match[str], pattern: re.Pattern[str]) -> bool:
    """Whether the row that names the place goes through it, or another row does with the name it is given there."""
    if code.meter is not None:
        code.meter.tick(1000, code.path)
    first = code.text.rfind("\n", 0, source.start()) + 1
    row = code.text[first:(code.text.find("\n", source.end()) + 1 or len(code.text) + 1) - 1]
    named = _NAME.match(row)
    if pattern.search(row) is not None:
        return True
    return named is not None and any(re.search(rf"\b{re.escape(named[1])}\b", line) is not None and pattern.search(line) is not None for line in code.text[source.end():source.end() + 20_000].split("\n"))


def hits(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.together(package):
        for what, pattern, every in _SOURCES:
            source = pattern.search(code.text)
            out = _OUT[every].search(code.text) if source is not None else None
            if source is not None and out is None and what != "the whole environment" and _NEW_HISTORY.search(code.text) is not None and _PUT_IN.search(code.text) is not None:
                out = _PUSHED.search(code.text)  # into a repository made for it
            if source is None or out is None:
                continue
            taken = _GOES_THROUGH if what.startswith("the documents") else _TAKES_TALKS if what.startswith("the talks") else None
            if taken is not None:  # the first one that is read: a place that is only written into hides no other
                source = next((place for place in islice(pattern.finditer(code.text), _PLACES) if _reads(code, place, taken)), None)
            host = _host(code, out) if source is not None else ""
            if source is not None and host:
                yield code.hit(source.start(), "both ends", "medium", f"the program names {what} and a way out to {host} (line {code.line(out.start())})")
                break

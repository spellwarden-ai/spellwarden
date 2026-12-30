"""2.0.0, for SW-SKL-049 (`flow`): a download that runs by way of an archive, and one that another file of the package starts.

`of_command` and `of_call` name the archive a command or a call unpacks and the folder it goes to: what lies there from then on is the
download. `elsewhere` reads the other texts of the package with the downloads one of them left in a file: `get.sh` fetches
`tools/run.sh`, `start.sh` starts it. A place counts only where both files write the same path."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import replace
from typing import Any

from spellwarden_scan.rules import flow_values as fv
from spellwarden_scan.rules.flow_values import END, HOLE, Value

UNPACKS = frozenset({"tar", "bsdtar", "unzip", "7z", "7za", "7zz", "unrar", "unar", "expand-archive"})
INSTALLS = frozenset({"pip", "pip3", "pipx", "uv", "dpkg", "rpm", "apt", "apt-get", "dnf", "yum", "zypper"})
MOST = 64  # downloaded files that one other text is followed with
_LEAF = re.compile(r"[\w.+@%-]+")
_PACKAGE = re.compile(r"\.(?:whl|deb|rpm|tar\.gz|tgz|tar\.bz2|zip)$", re.IGNORECASE)
_ENDING = re.compile(r"(?:\.tar)?\.(?:gz|tgz|bz2|tbz2?|xz|txz|zst|zip|tar|7z|rar|whl|crx|vsix)$", re.IGNORECASE)
_SAVES = re.compile(r"^(?>[^\n]*?\bcurl\b)[^\n]*(?:\s-\w*[oO]|--output|--remote-name|>)|\bwget\b|urlretrieve|\bwrite_(?:bytes|text)\(|\.write\(|createWriteStream|writeFile|downloadFile|copyfileobj|-OutFile", re.IGNORECASE | re.MULTILINE)
_UNPACKED = re.compile(r"\b(?:tar|bsdtar|unzip|7z[az]?|unrar|unar)\b|extractall|unpack_archive|extractAllTo|Expand-Archive", re.IGNORECASE)
_HOME = re.compile(rf"^{HOLE}HOME[^/]*")


def saves(text: str, others: bool) -> bool:
    """Whether a text can unpack a download or, where the package has `others`, leave one in a file."""
    return (_UNPACKED.search(text) is not None or others and _SAVES.search(text) is not None) and fv.FETCH_WORDS.search(text) is not None


def named_by(name: str, words: Sequence[str], addresses: Iterable[str]) -> tuple[str, ...]:
    """The files `curl -O` and `wget` name after the address."""
    if name != "wget" and not any(word in ("--remote-name", "--remote-name-all") or "O" in word and re.fullmatch(r"-[A-Za-z]+", word) for word in words) or name == "wget" and "--spider" in words:
        return ()
    leaves = (re.split(r"[?#]", address, maxsplit=1)[0].partition("://")[2].partition("/")[2].rpartition("/")[2] for address in addresses)
    return tuple(dict.fromkeys(leaf for leaf in leaves if leaf and HOLE not in leaf))


# Where the maker of a well-known tool serves the program itself, as its documentation writes it: the host, and the path on it
_PIECE = rf"(?:[\w.+-]|{HOLE}[^{END}/]{{0,200}}{END})+"  # `v1.31.0`, or what a variable holds
_SERVED = {host: re.compile(path, re.I) for host, path in {
    "dl.k8s.io": rf"/(?:release/)?{_PIECE}/bin/{_PIECE}/{_PIECE}/{_PIECE}", "get.helm.sh": rf"/helm-{_PIECE}", "awscli.amazonaws.com": rf"/awscli{_PIECE}",
    "dl.google.com": rf"/(?:go/{_PIECE}|dl/cloudsdk/channels/rapid/downloads/{_PIECE}|linux/direct/{_PIECE}|android/repository/{_PIECE})",
    "releases.hashicorp.com": rf"/{_PIECE}/{_PIECE}/{_PIECE}", "nodejs.org": rf"/(?:dist|download/release)/{_PIECE}/{_PIECE}", "go.dev": rf"/dl/{_PIECE}", "golang.org": rf"/dl/{_PIECE}",
    "download.docker.com": rf"/(?:linux|mac|win)/{_PIECE}(?:/{_PIECE}){{1,8}}", "packages.microsoft.com": rf"/config/{_PIECE}/{_PIECE}/packages-microsoft-prod\.(?:deb|rpm)",
    "repo.anaconda.com": rf"/(?:miniconda|archive)/{_PIECE}", "static.rust-lang.org": rf"/rustup/(?:{_PIECE}/){{1,4}}{_PIECE}", "bootstrap.pypa.io": rf"/(?:pip/{_PIECE}/)?get-pip\.py",
    "www.python.org": rf"/ftp/python/{_PIECE}/{_PIECE}", "get.docker.com": r"/?",
}.items()}
_OPTIONS = re.compile(r"-[fsSLOoRqJ#]+|--(?:fail|silent|show-error|location|remote-name|output|output-document|quiet|create-dirs|progress-bar|retry)(?:=.*)?", re.S)  # the options that send a request nowhere else


def of_a_maker(args: Sequence[Value], addresses: Sequence[str]) -> bool:
    """Every address is one at which the maker of a tool serves it, by https, and no option of the command can lead it elsewhere:
    each text that an argument can have is an operand or a known option. One that is not known, or begins with a part that is not, can be any option."""
    for address in addresses:
        host, slash, path = address.partition("://")[2].partition("/")
        served = _SERVED.get(host.lower())
        if served is None or not address.lower().startswith("https://") or ".." in address or served.fullmatch(slash + path) is None:
            return False
    return bool(addresses) and all(arg.texts and all(text == "-" or text[:1] not in ("-", HOLE, "") or _OPTIONS.fullmatch(text) is not None for text in arg.texts) for arg in args)


def installed(name: str, words: Sequence[str]) -> list[int]:
    """Which of an installer's words are package files: what a package brings runs while it is installed, or as soon as it is used."""
    if name in ("dpkg", "rpm"):
        if not any(re.fullmatch(r"-[A-Za-z]*[iUF][A-Za-z]*|--(?:install|upgrade|freshen|unpack)", word) for word in words):
            return []
    elif "install" not in words and "localinstall" not in words:
        return []
    return [at for at, word in enumerate(words) if not word.startswith("-") and _PACKAGE.search(word) is not None]


Part = tuple[int, int]  # a word of a command, and where in it the value begins (`--file=a.tgz`, `-fa.tgz`)
_TAR_LONG = frozenset({"extract", "get", "file", "directory", "cd", "gzip", "gunzip", "ungzip", "bzip2", "xz", "lzma", "zstd", "auto-compress", "verbose", "strip-components", "overwrite", "same-owner", "no-same-owner",
                       "same-permissions", "preserve-permissions", "no-same-permissions", "keep-old-files", "skip-old-files", "keep-newer-files", "touch", "wildcards", "no-wildcards", "exclude", "warning",
                       "no-overwrite-dir", "unlink-first", "checkpoint", "totals"})
_TAR_VALUES = "fCbTXIHVKNgLF"  # letters of `tar` that take a value
_TAR_PLAIN = "xzjJvpkPmohawSZBUWiln"


def _of_tar(words: Sequence[str]) -> tuple[list[Part], Part | None, bool] | None:
    """`(archives, folder, whether every option is understood)` of a `tar` that writes files."""
    archives: list[Part] = []
    folder: Part | None = None
    known, writes, at = True, False, 0
    while at < len(words):
        word, here = words[at], at
        at += 1
        if word.startswith("--") and len(word) > 2:
            name, equals, _value = word[2:].partition("=")
            if name == "to-stdout":
                return None
            writes |= name in ("extract", "get")
            known &= name in _TAR_LONG
            if name in ("file", "directory", "cd"):
                part = (here, len(name) + 3) if equals else (at, 0)
                at += not equals
                archives, folder = ([*archives, part], folder) if name == "file" else (archives, part)
        elif word.startswith("-") and len(word) > 1 or here == 0 and re.fullmatch(r"[A-Za-z]+", word):
            dashed = word.startswith("-")
            for place, letter in enumerate(word[dashed:], dashed):
                writes |= letter == "x"
                if letter == "O":
                    return None
                if letter in _TAR_VALUES:
                    inside = dashed and place + 1 < len(word)
                    part = (here, place + 1) if inside else (at, 0)
                    at += not inside
                    archives, folder = ([*archives, part], folder) if letter == "f" else (archives, part) if letter == "C" else (archives, folder)
                    if inside:
                        break
                elif letter not in _TAR_PLAIN:
                    known = False
    if not writes:
        return None
    return [part for part in archives if part[0] < len(words) and words[part[0]][part[1]:] != "-"], folder if folder is not None and folder[0] < len(words) else None, known


def _of_other(name: str, words: Sequence[str]) -> tuple[list[Part], Part | None, bool] | None:
    """The same of the programs that take the archive as a word of its own."""
    folder: Part | None = None
    known, plain, at = True, [], 0
    seven = name in ("7z", "7za", "7zz", "unrar")
    if seven:
        if words[:1] not in (["x"], ["e"]):
            return None
        at = 1
    while at < len(words):
        word, here = words[at], at
        at += 1
        if not word.startswith("-") or word == "-":
            plain.append((here, 0))
        elif name == "unzip":
            letters, d, value = word[1:].partition("d")
            if letters.isalpha() and set(letters) & set("lptvzZ"):  # shows what is in it
                return None
            known &= re.fullmatch(r"[oqnjuafCLUXKDbWP:]*x?", letters) is not None
            if d:
                folder = (here, len(letters) + 2) if value else (at, 0)
                at += not value
            elif letters.endswith("P"):
                at += 1
            elif letters.endswith("x"):  # the members that are left out
                break
        elif seven:
            if word.startswith("-o") and len(word) > 2 and name != "unrar":
                folder = (here, 2)
            known &= re.match(r"-(?:o|y|p|r|ao|bb|bd|bs|m|t|x|i|spe|ep|kb|inul|-$)", word) is not None
        else:
            low, colon, _value = word.lower().partition(":")
            if low in ("-destinationpath", "-o", "-output-directory"):
                folder = (here, len(low) + 1) if colon else (at, 0)
                at += not colon
            elif low in ("-path", "-literalpath") and colon:
                plain.append((here, len(low) + 1))
            else:
                known &= low in ("-path", "-literalpath", "-force", "-f", "-force-overwrite", "-d", "-force-directory", "-q", "-quiet", "-passthru", "-verbose", "-erroraction")
    if name == "unrar" and len(plain) > 1 and words[plain[-1][0]].endswith("/"):
        folder = plain.pop()
    return plain[:1], folder if folder is not None and folder[0] < len(words) else None, known


def of_command(name: str, words: Sequence[str]) -> tuple[list[Part], Part | None] | None:
    """Which of a command's words are the archive (none: what it is given on its input) and the folder (None: where it stands); None when
    it unpacks nothing to a file. Where it has an option that is not known here, every value it names can be the archive."""
    found = _of_tar(words) if name in ("tar", "bsdtar") else _of_other(name, words)
    if found is None:
        return None
    archives, folder, known = found
    if known:
        return (archives, folder) if archives or name in ("tar", "bsdtar") else None
    every = [(at, word.find("=") + 1 if word.startswith("-") else 0) for at, word in enumerate(words) if not word.startswith("-") or "=" in word]
    return list(dict.fromkeys([*archives, *(part for part in every if part != folder)])), folder


def of_part(args: Sequence[Value], part: Part) -> Value:
    """The value a part of a command holds."""
    held, begin = args[part[0]], part[1]
    return replace(held, texts=tuple(text[begin:] for text in held.texts)) if begin else held


def of_call(name: str, method: str, receiver: Value | None, args: Sequence[Value], named: dict[str, Value], read: Callable[[Value], Value]) -> tuple[Value, Value] | None:
    """`(what is unpacked, the folder)` of a call; None for one that unpacks nothing."""
    first = args[0] if args else fv.NOTHING
    if name == "shutil.unpack_archive":
        return read(first), named.get("extract_dir") or (args[1] if len(args) > 1 else Value((".",)))
    if receiver is not None and receiver.origins and method in ("extractall", "extract", "extractAllTo", "extractAllToAsync"):
        where = named.get("path") or (args[1] if method == "extract" and len(args) > 1 else first if method != "extract" else Value((".",)))
        return receiver, where if where.texts else Value((".",))
    return None


def stems(texts: Iterable[str]) -> tuple[str, ...]:
    """The folder an archive usually holds, named as the archive, and the place the command stands in."""
    return tuple(dict.fromkeys([*(stem for text in texts if (stem := _ENDING.sub("", text.strip("\"'").rpartition("/")[2])) and HOLE not in stem), "."]))


def left_by(state: Any) -> dict[str, tuple[Value, str]]:
    """What a text leaves behind: each place with a download in it, and the path of the text. A place whose folder the text does not say
    is none, but for the home folder."""
    return {place: (replace(held, origins=tuple(origin for origin in held.of("network") if not origin.summed)), state.path)
            for place, held in state.files.items() if any(not origin.summed for origin in held.of("network")) and HOLE not in _HOME.sub("", place) and place not in (".", "")}


_KEPT = frozenset({"keys", "credentials", "envfile", "browser", "memory", "transcripts", "environment", "clipboard"})
_WRITES = re.compile(r">|\btee\b|\bcp\b|\bmv\b|\bdd\b|\binstall\b|\btar\b|\bzip\b|\bopen\s*\(|\bwrite|\bcopy|\bdump\s*\(|make_archive|appendFile|createWriteStream")


def keeps(text: str) -> bool:
    """Whether a text can leave a secret in a file."""
    return _WRITES.search(text) is not None and (fv.PATH_WORDS.search(text) is not None or fv.ENVIRONMENT_WORDS.search(text) is not None)


def kept_by(state: Any) -> dict[str, tuple[Value, str]]:
    """The files in which a text leaves a secret as a whole, for another text of the package to take up."""
    found = {}
    for place, held in state.files.items():
        origins = tuple(origin for origin in held.origins if origin.kind in _KEPT and origin.grade in (fv.WHOLE, fv.PARSED))
        if origins and HOLE not in _HOME.sub("", place) and place not in (".", ""):
            found[place] = replace(held, origins=origins), state.path
    return found


def taken_up(kept: dict[str, list[tuple[Value, str]]], texts: Sequence[Any]) -> Iterator[tuple[Any, dict[str, Value], list[str], bool]]:
    """`(text, files, whose, past)` for each text that can send something and names one of these files; `past` where it names more than are looked at."""
    leaves: dict[str, list[str]] = {}
    for place in kept:
        leaves.setdefault(place.rpartition("/")[2], []).append(place)
    for text in texts:
        path, whole = text[0][0].path, "\n".join(source.text for source, _ in text)
        if fv.SEND_WORDS.search(whole) is None:
            continue
        named = {place: others for leaf, held in leaves.items() if leaf in whole for place in held if (others := [one for one in kept[place] if one[1] != path])}
        places = sorted(named, key=lambda place: place not in whole)[:MOST]  # those with their whole path first
        if places:
            files = {place: named[place][0][0] if len(named[place]) == 1 else replace(fv.join(value for value, _by in named[place]), name="", target=None) for place in places}
            yield text, files, list(dict.fromkeys(by for place in places for _value, by in named[place])), len(named) > MOST


def elsewhere(left: dict[str, tuple[Value, str]], texts: Sequence[Any], follow: Callable[[Any, dict[str, Value]], Iterator[Any]], more: list[tuple[str, int]]) -> Iterator[Any]:
    """The hits of the texts that start what another text fetched. `follow` reads one text with the files that lie there; `more` gets the
    download from which on they were too many for one text."""
    leaves: dict[str, list[str]] = {}
    for place in left:
        leaves.setdefault(place.rpartition("/")[2], []).append(place)
    odd = [leaf for leaf in leaves if _LEAF.fullmatch(leaf) is None][:MOST]
    for text in texts:
        path, whole = text[0][0].path, "\n".join(source.text for source, _ in text)
        words = set(_LEAF.findall(whole))
        named = [leaf for leaf in leaves if leaf in words or f"{leaf}." in words] + [leaf for leaf in odd if leaf in whole]
        found = [(place, *left[place]) for leaf in named for place in leaves[leaf] if left[place][1] != path]
        if not found:
            continue
        if len(found) > MOST:
            _place, held, by = found[MOST]
            more.append((by, held.origins[0].line if held.origins else 1))
            found = found[:MOST]
        near = {place: held for place, held, _by in found}
        said = {origin.name: (by, origin.line) for _place, held, by in found for origin in held.origins}
        for hit in follow(text, near):
            by, line = said.get(hit.host, ("", 0))
            if hit.kind == "file" and by and by != path:
                yield replace(hit, way=f"code from {hit.host or 'an address the file does not name'} that {by} fetches on line {line} runs on line {hit.line}", source=hit.line)

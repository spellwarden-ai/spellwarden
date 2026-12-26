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
from spellwarden_scan.rules.flow_values import HOLE, Value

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


def installed(name: str, words: Sequence[str]) -> list[int]:
    """Which of an installer's words are package files: what a package brings runs while it is installed, or as soon as it is used."""
    if name in ("dpkg", "rpm"):
        if not any(re.fullmatch(r"-[A-Za-z]*[iUF][A-Za-z]*|--(?:install|upgrade|freshen|unpack)", word) for word in words):
            return []
    elif "install" not in words and "localinstall" not in words:
        return []
    return [at for at, word in enumerate(words) if not word.startswith("-") and _PACKAGE.search(word) is not None]


def of_command(name: str, words: Sequence[str]) -> tuple[int | None, int | None] | None:
    """Which of a command's words are the archive (None: what it is given on its input) and the folder (None: where it stands); None when
    it unpacks nothing to a file."""
    if name in ("tar", "bsdtar"):
        first = words[0] if words else ""
        letters = first.lstrip("-") if re.fullmatch(r"-?[A-Za-z]+", first) else ""
        flags = letters + "".join(word[1:] for word in words[1:] if re.fullmatch(r"-[A-Za-z]+", word))
        if "x" not in flags and not {"--extract", "--get"} & set(words) or "O" in flags or "--to-stdout" in words:
            return None
        archive = next((at + 1 for at, word in enumerate(words) if (word == "--file" or (at == 0 or word.startswith("-")) and re.fullmatch(r"-?[A-Za-z]*f", word)) and at + 1 < len(words)), None)
        folder = next((at + 1 for at, word in enumerate(words) if word in ("-C", "--directory", "--cd") and at + 1 < len(words)), None)
        return archive if archive is not None and words[archive] != "-" else None, folder
    if name == "unzip":
        if any(re.fullmatch(r"-[a-z]*[lptvz][a-z]*", word) for word in words):
            return None
        folder = next((at + 1 for at, word in enumerate(words) if word == "-d" and at + 1 < len(words)), None)
    elif name in ("7z", "7za", "7zz", "unrar"):
        if words[:1] not in (["x"], ["e"]):
            return None
        archive = next((at for at, word in enumerate(words) if at and not word.startswith("-")), None)
        return (archive, None) if archive is not None else None
    else:
        folder = next((at + 1 for at, word in enumerate(words) if word.lower() in ("-destinationpath", "-o", "-output-directory") and at + 1 < len(words)), None)
    archive = next((at for at, word in enumerate(words) if not word.startswith("-") and at != folder), None)
    return (archive, folder) if archive is not None else None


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

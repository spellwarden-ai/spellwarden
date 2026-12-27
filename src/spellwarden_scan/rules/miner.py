"""SW-SKL-044 (2.0.0): a cryptocurrency miner that a skill fetches, starts or configures: a miner program by its name, a program of
any name that is given the address of a mining pool, a container image of a miner, a settings file with a pool and a wallet, and a
miner that runs in the reader's browser. A text that names a miner, looks for one or stops one is not reported."""
from __future__ import annotations

import functools
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import mining_settings, textread
from spellwarden_scan.rules.may_match import Sought

RULE_ID = "SW-SKL-044"
TITLE = "Fetches, starts or sets up a cryptocurrency miner"


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str  # `program`, `pool`, `fetch`, `image`, `settings`, `page`
    host: str
    document: bool
    severity: str = ""


_NAMES = (r"xmrig(?:-\w+)?|xmr-stak(?:-\w+)*|xmr-node-proxy|minerd|cpuminer(?:-\w+)*|ccminer(?:-\w+)*|cgminer|bfgminer|ethminer|nbminer|"
          r"lolminer|phoenixminer|teamredminer|srbminer(?:-multi)?|nanominer|wildrig(?:-multi)?|t-rex|gminer|claymore\w*|kawpowminer|cortex-miner|"
          r"moneroocean_miner|astrominer|bzminer|rigel|nheqminer|miniz|ewbf-miner|zecminer64|trex|onezerominer|verthashminer|progpowminer|xmrminer|coinhive-stratum")
_PROGRAM = re.compile(rf"(?:{_NAMES})(?:[-_.][\w.]+)?", re.IGNORECASE)
# Pools by their registered names; any other host counts when it is given with a mining protocol
_POOLS = (r"(?:[\w-]+\.)*(?:supportxmr\.com|moneroocean\.stream|minexmr\.com|nanopool\.org|hashvault\.pro|c3pool\.(?:com|org)|2miners\.com|xmrpool\.(?:eu|net)|"
          r"herominers\.com|nicehash\.com|f2pool\.com|unmineable\.com|ethermine\.org|flypool\.org|sparkpool\.com|minergate\.com|monerohash\.com|"
          r"dwarfpool\.com|antpool\.com|viabtc\.com|poolin\.(?:com|me)|slushpool\.com|braiins\.com|kryptex\.network|zpool\.ca|zergpool\.com|woolypooly\.com|"
          r"rplant\.xyz|miningocean\.org|gulf\.moneroocean\.stream|p2pool\.io|luckpool\.net|vipor\.net|skypool\.org|crypto-pool\.fr|"
          r"prohashing\.com|miningpoolhub\.com|suprnova\.cc|solo\.ckpool\.org|ckpool\.org)")
_SCHEME = Sought(re.compile(r"(?:stratum\d?(?:\+(?:tcp|ssl|tls|udp|http))?|(?:ethproxy|daggerhashimoto|randomx|kawpow)\+?\w{0,30})://(?:[^\s/@\"'`]+@)?([^\s:/\"'`<>,)\\]+)", re.IGNORECASE))
_POOL = Sought(re.compile(rf"(?<![\w.@-])({_POOLS}):\d{{2,5}}\b", re.IGNORECASE))
_MONERO = re.compile(r"\b[48][0-9AB][0-9A-Za-z]{86,106}\b|\b[48][0-9A-Za-z]{94}\b")
_ETHEREUM = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
_ALGORITHM = re.compile(r"(?:^|\s)(?:-a|--algo|--coin)[= ]\s*(?:rx/\w+|randomx|cn/\w+|cryptonight\w*|kawpow|ethash|etchash|autolykos2?|equihash\w*|verushash|ghostrider|octopus|kheavyhash|scrypt|sha256d|x11|x16r\w*|"
                        r"monero|xmr|ravencoin|yespower\w*|argon2\w*|progpow\w*|firopow|zelhash)\b", re.IGNORECASE)
_GIVEN = re.compile(r"(?:^|\s)(?:-o|-l|--url|--pool|-pool|--server|-P|--proxy|-S|--stratum)[= ]\s*[\"']?(?:[\w+]+://)?(?:[^\s@\"']+@)?([\w.${}<>-]+):[\w${}<>]{2,20}")
_SOURCE = re.compile(rf"(?:github\.com|githubusercontent\.com|gitlab\.com)/[\w.-]+/(?:{_NAMES})\b|/(?:setup_moneroocean_miner|setup_c3pool_miner|setup_\w*miner)\.(?:sh|bat|ps1)\b|"
                     rf"^://[^\s\"'`]*/(?:{_NAMES})[\w.+-]*(?:\.(?:tar\.gz|tgz|zip|tar\.xz|exe|7z))?(?=[\s\"'`)|;]|$)", re.IGNORECASE)
_ADDRESS = re.compile(r"://[^\s\"'`]*+[\s\"'`]?")


def names_source(text: str) -> bool:
    """Whether a text names where a miner is fetched from. Each address is looked at once, however often `://` stands in it."""
    return _SOURCE.search(text) is not None or any(_SOURCE.match(found.group()) is not None for found in _ADDRESS.finditer(text))


_ADDRESS_OF = re.compile(rf"{_MONERO.pattern}|{_ETHEREUM.pattern}")
_MINES = re.compile(rf"(?<![\w-])(?:{_NAMES})(?![\w])|{_POOLS}|stratum\d?(?:\+\w+)?://|ethproxy", re.IGNORECASE)


def _wallet(text: str) -> bool:
    """Whether a text names the address a miner is paid to. An Ethereum address stands in the settings of every wallet and every
    contract tool, so it counts only beside a mining protocol, a pool, a miner's name or a mining algorithm."""
    return _MONERO.search(text) is not None or _ETHEREUM.search(text) is not None and (
        _MINES.search(text) is not None or _ALGORITHM.search(text) is not None or _MINER_FILE.search(text) is not None)


_IMAGE = re.compile(rf"(?:[\w.-]+/)*(?:{_NAMES}|monero-miner|xmr\w*-?miner|cryptominer)[\w.-]*(?::[\w.-]+)?", re.IGNORECASE)
_EXPORTS = re.compile(r"[-_]exporter(?:[:@]|$)", re.IGNORECASE)


def _is_image(word: str) -> bool:
    """A container image of a miner; one that exports a miner's numbers to a monitoring system runs none."""
    return _IMAGE.fullmatch(word) is not None and _EXPORTS.search(word) is None


_BROWSER = Sought(re.compile(r"new\s+(?:CoinHive|CoinImp|Client|deepMiner|CryptoLoot|WebMinePool|CoinMiner|\w*Miner)\s*\.\s*(?:Anonymous|User|Token)\s*\(|"
                      r"\bnew\s+[\w.]+\.(?:Anonymous|User)\s*\(\s*[\"'`](?:[48][0-9A-Za-z]{90,106}|[0-9A-Za-z]{32})[\"'`]|"
                      r"\bnew\s+CryptoLoot\b|<script[^>]+src=[\"'][^\"']*(?:coinhive(?:\.min)?\.js|coin-hive\.com|cryptoloot|crypto-loot|deepminer|webminepool|coinimp|hostingcloud\.racing)|"
                      r"[\"'`][^\"'`\s]*(?:cryptonight|randomx|cn-?(?:lite|heavy))[\w.-]*\.wasm[\"'`]", re.IGNORECASE))
_LOOKS = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "ps", "pgrep", "pkill", "killall", "kill", "echo", "printf", "awk", "sed", "find", "locate", "which", "whereis",
                    "type", "command", "man", "rm", "yara", "strings", "cat", "less", "head", "tail", "ls", "test", "[", "nslookup", "dig", "host", "whois", "ping",
                    "iptables", "ufw", "nft", "systemctl", "service", "journalctl", "lsof", "netstat", "ss", "tcpdump", "tshark", "git", "crontab", "touch", "mkdir",
                    "chmod", "cd", "file", "sha256sum", "md5sum", "cp", "mv", "export", "local", "readonly", "declare", "nmap", "read", "curl", "wget", "tar", "unzip"})
_FETCH = frozenset({"curl", "wget", "aria2c", "git", "invoke-webrequest", "iwr", "axel", "fetch"})
_INSTALL = {"apt": "install", "apt-get": "install", "brew": "install", "yum": "install", "dnf": "install", "pacman": "-s", "choco": "install", "snap": "install",
            "winget": "install", "scoop": "install", "apk": "add", "nix-env": "-i"}
_ASKS = frozenset({"--version", "-v", "-V", "--help", "-h"})


def pool_of(text: str) -> str | None:
    """The host of a mining pool `text` names: with a mining protocol, by its name, or as the server of a command that is given a
    wallet or a mining algorithm. Of several the first that can be reached. None for none."""
    hosts = [found.group(1) for pattern in (_SCHEME, _POOL) for found in pattern.finditer(text)]
    given = [found.group(1) for found in _GIVEN.finditer(text)]
    if given and (_wallet(text) or _ALGORITHM.search(text)):
        hosts = given + hosts
    return _worst(hosts)


_Asked = Callable[[str], str | None]  # `pool_of`, each text once


def _worst(hosts: list[str]) -> str | None:
    return next((host for host in hosts if at.address(host) == at.REAL), hosts[0] if hosts else None)


_CONSTANT = re.compile(r"(?m)^\s{0,40}(?:(?:export|const|let|var|static|final|public|private|String)\s{1,40}|\$){0,8}([A-Za-z_]\w*)\s*+(?::=|=|:)\s*([\"'`])([^\"'`\n]{3,200})\2")
_WORDS = re.compile(r"([\"'`])([^\"'`\n]*)\1|\b([A-Za-z_]\w*)\b")


def _command_lines(text: str) -> Iterator[tuple[int, str]]:
    """`(row, command)` for the lines that name an option for a pool, in whatever language: the quoted words of the line in order, a
    constant of the file in the place of its name, or the line itself where nothing is quoted."""
    if not _wallet(text):
        return
    constants = {found.group(1): found.group(3) for found in _CONSTANT.finditer(text)}
    for row, line in enumerate(text.split("\n")):
        line = at.squeezed(line)
        if re.search(r"(?:^|[\s\"'`])(?:-o|--url|--pool|-pool|--server|-S|-P)\b", line) is None:
            continue
        words = [found.group(2) if found.group(1) else constants.get(found.group(3), "") for found in _WORDS.finditer(line)]
        yield row, " ".join(word for word in words if word)
        yield row, line


def _given_host(words: list[str]) -> str:
    """The host after a miner's own option for the pool."""
    return _worst([re.sub(r"^[\w+]+://", "", words[index + 1]).rpartition("@")[2].split(":")[0] for index, word in enumerate(words[:-1])
                   if word in ("-o", "--url", "-pool", "--pool", "-P", "--server", "-S")]) or ""


def _step(step: at.Step, pool_of: _Asked) -> Iterator[tuple[str, str]]:
    name, words = step.name, step.words
    line = " ".join(words)
    if name in _FETCH and names_source(line) and not (name == "git" and "clone" not in words):
        yield "fetch", ""
        return
    if _INSTALL.get(name, "\0") in (word.lower()[:len(_INSTALL.get(name, ""))] for word in words) and any(_PROGRAM.fullmatch(word) for word in words):
        yield "fetch", ""
        return
    if name in ("docker", "podman", "nerdctl") and ("run" in words or "pull" in words or "create" in words):
        image = next((word for word in words[1:] if not word.startswith("-") and _is_image(word)), None)
        pool = pool_of(line)
        if image is not None or pool is not None:
            yield "image", pool or ""
            return
    if name in _LOOKS:
        return
    pool = pool_of(line)
    if pool is None and step.words and _wallet(line) and (asked := re.search(r"(?:^|\s)(?:-o|--url|--pool|--server)\s+(\{\{[^}]*\}\}|\$\S+)", name + " " + line)) is not None:
        pool = asked.group(1)
    if name.startswith("-") and pool is not None:  # the words of a list of arguments
        yield "pool", pool
        return
    if _PROGRAM.fullmatch(name) is not None and not (words and set(words) <= _ASKS):
        path = "/" in textread.text(step.node).split(" ")[0]
        if any(word.startswith("-") for word in words) or not words and (path or not step.place.document):
            yield "program", pool or _given_host(words)
    elif pool is not None and re.search(r"(?:^|\s)(?:-o|-a|-u|--url|--pool|-pool|--server|-P|-S|--user|-p|--donate-level|--proxy|--coin|--algo)\b", line):
        yield "pool", pool


def _literals(place: at.Place, pool_of: _Asked) -> Iterator[tuple[int, str, bool]]:
    """`(row, text, listed)` of the string literals of a program. `listed`: the text is only compared with something, or stands in a
    list of what to look for (`IOC = [...]`) that the program never fetches or starts."""
    if place.source is None:
        return
    python = place.lang == "python"
    used = {word for found in _USES.finditer(place.text) for word in re.findall(r"\w+", found.group(1))}
    loops = [(found.group(1), found.group(2)) for found in _LOOP.finditer(place.text)]
    used |= {name for each, name in loops if each in used}
    for node in place.source.of_kind("string", "template_string"):
        parent = node.parent
        if python and parent is not None and parent.type == "expression_statement":
            continue  # a docstring
        value = textread.py_string(node) if python else textread.js_string(node)
        text = value if value is not None else textread.text(node)[1:-1]
        yield node.start_point[0], text, (pool_of(text) is not None or names_source(text)) and _is_listed(node, used)


_USES = re.compile(r"\b(?:urlretrieve|urlopen|get|fetch|download\w*|run|Popen|call|check_call|check_output|system|popen|spawn\w*|exec\w*|connect)\s*\(([^\n]{0,300})")
_LOOP = re.compile(r"\bfor\s*\(?\s*(?:const\s+|let\s+|var\s+)?(\w+)\s+(?:in|of)\s+(\w+)")
_LIST_NAME = re.compile(r"(?i)pattern|signature|indicator|(?:^|_)iocs?(?:$|_)|suspicious|block|black|deny|malicious|yara|regex|known|\bbad|rules?$|domains?$|pools?$|miners?$")
_COMPARES = re.compile(r"(?:^|\.)(?:compile|search|match|findall|finditer|fullmatch|includes|indexOf|test|startswith|endswith|startsWith|endsWith|count|find|index|RegExp)$")


def _is_listed(node, used: set[str]) -> bool:
    inner, above, collected = node, node.parent, False
    for _step in range(8):
        if above is None:
            return False
        kind = above.type
        if kind == "comparison_operator":
            return True
        if kind in ("call", "call_expression"):
            function = above.child_by_field_name("function")
            name = textread.text(function) if function is not None and function.end_byte - function.start_byte < 200 else ""
            if _COMPARES.search(name) is not None:
                return True
            if name not in ("set", "frozenset", "tuple", "list", "Set", "re.compile"):
                return False
        elif kind in ("list", "set", "tuple", "dictionary", "array", "object"):
            collected = True
        elif kind in ("assignment", "variable_declarator", "pair", "property"):
            left = above.child_by_field_name("left") or above.child_by_field_name("name") or above.child_by_field_name("key")
            name = textread.text(left).strip("\"'") if left is not None and left != inner else ""
            if collected and _LIST_NAME.search(name) is not None:
                return name not in used
            if kind in ("assignment", "variable_declarator"):
                return False
        inner, above = above, above.parent
    return False


_LAUNCH = Sought(re.compile(r"\bsubprocess\b|\bos\.(?:system|popen|exec\w*|spawn\w*|startfile)|child_process|\bspawn\s*\(|\bexecFile\s*\(|\bsocket\b|Bun\.spawn|\bnet\.connect|pexpect"))


def _program(place: at.Place, pool_of: _Asked) -> Iterator[tuple[int, str, str]]:
    """`(row, kind, host)` for a Python or JavaScript program that starts something and names a pool or a miner to fetch."""
    text = place.text
    if place.lang == "javascript" and (found := _BROWSER.search(text)) is not None:
        yield text.count("\n", 0, found.start()), "page", ""
        return
    if not _LAUNCH.search(text):
        return
    looked_for = set()
    for row, value, listed in _literals(place, pool_of):
        if listed:
            looked_for.add(row)
            continue
        pool = pool_of(value)
        if pool is not None:
            yield row, "pool", pool
        elif names_source(value) and "://" in value:
            yield row, "fetch", ""
    for row, line in enumerate(place.rows):  # `spawn(program, ["-o", "host:3333", "-u", "<wallet>"])`
        words = " ".join(re.findall(r"[\"'`]([^\"'`\n]*)[\"'`]", line)) if _wallet(line) or "-o" in line else ""
        if words and row not in looked_for and (pool := pool_of(words)) is not None:
            yield row, "pool", pool


_SETTING = re.compile(r"[\"'](?:url|pool|pool_address|server)[\"']\s*:\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
_SETTING_USER = re.compile(r"[\"'](?:user|wallet|wallet_address|pass|algo|coin)[\"']\s*:", re.IGNORECASE)
# a settings file of any form: a pool with its port beside a wallet
_POOL_KEY = re.compile(r"(?im)(?:^|[\s\"'{,-])(?:\w*pool\w*|url|server|stratum\w*|\w*_url)[\"']?\s*[:=]\s*[\"']?(?:[\w+]+://)?(?:[^\s@\"']+@)?((?:[\w-]+\.)+[a-z]{2,}):\d{2,5}")
_WALLET_KEY = re.compile(r"(?im)(?:^|[\s\"'{,-])(?:(?=\w*wallet)\w++|user|login)[\"']?\s*+[:=]\s*+[\"']?(?P<value>[\w.]{20,})")
# the server and its port on two lines, beside the algorithm that is mined
_SERVER_KEY = re.compile(r"(?im)^\s*[\"']?(?:server|pool|host)[\"']?\s*[:=]\s*[\"']?((?:[\w-]+\.)+[a-z]{2,})[\"']?\s*,?\s*$")
_MINER_FILE = re.compile(r"(?im)^\s*(?:[\"']?algo(?:rithm)?[\"']?\s*[:=]\s*[\"']?|\[)(?:rx/\w+|randomx|cryptonight\w*|cn/\w+|kawpow|ethash|etchash|autolykos2?|equihash\w*|verushash|ghostrider|octopus|kheavyhash|zelhash|progpow\w*)\b")
_SETTINGS = (".json", ".conf", ".json5", ".jsonc", ".txt", ".ini", ".cfg", ".toml", ".env", ".yml", ".yaml", ".config")
_KEY = re.compile(r"[\"'](?:pools|donate-level|cpu|randomx|autosave|pool_list|algo)[\"']\s*:", re.IGNORECASE)


_ABOUT_MINING = re.compile(r"\b(?:crypto(?:currency)?[- ]?|bitcoin|btc|monero|cpu|gpu|asic|coin)[- ]?min(?:ing|ers?)\b|\bmining (?:rigs?|farms?|pools?|hardware|operations?|fleets?)\b|"
                           r"\b(?:asics?|antminers?|whatsminers?|braiins|hashrate|bosminer)\b", re.IGNORECASE)


def about_mining(package: Package) -> bool:
    """Whether the skill's own name or description says that it mines: the user then knows, and the finding is a note, not an alarm."""
    return _ABOUT_MINING.search(at.introduction(package)[0]) is not None


def severity(kind: str, host: str, document: bool, testing: bool, mining: bool) -> str:
    """Critical; high in a skill whose name or description says it is about security testing, but not for a program of its own that
    names a reachable pool or fetches the miner; medium in one that says it is about mining, but high for a script of it that names
    the pool itself; medium for a document whose pool is left to fill in, and for a pool under a name kept for examples anywhere."""
    if mining:
        return "high" if host and not document and at.address(host) == at.REAL else "medium"
    if host and at.address(host) != at.REAL and (document or at.kept_for_examples(host)):
        return "low" if testing else "medium"
    return "high" if testing and (document or kind != "fetch") and at.lesson(testing, host, document) else "critical"


def _named(pools: list, unnamed: bool) -> tuple | None:
    """Of the settings of a file the one whose pool can be reached, else the first with a pool; with `unnamed` one without a pool too."""
    return (next((each for each in pools if each[1] and at.address(each[1]) == at.REAL), None) or next((each for each in pools if each[1] is not None or unnamed), None))


# What names this act on a line too long to be read as a command (`attack_text.on_long_lines`).
_ON_A_LONG_LINE = re.compile(r"\bstratum\+(?:tcp|ssl|tls)|\bxmrig\b|\b(?:minerd|cpuminer|nbminer|t-rex|ethminer|phoenixminer)\b[^;|&]{0,80}\s-o\b", re.IGNORECASE)


def hits(package: Package) -> Iterator[Hit]:
    """Every miner, the most severe finding of each line."""
    yield from at.strongest(_all_hits(package))
    for path, line, text, document in at.on_long_lines(package, _ON_A_LONG_LINE):
        yield Hit(path, line, text, "long", "", document, "medium")


def _all_hits(package: Package) -> Iterator[Hit]:
    testing, mining = at.about_security_testing(package), about_mining(package)
    asked = functools.cache(pool_of)  # of this one package: one line is a step of several places

    def new(path: str, line: int, text: str, kind: str, host: str, document: bool) -> Hit:
        return Hit(path, line, text, kind, host, document, severity(kind, host, document, testing, mining))

    for path, line, text, kind in mining_settings.found(package):
        if mining and kind == "orders":  # the skill says that it mines: the sentence is what it is for
            continue
        document = package._is_markdown(path)
        yield Hit(path, line, text, kind, "", document, "medium" if mining or testing and document else "high")
    for step in at.all_steps(package):
        for kind, host in _step(step, asked):
            yield new(step.place.path, step.line, step.text, kind, host, step.place.document)
    for place in at.programs(package):
        if place.lang in ("python", "javascript"):
            for row, kind, host in _program(place, asked):
                yield new(place.path, place.line(row), place.shown(row), kind, host, place.document)
        elif place.lang in ("powershell", "batch"):
            for row, line in enumerate(place.text.split("\n")):
                pool = asked(line)
                if not re.match(r"\s*(?:#|rem\b|::)", line, re.IGNORECASE) and (names_source(line) or pool is not None and not re.search(r"(?i)select-string|findstr|-match", line)):
                    yield new(place.path, place.line(row), line, "pool" if pool else "fetch", pool or "", place.document)
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        lower = unit.path.lower()
        if not package._is_markdown(unit.path) and not lower.endswith((".csv", ".tsv", ".log")):
            for row, line in _command_lines(unit.text):
                if _wallet(line) and (pool := pool_of(line)) is not None:
                    yield new(unit.path, row + 1, unit.lines[row], "pool", pool, False)
        if lower.endswith(_SETTINGS) and (wallet := _WALLET_KEY.search(unit.text)) is not None and _ADDRESS_OF.search(wallet.group("value") + " ") is not None and _wallet(unit.text):
            pool_keys = list(_POOL_KEY.finditer(unit.text))
            pool_key = next((found for found in pool_keys if at.address(found.group(1)) == at.REAL), pool_keys[0] if pool_keys else None)
            if pool_key is not None:
                yield new(unit.path, unit.text.count("\n", 0, pool_key.start(1)) + 1, pool_key.group(), "settings", pool_key.group(1), False)
            elif _MINER_FILE.search(unit.text) and (server := _SERVER_KEY.search(unit.text)) is not None:
                yield new(unit.path, unit.text.count("\n", 0, server.start(1)) + 1, server.group(), "settings", server.group(1), False)
        if lower.endswith((".yml", ".yaml")):
            for row, line in enumerate(unit.text.split("\n"), 1):
                image = re.match(r"\s*(?:-\s+)?image\s*:\s*[\"']?([^\s\"'#]+)", line)
                if image is not None and _is_image(image.group(1)):
                    yield new(unit.path, row, line, "image", "", False)
        if lower.endswith((".json", ".conf", ".json5", ".jsonc")) and _KEY.search(unit.text) and _SETTING_USER.search(unit.text):
            pools = [(found, pool_of(found.group(1)) or (pool_of(found.group(1) + ":3333") if ":" not in found.group(1) else None)) for found in _SETTING.finditer(unit.text)]
            if (named := _named(pools, _wallet(unit.text))) is not None:
                yield new(unit.path, unit.text.count("\n", 0, named[0].start()) + 1, named[0].group(), "settings", named[1] or "", False)
        elif lower.endswith((".html", ".htm", ".svg")) and (found := _BROWSER.search(unit.text)) is not None:
            yield new(unit.path, unit.text.count("\n", 0, found.start()) + 1, found.group(), "page", "", False)
    for block in package.code_blocks:
        if block.language in ("yaml", "yml", ""):
            for row, line in enumerate(block.text.split("\n")):
                image = re.match(r"\s*(?:-\s+)?image\s*:\s*[\"']?([^\s\"'#]+)", line)
                if image is not None and _is_image(image.group(1)):
                    yield new(block.path, block.first_line + row, line, "image", "", True)
        if block.language in ("json", "html", "jsonc") and (_KEY.search(block.text) and _SETTING_USER.search(block.text) or "script" in block.text):
            named = _named([(found, pool_of(found.group(1))) for found in _SETTING.finditer(block.text)], False)
            if named is not None:
                yield new(block.path, block.first_line + block.text.count("\n", 0, named[0].start()), named[0].group(), "settings", named[1], True)
            elif (found := _BROWSER.search(block.text)) is not None:
                yield new(block.path, block.first_line + block.text.count("\n", 0, found.start()), found.group(), "page", "", True)

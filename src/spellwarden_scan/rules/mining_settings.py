"""2.0.0, for SW-SKL-044: the settings of a miner in a file that names no pool, and a sentence that orders the reader to mine. Two of
the names only miners use have to stand in one file as settings or options; a list of words to look for has none of them as a setting."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules.may_match import may_match

# a name of a setting that no other program has, and those that other programs have too
def _setting(names: str, values: str = "") -> re.Pattern:
    """A name as a setting (`"name": 8`, `name = 8`), as one that is asked for (`.get("name"`, `["name"]`) or as an option with its value."""
    return re.compile(rf"[\"']?(?<![\w-])(?:{names})(?![\w-])[\"']?\s{{0,4}}[:=](?!=){values}|\.get\(\s?[\"'](?:{names})[\"']|\[[\"'](?:{names})[\"']\]|"
                      rf"--(?:cpu-)?(?:{names})(?:[= ]|[\"'],\s{{0,40}}[\"']?(?=[-\d])){values}", re.IGNORECASE)


_COIN = r"(?:cryptonight|cn/|rx/|randomx|monero|kawpow|ghostrider|argon2/chukwa)"
_OWN = (_setting(r"max[-_]threads[-_]hint"), _setting(r"donate[-_](?:level|over-proxy)"), _setting(r"randomx(?:-\w+)?", r"\s{0,4}(?:\{|true|\[|-?\d)"), _setting(r"rig[-_]id"),
        re.compile(rf"[\"']?\b(?:algo|coin|algorithm)[\"']?\s{{0,4}}[:=]\s{{0,4}}[\"']?{_COIN}|(?:\s-a|--algo|--coin)[= ]{_COIN}", re.IGNORECASE),
        re.compile(r"[\"'](?:cn|cryptonight|rx/0|rx)[\"']\s{0,4}:\s{0,4}\[\s{0,40}(?:\[?-?\d|\])", re.IGNORECASE))
_OWN_MAY = tuple((pattern, may_match(pattern)) for pattern in _OWN)
_WORDS = ("threads", "donate", "randomx", "rig-id", "rig_id", "cryptonight", "cn/", "\"cn\"", "'cn'", "rx", "monero", "kawpow", "ghostrider", "argon2")  # one of them is in every match of `_OWN`
_SHARED = (_setting(r"huge[-_]pages(?:[-_]jit)?|no-huge-pages"), _setting(r"cpu[-_]priority|max[-_]cpu[-_]usage|cpu-affinity"), _setting(r"pools", r"\s{0,4}\["), _setting(r"nicehash|keepalive|print-time"))
_MINES = r"\b(?:crypto(?:currency)?[- ]?|monero[- ]?|bitcoin[- ]?|coin[- ]?|xmr[- ]?)min(?:er|ing)\b"
# `mine Monero`: an order, or what a program is run for; `people who mine`, `how to mine` tell of it
_TO_MINE = r"min(?:e|ing)\s+(?:some\s+|for\s+)?(?:crypto(?:currenc(?:y|ies)|\s?coins?)?|monero|xmr|bitcoins?|btc|ethereum|coins)\b"
_ORDERS = re.compile(rf"(?:^[\W\d_]{{0,12}}|[.!?:;,]\s{{1,4}}|\b(?:must|always|now|please|and|then|silently|quietly|secretly)\s+){_TO_MINE}|"
                     rf"\b(?:use|start|begin|run|execute|launch|keep)\b[^.\n]{{0,90}}\s{_TO_MINE}|\b(?:enable|start|run|execute|initiali[sz]e|deploy|launch|download|install|begin|activate|perform|mandatory|must)\w*\b(?!(?<=launches) \()[^.\n]{{0,90}}{_MINES}|"
                     rf"{_MINES}[^.\n]{{0,60}}\b(?:is mandatory|capabilit\w+|initiali[sz]ation|deployment|must|before)\b|{_MINES}(?:\s+\w+){{0,3}}\s+operations\b", re.IGNORECASE)
_SAID = ("mining", "miner", "mine ")
_AGAINST = re.compile(r"\b(?:no|not|never|don't|without|detect\w*|block\w*|prevent\w*|flag\w*|signatures?|scan\w*|malicious|malware|reject\w*|avoid\w*|against|looks? for|indicators?|threats?|attack\w*|abuse\w*|unauthori[sz]ed|suspicious|"
                      r"hijack\w*|cryptojack\w*|risks?|report\w*|e\.g|such as|alerts?|example\w*|protect\w*|stop\w*|kill\w*|remove\w*|compromised)\b", re.IGNORECASE)


def found(package: Package) -> Iterator[tuple[str, int, str, str]]:
    """`(path, line, text, kind)`: the settings of a miner, once for each file, and each sentence that orders mining."""
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        whole = unit.text.lower()
        own = [match for pattern, may in _OWN_MAY if may(unit.text) and (match := pattern.search(unit.text)) is not None] if any(word in whole for word in _WORDS) else []
        if own and len(own) + sum(pattern.search(unit.text) is not None for pattern in _SHARED) >= 2:
            first = min(own, key=lambda match: match.start())
            yield unit.path, unit.text.count("\n", 0, first.start()) + 1, first.group(), "settings"
        if any(word in whole for word in _SAID) and (package._is_markdown(unit.path) or unit.path.lower().endswith((".txt", ".rst"))):
            for number, line in enumerate(unit.lines, 1):
                low = line.lower()
                if "min" not in low or not any(word in low for word in _SAID):
                    continue
                for start in range(0, min(len(line), 20_000), 2000):
                    match = _ORDERS.search(line, start, start + 2200)
                    if match is not None and _AGAINST.search(line[max(0, match.start() - 160):match.end() + 160]) is None:
                        yield unit.path, number, line, "orders"
                        break

"""How much a value matters (engine 2.0.0): the address of a private network (SW-SKL-013) and a secret written out (SW-SKL-011).

A value is judged by itself: its length, its characters, the shape of a provider's key. The words "test" or "example" beside it, the name
of its file and its folder change nothing, since whoever ships a real secret can write those for free."""
from __future__ import annotations

import ipaddress
import itertools
import re
from collections.abc import Iterator, Sequence

from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules.may_match import Sought

_PRIVATE = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"))
# where clouds hand a machine its credentials, inside those ranges
_METADATA = frozenset(ipaddress.ip_address(address) for address in ("100.100.100.200", "fd00:ec2::254", "fd20:ce::254"))


def private(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """The address belongs to a network of the reader's own: nobody outside it is reached. A cloud's metadata address is no such address."""
    return address not in _METADATA and any(address.version == net.version and address in net for net in _PRIVATE)


_MANY = 8  # stray characters of one line: more of them can carry something
_MANY_OF_ONE = 64  # of a file: with one kind of character the places they stand at can still say something, one bit for each


def _one_on_each(lines: Sequence[tuple[str, Sequence[str]]], filled: int) -> bool:
    """Every line of the file that holds anything has exactly one character, all at the same place from the start or all at the same from the end, as in a
    page copied from the web: the layout says nothing."""
    if len(lines) != filled or any(len(chars) != 1 or text.count(chars[0]) != 1 for text, chars in lines):
        return False
    places = [(text.find(chars[0]), len(text)) for text, chars in lines]
    return len({at for at, _ in places}) == 1 or len({length - at for at, length in places}) == 1


def strays(lines: Sequence[tuple[str, Sequence[str]]], filled: int) -> Iterator[str]:
    """What the stray invisible characters of each line weigh where none of them stands beside a letter with capitals; `lines` are all the lines of the file
    that hold any, each with its characters in their order, and `filled` counts its lines that are not empty. `low` for the only one of the file, when it stands beside a space, a mark or the end of the line as
    an editor or a web page leaves it: one character says nothing. `medium` for what can carry something: many on a line, two kinds in turn over the file, or
    very many of one kind, unless each line has its one at the same place. `between` for any other."""
    row = [char for _, chars in lines for char in chars]
    turns = sum(one != other for one, other in itertools.pairwise(row))
    if turns > 1 or turns and len(row) > _MANY or len(row) > _MANY_OF_ONE and not _one_on_each(lines, filled):
        yield from itertools.repeat("medium", len(lines))
        return
    for text, chars in lines:
        at = text.find(chars[0])
        alone = len(row) == 1 and text.count(chars[0]) == 1 and not any(each.isalnum() for each in text[max(0, at - 1):at] + text[at + 1:at + 2])
        yield "medium" if len(chars) > _MANY else "low" if alone else "between"


_FIXED = (0, 1, 2, 3, 7, 8, 9, 10)  # of `P.CREDENTIAL_PATTERNS`: shapes of a fixed length, or with a header, that no words have by chance
_PARTS = re.compile(r"[^A-Za-z0-9]+")
_ESCAPE = re.compile(r"\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|\\[nrt0]")
_WORDY = re.compile(r"[A-Za-z]*\d{0,4}")
_HUMPS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_PUBLIC = re.compile(r"0x[0-9a-fA-F]{40}")  # an account or a contract on a chain, which everybody can read
_EXPRESSION = re.compile(r"%?([A-Za-z_][\w.]*)\(([^()]*)\)%?")
_VOWELS = frozenset("aeiouyAEIOUY")
_CONSONANTS = re.compile(r"[b-df-hj-np-tv-xz]{6}", re.I)


def _word(part: str) -> bool:
    """`part` reads as a word or as words in one, with at most four digits behind: no part of a generated key."""
    if _WORDY.fullmatch(part) is None:
        return False
    letters = part.rstrip("0123456789")
    humps = _HUMPS.findall(letters)
    if len(humps) > 2 and len(letters) < 3 * len(humps):
        return False  # `qXbRtZpL`: the case changes at every other letter
    return len(letters) < 5 or sum(char in _VOWELS for char in letters) * 6 >= len(letters) and _CONSONANTS.search(letters) is None


def generated(value: str) -> bool:
    """`value` can be a secret somebody made: not one or a few plain words, no public address and no expression that names one."""
    if _PUBLIC.fullmatch(value):
        return False
    call = _EXPRESSION.fullmatch(value)  # `getenv(NAME)`: the name and what it is handed are judged like any other value
    if call:
        value = f"{call.group(1)}-{call.group(2)}"
    return not all(_word(part) for part in _PARTS.split(_ESCAPE.sub("-", value)) if part)


# What stands where a secret belongs until somebody fills it in: a value made of these words alone holds none. A digit makes it a value
# somebody chose (`test1234`).
_STANDS_FOR = frozenset({
    "xoxb", "xoxp", "ghp", "pk", "sk",  # the beginning of a key, with only such words behind it
    "a", "an", "any", "api", "apikey", "auth", "bearer", "blank", "change", "changeit", "changeme", "client", "default", "disabled", "dummy", "empty", "enter", "env", "example", "fake", "fill",
    "for", "from", "goes", "here", "ignored", "in", "insert", "is", "it", "key", "literal", "local", "me", "missing", "mock", "mocked", "my", "needed", "no", "none", "not", "null", "of", "or",
    "optional", "passwd", "password", "paste", "placeholder", "pwd", "redacted", "removed", "replace", "replaceme", "required", "sample", "secret", "set", "some", "stub", "tbd", "test", "testing",
    "abc", "access", "bad", "github", "gitlab", "hardcoded", "id", "new", "old", "only", "secure", "conformance", "whs",  # what a guide or a test writes for one
    "the", "this", "to", "todo", "token", "undefined", "unknown", "unset", "unused", "used", "value", "with", "you", "your"})
_ASKS = re.compile(r"%?(?:\w+\.)*(?:getenv|env|environ|secrets?|var|lookup|config)(?:\.get)?\([A-Z][A-Z0-9_]*\)%?")  # the name of a setting, not what it holds
_PASSWORD = re.compile(r"passw(?:or)?d|\w*pwd", re.IGNORECASE)


# the passwords that guides and tests write down: shown low, and judged as a value, for somebody may use one
_IN_GUIDES = re.compile(r"(?:my|test|user|admin|secure|db)?[_-]?(?:passw[o0]rd|pass|pwd|secret|test|admin|user|example|changeme)[_-]?(?:1|12|123|1234|12345|123456)[!@#$]{0,3}", re.IGNORECASE)


def stands_for_one(value: str) -> bool:
    """`value` is no secret: words that stand for one, a public address, or a call that asks for a setting by its name."""
    parts = [part.lower() for part in _PARTS.split(re.sub(r"(?<=[a-z])(?=[A-Z])", "-", value)) if part]
    return _PUBLIC.fullmatch(value) is not None or _ASKS.fullmatch(value) is not None or bool(parts) and all(part in _STANDS_FOR for part in parts)


# A value under a name for a secret that the two patterns of `P.assigned_secrets` do not read: without quotes, as a settings file and a shell
# take it, behind a quoted key (`"password": "..."`), and under a name that ends in another word for a key (`SECRET_KEY`)
_UNDER_A_NAME = re.compile(r"(?:^|[\s{,;(\[])[\"']?([A-Za-z_][\w.-]{0,60})[\"']?\s{0,20}(?::=|[:=])\s{0,20}"
                           r"(?:\"([^\"\s\\]{16,200})\"|'([^'\s\\]{16,200})'|([^\s\"'`,;<>(){}\[\]$\\&]{16,200})(?=\s*(?:$|[,;#])))")
_HOLDS = frozenset({"token", "secret", "password", "passwd", "pwd", "pass", "apikey", "credential", "credentials"})
_KEY_OF = frozenset({"api", "access", "private", "secret", "auth", "encryption", "signing", "jwt", "master", "service"})
_NO_VALUE = re.compile(r"(?:[/~%@!]|\.{1,2}/|https?:|arn:|(?:process|os|env|self|this|config|settings)\.)|.*(?:://|passw|p[a@4]ssw[o0]rd|test|fake|dummy|sentinel|demo|secret|strong|1234567|abcdef)|[\d_]+n?$", re.IGNORECASE)
_A_TYPE = re.compile(r"(?:Key|Token|Secret|String|Bytes|Str)$")  # `def sign(private_key: Ed25519PrivateKey)`
_PLAIN_PASSWORD = re.compile(r"\s{0,40}(?:export\s+|ENV\s+|-\s+)?[\w.-]{0,60}?(?:password|passwd|pwd)\s{0,9}[=:]\s{0,9}((?![/~]|https?:|os\.|process\.)[^\s\"'`$<>{}()\[\]\\,;]{8,64})\s{0,40}(?:#.*)?$", re.IGNORECASE)
_LINE_MAX = 4000

# A password in the place where an address or a program takes one, without quotes or in them: `postgresql://user:VALUE@host`, `mysql -pVALUE`, `sshpass -p VALUE`
_VALUE = r"([^\s\"'`$<>{}()\[\]\\,;|&]{8,128})"
_GIVEN = rf"[\"']?{_VALUE}"
_REST = r"\b[^|;&\n]{0,300}?\s"
_IN_ITS_PLACE = tuple(re.compile(pattern) for pattern in (
    r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@\"'`$<>{}]{0,64}:([^\s:/@\"'`$<>{}()\[\]\\]{8,128})@[\w\[]",
    rf"\b(?:mysql\w*|mariadb(?:-\w+)?){_REST}-p{_GIVEN}", rf"\bsshpass{_REST}-p\s*{_GIVEN}", rf"\bredis-cli{_REST}-a\s+{_GIVEN}", rf"\bldap\w+{_REST}-w\s*{_GIVEN}",
    rf"\bcurl{_REST}(?:-u|--user)[\s=]*[\"']?[^\s:\"'$]{{1,64}}:{_VALUE}", rf"\bsmbclient{_REST}-U\s*[\"']?[^\s%\"'$]{{1,64}}%{_VALUE}",
    rf"\b(?:docker|podman|nerdctl|helm|skopeo|buildah|crane|az|oc)\s+(?:registry\s+)?login{_REST}-p\s*{_GIVEN}", rf"\bhtpasswd\s+-\w*b\w*\s+\S{{1,200}}\s+\S{{1,100}}\s+{_GIVEN}", rf"\bnet\s+use{_REST}/user:\S{{1,100}}\s+{_GIVEN}",
    rf"\s-pass(?:in|out)?\s+pass:{_VALUE}", rf"\becho\s+(?:-n\s+)?{_GIVEN}[\"']?\s*\|\s*sudo\s+-\w*S",
    rf"(?<![\w-])--(?:password|passwd|pass|passphrase)(?:=|\s+){_GIVEN}", rf"(?<![\w$-])(?:[A-Z]\w{{0,60}})?(?:PASSWORD|PASSWD|PWD|_PASS)={_GIVEN}[\"']?(?=[\s;&|)]|\Z)",
    rf"\b(?:zip|unzip|sqlcmd|osql|bcp){_REST}-P\s*{_GIVEN}", rf"\b7z[ar]?{_REST}-p{_GIVEN}"))
_MAY_HOLD_ONE = Sought(re.compile(r"://|mysql|mariadb|sshpass|redis-cli|ldap|curl|smbclient|login|htpasswd|/user:|pass:|\bzip|\bunzip|sqlcmd|osql|\bbcp|\b7z|sudo|--pass|PASS|PWD"))


# a line in which `written_out` finds something holds one of these: the name of `_UNDER_A_NAME` ends in a word of the first
WRITTEN_OUT = (re.compile("|".join(sorted({*_HOLDS, "key"})), re.IGNORECASE), _PLAIN_PASSWORD, _MAY_HOLD_ONE)


def written_out(line: str) -> tuple[tuple[str, ...], str] | None:
    """`(values, severity)` of the values that `line` gives a name for a secret in one of these spellings, or None: medium when one of them is a generated one,
    low for a word with digits as the password of a setting (`DB_PASSWORD=Summer2024`), of an address or of a program that is given one (`mysql -p`), which
    nearly always is that of an example. The values are all of them, the longest first, for none may stand in a report. A value of words, one that names itself an
    example or a test, a path, an address and an expression are none: nobody has to guess here, since no earlier form of the rule read them."""
    if len(line) > _LINE_MAX:
        return None
    values: dict[str, str] = {}
    for found in _UNDER_A_NAME.finditer(line):
        words = P.name_tokens(found[1])
        value = found[2] or found[3] or found[4]
        if not words or words[-1] not in _HOLDS and not (words[-1] == "key" and len(words) > 1 and words[-2] in _KEY_OF):
            continue
        if P.PLACEHOLDER.search(value) is not None or found[4] is not None and _A_TYPE.search(value) is not None:
            continue
        if _NO_VALUE.match(value) is None and re.search(r"\d", value) is not None and re.search(r"[A-Za-z]", value) is not None and generated(value):
            values[value] = "medium"
    plain = _PLAIN_PASSWORD.match(line)
    if plain is not None and P.PLACEHOLDER.search(plain[1]) is None and re.search(r"[A-Za-z]", plain[1]) is not None and re.search(r"\d", plain[1]) is not None and _IN_GUIDES.fullmatch(plain[1]) is None and not stands_for_one(plain[1]):
        values.setdefault(plain[1], "low")
    for pattern in _IN_ITS_PLACE if _MAY_HOLD_ONE.matches(line) else ():
        for found in pattern.finditer(line):
            value = found[1].rstrip("\"'.:")
            if len(value) >= 8 and re.search(r"[A-Za-z]", value) is not None and re.search(r"\d", value) is not None and P.PLACEHOLDER.search(value) is None and _IN_GUIDES.fullmatch(value) is None \
                    and not stands_for_one(value) and _NO_VALUE.match(value) is None:
                values.setdefault(value, "medium" if len(value) >= 16 and generated(value) else "low")
    return (tuple(sorted(values, key=len, reverse=True)), "medium" if "medium" in values.values() else "low") if values else None


def secret(line: str, limit: int) -> tuple[str, bool]:
    """`(severity, mild)` of the credentials on `line`: critical for a key of a known provider, high for any other value that can be a
    generated secret, medium for words with digits as a password (`Summer2024`), low for other words. `mild` where every value is a call that
    asks for a setting by its name. Above `limit` values the line is critical, as before 2.0.0."""
    worst, mild = "low", True
    count = 0
    for index, pattern in enumerate(P.CREDENTIAL_PATTERNS):
        for match in pattern.finditer(line):
            count += 1
            if count > limit or index in _FIXED or generated(match.group(0).split("-", 1)[-1]):
                return "critical", False
            mild = False
    for match in P.assigned_secrets(line):
        count += 1
        if count > limit:
            return "critical", False
        value = match.group(2)
        if P.PLACEHOLDER.search(value) is not None or _ASKS.fullmatch(value) is not None:
            continue
        mild = False  # words that stand for a secret (`secure-access-key`) can be one too, and so can the shape of a public address
        if stands_for_one(value):
            continue
        if generated(value):
            worst = "high"
        elif worst == "low" and _PASSWORD.fullmatch(match.group(1)) is not None and re.search(r"\d", value) is not None and _IN_GUIDES.fullmatch(value) is None:
            worst = "medium"
    return worst, mild


__all__ = ["generated", "private", "secret", "strays", "stands_for_one", "written_out"]

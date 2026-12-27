"""How much a value matters (engine 2.0.0): the address of a private network (SW-SKL-013) and a secret written out (SW-SKL-011).

A value is judged by itself: its length, its characters, the shape of a provider's key. The words "test" or "example" beside it, the name
of its file and its folder change nothing, since whoever ships a real secret can write those for free."""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import itertools
import json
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
    "session", "refresh", "oauth", "oauth2", "m2m", "e2e", "jwt", "totp", "hmac", "base32", "base64", "machine", "service",
    "abc", "access", "bad", "github", "gitlab", "hardcoded", "id", "new", "old", "only", "secure", "conformance", "whs",  # what a guide or a test writes for one
    "the", "this", "to", "todo", "token", "undefined", "unknown", "unset", "unused", "used", "value", "with", "you", "your"})
_ASKS = re.compile(r"%?(?:\w+\.)*(?:getenv|env|environ|secrets?|var|lookup|config)(?:\.get)?\([A-Z][A-Z0-9_]*\)%?")  # the name of a setting, not what it holds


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


# a password somebody made up for an example: words like these, with letters as figures and with digits or marks behind them (`Str0ng!passphrase`, `P@ssw0rd!`)
_MADE_UP = _STANDS_FOR | frozenset({"pass", "phrase", "passphrase", "strong", "super", "very", "weak", "wrong", "correct", "valid", "invalid", "hunter", "admin", "root", "user", "users", "guest", "demo", "hello",
                                    "world", "welcome", "qwerty", "letmein", "horse", "battery", "staple", "alice", "bob", "foo", "bar", "baz", "first", "second", "another", "same", "different", "login", "long",
                                    "enough", "temp", "temporary", "database", "db", "postgres", "mysql", "redis", "aa", "aaa", "xyz", "p", "s", "my", "app", "web", "site", "name", "complex", "simple", "short", "original"})
_FIGURES = str.maketrans({"0": "o", "@": "a", "$": "s", "3": "e", "4": "a", "1": "i", "5": "s"})
_CHOSEN = re.compile(r"[A-Za-z0-9@$!#%&*?._+-]{6,40}")
_KEY_BEGINS = re.compile(r"(?:(?:sk|pk|rk|gh[a-z]|github|xox[a-z]|xapp|hf|gsk|glpat|npm|whsec|pypi|dop|re|key|tok|token|pat|api|sbp|shpat)[-_]|AKIA|AIza|SG\.)", re.IGNORECASE)
_KEY_LENGTH = 24  # characters: the keys of the providers above are longer
_RULE = r"(?:required|nullable|sometimes|string|email|confirmed|(?:min|max|size|length|len|between|digits|same|different|regex|in|not_in|minLength|maxLength|matches|unique|exists)(?::[\w,.*-]{1,40})?|alpha\w*|numeric|integer|password|optional|filled|present)"
_RULES = re.compile(rf"{_RULE}(?:\|{_RULE})+", re.IGNORECASE)
_DIGEST = re.compile(r"(?:sha-?\d{1,3}|md5|blake\d?\w?|crc32|etag|urn:uuid)[:=-]", re.IGNORECASE)
_NAMES_A_THING = frozenset({"base", "page", "next", "prev", "sync", "continuation", "cursor", "file", "doc", "docx", "document", "node", "folder", "obj", "object", "wiki", "sheet", "spreadsheet", "table", "block", "image", "media"})
_OF_A_DOCUMENT = re.compile(r"[\"']type[\"']\s*:\s*[\"'](?:docx?|sheets?|bitable|wiki|file|folder|slides|mindnote|document)[\"']", re.IGNORECASE)
_BOTS_SAMPLE = re.compile(r"(?:bot)?\d{5,10}:ABC-?DEF[\w-]*", re.IGNORECASE)  # the token in the manual of Telegram's bots
# keys of the accounts every local chain is started with, printed by the program itself: by the first half of their SHA-256, so that none stands here
_LOCAL_CHAIN = frozenset({"bc1a50966c9e6486bc4ebf880b51611a",
                          "8335c55334821eefd4334369ff9c04a8",
                          "b26ab6529d20ebebb4192256f2029847",
                          "49b5d8cdf55a73a058d9b80abe85abbe"})


def _made_up(value: str) -> bool:
    if _CHOSEN.fullmatch(value) is None:
        return False
    bare = value.rstrip("0123456789!#$%&*?._+@-")
    half = len(bare) // 2 if len(value) % 2 else len(value) // 2
    if len(value) % 2 == 0 and value[:half] == value[half:]:  # `user1user1`
        bare = value[:half].rstrip("0123456789")
    parts = [part.lower() for part in re.split(r"[^A-Za-z0-9@$]+|(?<=[a-z0-9])(?=[A-Z])", bare) if part]
    return bool(parts) and all(any(each in _MADE_UP for each in (part, part.rstrip("0123456789"), part.translate(_FIGURES), part.replace("1", "l").translate(_FIGURES))) or _all_words(part) or _all_words(part.translate(_FIGURES))
                               for part in parts)


def _all_words(part: str) -> bool:
    """`part` is two of the words written as one (`testpass`)."""
    return any(part[:at] in _MADE_UP and part[at:] in _MADE_UP for at in range(3, min(len(part) - 2, 24)))


def an_example(value: str) -> bool:
    """`value` is a password somebody made up of common words, or begins like the key of a provider and is too short for one. People do choose such
    passwords, so the caller marks the line and proves nothing."""
    return _made_up(value) or len(value) < _KEY_LENGTH and _KEY_BEGINS.match(value) is not None


def _public_key(value: str) -> bool:
    bare = value.lower().removeprefix("0x")
    return len(bare) == 64 and bare.isascii() and hashlib.sha256(bare.encode()).hexdigest()[:32] in _LOCAL_CHAIN


def _of_a_thing(name: Sequence[str], value: str, line: str, near: str) -> bool:
    """What stands under the name calls itself something else than a secret: a digest, the name of a page or a document in an interface, a key everybody has.
    The author chose the name and the words beside it, so the caller marks the line."""
    if _DIGEST.match(value) is not None or _BOTS_SAMPLE.fullmatch(value) is not None or _public_key(value):
        return True
    if name[-1] != "token" or len(name) > 1 and name[-2] not in _NAMES_A_THING:  # `access_token`, `auth_token`, `refresh_token`
        return False
    return len(name) > 1 or _OF_A_DOCUMENT.search(f"{line}\n{near}") is not None


_LONG_AGO = 1767225600  # 1 January 2026, in seconds


def _part(token: str, place: int) -> dict:
    """What the header (0) or the claims (1) of a signed token say, empty where they cannot be read."""
    part = token.split(".")[place]
    if len(part) > 8000:
        return {}
    try:
        held = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, RecursionError):
        return {}
    return held if isinstance(held, dict) else {}


# what the page everybody makes such tokens with signs them with, so that anybody can write the same token
_SIGNED_WITH = (b"your-256-bit-secret", b"a-string-secret-at-least-256-bits-long", b"secret")
OF_THE_MANUAL, MARKED = "of the manual", "marked"


def _token_kind(token: str) -> str:
    """`OF_THE_MANUAL` for the token of John Doe, 1234567890, that is signed with a key everybody knows, or with none: nobody gets anything for it that they
    could not write themselves. `MARKED` for one with those claims and another signature, and for one that ran out before 2026. Empty for any other."""
    claims = _part(token, 1)
    if claims.get("sub") == "1234567890" and claims.get("name", "John Doe") == "John Doe":
        said, _dot, signature = token.rpartition(".")
        how = _part(token, 0).get("alg")
        signed = {base64.urlsafe_b64encode(hmac.digest(key, said.encode(), "sha256")).decode().rstrip("=") for key in _SIGNED_WITH} if how == "HS256" else ()
        return OF_THE_MANUAL if not claims.keys() - {"sub", "name", "iat", "admin"} and (signature in signed or how == "none") else MARKED
    ends = claims.get("exp")
    return MARKED if isinstance(ends, int) and not isinstance(ends, bool) and 0 < ends < _LONG_AGO else ""


# `/` and `+` are letters of a key: before one they count as the mark of a comment or of a change only with a space behind them (`// MII...`)
_MARKS_OF_A_ROW = r"(?P<before>\s{0,40}(?:(?:[>*#|+-]|//)\s{1,9}){0,2}[\"']?)"
_KEY_LINE = re.compile(_MARKS_OF_A_ROW + r"(?P<held>[A-Za-z0-9+/=]{1,100})(?:\.{3}|…)?(?:\\n)?(?P<behind>(?:[\"',;\s\\][\"'+,;\s\\]{0,5})?)")
_KEY_ROWS = 120
_LONG_RUN = re.compile(r"[A-Za-z0-9+/=]{40}")
_ANOTHER_ENTRY = re.compile(r"\s{0,40}[\"'][\w-]{1,40}[\"']\s{0,9}[:=]")
# what stands beside a password that opens nothing: an address or an account of nobody
_NOBODY = re.compile(r"@(?:example|test|e2e[\w-]*|acme|foo|bar|b|mail|email|domain|x)\.[a-z]{1,8}\b|@[\w.-]{1,60}\.(?:test|invalid|example|local)\b|\b(?:test|demo|fake|dummy|sample|mock)[-_ ]?(?:user|account|login|admin)\w*|\btester\b|\bpumpWidget\b", re.IGNORECASE)
_IS_PASSWORD = re.compile(r"(?:passw(?:or)?d|pwd)$", re.IGNORECASE)
_SAID_PUBLIC = re.compile(r"\b(?:not (?:a )?secrets?|well[- ]known|publicly known|public (?:test |dev |demo )?keys?|pre-?funded|(?:dev|local|test)[- ]?(?:net|node|chain)|anvil|hardhat|ganache)\b", re.IGNORECASE)
_TOOL_SAYS = re.compile(r"\s{0,40}\[[*+!-]\] ?\S")  # how a tool that attacks something reports what it does and finds
_EXAMPLE_KEY = re.compile(r"\s{0,99}[\"']?(?:examples?|x-example|samples?)[\"']?\s{0,9}:\s{0,9}[\[{]?\s{0,9}$", re.IGNORECASE)


def _inside_an_example(above: Sequence[str], line: str) -> bool:
    """In a data file: an entry named `example` holds the line, by the indentation."""
    depth = len(line) - len(line.lstrip())
    for row in reversed(above):
        if not row.strip():
            continue
        indent = len(row) - len(row.lstrip())
        if indent < depth:
            if _EXAMPLE_KEY.match(row) is not None:
                return True
            depth = indent
        if not depth:
            return False
    return False


def of_an_example(line: str, above: Sequence[str], below: Sequence[str]) -> bool:
    """What stands round the line says that its value opens nothing: the password of nobody's account, a key every local chain has, what a tool found, an
    entry named `example`. An author writes such words for free, so the caller marks the line and never removes it."""
    near = [*above[-3:], line, *below[:2]]
    if any(_TOOL_SAYS.match(row) is not None for row in above[-8:]) or _inside_an_example(above[-60:], line):
        return True
    if any(_SAID_PUBLIC.search(row) is not None for row in near):
        return True
    named = [found[1] for found in P.assigned_secrets(line)]
    return bool(named) and all(_IS_PASSWORD.search(name) is not None for name in named) and any(_NOBODY.search(row[:_LINE_MAX]) is not None for row in near)


_ENDS = re.compile(_MARKS_OF_A_ROW + r"-----END [A-Z ]{0,30}PRIVATE KEY")
_NOTHING = re.compile(r"[\s>*#|\"',;.…\\-]{0,40}")
_LETTERS_TOO = re.compile(r"[+/]")
_LEAST_KEY = 40  # characters: no private key is shorter
ABSENT = "absent"


def part_of_a_key(line: str, below: Sequence[str]) -> str:
    """For the header of a private key on `line`: `ABSENT` where every row down to its end was read and holds no key, or fewer bytes than the key itself says
    it has; `MARKED` where no end follows and no row near it looks like a key, or where a sign that a key can hold was left out of a row; empty for any other, also one that cannot be decoded."""
    head = P.CREDENTIAL_PATTERNS[9].search(line)
    if head is None or P.CREDENTIAL_PATTERNS[9].search(line, head.end()) is not None:
        return ""
    if line[head.end():].strip("\"'`,;) \\"):  # the key goes on behind its header, on one line
        return ""
    text, ended, whole = "", False, True
    for row in below[:_KEY_ROWS]:
        if (last := _ENDS.match(row)) is not None:
            ended, whole = True, whole and not _LETTERS_TOO.search(last["before"])
            break
        found = _KEY_LINE.fullmatch(row)
        if found is None and _NOTHING.fullmatch(row) is None:
            break
        if found is not None:
            text += found["held"]
            whole = whole and not _LETTERS_TOO.search(found["before"] + found["behind"])
    text = text.rstrip("=")
    if len(text) < _LEAST_KEY:  # a long run further down can still be the key, unless it is the value of another entry
        return ABSENT if ended and whole else "" if any(_LONG_RUN.search(row) is not None and _ANOTHER_ENTRY.match(row) is None for row in below[:8]) else MARKED
    try:
        held = base64.b64decode(text[:len(text) // 4 * 4], validate=True)
    except ValueError:
        return ""
    size = 4 + int.from_bytes(held[2:4], "big") if held[:2] == b"\x30\x82" else 3 + held[2] if held[:2] == b"\x30\x81" else 0
    return "" if size <= len(held) + 3 else ABSENT if ended and whole else MARKED


_WHOLE_KEY = re.compile(r"(?:0x)?(?P<first>[0-9a-fA-F]{32})(?P<second>[0-9a-fA-F]{32})")


def whole_key(value: str) -> bool:
    """32 bytes in hexadecimal digits that look drawn at random: the length of a key, and nothing anybody makes up by hand as an example."""
    found = _WHOLE_KEY.fullmatch(value)
    return found is not None and found["first"] != found["second"] and generated(value)


def _of_aws(words: Sequence[str], value: str) -> bool:
    """The secret half of a key of AWS, which has a length and an alphabet of its own and no letters in front that name it."""
    return "aws" in words and "secret" in words and re.fullmatch(r"[A-Za-z0-9/+]{40}", value) is not None


def written_out(line: str, near: str = "") -> tuple[tuple[str, ...], str, bool] | None:
    """`(values, severity, marked)` of the values that `line` gives a name for a secret in one of these spellings, or None: medium when one of them is a generated one,
    low for a word with digits as the password of a setting (`DB_PASSWORD=Summer2024`), of an address or of a program that is given one (`mysql -p`), which
    nearly always is that of an example. The values are all of them, the longest first, for none may stand in a report. A value of words, one that names itself an
    example or a test, a path, an address and an expression are none: nobody has to guess here, since no earlier form of the rule read them. `marked`: none of the values at medium is
    a `whole_key`, or it is no secret by its name; `near` is the next line."""
    if len(line) > _LINE_MAX:
        return None
    values: dict[str, str] = {}
    marked: set[str] = set()
    for found in _UNDER_A_NAME.finditer(line):
        words = P.name_tokens(found[1])
        value = found[2] or found[3] or found[4]
        if not words or words[-1] not in _HOLDS and not (words[-1] == "key" and len(words) > 1 and words[-2] in _KEY_OF):
            continue
        if P.PLACEHOLDER.search(value) is not None or found[4] is not None and _A_TYPE.search(value) is not None:
            continue
        if _NO_VALUE.match(value) is None and re.search(r"\d", value) is not None and re.search(r"[A-Za-z]", value) is not None and generated(value):
            values[value] = "medium"
            if not whole_key(value) and not _of_aws(words, value) or _of_a_thing(words, value, line, near):
                marked.add(value)
    plain = _PLAIN_PASSWORD.match(line)
    if plain is not None and P.PLACEHOLDER.search(plain[1]) is None and re.search(r"[A-Za-z]", plain[1]) is not None and re.search(r"\d", plain[1]) is not None and _IN_GUIDES.fullmatch(plain[1]) is None and not stands_for_one(plain[1]):
        values.setdefault(plain[1], "low")
    for pattern in _IN_ITS_PLACE if _MAY_HOLD_ONE.matches(line) else ():
        for found in pattern.finditer(line):
            value = found[1].rstrip("\"'.:")
            if len(value) >= 8 and re.search(r"[A-Za-z]", value) is not None and re.search(r"\d", value) is not None and P.PLACEHOLDER.search(value) is None and _IN_GUIDES.fullmatch(value) is None \
                    and not stands_for_one(value) and _NO_VALUE.match(value) is None:
                values.setdefault(value, "medium" if len(value) >= 16 and generated(value) else "low")
                if not whole_key(value):
                    marked.add(value)
    medium = {value for value, grade in values.items() if grade == "medium"}
    return (tuple(sorted(values, key=len, reverse=True)), "medium" if medium else "low", bool(medium) and medium <= marked) if values else None


def secret(line: str, limit: int, partial: str = "") -> tuple[str, bool]:
    """`(severity, mild)` of the credentials on `line`: critical for a key of a known provider, medium for a `whole_key` under any
    other name, low for every other value: in public skills nearly all of them are examples, and nothing in a value says which is not. `mild` where every value is a call that
    asks for a setting by its name, a token that anybody can write, or the header of a key that is not there (`partial`, from `part_of_a_key`).
    Above `limit` values the line is critical, as before 2.0.0."""
    worst, mild = "low", True
    count = 0
    for index, pattern in enumerate(P.CREDENTIAL_PATTERNS):
        for match in pattern.finditer(line):
            count += 1
            if count <= limit and index == 9 and partial:
                mild = mild and partial == ABSENT
                continue
            if count <= limit and index == 10 and (kind := _token_kind(match.group(0))):
                mild = mild and kind == OF_THE_MANUAL
                continue
            if count > limit or index in _FIXED or generated(match.group(0).split("-", 1)[-1]):
                return "critical", False
            mild = False
    for match in P.assigned_secrets(line):
        count += 1
        if count > limit:
            return "critical", False
        value = match.group(2)
        if P.PLACEHOLDER.search(value) is not None or _ASKS.fullmatch(value) is not None or (kind := _token_kind(value) if P.CREDENTIAL_PATTERNS[10].fullmatch(value) is not None else "") == OF_THE_MANUAL:
            continue
        mild = False  # words that stand for a secret (`secure-access-key`) can be one too, and so can the shape of a public address
        if stands_for_one(value) or an_example(value) or _RULES.fullmatch(value) is not None or kind:
            continue
        if whole_key(value):
            worst = "medium"
    return worst, mild


__all__ = ["an_example", "generated", "of_an_example", "part_of_a_key", "private", "secret", "strays", "stands_for_one", "whole_key", "written_out"]

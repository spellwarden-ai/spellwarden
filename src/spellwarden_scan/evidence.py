"""Evidence excerpts, credential masking, fingerprints (spec 5.10)."""
from __future__ import annotations

import hashlib
import functools
import re
import unicodedata
from bisect import bisect_left
from collections.abc import Callable, Sequence

from spellwarden_scan.hosts import as_parsed
from spellwarden_scan.text import utf8
from spellwarden_scan.rules.patterns import (
    ASSIGNED_SECRET, ASSIGNED_VALUE, ASSIGNED_VALUE_CLOSED, CREDENTIAL_PATTERNS, PLACEHOLDER_VALUE, name_tokens, secret_named,
)

EVIDENCE_MAX = 300
# Spec 5.10: a run of 20 or more characters of `[A-Za-z0-9_\-+/=]` that does not continue an earlier run; `=` is part of
# the run wherever it sits, so `token=abcd1234abcd1234` is one run and is masked whole (a short secret after `=` never leaks).
_MIXED_RUN = re.compile(r"(?<![A-Za-z0-9_\-+/=])[A-Za-z0-9_\-+/=]{20,}")
_SCHEME = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]+")  # any length: the scheme word is the tell (spec 5.10)
# 1.40.0, in a pass of its own after every other one: the scheme word, ONE separator (a `+` or a percent escape; white space only
# in front of a percent escape the expression above left, `Bearer abc%2Fdef`), and the token: every character that follows out of
# the token class, `%` among them, or a `***` already there. One separator and no more: a second `+` or escape belongs to the
# token, so a token that starts with an encoded `+` or `/` shows no character of itself. It runs last because an earlier run would
# take the name or the option another pass masks a value by (`basic+password: <value>`, `Basic+--token <value>`).
# The scheme word may stand behind another escape (`Authorization%3A%20Bearer%20<token>`, `%22Basic+<token>`), where the digit of
# the escape is no word boundary. A URL behind the separator (`Bearer+https://host`) is no token: its own passes mask it.
_SCHEME_ESCAPED = re.compile(
    r"(?i)(?:\b|(?<=%[0-9A-F]{2}))(bearer|basic)(\s+(?=(?:\*{3})?%)|\+|%[0-9A-F]{2})(?![A-Z][A-Z0-9+.\-]{0,31}://)"
    r"(?:\*{3}|[A-Z0-9._~+/=\-%])+")
_SCHEME_PLUS = re.compile(r"(?i)(?:bearer|basic)\+")  # the start of a mixed run that is a scheme word, its `+` and a token
# `scheme://user:password@host`: the password, whatever its shape, before the last `@` of the authority (spec 5.10)
_URL_PASSWORD = re.compile(r"(://[^/\s@:]*:)(?!\*\*\*@)[^/\s]+@")
# Any other userinfo of a URL, token-only included (`git+https://tok@github.com/x`) and the backslash forms the
# password rule above does not read (`http:\\u:p@h`): after the scheme's `:` and its run of `/` or `\`, the authority
# runs to `/`, `\`, `?`, `#`, whitespace or a quote, and stops before a further `scheme:/` (`x:https://t@h`); its
# userinfo, through the LAST `@` (`https://tok@en@h`), is masked whole as `<scheme>://***@` (r0:F6). A userinfo longer
# than `_USERINFO_MAX` masks the whole authority (`<scheme>://***`). A `user:***@` the password rule already wrote is left
# as it is. Possessive and anchored at a scheme's start, so a long line reads in linear time.
_URL_USERINFO = re.compile(
    r"""(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{0,31}):[/\\]{0,8}"""
    r"""((?:(?![A-Za-z][A-Za-z0-9+.-]{0,31}:[/\\])[^/\\?#\s"'])*+)""")
_USERINFO_MAX = 256
_MASKED_PASSWORD_USERINFO = re.compile(r"[^/\\@\s:]*:\*\*\*")
# One shell word: unquoted characters, and `"..."` (backslash escapes) or `'...'` segments that may hold spaces; a quote
# never closed runs to the end of the line. Possessive throughout, so a word is read once (Python 3.11+).
_SHELL_WORD = r"""(?:[^\s"']++|"(?:[^"\\\n]|\\.)*+"?|'[^'\n]*+'?)++"""
# A credential given as a command option (r0:F2, r1:F2): `-u user:pass`, `-uuser:pass`, a short-option cluster that ends
# in `u` (`-fsu user:pass`), `--user`, `--proxy-user` (and `-U`) keep the user name and mask the password to the end of
# its shell word; `--password`, `--http-password` and `--proxy-password` mask their whole word. A short option never
# starts inside a longer word or option (`--user-agent`, `sudo -u www-data` carry no `user:pass` and stay). A spaced
# user option's next word that is itself one of these options is no value (`-u -u bob:pw` masks the second, r3:N3;
# `-u --password pw` masks `pw`); any other next word is the value, a dash-led one included (`-u -bob:pw`). A password
# option's next word is always its value, as getopt reads it, so `--password -Xy9z` is masked (r4:R4-1).
_NEXT_USER_OPTION = r"""(?!-[A-Za-z]*[uU][ \t]|-[uU]|--(?:proxy-)?user(?:[ \t]|=)|--(?:http-|proxy-)?password(?:[ \t]|=))"""
_USER_OPTION = re.compile(
    r"""(?<![\w-])(?:(?P<user>-(?:[A-Za-z]*[uU][ \t]+""" + _NEXT_USER_OPTION + r"""|[uU])"""
    r"""|--(?:proxy-)?user(?:[ \t]+""" + _NEXT_USER_OPTION + r"""|=))"""
    r"""|(?P<password>--(?:http-|proxy-)?password(?:[ \t]+|=)))(?P<word>""" + _SHELL_WORD + ")")
# mysql's `-p<password>` (attached, no space) is masked only inside a mysql, mysqldump or mariadb command, up to the
# command's end (`|`, `;`, `&` or the end of the line outside quotes): elsewhere `-p` is too generic.
_MYSQL_COMMAND = re.compile(
    r"""(?<![\w.-])(?:mysql|mysqldump|mariadb)(?![\w.-])(?P<rest>(?:[ \t]++|[^\s"'|;&]++|"(?:[^"\\\n]|\\.)*+"?|'[^'\n]*+'?)*+)""")
_ATTACHED_P = re.compile(r"""(?<![\w-])-p(?P<word>""" + _SHELL_WORD + ")")
# r2:F7: the next shell word after a long option whose name is secret-named (spec 5.3's list) or holds the token `auth`
# or `pass`, written `--opt value` or `--opt=value`, is masked whole. A spaced next word that is itself an option
# (`-...`) is no value; a name ending in `stdin` (`--password-stdin`) takes none.
_LONG_OPTION = re.compile(r"(?<![\w-])--(?P<name>[A-Za-z0-9][A-Za-z0-9_-]*+)(?P<sep>=|[ \t]++)?")
_WORD = re.compile(_SHELL_WORD)
_OPTION_TOKENS = frozenset({"auth", "pass"})
# r2:F7: short options that carry a password only inside one program, judged to the command's end (`|`, `;`, `&` or
# the end of the line outside quotes) like mysql's `-p`: the value is the next shell word or, attached, the rest of
# the option's word; a spaced next word that is itself an option is no value.
_COMMAND_REST = r"""(?![\w.-])(?P<rest>(?:[ \t]++|[^\s"'|;&]++|"(?:[^"\\\n]|\\.)*+"?|'[^'\n]*+'?)*+)"""


def _scoped(program: str, option: str) -> tuple[re.Pattern, re.Pattern]:
    return (re.compile(r"(?<![\w.-])(?:" + program + ")" + _COMMAND_REST),
            re.compile(r"(?<![\w-])(?P<option>" + option + r")(?P<sep>[ \t]++(?!-)|)(?P<word>" + _SHELL_WORD + ")"))


# The programs whose options `_mask_commands` reads, and (`_chain_end`) a value never swallows.
_SCOPED_PROGRAMS = frozenset({"mysql", "mysqldump", "mariadb", "sshpass", "docker", "podman", "redis-cli", "curl",
                              "smbclient", "zip", "unzip", "sqlcmd", "osql", "bcp", "7z", "7za", "7zr"})
# (command, option, separator kept before the secret or None, at most this many options per command: 0 is all).
# `sshpass -p` is the first `-p` only (a later one belongs to the wrapped command, `ssh -p 22`); curl's `-b` may end a
# cluster (`-sb`) and its first `b` takes the rest; smbclient's `-U user%pass` keeps the user name.
_SCOPED_OPTIONS = (
    (*_scoped("sshpass", "-p"), None, 1),
    (*_scoped(r"(?:docker|podman)[ \t]++login", "-p"), None, 0),
    (*_scoped("redis-cli", "-a"), None, 0),
    (*_scoped("curl", "-[ac-zA-Z]*+b"), None, 0),
    (*_scoped("smbclient", r"-U|--user=|--user(?=[ \t])"), "%", 0),
)
# Since 2.0.0, and in the wide reading of `_masked` only: no fingerprint moves
_MORE_SCOPED_OPTIONS = (
    (*_scoped("zip|unzip|sqlcmd|osql|bcp", "-P"), None, 0),
    (*_scoped("7z[ar]?", "-p(?=[^ \t])"), None, 0),  # 7z takes none from the next word
)
# A header that carries a credential (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`): the value is
# masked to the closing quote of its opening quote (the one after the `:`, else the one before the header name, as in
# `-H "Authorization: x"`) or, unquoted, to the end of the line. Only a known scheme word of an authorization header
# stays (Digest and AWS4 parameters after it are masked too); a cookie keeps no word. Idempotent.
_AUTH_HEADER = re.compile(
    r"""(?<![A-Za-z0-9_-])(?:(?P<auth>(?:proxy-)?authorization)|(?:set-)?cookie)["']?[ \t]*:[ \t]*(?P<quote>["']?)""", re.I)
_AUTH_SCHEME = re.compile(r"(?:bearer|basic|token|negotiate|digest|ntlm|aws4-hmac-sha256)[ \t]+", re.I)
_HEADER_VALUE = {'"': re.compile(r"""(?:[^"\\\n]|\\.)*+"""), "'": re.compile(r"[^'\n]*+"), "": re.compile(r"[^\n]*+")}
# A word that is nothing but command separators (`;`, `&&`, `|`) is no value: masking it would join two commands, and
# a second pass would judge the program-scoped options of the joined command differently (r3:N3).
_SEPARATORS_ONLY = re.compile(r"[;&|]+")
# 1.30.0 (engine 1.30.0 spec 5.5, A5): the values of the `credentials` option of `fetch`, which name a mode, never a secret
_FETCH_MODES = frozenset({"include", "same-origin", "omit"})
# r4:R4-1: a value masked whole that is itself a credential option or a name awaiting its value (`_reads_value`) carries
# the next shell word into its mask, and so on: `--password --token x`, `--token TOKEN= x` and `-p PASSWORD= x` hide
# `x`, which the option or name swallowed into the first mask would have masked by itself. Any other value, a dash-led
# password included (`--password -Xy9z https://x`), ends there; so does a separators-only word, and the name of a program
# whose options are masked by command (`TOKEN= curl -b x` keeps `curl`, so its `-b` is still read).
_READS_VALUE = re.compile(r"-[A-Za-z]*[uU]|--(?:proxy-)?user|--(?P<name>[A-Za-z0-9][A-Za-z0-9_-]*+)")
_BARE_OPTION = re.compile(r"-[A-Za-z]|--[A-Za-z0-9][A-Za-z0-9_-]*+")
_NEXT_VALUE_WORD = re.compile(r"[ \t]++(?P<word>" + _SHELL_WORD + ")")
_HAS_LETTER = re.compile(r"[A-Za-z]")
_HAS_DIGIT = re.compile(r"[0-9]")


def _reads_value(word: str) -> bool:
    """Whether `word` reads the next word as a secret: it ends in `=` or `:` (`TOKEN=`, `--password=`, `password:`), or
    it is a user option or a secret-named long option (`-u`, `--user`, `--password`, `--token`)."""
    if word.endswith(("=", ":")):
        return True
    option = _READS_VALUE.fullmatch(word)
    return option is not None and (option.group("name") is None or secret_option(option.group("name")))


def _chain_end(text: str, word: str, end: int) -> int:
    """Where the value whose last word is `word`, ending at `end`, really ends: past each next word while the word
    before it reads a value (a swallowed bare option such as `-a` in `-a cookie= -a x` does too), or the next word begins
    with `=` or `:` (`$TOKEN = x` names `x` too)."""
    swallowed = False
    while (following := _NEXT_VALUE_WORD.match(text, end)) is not None:
        value = following.group("word")
        reads = _reads_value(word) or (swallowed and _BARE_OPTION.fullmatch(word) is not None)
        if (_SEPARATORS_ONLY.fullmatch(value) or value in _SCOPED_PROGRAMS
                or not (reads or value.startswith(("=", ":")))):
            break
        word, end, swallowed = value, following.end(), True
    return end


def _sub_values(pattern: re.Pattern, text: str, replace, value: str | int, count: int = 0, rescan: bool = False) -> str:
    """`pattern.sub(replace, text, count=count)` for a pattern whose group `value` ends the match, except that a value
    masked to `***` that itself takes a value also masks the words `_chain_end` adds, and (`rescan`) a value left as it
    is, a placeholder, is read again as text (`pass = $TOKEN = x`: `$TOKEN = x` is an assignment too). One pass, linear:
    a kept placeholder holds no further match but at its end."""
    out: list[str] = []
    position = done = matches = 0
    while (count == 0 or matches < count) and (match := pattern.search(text, position)) is not None:
        matches += 1
        replaced = replace(match)
        if rescan and replaced == match.group(0):
            position = match.start(value)
            continue
        end = match.end()
        if replaced != match.group(0) and replaced.endswith("***") and match.group(value) is not None:
            end = _chain_end(text, match.group(value), end)
        out.append(text[done:match.start()] + replaced)
        done = position = end
    out.append(text[done:])
    return "".join(out)


def _mask_match(match: re.Match) -> str:
    text = match.group(0)
    if text.endswith("***"):
        return text
    return text[:4] + "***"


def _mask_run(match: re.Match, wide: bool = True) -> str:
    text = match.group(0)
    if text.endswith("***") or not (_HAS_LETTER.search(text) and _HAS_DIGIT.search(text)):
        return text
    scheme = _SCHEME_PLUS.match(text) if wide else None  # 1.40.0: `Bearer+***`, the separator as written
    return (scheme.group(0) if scheme else text[:4]) + "***"


def _mask_assigned(match: re.Match) -> str:
    """A quoted secret assignment keeps its name and quotes; the value becomes its first four characters and `***`."""
    whole, value = match.group(0), match.group(2)
    start = match.start(2) - match.start(0)
    return whole[:start] + value[:4] + "***" + whole[start + len(value):]


def _mask_userinfo(match: re.Match) -> str:
    authority = match.group(2)
    at = authority.rfind("@")
    if at <= 0:  # no userinfo, or an empty one: nothing to hide
        return match.group(0)
    if at > _USERINFO_MAX:
        return match.group(1) + "://***"
    if _MASKED_PASSWORD_USERINFO.fullmatch(authority[:at]):  # the password rule's own output keeps its user name
        return match.group(0)
    return match.group(1) + "://***" + authority[at:]


def _closes(word: str, start: int, quote: str) -> bool:
    """Whether the `quote` open at `word[start]` closes later in the word (a backslash escapes inside `"`)."""
    index = start
    while index < len(word):
        if quote == '"' and word[index] == "\\":
            index += 2
            continue
        if word[index] == quote:
            return True
        index += 1
    return False


def _mask_word(word: str, keep_user: bool, separator: str = ":") -> str:
    """The shell word with its secret masked: after the first `separator` when `keep_user` (`user:***`, quotes and all;
    a word with no separator, or with nothing after it, names a user only and stays), otherwise whole. A quote open
    where the mask starts keeps its closing quote, so `'bob:pw two'` reads `'bob:***'`. Idempotent: the output masks
    to itself."""
    quote, index, split = "", 0, 0
    if keep_user:
        while index < len(word):
            char = word[index]
            if quote == '"' and char == "\\":
                index += 2
                continue
            if char == quote:
                quote = ""
            elif not quote and char in "\"'":
                quote = char
            elif char == separator:
                break
            index += 1
        if index >= len(word) - 1:  # no separator, or nothing after it (`authorization:`): no password to hide
            return word
        split = index + 1
    elif word[:1] in ("'", '"'):
        quote, split = word[0], 1
    return word[:split] + "***" + (quote if quote and _closes(word, split, quote) else "")


def _mask_user_option(match: re.Match) -> str:
    """`-u user:pass` keeps the option and the user name; `--password pass` keeps the option; the secret becomes `***`."""
    keep_user = match.group("user") is not None
    return match.group("user" if keep_user else "password") + _mask_word(match.group("word"), keep_user)


def _mask_mysql_command(match: re.Match) -> str:
    rest = _ATTACHED_P.sub(lambda m: "-p" + _mask_word(m.group("word"), keep_user=False), match.group("rest"))
    return match.group(0)[:match.start("rest") - match.start(0)] + rest


def _unquoted(text: str) -> str:
    """The text without one pair of enclosing quotes (or without an opening quote never closed)."""
    if text[:1] in ("'", '"'):
        return text[1:-1] if len(text) >= 2 and text.endswith(text[0]) else text[1:]
    return text


def _mask_secret_word(word: str, separator: str | None = None) -> str:
    """The word masked whole, or after `separator` (`user%***`); a placeholder (`$TOKEN`, `<your-key>`, `***`) stays."""
    secret = _unquoted(word.partition(separator)[2] if separator else word)
    if not secret or PLACEHOLDER_VALUE.fullmatch(secret):
        return word
    return _mask_word(word, keep_user=separator is not None, separator=separator or ":")


def secret_option(name: str) -> bool:
    """Whether the long option `--<name>` takes a secret as its value."""
    tokens = name_tokens(name)
    return tokens[-1:] != ("stdin",) and (secret_named(name) or not _OPTION_TOKENS.isdisjoint(tokens))


def _mask_secret_options(text: str) -> str:
    """`--token x`, `--api-key=x`: the value after a secret-named long option becomes `***`. One pass, each option
    name and value read once, so a long line stays linear."""
    out: list[str] = []
    position = done = 0
    while (match := _LONG_OPTION.search(text, position)) is not None:
        position = match.end("name")
        separator = match.group("sep")
        if not separator or not secret_option(match.group("name")):
            continue
        word = _WORD.match(text, match.end())
        if word is None or (separator != "=" and word.group().startswith("-")) or _SEPARATORS_ONLY.fullmatch(word.group()):
            continue
        masked = _mask_secret_word(word.group())
        end = _chain_end(text, word.group(), word.end()) if masked != word.group() and masked.endswith("***") else word.end()
        out.append(text[done:word.start()] + masked)
        done = position = end
    out.append(text[done:])
    return "".join(out)


def _mask_commands(text: str, wide: bool) -> str:
    """The options that carry a password only inside one program, judged per command (`|`, `;`, `&`): mysql's `-p`
    and `_SCOPED_OPTIONS`, with `wide` also `_MORE_SCOPED_OPTIONS`."""
    return _mask_scoped_options(_MYSQL_COMMAND.sub(_mask_mysql_command, text), wide)


def _mask_scoped_options(text: str, wide: bool) -> str:
    """`sshpass -p x`, `docker login -p x`, `redis-cli -a x`, `curl -b x`, `smbclient -U user%x` (r2:F7)."""
    for command, option, separator, count in _SCOPED_OPTIONS + _MORE_SCOPED_OPTIONS if wide else _SCOPED_OPTIONS:
        def in_rest(match: re.Match, option: re.Pattern = option, separator: str | None = separator,
                    count: int = count) -> str:
            rest = _sub_values(option, match.group("rest"), lambda m: m.group("option") + m.group("sep") +
                               _mask_secret_word(m.group("word"), separator), "word", count)
            return match.group(0)[:match.start("rest") - match.start(0)] + rest
        text = command.sub(in_rest, text)
    return text


def _mask_auth_headers(text: str) -> str:
    """`Authorization: Token x` keeps the header name and a known scheme word; the rest of the value becomes `***`.
    One pass, each value read once, so a long line stays linear."""
    out: list[str] = []
    position = 0
    while (match := _AUTH_HEADER.search(text, position)) is not None:
        before = text[match.start() - 1] if match.start() else ""
        quote = match.group("quote") or (before if before in ("'", '"') else "")
        start = match.end()
        end = _HEADER_VALUE[quote].match(text, start).end()
        value = text[start:end]
        scheme = _AUTH_SCHEME.match(value) if match.group("auth") else None
        keep = scheme.end() if scheme else 0
        out.append(text[position:start] + value[:keep] + ("***" if value[keep:] else ""))
        position = end
    out.append(text[position:])
    return "".join(out)


_SUDO_COMMAND = re.compile(r"(?:ALL|!?/[\w.*/-]{1,200}),?")


def _mask_value(match: re.Match) -> str:
    """Any value assigned to a secret-like name, quoted or not and of any length, becomes `***` (a short or
    letters-only password is still a password); a placeholder such as `$TOKEN` or `<your-key>` stays readable."""
    value = match.group(3)
    quote = value[:3] if value[:3] in ('"""', "'''") else value[:1] if value[:1] in ("'", '"') else ""
    closed = bool(quote) and len(value) >= 2 * len(quote) and value.endswith(quote)
    inner = value[len(quote):len(value) - len(quote)] if closed else value[len(quote):]
    if inner in ("", "***") or PLACEHOLDER_VALUE.fullmatch(inner):  # only this function's own output counts as masked
        return match.group(0)
    if match.group(1).lower() == "credentials" and closed and len(quote) == 1 and inner in _FETCH_MODES:
        return match.group(0)  # 1.30.0 (spec 5.5): a fetch credentials mode (`credentials: 'include'`) is no secret
    before = match.string[max(0, match.start() - 2):match.start()]
    if match.group(1) == "PASSWD" and before == "NO" and _SUDO_COMMAND.fullmatch(value):
        return match.group(0)  # 2.0.0: `NOPASSWD: /usr/bin/x` names a command that needs no password
    if not quote and _SEPARATORS_ONLY.fullmatch(value):  # `NAME= ;`: an empty value, then the next command (r3:N3)
        return match.group(0)
    # A quoted value is masked to its closing quote; one never closed, to the end of the line.
    return match.group(1) + match.group(2) + quote + "***" + (quote if closed else "")


_NAME_RUN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]{20,}")
_DIGIT_GROUPS = re.compile(r"[0-9]+")


def _mask_name_run(match: re.Match) -> str:
    text = match.group(0)
    mixed = _HAS_LETTER.search(text) is not None and len(_DIGIT_GROUPS.findall(text)) >= 3
    return text[:4] + "***" if mixed else text


def mask_name(text: str) -> str:
    """1.37.0 (P6-7): `mask_credentials` for a file name or a path. A path is words, so the two rules that read words as a
    credential are narrower: a run is 20 or more letters and digits with no separator in it and at least three groups of digits
    (`scripts/build-release-2024/run.sh` and `convertUtf8ToBase64String.ts` stay as they are), and the word after `basic` or
    `bearer` alone is a word. Two readings 1.40.0 added to `mask_credentials` are left out, as in 1.39.0: `Bearer` or `Basic`
    with `+` or an escape, and a name followed by closing characters (`params[token]=x.txt`). Every other rule is the same. A name
    without a credential comes back as it was."""
    return _masked(text, name=True)


# Since 1.46.0, `mask_member`: which two letters stand side by side in the words that names are made of, by the first of them. The
# 250 or so most frequent pairs of ordinary identifiers; random letters hit one about one time in three. Fixed, as all below: a
# masked name is a part of a fingerprint.
_WORD_PAIRS = frozenset(first + second for first, seconds in {
    "a": "bcdgiklmnprstuxy", "b": "aeilorsu", "c": "acehiklorstu", "d": "adeilorstu", "e": "abcdefgilmnopqrstvwxy",
    "f": "aefiloru", "g": "aehilnrsu", "h": "aeiot", "i": "abcdefglmnoprstvxz", "k": "eis", "l": "adeilopstuy", "m": "abeimopsu",
    "n": "acdefgiklnopstuv", "o": "abcdfgklmnoprstuvwx", "p": "aeiloprstuy", "q": "u", "r": "acdegilmnoprstuy",
    "s": "acehiklopstuy", "t": "acdefhilmoprstuy", "u": "abcefilmnprst", "v": "aei", "w": "aehinors", "x": "ept", "y": "npst",
    "z": "e"}.items() for second in seconds)
_NAME_PARTS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+")
_PAIRS_WINDOW = 16  # characters: a token beside words is as unreadable as one alone


def _readable(run: str) -> bool:
    """Whether `run` is made of words with short numbers, as `shipping_address_line_2` and `ipv4CidrBlockAssociationSet` are, and
    not a random token, alone or beside words. Of the steps from one letter or digit to the next, those inside one word that make
    a pair of `_WORD_PAIRS` are counted: over the whole run, and in each window of it."""
    steps: list[bool] = []
    for part in _NAME_PARTS.findall(run):
        word = part.lower()
        steps += [word[at:at + 2] in _WORD_PAIRS for at in range(len(word) - 1)]
        steps.append(False)  # from this part to the next one
    del steps[-1:]
    # A run with no digit is a name far more often than a token: it takes less to be one.
    whole, window = (0.5, 0.375) if _HAS_DIGIT.search(run) else (0.4, 0.2)
    if sum(steps) < whole * len(steps):
        return False
    within = least = sum(steps[:_PAIRS_WINDOW])
    for at in range(_PAIRS_WINDOW, len(steps)):
        within += steps[at] - steps[at - _PAIRS_WINDOW]
        least = min(least, within)
    return least >= window * min(_PAIRS_WINDOW, len(steps))


def _mask_member_run(match: re.Match) -> str:
    text = match.group(0)
    return text if _HAS_LETTER.search(text) is None or _readable(text) else text[:4] + "***"


def mask_member(text: str) -> str:
    """Since 1.46.0: `mask_credentials` for a name that a tool's input schema gives a member, or a server a tool, where a finding
    names a place of the schema. Such a name is words, so a run of 20 or more characters is masked only when it reads as a random
    token (`_readable`), and then without a digit in it too. Every other rule is the same. What it gives is a part of the location
    of a finding and so of its fingerprint: a change here moves the fingerprints that baselines hold."""
    return _masked(text, name=False, member=True)


def mask_location(text: str) -> str:
    """`mask_credentials` as 1.39.0 read it, for a text a server chose that becomes the location of a finding (a prompt's name, a
    resource's address, an endpoint's path): the location is part of the fingerprint, and a wider mask would move the fingerprint
    of a finding a baseline already holds, and give two names that differ after the mask one fingerprint. A credential in it is
    masked by the same expressions as before; the evidence of the finding is masked with `mask_credentials`."""
    return _masked(text, name=False, wide=False)


def mask_credentials(text: str) -> str:
    """Every SW-SKL-011 pattern and every 20+ character mixed run becomes its
    first four characters and `***`; `Bearer` and `Basic` tokens are masked
    after the scheme word; the password of `-u user:pass` (`--user`, `--proxy-user`, a cluster
    such as `-fsu`), of `--password` and of mysql's `-p` to the end of its shell word (r1:F2),
    and the value of an Authorization, Proxy-Authorization or Cookie header are
    masked to its closing quote, keeping only a known scheme word (r0:F2); whatever is left after a secret-like name and `=`
    or `:` becomes `***`. Idempotent: the program-scoped options are judged on the commands as written and again on
    the commands the masking leaves, and a value that is only a command separator is no value (r3:N3)."""
    return _masked(text, name=False)


# 1.37.0 (P6-7): the programs that run the file or the code a word after them names, by the last part of their path.
INTERPRETER = re.compile(
    r"(?:(?:ba|z|da|k|fi)?sh|python[\d.]*|py|node|deno|bun|tsx|ts-node|perl|ruby|php|pwsh|powershell|source|\.)(?:\.exe)?", re.I)
# `_SCOPED_OPTIONS` and mysql's `-p` for a program's arguments as a list: the option, up to where its secret starts. mysql's
# takes none from the next argument. `login` is that of docker and podman.
_ARGUMENT_OPTIONS = {
    **dict.fromkeys(("mysql", "mysqldump", "mariadb"), re.compile(r"-p(?!\Z)")), "sshpass": re.compile(r"-p"),
    "login": re.compile(r"-p"), "redis-cli": re.compile(r"-a"), "curl": re.compile(r"-[ac-zA-Z]*+b"),
    "smbclient": re.compile(r"-U|--user="), **dict.fromkeys(("zip", "unzip", "sqlcmd", "osql", "bcp"), re.compile(r"-P")),
    **dict.fromkeys(("7z", "7za", "7zr"), re.compile(r"-p(?!\Z)")),
}
_USER_ARGUMENT = re.compile(r"(?:-[A-Za-z]*[uU]|--(?:proxy-)?user)\Z|(?:-[uU]|--(?:proxy-)?user=)[^:]*:")
_LONG_ARGUMENT = re.compile(r"--(?P<name>[A-Za-z0-9][A-Za-z0-9_-]*+)(?:=|\Z)")


def mask_arguments(command: str, args: Sequence[str], *, name: bool = False) -> list[str]:
    """1.37.0 (P6-7): a program and its arguments given as a list, each masked by itself (`mask_credentials`, or `mask_name` with
    `name`). An argument is one value, blanks and line breaks included, so a secret is hidden to its end: the whole argument after
    an option that takes one (`--password`, `--token`, `-u`, `-p` of `docker login`), or what follows the option in its own
    argument (`--token=x y`). `-u` right after an interpreter (`python3 -u run.py`) takes no value."""
    shown = [_masked(command, name=name)]
    program, scoped, hide = "", "", False  # the last word that is no option; the program of `_ARGUMENT_OPTIONS` it belongs to
    words = command.split()
    for index, word in enumerate((*words, *args)):
        argument = index >= len(words)
        if hide and argument:
            shown.append("***" if word else word)
        start = None  # where a secret starts in `word`; its end: the next argument is the secret
        if (long := _LONG_ARGUMENT.match(word)) is not None and secret_option(long.group("name")):
            start = long.end()
        elif scoped in _ARGUMENT_OPTIONS and (option := _ARGUMENT_OPTIONS[scoped].match(word)) is not None:
            start = option.end()
            scoped = "" if scoped == "sshpass" else scoped  # a later `-p` is the wrapped command's
        elif (user := _USER_ARGUMENT.match(word)) is not None and INTERPRETER.fullmatch(program) is None:
            start = user.end()
        if argument and not hide:
            shown.append(_masked(word, name=name) if start in (None, len(word)) else _masked(word[:start], name=name) + "***")
        if not hide and not word.startswith("-"):
            program = word.replace("\\", "/").rsplit("/", 1)[-1]
            if program in _SCOPED_PROGRAMS or (program == "login" and scoped in ("docker", "podman")):
                scoped = program
        hide = start == len(word)
    return shown


_LINE_BREAK = re.compile(r"\r\n|\r|\n")


class _TakenOut:
    """The line breaks that a pass of `_passes` takes out. Two expressions reach over the end of a line, those of a scheme word
    and the token behind it, and both go through `sub`; every other pass leaves each line feed where it is. `at` holds, by the
    number of a line of the text as it now reads, (that line as the pass left it, the column behind the scheme word, how many
    breaks) in order."""

    def __init__(self) -> None:
        self.at: dict[int, list[tuple[str, int, int]]] = {}

    def sub(self, pattern: re.Pattern, replace: Callable[[re.Match], str], text: str) -> str:
        """`pattern.sub(replace, text)`, where group 1 is the scheme word and white space with the breaks may follow it."""
        out: list[str] = []
        found: list[tuple[int, int]] = []  # the place in the result, and how many breaks
        gone: list[int] = []  # the lines of `text` whose line feed is taken out
        done = size = line = 0
        for match in pattern.finditer(text):
            new, breaks = replace(match), _LINE_BREAK.findall(match.group())
            out += text[done:match.start()], new
            size += match.start() - done
            line += text.count("\n", done, match.start())
            if breaks:
                found.append((size + len(match.group(1)), len(breaks)))
                feeds = match.group().count("\n")
                gone += range(line, line + feeds)
                line += feeds
            size += len(new)
            done = match.end()
        result = "".join((*out, text[done:]))
        before, self.at = self.at, {}
        for number, places in before.items():
            self.at.setdefault(number - bisect_left(gone, number), []).extend(places)
        number = at = 0
        end, start, whole = -1, 0, ""
        for place, count in found:
            if place > end:
                number += result.count("\n", at, place)
                at, start = place, result.rfind("\n", 0, place) + 1
                end = result.find("\n", place)
                end = end if end >= 0 else len(result)
                whole = result[start:end]
            self.at.setdefault(number, []).append((whole, place - start, count))
        return result

    def put_back(self, masked: str) -> str:
        """`masked`, what the last pass gave, with every break that was taken out as a line feed: behind its scheme word, or,
        where a later pass masked that too, at the start of what that pass changed."""
        lines = masked.split("\n")
        for number, places in self.at.items():
            line, columns, seen = lines[number], [], None
            last = max(line.rfind("***"), 0)  # no break behind it: at the end of the text it would be no line
            for was, column, count in places:
                if was is not seen:
                    seen, front = was, _alike(was, line)
                    back = _alike(was[front:][::-1], line[front:][::-1])
                if column > front:
                    column = len(line) - (len(was) - column) if len(was) - column <= back else front
                columns.append((max(min(column, last), columns[-1][0] if columns else 0), count))
            parts, done = [], 0
            for column, count in columns:
                parts += line[done:column], "\n" * count
                done = column
            lines[number] = "".join((*parts, line[done:]))
        return "\n".join(lines)


def _alike(one: str, other: str) -> int:
    """How many characters two texts begin with in common."""
    if one == other:
        return len(one)
    return next((at for at, (a, b) in enumerate(zip(one, other, strict=False)) if a != b), min(len(one), len(other)))


def mask_lines(text: str) -> str:
    """`mask_credentials(text)` with the line breaks put back that it takes out between `Bearer` or `Basic` and the word behind
    it, so that the lines keep the numbers they have in the file. It hides exactly what `mask_credentials` hides: but for these
    breaks the two are the same text. A carriage return without a line feed can still be lost, inside a value that is masked to
    the end of its line, so a caller that needs the numbers compares the number of lines."""
    taken = _TakenOut()
    return taken.put_back(_passes(text, name=False, taken=taken))


def _scheme_masked(match: re.Match) -> str:
    """The scheme word, its separator as written (a run of white space as one space) and `***`."""
    return f"{match.group(1)}{' ' if match.group(2).isspace() else match.group(2)}***"


@functools.lru_cache(maxsize=256)  # the rules that report one line each mask it
def _masked(text: str, *, name: bool, wide: bool = True, member: bool = False) -> str:
    return _passes(text, name=name, wide=wide, member=member)


def _passes(text: str, *, name: bool, wide: bool = True, member: bool = False, taken: _TakenOut | None = None) -> str:
    """`member` is the reading of `mask_member`. `taken`, when given, is told the line breaks that are taken out.
    `wide` is the 1.40.0 reading. Without it the text is masked as 1.39.0 did, which `mask_location` uses for a text that
    becomes the location of a finding, and so a part of its fingerprint: a baseline written with 1.39.0 keeps matching."""
    sub = re.Pattern.sub if taken is None else taken.sub
    masked = text if name else sub(_SCHEME, lambda m: m.group(1) + " ***", text)
    masked = _mask_auth_headers(masked)
    # Program-scoped options first, on the commands as written: a value masked whole below may swallow a separator
    # and the next command's name (`--token x;docker login -p pw`), and must not hide that command's password.
    masked = _mask_commands(masked, wide and not name)
    masked = _sub_values(_USER_OPTION, masked, _mask_user_option, "word")
    masked = _mask_secret_options(masked)
    masked = ASSIGNED_SECRET.sub(_mask_assigned, masked)
    for pattern in CREDENTIAL_PATTERNS:
        masked = pattern.sub(_mask_match, masked)
    masked = (_NAME_RUN.sub(_mask_name_run, masked) if name
              else _MIXED_RUN.sub(_mask_member_run, masked) if member
              else _MIXED_RUN.sub(_mask_run if wide else (lambda match: _mask_run(match, False)), masked))
    masked = _URL_PASSWORD.sub(r"\1***@", masked)
    masked = _URL_USERINFO.sub(_mask_userinfo, masked)
    masked = _sub_values(ASSIGNED_VALUE, masked, _mask_value, 3, rescan=True)
    # And last, on the commands as they now read: a value masked whole that swallowed a separator (`TOKEN=x; tool`)
    # joined two commands, which a second pass would judge as one (r3:N3). This makes one pass the fixed point.
    masked = _mask_commands(masked, wide and not name)
    if not wide or name:
        return masked
    # 1.40.0: what these two add runs after every pass of 1.39.0, over its result, so it can only mask more, never less
    # The tests below only skip a text the expression cannot match (it needs a sign, or a `+` or a `%`), so no result differs.
    if ":" in masked or "=" in masked:
        closed = _sub_values(ASSIGNED_VALUE_CLOSED, masked, _mask_value, 3, rescan=True)
        # a value masked whole can swallow a separator, as above: the commands are judged again as they now read
        masked = masked if closed == masked else _mask_commands(closed, True)
    if not ("+" in masked or "%" in masked):
        return masked
    escaped = sub(_SCHEME_ESCAPED, _scheme_masked, masked)
    for _ in range(8):  # a scheme word before another one is read once the inner token is masked; 31 characters hold six of them
        again = sub(_SCHEME_ESCAPED, _scheme_masked, escaped)
        if again == escaped:
            break
        escaped = again
    # a token can hold the `/` that ended an address: its user name and password are judged again as the text now reads
    return masked if escaped == masked else _URL_USERINFO.sub(_mask_userinfo, _URL_PASSWORD.sub(r"\1***@", escaped))


MATCH_MARGIN = 100  # characters kept on each side of a match in a long text (1.13.0, r0:F2)


def excerpt_around(text: str, find: Callable[[str], tuple[int, int] | None], *, margin: int = MATCH_MARGIN,
                   mask: Callable[[str], str] = mask_credentials) -> str:
    """What a finding in long server text shows (1.13.0, r0:F2): the text is masked whole first, so no window can cut a
    secret in two and leave half of it unmasked; then `find` locates the match in the masked text and the match with up to
    `margin` characters on each side is kept. When masking hid the match, the masked text is shown (cut as usual).
    Display only: the fingerprint stays over the whole text, so a second phrase added to an accepted text is a new finding."""
    masked = mask(" ".join(str(text).split()))
    span = find(masked)
    if span is None:
        return masked
    return masked[max(0, span[0] - margin):span[1] + margin]


Spans = Sequence[tuple[int, int]]
# 2.0.0: for a rule, where a text says what the rule reports. `rules.shown` fills it, and `bounded_evidence` asks it for a text
# that is too long to be shown whole
PLACES: dict[str, Callable[[str], Spans]] = {}
_PART_LEAST = 60  # characters a part of a cut text gets at least
_BEGINNING = 100  # characters of the words of the rule itself that stay in front of a cut text


def _cut(masked: str, spans: Spans, room: int) -> str:
    """At most `room` characters of a masked text: the parts around the spans, with `...` where something is left out."""
    parts: list[list[int]] = []
    each = max(_PART_LEAST, (room - 3) // max(1, len(spans)) - 3)
    for start, end in sorted(spans):
        first = max(0, start - max(0, min(each // 3, each - (end - start))))
        last = min(len(masked), first + each)
        if parts and first <= parts[-1][1] + 3:
            parts[-1][1] = max(parts[-1][1], last)
        else:
            parts.append([first, last])
    shown = "...".join(masked[first:last] for first, last in parts)
    shown = ("..." if parts[0][0] else "") + shown
    if parts[-1][1] < len(masked) and len(shown) <= room - 3:
        return shown + "..."
    return shown if len(shown) <= room else shown[:room - 3] + "..."


def bounded_evidence(text: str, rule_id: str = "", matched: str = "") -> str:
    """The one way evidence is made (spec 5.10): collapsed to single spaces, masked, and at most
    `EVIDENCE_MAX` characters in all (cut to 297 and `...` appended). Every finding's evidence,
    custom text included, goes through it.

    2.0.0: a longer text shows the parts that `rule_id` reports, where they lie behind the cut and the rule can tell. It is masked
    whole before any part is taken, so no cut leaves a piece of a secret. `matched` is the end of `text` that the package wrote;
    the words before it stay."""
    collapsed = " ".join(str(text).split())
    masked = mask_credentials(collapsed)
    if len(masked) <= EVIDENCE_MAX:
        return masked
    said = ""
    if matched and len(matched) < len(text) and text.endswith(matched):
        said = mask_credentials(" ".join(text[:-len(matched)].split())) + " "
        said = said if masked.startswith(said) else ""
    find, rest = PLACES.get(rule_id), masked[len(said):]
    spans = find(rest) if find is not None else ()
    if not spans or max(end for _start, end in spans) + len(said) <= EVIDENCE_MAX - 3:
        return masked[:EVIDENCE_MAX - 3] + "..."
    front = said if len(said) <= _BEGINNING else said[:_BEGINNING - 3] + "..."
    return front + _cut(rest, spans, EVIDENCE_MAX - len(front))


def excerpt(line: str, rule_id: str = "") -> str:
    """The matched line as evidence: `bounded_evidence` of the line."""
    return bounded_evidence(line, rule_id)


def fingerprint(rule_id: str, path: str, matched: str) -> str:
    """sha256 hex of `rule_id NUL path NUL matched` (spec 5.2): triage carry-over keys on it.
    `matched` is always the original matched text, never masked evidence, so two different
    credentials on otherwise identical lines never share a fingerprint. The text is encoded with `text.utf8` (1.18.0): a lone
    surrogate in a caller's text hashes as U+FFFD instead of raising; any other text gives the bytes it always gave."""
    return hashlib.sha256(utf8(f"{rule_id}\x00{path}\x00{matched}")).hexdigest()


def code_point_names(text: str) -> str:
    """`U+200B ZERO WIDTH SPACE, ...` for the distinct hidden characters of `text` (SW-SKL-002)."""
    seen: list[str] = []
    for char in text:
        if unicodedata.category(char) not in ("Cf", "Cc", "Co", "Cn", "Zl", "Zp", "Mn") and char not in "\ufeff\u115f\u3164":
            continue
        label = f"U+{ord(char):04X} {unicodedata.name(char, 'UNNAMED')}"
        if label not in seen:
            seen.append(label)
    return ", ".join(seen)


_HIERARCHICAL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://")  # a real scheme (RFC 3986 3.1) then `://`
_URI_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:")


def redacted_address(text: str, *, location: bool = False) -> str:
    """An address that is not `scheme://...` (`urn:...`, `vault:user:pw@host`, a bare name) as a finding may show it: no query
    or fragment, nothing up to the last `@` after its scheme (a userinfo), and masked like any evidence (1.13.0). With `location`
    it is masked as `mask_location` does, for a finding's location."""
    shown = text.split("#", 1)[0].split("?", 1)[0]
    scheme = _URI_SCHEME.match(shown)
    head, rest = (shown[:scheme.end()], shown[scheme.end():]) if scheme else ("", shown)
    if "@" in rest:
        rest = rest.rpartition("@")[2]
    return (mask_location if location else mask_credentials)(head + rest)


_ADDRESS = re.compile(r"((?:[A-Za-z][A-Za-z0-9+.-]*:)?[/\\]*)([^/?#]*)([^?#]*)")


def two_host_address(url: str) -> str:
    """An address that names two hosts (`hosts.names_two_hosts`) as a report writes it (1.49.0): as it stands, so with both of
    them and its backslash, because one alone would say which reader is right. The scheme and the hosts are in lower case. Left
    out or `***` is what either reader takes for a user name or a password; the query and the fragment are removed and the path is
    masked as in `redacted_url`. Idempotent."""
    start, authority, path = _ADDRESS.match(as_parsed(url.strip())).groups()
    first, slash, rest = authority.partition("\\")
    first = first.rpartition("@")[2]
    between, at, second = rest.rpartition("@")
    if at:  # for a reader that goes on past the backslash everything before this `@` is a user name and a password
        host = re.match(r"\[[^\]]*\]|[^:]*", first).group()
        first = host if host == first else f"{host}:***"
        between = "***" if between else ""
    path = "/".join(mask_credentials(segment) for segment in path.split("/"))
    return f"{start}{first}{slash}{between}{at}{second}".lower() + path


def redacted_url(url: str, *, keep_empty_authority: bool = False, location: bool = False) -> str:
    """`url` without userinfo, query or fragment: a finding's location and evidence never carry
    `https://user:pass@host/` or `?api_key=...` from a registered endpoint or repository URL. With `keep_empty_authority`
    an address with no host (`file:///notes.txt`) is kept, as a resource address often is.
    With `location` the path is masked as `mask_location` does, for a
    finding's location and the fingerprint over it."""
    if "://" not in url:
        return url
    if not _HIERARCHICAL.match(url):
        # `://` after a query or an opaque part (`urn:x?api_key=...&next=https://cb`): the text before it is no scheme, so the
        # address is read as an opaque one, never split there (1.13.0, r1:F1)
        return redacted_address(url, location=location)
    scheme, rest = url.split("://", 1)
    # An `@` ends the userinfo only when no `/`, `?` or `#` comes before it. Otherwise the `@` sits in the path or
    # query, or in a raw password that holds a delimiter: no reading is safe to show, so nothing is kept.
    if "@" in rest:
        userinfo, _, rest = rest.rpartition("@")
        if any(mark in userinfo for mark in "/?#"):
            return f"{scheme}://redacted"
    rest = rest.split("#", 1)[0].split("?", 1)[0]
    authority, separator, path = rest.partition("/")
    if not authority and not keep_empty_authority:
        return f"{scheme}://redacted"
    # A token carried in the path (`/api/mcp/s/<token>/mcp`) is masked like any evidence (spec 5.10), segment by segment
    # so the host and the other segments stay readable.
    mask = mask_location if location else mask_credentials
    path = "/".join(mask(segment) for segment in path.split("/"))
    return f"{scheme}://{authority}{separator}{path}"

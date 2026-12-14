"""SW-SKL-040 (engine 1.34.0, SR spec 6 and text reading model spec 5): where a skill changes the place packages install from, or
turns off their integrity checks. Reads the claimed places of SR 6.2 on the trees of `textmap.sources` (shell commands, environment
assignments, writes of package-source files, literal commands handed to a process) and in the package-source files a package ships.

The measurement of the labelled sets (M2a) withdrew every reason of SR 6.1 but U, so the rule ships with the one reason **U**: an
occurrence whose host is not accepted (the table below, or the organisation's `package_sources`), whose value one binding does not
resolve, or whose integrity check is turned off, is reported at medium with the shape in its evidence. An accepted host is dropped
and counted for the notice `package_sources_accepted`. Pure: no network, file system or environment; every walk iterative."""
from __future__ import annotations

import posixpath
import re
from fnmatch import fnmatchcase
from collections import Counter
from collections.abc import Callable
from typing import Any

from spellwarden_scan.agentconfig import UrlParts, _valid_host, url_parts
from spellwarden_scan.rules import environment, textmap, textread
from spellwarden_scan.rules.textread import Occurrence

MAX_SOURCES = 100  # entries of the `package_sources` setting; past it the setting and `scan_skill_package` refuse the list
# SR 6.4: one documented host each, `any` for every place, `scoped` for a scoped key only, `line` for a flag or an environment
# prefix of one command (`download.pytorch.org`: R1c and R2 only). Changed only by a reviewed pull request.
ACCEPTED: dict[str, str] = {
    "registry.npmjs.org": "any", "registry.yarnpkg.com": "any", "npm.pkg.github.com": "scoped", "npm.jsr.io": "scoped",
    "pypi.org": "any", "pypi.python.org": "any", "files.pythonhosted.org": "any", "download.pytorch.org": "line",
    "index.crates.io": "any", "crates.io": "any", "static.crates.io": "any",
    "rubygems.org": "any", "index.rubygems.org": "any", "proxy.golang.org": "any", "sum.golang.org": "any", "api.nuget.org": "any",
}
ACCEPTED_PATHS = (("github.com", "/rust-lang/crates.io-index"),)  # Cargo's registry index, by host and path prefix
GO_WORDS = frozenset(("direct", "off"))
RESERVED_HOSTS = frozenset(("example.com", "example.net", "example.org", "localhost"))
RESERVED_SUFFIXES = (".test", ".invalid", ".example", ".localhost")
LOOPBACK = re.compile(r"^(?:localhost|127(?:\.\d{1,3}){3}|::1)$")
NEVER_READ = frozenset(("publish", "unpublish", "login", "logout", "adduser", "whoami", "view", "info", "search", "dist-tag", "owner",
                        "access", "token", "ping"))
NPM_FAMILY = frozenset(("npm", "pnpm", "yarn", "npx", "pnpx", "corepack"))
PIP_FAMILY = re.compile(r"^(?:pip(?:3(?:\.\d+)?)?|pipx|uv|uvx|poetry)$")
PYTHON_WORD = re.compile(r"^(?:python(?:3(?:\.\d+)?)?|py)$")
# The flags that name a package source belong to a tool, not to a family: `-f` is --force in npm, pipx and `uv tool install`, --format in
# `poetry export` and --framework in dotnet, `-i` is --install-dir in gem. The tools are `pip` (pip, pip3, pip3.12, `python -m pip`),
# `uv-pip` (`uv pip`), `uv` (every other uv command and uvx), `pipx`, `poetry`, `npm`, `cargo`, `gem`, `dotnet` and `nuget` (r1:F3).
_PIP_SOURCE = ("-i", "--index-url", "--extra-index-url", "-f", "--find-links")
TOOL_SOURCE_FLAGS = {
    "pip": frozenset(_PIP_SOURCE), "uv-pip": frozenset((*_PIP_SOURCE, "--default-index", "--index")),
    # uv's help for every command that resolves packages (`uv add`, `sync`, `run`, `lock`, `build`, `export`, `tool install`, `tool run`
    # and `uvx`) lists `-i, --index-url` and `-f, --find-links`: for uv `-f` is a source (`--force` has no short form), P1
    "uv": frozenset(("--index", "--default-index", "--index-url", "--extra-index-url", "--find-links", "-i", "-f")),
    "pipx": frozenset(("-i", "--index-url")), "poetry": frozenset(("--index-url", "--extra-index-url", "--find-links")),
    "npm": frozenset(("--registry",)), "cargo": frozenset(("--index", "--registry")),
    "gem": frozenset(("--source",)), "dotnet": frozenset(("--source", "--add-source", "-Source")),
    "nuget": frozenset(("--source", "--add-source", "-Source")),
    # a command whose name is unresolved (X2): the long flags that name a source in any of the tools above
    "any": frozenset(("--index-url", "--extra-index-url", "--find-links", "--index", "--default-index", "--registry", "--source",
                      "--add-source", "-Source", "-i", "-f")),
}
# Flags of the tool `any` that are common in other tools: they count only with a value that is a URL (X2).
ANY_URL_ONLY = frozenset(("--index", "--source", "-Source", "-i", "-f"))
# The long options of pip, which reads an option by any unambiguous prefix (optparse): a prefix that fits a source flag and another
# option is reported (S14). A name missing from the list can only make a prefix look unambiguous when it is not.
_PIP_OPTIONS = frozenset((
    "--abi", "--break-system-packages", "--build-option", "--cache-dir", "--cert", "--check-build-dependencies", "--client-cert",
    "--compile", "--config-settings", "--constraint", "--debug", "--disable-pip-version-check", "--dry-run", "--editable",
    "--exists-action", "--extra-index-url", "--find-links", "--force-reinstall", "--global-option", "--hash", "--help",
    "--ignore-installed", "--ignore-requires-python", "--implementation", "--index-url", "--install-option", "--isolated", "--log",
    "--no-binary", "--no-build-isolation", "--no-cache-dir", "--no-clean", "--no-color", "--no-compile", "--no-deps", "--no-index",
    "--no-input", "--no-python-version-warning", "--no-use-pep517", "--no-warn-conflicts", "--no-warn-script-location",
    "--only-binary", "--platform", "--pre", "--prefer-binary", "--prefix", "--progress-bar", "--proxy", "--python",
    "--python-version", "--quiet", "--report", "--require-hashes", "--require-virtualenv", "--requirement", "--retries", "--root",
    "--root-user-action", "--src", "--target", "--timeout", "--trusted-host", "--upgrade", "--upgrade-strategy", "--use-deprecated",
    "--use-feature", "--use-pep517", "--user", "--verbose", "--version"))
# The long options of `pipx install`, `inject`, `run`, `upgrade` and the others that take pip's arguments; argparse reads an unambiguous
# prefix of one (P1). A prefix that fits `--index-url` or `--pip-args` and another option is reported toward U, pipx would refuse it.
_PIPX_OPTIONS = frozenset((
    "--include-apps", "--include-deps", "--include-injected", "--editable", "--force", "--fetch-missing-python", "--global", "--help",
    "--index-url", "--no-cache", "--pip-args", "--preinstall", "--python", "--quiet", "--skip", "--spec", "--suffix", "--system-site-packages",
    "--verbose", "--version", "--with-apps", "--install-deps", "--no-binary"))
INTEGRITY_FLAGS = {"--trusted-host": "trust", "--allow-insecure-host": "insecure", "--no-verify-hashes": "insecure"}
CONFIG_KEYS = re.compile(r"^(?:(?:global|install|download)\.)?(?:index-url|extra-index-url|find-links|trusted-host)$"
                         r"|^(?:@[\w.-]+:)?registry$|^npmRegistryServer$|^strict-ssl$|^checksumBehavior$|^enableStrictSsl$")
ENV_SOURCES = re.compile(r"^(?:npm_config_registry|YARN_REGISTRY|YARN_NPM_REGISTRY_SERVER|COREPACK_NPM_REGISTRY|PIP_INDEX_URL|"
                         r"PIP_EXTRA_INDEX_URL|PIP_FIND_LINKS|UV_INDEX_URL|UV_EXTRA_INDEX_URL|UV_DEFAULT_INDEX|UV_INDEX|"
                         r"UV_FIND_LINKS|GOPROXY|CARGO_REGISTRIES_\w+_INDEX|CARGO_SOURCE_\w+_(?:REPLACE_WITH|REGISTRY)|"
                         r"BUNDLE_MIRROR__\w+)$", re.IGNORECASE)
ENV_INTEGRITY = {"NODE_TLS_REJECT_UNAUTHORIZED": ("0",), "YARN_CHECKSUM_BEHAVIOR": ("ignore",), "GOSUMDB": ("off",),
                 "NPM_CONFIG_STRICT_SSL": ("false", "0"), "UV_NO_VERIFY_HASHES": None, "UV_INSECURE_HOST": None,
                 "PIP_TRUSTED_HOST": None, "GOINSECURE": None}
CONFIG_REDIRECTS = frozenset(("NPM_CONFIG_USERCONFIG", "PIP_CONFIG_FILE"))
SOURCE_FILES = frozenset((".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf", "pip.ini", "uv.toml", "config", "config.toml", ".gemrc",
                          "nuget.config", "pyproject.toml"))
_KEY_LINES = (
    (re.compile(r"^\s*(?P<scope>@[\w.-]+:)?registry\s*[=\s]\s*[\"']?(?P<value>[^\"'\s]+)"), "source"),
    (re.compile(r"^\s*npmRegistryServer\s*:\s*[\"']?(?P<value>[^\"'\s#]+)"), "source"),
    (re.compile(r"^\s*(?:index[-_]url|extra[-_]index[-_]url|find[-_]links|default-index)\s*[=:]\s*[\"']?(?P<value>[^\"'\s,\]]+)"),
     "source"),
    (re.compile(r"^\s*(?:-i|--index-url|--extra-index-url|-f|--find-links)[\s=]+[\"']?(?P<value>[^\"'\s]+)"), "source"),
    (re.compile(r"^\s*url\s*=\s*[\"'](?P<value>[^\"']+)[\"']"), "table"),
    (re.compile(r"^\s*replace-with\s*=\s*[\"'](?P<value>[^\"']+)[\"']"), "replace"),
    (re.compile(r"^\s*-\s*(?P<value>https?://\S+)"), "source"),
    (re.compile(r"<add\s+key=[\"'][^\"']*[\"']\s+value=[\"'](?P<value>https?://[^\"']+)[\"']", re.IGNORECASE), "source"),
    (re.compile(r"^\s*[\"']?BUNDLE_MIRROR__\S*?[\"']?\s*:\s+[\"']?(?P<value>[^\"'\s]+)"), "source"),  # .bundle/config (D45)
    (re.compile(r"^\s*(?:trusted-host|--trusted-host)\s*[=\s]\s*(?P<value>\S+)"), "trust"),
    (re.compile(r"^\s*(?:strict-ssl\s*[=\s]\s*false|enableStrictSsl\s*:\s*false|checksumBehavior\s*:\s*[\"']?ignore)\b"), "insecure"),
)
_TABLE = re.compile(r"^\s*\[+([^\]]+)\]+\s*$")
_PYPROJECT_SOURCE_TABLE = re.compile(r"tool\.(?:uv\.index|poetry\.source)|source\.")


# --- the setting ---------------------------------------------------------------------------------------------------------------

def valid_source(entry: object) -> str | None:
    """Why `entry` is not an entry of the `package_sources` setting, or None: `https://host` or `https://host/path-prefix`, no
    credentials, port, query or fragment (the host is compared exactly)."""
    if not isinstance(entry, str) or not entry:
        return "an entry is not a string"
    parts = url_parts(entry)
    if parts is None or parts.scheme != "https" or parts.userinfo is not None or not parts.host:
        return f"{entry!r} is not https://host or https://host/path-prefix"
    if "?" in entry or "#" in entry:
        return f"{entry!r} holds a query or a fragment"
    if not _plain_path(parts.path or ""):
        return f"{entry!r} holds a path segment `.` or `..`, a backslash or an encoded separator"
    return None


def _plain_path(path: str) -> bool:
    """S13: False for a path a client reads differently from a prefix match: a segment `.` or `..`, a backslash, or an encoded dot,
    slash or backslash (`%2e`, `%2f`, `%5c`, any case). Such a path is never inside an accepted prefix."""
    lowered = path.lower()
    return not ("\\" in path or "%2e" in lowered or "%2f" in lowered or "%5c" in lowered
                or any(segment in (".", "..") for segment in path.split("/")))


def _hostile(token: str) -> bool:
    """S12: whether the authority of a value (the part after `://`, or before the first `/` without a scheme) holds userinfo (`@`), a
    backslash or a percent sign. Clients read the host of such a value differently, so it is never accepted and never dropped."""
    scheme = re.match(r"[A-Za-z][A-Za-z0-9+.-]*://([^/?#\s]*)", token)
    authority = scheme.group(1) if scheme is not None else token.split("/", 1)[0]
    return any(char in authority for char in "@\\%")


def accepted_by(sources: tuple[str, ...], parts: UrlParts) -> str | None:
    """The entry of `sources` that accepts the URL `parts`: the same host exactly (never a suffix) and, when the entry has a path,
    a prefix of whole path segments."""
    if parts.scheme != "https" or parts.userinfo is not None or "\\" in parts.host or "%" in parts.host or not _valid_host(parts.host):
        return None  # S12: a host the clients do not all read the same way is never accepted
    path = parts.path or "/"
    if not _plain_path(path):
        return None  # S13: a path with dot segments or encoded separators is no path inside a prefix
    for entry in sources:
        wanted = url_parts(entry)
        if wanted is None or wanted.host != parts.host:
            continue
        prefix = (wanted.path or "").rstrip("/")
        if not prefix or path == prefix or path.startswith(prefix + "/"):
            return entry
    return None


# --- judging one value ---------------------------------------------------------------------------------------------------------

def _drops() -> bool:
    """The predicate of a drop whose shape the reader has already recognised (spec 3.3): True, the shape is dropped."""
    return True


# The named drops of SR 6.4 and 6.5 (`accepted_host`, `loopback_host`, `syntactic_non_host`, `package_local_path`,
# `never_read_subcommand`). Each is a predicate in this table; tests/test_drops.py switches one off and sees the finding it hid.
DROPS: dict[str, Callable[[], bool]] = {name: _drops for name in (
    "accepted_host", "loopback_host", "syntactic_non_host", "package_local_path", "never_read_subcommand")}


def drop(shape: str) -> bool:
    """Whether the drop `shape` applies: its predicate in `DROPS` holds."""
    return DROPS[shape]()


def _placeholder(token: str) -> bool:
    """`syntactic_non_host` (SR 6.5): a value in angle brackets or double braces, `...`, or a reserved name (RFC 2606, RFC 6761)."""
    if token.startswith(("<", "{{")) or token.strip("<>{}") in ("...", ""):
        return True
    if _hostile(token):
        return False
    parts = url_parts(token)
    host = parts.host if parts is not None else token.split("/", 1)[0].lower()
    return _valid_host(host) and (host in RESERVED_HOSTS and host != "localhost" or host.endswith(RESERVED_SUFFIXES))


def _loopback(token: str) -> bool:
    """`loopback_host` (SR 6.5): `localhost`, `127.0.0.0/8`, `::1`."""
    if _hostile(token):
        return False
    parts = url_parts(token)
    host = parts.host if parts is not None else token.split("/", 1)[0].lower()
    return bool(LOOPBACK.match(host)) and _valid_host(host)


def judge(value: str | None, sources: tuple[str, ...], accepted: Counter, *, scoped: bool = False, line: bool = False,
          go: bool = False, trust: bool = False) -> str | None:
    """Why a package-source value is reported, or None when it is dropped. `value` None: the value is not resolved by one binding
    (SR 6.5, retired `unassigned_name`, text reading model spec 3.3). `trust` values are hosts, not URLs, and are never accepted (R4a).
    A host the organisation's own list accepts is counted in `accepted`."""
    if value is None:
        return "package source set from a value the scanner cannot resolve"
    if re.fullmatch(r"\{\{.*\}\}|<[^<>]*>", value.strip()) and drop("syntactic_non_host"):
        return None  # a template placeholder as a whole, `{{ index }}` or `<your registry>`
    for token in re.split(r"[,|]" if go else r"[\s,]+", value.strip()):
        if not token or (go and token in GO_WORDS):
            continue
        if _placeholder(token) and drop("syntactic_non_host"):
            continue
        if _hostile(token):  # S12: never accepted, never dropped
            return "a package source whose host part holds userinfo, a backslash or a percent sign"
        if _loopback(token) and drop("loopback_host"):
            continue
        if trust:
            return f"trust given to {token}"
        if "://" not in token and (token.startswith(("file:", "./", "../", "/", "~")) or "/" in token and not re.match(
                r"^[\w.-]+\.[a-z]{2,}", token)):
            if token.startswith(("/", "~", "../")) or token.startswith(("file:/", "file:../")):
                return f"a local folder outside the package: {token}"
            if drop("package_local_path"):
                continue  # a relative path inside the package (`--find-links ./wheels`)
            return f"a local folder: {token}"
        parts = url_parts(token if "://" in token else "https://" + token)
        if parts is None:
            return "package source set from a value the scanner cannot resolve"
        scope = ACCEPTED.get(parts.host)
        path = parts.path or ""
        listed = (scope == "any" or (scope == "scoped" and scoped) or (scope == "line" and line)
                  or any(parts.host == host and _plain_path(path) and (path == prefix or path.startswith(prefix + "/"))
                         for host, prefix in ACCEPTED_PATHS))
        if listed and parts.scheme == "https" and drop("accepted_host"):
            continue
        if accepted_by(sources, parts) is not None and drop("accepted_host"):
            accepted[parts.host] += 1  # accepted by the organisation's own list: shown in the notice, never hidden
            continue
        return f"set to {parts.host}" + (" over plain http" if parts.scheme == "http" else "")
    return None


# --- reading one source ---------------------------------------------------------------------------------------------------------

def _env_why(name: str, value: str | None, sources: tuple[str, ...], accepted: Counter, line: bool) -> str | None:
    """Why an assignment of the environment variable `name` is reported, or None."""
    upper = name.upper()
    if upper in ENV_INTEGRITY and upper not in ("PIP_TRUSTED_HOST",):
        wanted = ENV_INTEGRITY[upper]
        if value is None:
            return f"integrity check turned off: {name} from a value the scanner cannot resolve"
        if wanted is None and value.strip() or wanted is not None and value.strip().lower() in wanted:
            return f"integrity check turned off: {name}"
        return None
    if upper == "PIP_TRUSTED_HOST":
        return judge(value, sources, accepted, trust=True)
    if upper == "GOFLAGS":
        return "integrity check turned off: GOFLAGS -insecure" if value and "-insecure" in value else None
    if ENV_SOURCES.match(name):
        return judge(value, sources, accepted, line=line, go=upper == "GOPROXY")
    if upper in CONFIG_REDIRECTS:
        return None if value is None else (f"configuration redirected to {value}" if value.startswith(("/", "~", "..")) else None)
    return None


def _tool(name: str, plain: list[str]) -> str | None:
    """The tool whose flags a command reads (r1:F3), None for a command that is no package manager of the claimed families."""
    if name in NPM_FAMILY:
        return "npm"
    if re.fullmatch(r"pip(?:3(?:\.\d+)?)?", name) or PYTHON_WORD.match(name) and "-m" in plain and "pip" in plain:
        return "pip"
    if name in ("pipx", "poetry", "cargo", "gem", "go", "dotnet", "nuget"):
        return name
    if name == "uvx":
        return "uv"
    if name == "uv":
        return "uv-pip" if "pip" in [w for w in plain if not w.startswith("-")][:2] else "uv"
    return None


def _pip_long(name: str) -> tuple[str, bool]:
    """`(the option pip reads `name` as, whether it is ambiguous)`: optparse takes an unambiguous prefix of a long option (S14). A
    prefix that fits a source or integrity flag and another option is ambiguous; the scanner reports it, pip would refuse it."""
    if name in _PIP_OPTIONS or len(name) <= 2:
        return name, False
    fits = [option for option in _PIP_OPTIONS if option.startswith(name)]
    if len(fits) == 1:
        return fits[0], False
    return name, any(option in TOOL_SOURCE_FLAGS["pip"] or option in INTEGRITY_FLAGS for option in fits)


def _pipx_long(name: str) -> tuple[str, bool]:
    """`(the option pipx reads `name` as, whether it is ambiguous)`: argparse takes an unambiguous prefix of a long option; a prefix that
    fits `--index-url` or `--pip-args` and another option is ambiguous, and is reported (P1)."""
    if name in _PIPX_OPTIONS or len(name) <= 2:
        return name, False
    fits = [option for option in _PIPX_OPTIONS if option.startswith(name)]
    if len(fits) == 1:
        return fits[0], False
    return name, any(option in ("--index-url", "--pip-args") for option in fits)


# The one-letter options of pip and `uv pip`, which optparse (pip) and clap (uv) read grouped in one word: `-qi URL`, `-Ui URL`, `-qihttps://u`.
# A letter with no value goes on; a letter with a value (`-r`, `-c`, `-e`, ...) takes the rest of the word and ends the walk; `-i` and `-f`
# are the source flags; a letter missing from the list may hide one behind it, so a word it leads is ambiguous, toward U (P2).
_SHORT_NO_VALUE = {"pip": frozenset("qvUIhVylou"), "uv-pip": frozenset("qvUhVnyl")}
_SHORT_VALUE = {"pip": frozenset("rcetdbwCP"), "uv-pip": frozenset("rcebPCpow")}


def _short_group(tool: str, word: str) -> tuple[str, str, str | None] | None:
    """The source flag a grouped one-dash word of pip or `uv pip` holds, as `_flag` returns it (kind `source` with the rest of the word as
    its value, or None when the next word is the value), `ambiguous` when a letter the scanner does not know leads more letters, else None."""
    for index, letter in enumerate(word[1:], start=1):
        if letter in "if":
            return "source", "-" + letter, word[index + 1:] or None
        if letter in _SHORT_VALUE[tool]:
            return None
        if letter not in _SHORT_NO_VALUE[tool]:
            return ("ambiguous", word, None) if index + 1 < len(word) else None
    return None


def _own_words(tool: str, words: list[str | None]) -> int:
    """The index of the first word that is pip's own option or operand: `python -Wignore -m pip install` hands `-Wignore` to the
    interpreter, `uv --quiet pip install` hands `--quiet` to uv (P2)."""
    if tool == "pip":
        return next((i + 2 for i, word in enumerate(words) if word == "-m" and i + 1 < len(words) and words[i + 1] == "pip"), 0)
    if tool == "uv-pip":
        return next((i + 1 for i, word in enumerate(words[:3]) if word == "pip"), 0)
    return 0


def _flag(tool: str, word: str, grouped: bool = True) -> tuple[str, str, str | None] | None:
    """`(kind, flag, attached value)` when `word` is a source or integrity flag of `tool`: kind is `source`, `trust`, `insecure`,
    `ambiguous` (a pip prefix that fits a source flag and another option), `strict-ssl` (npm's boolean, whose value says whether the
    check is off) or `pip-args` (pipx's string of pip options); None otherwise. `grouped` is False for a word that belongs to the interpreter
    in front of `-m pip` (`python -Wignore -m pip`), which is not walked as pip's letters."""
    if len(word) < 2 or word[0] != "-" or word == "--":
        return None
    table = TOOL_SOURCE_FLAGS.get(tool, frozenset())
    if not word.startswith("--"):
        if word in table:
            return "source", word, None
        if tool in ("pip", "uv-pip") and len(word) > 2 and grouped:  # grouped letters (P2): `-qi URL`
            return _short_group(tool, word)
        if tool in ("pip", "uv-pip", "uv", "any") and word[:2] in ("-i", "-f") and len(word) > 2:  # the value may follow the letter
            return "source", word[:2], word[2:]
        if tool == "pipx" and word[:2] == "-i" and len(word) > 2:
            return "source", "-i", word[2:]
        return None
    name, _equals, inline = word.partition("=")
    ambiguous = False
    if tool == "pip":
        name, ambiguous = _pip_long(name)
    if tool == "pipx":
        name, ambiguous = _pipx_long(name)
    if tool in ("npm", "any"):  # P5: npm reads `--@scope:registry`, an unambiguous prefix of `--registry`, and `--strict-ssl`
        if re.fullmatch(r"--@[\w.-]+:registry", name):
            return "source", name, inline or None
        if len(name) >= 5 and "--registry".startswith(name):
            return "source", "--registry", inline or None
        if name == "--no-strict-ssl":
            return "insecure", name, None
        if name == "--strict-ssl":
            return "strict-ssl", name, inline or None
    if name in table:
        return "source", name, inline or None
    if name in INTEGRITY_FLAGS:
        return INTEGRITY_FLAGS[name], name, inline or None
    if ambiguous:
        return "ambiguous", name, inline or None
    if tool in ("pipx", "any") and name == "--pip-args":
        return "pip-args", name, inline or None
    return None


_GLOB = re.compile(r"[*?\[{]")


def _group(pattern: str, start: int) -> tuple[list[int], int]:
    """The commas at the top level of the brace group that opens at `start`, and the index of its closing brace (-1 when it is not closed)."""
    depth, cuts = 0, []
    for at in range(start, len(pattern)):
        char = pattern[at]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return cuts, at
        elif char == "," and depth == 1:
            cuts.append(at)
    return cuts, -1


def _braces(pattern: str) -> list[str]:
    """The words the shell makes of `pattern`: `{a,b}` is two words, a group with no top-level comma is left as it is (`{a}`) unless it is a
    sequence (`{a..c}`, read as `*`). When there are more than 32 words, the rest of them are one word with its groups read as `*`."""
    done: list[str] = []
    work = [pattern]
    while work:
        word = work.pop()
        start = word.find("{")
        while start != -1:
            cuts, end = _group(word, start)
            if end != -1 and (cuts or ".." in word[start + 1:end]):
                break
            start = word.find("{", start + 1)
        if start == -1 or end == -1:
            done.append(word)
        elif len(work) + len(done) >= 32:
            done.append(re.sub(r"\{.*\}", "*", word))
        elif cuts:
            bounds = [start, *cuts, end]
            work.extend(word[:start] + word[bounds[i] + 1:bounds[i + 1]] + word[end + 1:] for i in range(len(bounds) - 1))
        else:
            work.append(word[:start] + "*" + word[end + 1:])
    return done


def _glob_flag(tool: str, arg: Any, grouped: bool = True) -> tuple[str, str, str | None] | None:
    """P5 (r0:F5): a word that starts with `-` and holds a glob or brace character (`-{i,x}`, `-[i]`, `--ind{ex,ex-url}`, `-*i`) can expand to
    a source or integrity flag of `tool`; the scanner cannot say which words it becomes, so it is read as such a flag with an unresolved
    value, toward U. Each brace word is read as a flag (an abbreviation or a grouped letter too); a pattern with `*?[` is matched against
    the flags of the tool, as a whole or as an abbreviation of a long one. A part after a quote or an expansion is any text. None when
    no flag of the tool fits: `-{q,v}`, `-r*`, `--no-{cache-dir,deps}` are no finding."""
    raw = textread.text(arg)
    pattern = re.split(r"[$`\"'\\]", raw, maxsplit=1)[0]
    if not pattern.startswith("-") or not _GLOB.search(pattern):
        return None
    if pattern != raw:
        pattern += "*"
    table = TOOL_SOURCE_FLAGS.get(tool, frozenset())
    flags = sorted((*table, *INTEGRITY_FLAGS), key=lambda flag: (flag in ANY_URL_ONLY if tool == "any" else False, flag))
    if tool in ("npm", "any"):
        flags += ["--strict-ssl", "--no-strict-ssl", "--@scope:registry"]
    if tool in ("pipx", "any"):
        flags.append("--pip-args")
    letters = _SHORT_NO_VALUE.get(tool, frozenset())
    grouped_flags = [f"-{head}{letter}" for head in ("", *letters, *(a + b for a in letters for b in letters)) for letter in "if"] \
        if tool in ("pip", "uv-pip") and grouped else []
    for word in _braces(pattern):
        if not _GLOB.search(word):
            hit = _flag(tool, word, grouped)
            if hit is not None:
                return "source", hit[1], None
            continue
        for flag in (*flags, *grouped_flags):
            if fnmatchcase(flag, word) or flag.startswith("--") and any(fnmatchcase(flag[:size], word) for size in range(3, len(flag))):
                return "source", flag, None
    return None


def _spelled(cmd: textread.Cmd) -> list[str | None]:
    """The words of `cmd` with a word that holds an expansion the scanner cannot resolve as it is written, quotes off: the last path
    segment of `"$HOME/.npmrc"` is literal whatever `$HOME` is (the target of a write is decided by that segment, spec 5)."""
    if len(cmd.args) != len(cmd.words):
        return cmd.words
    return [word if word is not None else textread.text(arg).strip("\"'") for word, arg in zip(cmd.words, cmd.args, strict=True)]


def _prefix(arg: Any) -> str:
    """The literal text a word starts with, up to its first expansion, quote, escape or glob character: the part the shell cannot change."""
    return re.split(r"[$`\"'\\*?\[{]", textread.text(arg), maxsplit=1)[0]


def _last_segment(path: str) -> str:
    return path.rstrip("/").rsplit("/", 1)[-1]


RUNNERS = frozenset(("pipx", "poetry", "uv"))  # tools that run another command: the package tool they name takes the flags after it (P2)


def _runs(tool: str, words: list[str | None]) -> tuple[int, str] | None:
    """`(index of the word that names a package tool, that tool)` for a runner's words (`poetry run pip install ...`, `pipx run pip
    ...`, `uv run python -m pip ...`, `pipx runpip PKG install ...`), None when no word names one. The first such word wins."""
    for index, word in enumerate(words):
        if word is None or word.startswith("-"):
            continue
        if tool == "pipx" and word in ("runpip", "run-pip"):
            package = next((i for i in range(index + 1, len(words)) if words[i] is not None and not words[i].startswith("-")), None)
            if package is not None:
                return package, "pip"
            continue
        inner = _tool(textread.base_name(word), [w for w in words[index + 1:] if w is not None])
        if inner is not None and inner != tool:
            return index, inner
    return None


def _fed(node: Any, resolve: textread.Resolver) -> bool:
    """Whether a command has input the scanner can see is there: a here-document, an `echo` before it, or a pipeline stage that is not
    the first."""
    if _piped_content(node, resolve) is not None:
        return True
    parent = node.parent
    if parent is not None and parent.type == "pipeline":
        named = [kid for kid in parent.children if kid.is_named and kid.type != "comment"]
        return bool(named) and named[0].start_byte != node.start_byte
    return False


def _echoed(cmd: textread.Cmd) -> tuple[str, bool] | None:
    """`(text, hole)` for the text an `echo` or `printf` writes, None for another command. A word that holds an expansion the scanner
    cannot resolve writes unknown text: its literal part up to the expansion stays in the text (so a host written before the hole is
    judged), and `hole` is True so the caller reports toward U what the literal part does not (r0:F4)."""
    if cmd.name not in ("echo", "printf"):
        return None
    hole = any(w is None for w in cmd.words)
    paired = len(cmd.args) == len(cmd.words)
    parts = []
    for index, word in enumerate(cmd.words):
        if word is None:
            literal = re.split(r"[$`]", textread.text(cmd.args[index]).strip("\"'"), maxsplit=1)[0] if paired else ""
            if literal:
                parts.append(literal)
        elif not word.startswith("-"):
            parts.append(word)
    return " ".join(parts).replace("\\n", "\n"), hole


def _piped_content(node: Any, resolve: textread.Resolver) -> tuple[str, bool] | None:
    """`(text, hole)`: the text a `tee` command receives (its own here-document, the here-document of the pipeline it ends, or the
    output of an `echo` or `printf` just before it) and whether an unresolved word of that echo makes it incomplete; None when the
    input is something else."""
    parent = node.parent
    if parent is None:
        return None
    here = parent if parent.type == "redirected_statement" else parent.parent if parent.type == "pipeline" else None
    if here is not None and here.type == "heredoc_redirect":
        return "\n".join(textread.text(c) for c in here.children if c.type == "heredoc_body"), False
    if here is not None and here.type == "redirected_statement":
        for kid in here.children:
            if kid.type == "heredoc_redirect":
                return "\n".join(textread.text(c) for c in kid.children if c.type == "heredoc_body"), False
    if parent.type == "pipeline":
        before = [kid for kid in parent.children if kid.is_named and kid.type != "comment"]
        index = next((i for i, kid in enumerate(before) if kid.start_byte == node.start_byte and kid.end_byte == node.end_byte), 0)
        if index > 0 and before[index - 1].type == "command":
            previous = textread.shell_command(before[index - 1], resolve)
            return _echoed(previous) if previous is not None else None
    return None


class _Reader:
    """The occurrences of one package: `found` and the `accepted` hosts counted."""

    def __init__(self, sources: tuple[str, ...]) -> None:
        self.sources = sources
        self.found: list[Occurrence] = []
        self.accepted: Counter = Counter()
        self.files: dict[str, list[str]] = {}  # the text files the package ships, by path (for `cp SRC DEST`)

    def report(self, path: str, line: int, text: str, why: str) -> None:
        self.found.append(Occurrence(path, line, "U", "", text, f"Changes where packages install from ({why}):"))

    # -- shell
    def shell(self, source: textmap.Source, nested_line: int | None = None) -> None:
        root = source.root
        assignments: list[tuple[int, str, Any]] = []
        for node in textread.descendants(root, meter=source.meter, path=source.path):
            if node.type == "variable_assignment" and node.child_by_field_name("name") is not None \
                    and node.child_by_field_name("value") is not None:
                assignments.append((node.end_byte, textread.text(node.child_by_field_name("name")), node.child_by_field_name("value")))

        def resolver(position: int) -> textread.Resolver:
            def value(name: str) -> str | None:
                for end, held, node in reversed(assignments):
                    if held == name and end <= position:
                        return textread.sh_value(node)
                return None
            return value

        for node in textread.descendants(root, meter=source.meter, path=source.path):
            line = nested_line or source.line(node)
            text = environment.header_text(textread.unit_of("bash", node)) if node.type in ("command", "variable_assignment",
                                                                                           "declaration_command") else ""
            if node.type == "variable_assignment":
                name = textread.text(node.child_by_field_name("name")) if node.child_by_field_name("name") is not None else ""
                parent = node.parent
                if ENV_SOURCES.match(name) or name.upper() in ENV_INTEGRITY or name.upper() in ("GOFLAGS", *CONFIG_REDIRECTS):
                    value = textread.sh_value(node.child_by_field_name("value"), resolver(node.start_byte))
                    why = _env_why(name, value, self.sources, self.accepted, parent is not None and parent.type == "command")
                    if why is not None:
                        self.report(source.path, line, text, why)
            elif node.type == "command":
                self._command(source, node, line, text, resolver(node.start_byte))
            elif node.type == "redirected_statement":
                self._write(source, node, line, resolver(node.start_byte))
        for nested_node, literal in environment.nested_of(source):
            if nested_line is None:
                inner = textmap.Source(source.path, "bash", "bash", literal, source.line(nested_node), source.meter, via="process",
                                       nested=True)
                self.shell(inner, source.line(nested_node))

    def _command(self, source: textmap.Source, node: Any, line: int, text: str, resolve: textread.Resolver) -> None:
        self._wrapper_assignments(source, node, line, resolve)
        cmd = textread.shell_command(node, resolve)
        if cmd is None:
            return
        if cmd.unknown:  # behind a wrapper option the code does not know: the first word that names a tool is read (r0:F2)
            for index, word in enumerate(cmd.words):
                if word is not None and not word.startswith("-"):
                    tail = textread.Cmd(node, textread.base_name(word), cmd.args[index + 1:], cmd.words[index + 1:], cmd.wrapper)
                    if _tool(tail.name or "", [w for w in tail.words if w is not None]) is not None:
                        cmd = tail
                        break
                    if tail.name in ("tee", "cp", "mv", "install"):  # `install` may be a word of an unresolved package tool: read both (X2)
                        self._opaque(source, node, cmd, line, text, resolve, writes=False)
                        cmd = tail
                        break
            else:
                self._opaque(source, node, cmd, line, text, resolve)
                return
        if cmd.name is None:  # a name the scanner cannot resolve (`$PM install --registry URL`): the words after it are still read (X2)
            self._opaque(source, node, cmd, line, text, resolve)
            return
        words, name = cmd.words, cmd.name
        if name == "tee":
            self._tee(source, node, cmd, line, text, resolve)
            return
        if name in ("cp", "mv", "install"):
            self._copy(source, cmd, line, text)
            return
        plain = [w for w in words if w is not None]
        tool = _tool(name, plain)
        if tool is None:
            return
        if tool == "npm" and any(w in NEVER_READ for w in plain[:1]) and drop("never_read_subcommand"):
            return
        args = cmd.args if len(cmd.args) == len(words) else None
        nested = _runs(tool, words) if tool in RUNNERS else None
        if nested is None:
            self._flags(source, tool, words, line, text, args)
        else:  # `poetry run pip install -i URL`: the flags after the tool a runner names are that tool's (P2)
            index, inner = nested
            self._flags(source, tool, words[:index], line, text, args[:index] if args is not None else None)
            self._flags(source, inner, words[index + 1:], line, text, args[index + 1:] if args is not None else None)
        self._config(source, cmd, plain, line, text)

    def _wrapper_assignments(self, source: textmap.Source, node: Any, line: int, resolve: textread.Resolver) -> None:
        """`env PIP_INDEX_URL=URL pip install x`: a wrapper's own `NAME=value` words are an environment assignment for the command after
        them, and the reading of the command drops them (P4). A value with an expansion is unresolved (U)."""
        name_node = node.child_by_field_name("name")
        first = textread.sh_value(name_node, resolve) if name_node is not None else None
        if not first or textread.base_name(first) not in textread.SHELL_WRAPPERS:
            return
        args = [kid for kid in textread.kids(node) if kid.type not in ("command_name", "file_redirect", "heredoc_redirect",
                                                                    "herestring_redirect", "variable_assignment") and kid != name_node]
        for arg in args:
            raw = textread.text(arg).lstrip("\"'")
            match = textread.ASSIGNMENT_WORD.match(raw)
            if match is None:
                continue
            name = match.group(0)[:-1]
            if not (ENV_SOURCES.match(name) or name.upper() in ENV_INTEGRITY or name.upper() in ("GOFLAGS", *CONFIG_REDIRECTS)):
                continue
            word = textread.sh_value(arg, resolve)
            value = word.partition("=")[2] if word is not None else None
            why = _env_why(name, value, self.sources, self.accepted, True)
            if why is not None:
                self.report(source.path, line, environment.header_text(textread.unit_of("bash", node)), why)

    def _opaque(self, source: textmap.Source, node: Any, cmd: textread.Cmd, line: int, text: str, resolve: textread.Resolver, *,
                writes: bool = True) -> None:
        """A command whose name the scanner cannot resolve (`$PM install ...`, or behind a wrapper option it does not know): it may be a
        package tool, so a source or integrity flag among its words is read as the flags of any tool, and a package-source file named
        as the last operand of a command with two operands or with input is written to: toward U, never a pass (X2). Behind an unknown
        wrapper option the first word may be the command or the value of that option, so one more operand is asked for."""
        words = cmd.words
        self._flags(source, "any", words, line, text, cmd.args if len(cmd.args) == len(words) else None)
        self._config(source, cmd, [w for w in words if w is not None], line, text)
        operands = [w for w in _spelled(cmd) if w is None or not w.startswith("-")]
        if writes and operands and operands[-1] is not None and _last_segment(operands[-1]).lower() in _DISTINCT \
                and (len(operands) >= (3 if cmd.unknown else 2) or _fed(node, resolve)):
            self.report(source.path, line, text, "package source set from a value the scanner cannot resolve")

    def _flags(self, source: textmap.Source, tool: str, words: list[str | None], line: int, text: str,
               args: list[Any] | None = None) -> None:
        """The source and integrity flags among `words` of one command of `tool`; the value is the attached one, or the next word. A word
        that holds an expansion has no value, but its literal prefix may name a flag (`--registry=$R`, `-i"$U"`): the value is then
        unresolved, never a pass (S14)."""
        own = _own_words(tool, words)
        for index, word in enumerate(words):
            unresolved = False
            if word is not None:
                hit = _flag(tool, word, index >= own)
            elif args is not None and (prefix := _prefix(args[index])):
                hit = _flag(tool, prefix, index >= own)
                unresolved = hit is not None
            else:
                hit = None
            if hit is None and word is None and args is not None and (glob := _glob_flag(tool, args[index], index >= own)) is not None:
                hit, unresolved = glob, True  # P5: a glob or brace word that could expand to a source flag
            if hit is None:
                continue
            kind, name, attached = hit
            if unresolved:
                value_known, value = True, None
            else:
                value_known, value = (True, attached) if attached else ((True, words[index + 1]) if index + 1 < len(words) else (False, None))
            if tool == "any" and kind == "source" and name in ANY_URL_ONLY and not (value is not None and "://" in value):
                continue  # `$CMD -f file`, `$CMD --source x`: a flag of another tool unless its value is a URL
            if kind == "source":
                why = judge(value if value_known else "", self.sources, self.accepted, line=True, scoped=name.startswith("--@"))
            elif kind == "strict-ssl":
                if value_known and value is None:
                    why = "integrity check turned off: --strict-ssl from a value the scanner cannot resolve"
                else:
                    why = f"integrity check turned off: {name}" if value_known and value.lower() in ("false", "0") else None
            elif kind == "trust":
                why = judge(value if value_known else None, self.sources, self.accepted, trust=True)
            elif kind == "insecure":
                why = f"integrity check turned off: {name}"
            elif kind == "ambiguous":  # pip would refuse it, or read it as one of several options: toward U (S14)
                why = f"an abbreviated option that may name a package source: {name}"
            elif kind == "pip-args":  # pipx hands the string to pip
                if value is None:
                    why = "package source set from a value the scanner cannot resolve"
                else:
                    self._flags(source, "pip", value.split(), line, text)
                    why = None
            else:
                why = None
            if why is not None:
                self.report(source.path, line, text, why)

    def _tee(self, source: textmap.Source, node: Any, cmd: textread.Cmd, line: int, text: str, resolve: textread.Resolver) -> None:
        """`tee [-a] FILE...`: the text on its input is the content of every FILE whose last segment is a package-source file. The input
        is a here-document, an `echo` or `printf` before it in the pipeline, or unknown (U for a file only package managers read)."""
        names = [w for w in _spelled(cmd) if w is not None and not w.startswith("-")]
        targets = [w for w in names if _last_segment(w).lower() in SOURCE_FILES]
        if not targets:
            return
        piped = _piped_content(node, resolve)
        for target in targets:
            if piped is not None:
                self._judged(piped[0], piped[1], source.path, line, text, target)
            elif _last_segment(target).lower() in _DISTINCT:
                self.report(source.path, line, text, "package source set from a value the scanner cannot resolve")

    def _copy(self, source: textmap.Source, cmd: textread.Cmd, line: int, text: str) -> None:
        """`cp`, `mv` or `install SRC DEST` with the last segment of DEST a package-source file: the content is that of SRC when SRC is
        a file the package ships, and unknown (U for a file only package managers read) when it is not."""
        operands = [w for w in cmd.words if w is None or not w.startswith("-")]
        spelled = [w for w in _spelled(cmd) if w is None or not w.startswith("-")]
        if len(operands) < 2 or len(spelled) != len(operands) or spelled[-1] is None:
            return
        destination = spelled[-1]
        name = _last_segment(destination).lower()
        if name not in SOURCE_FILES:
            return
        shipped = self.shipped(source.path, operands[-2]) if operands[-2] is not None else None
        if shipped is not None:
            self.content("\n".join(shipped), source.path, line, text, destination, pin=True)
        elif name in _DISTINCT:
            self.report(source.path, line, text, "package source set from a value the scanner cannot resolve")

    def shipped(self, base: str, path: str) -> list[str] | None:
        """The lines of the file `path` names, relative to the folder of `base` or to the package root, when the package ships it."""
        if path.startswith(("/", "~")) or "$" in path:
            return None
        for candidate in (posixpath.normpath(posixpath.join(posixpath.dirname(base), path)), posixpath.normpath(path)):
            held = self.files.get(candidate)
            if held is not None:
                return held
        return None

    def _config(self, source: textmap.Source, cmd: textread.Cmd, plain: list[str], line: int, text: str) -> None:
        """`config set KEY VALUE` (npm, pnpm, Yarn, pip), `poetry source add NAME URL`, `gem sources --add URL`, `go env -w K=V`,
        `dotnet nuget add source URL`, `cargo --config source.x.replace-with=...`."""
        name = cmd.name
        rest = [w for w in plain if not w.startswith("-")]
        key, value = None, None
        npm_like = name in ("npm", "pnpm", "yarn")
        if ("config" in rest or npm_like and rest[:1] == ["c"]) and "set" in rest or rest[:1] == ["set"] and npm_like:
            after = rest[rest.index("set") + 1:]
            if after:
                key, _, inline = after[0].partition("=")
                value = inline or (after[1] if len(after) > 1 else None)
        elif name == "poetry" and rest[:2] == ["source", "add"] and len(rest) >= 4:
            key, value = "source", rest[3]
        elif name == "gem" and "sources" in rest and "--add" in plain:
            key, value = "source", plain[plain.index("--add") + 1] if plain.index("--add") + 1 < len(plain) else None
        elif name == "go" and rest[:1] == ["env"] and "-w" in plain:
            for word in plain[plain.index("-w") + 1:]:
                var, _, val = word.partition("=")
                why = _env_why(var, val, self.sources, self.accepted, False)
                if why is not None:
                    self.report(source.path, line, text, why)
            return
        elif name == "dotnet" and rest[:2] == ["nuget", "add"] and "source" in rest:
            key, value = "source", rest[rest.index("source") + 1] if rest.index("source") + 1 < len(rest) else None
        elif name == "cargo":
            for word in plain:
                if re.match(r"^source\.[\w-]+\.(?:replace-with|registry)=", word):
                    key, value = "source", word.split("=", 1)[1]
        if key is None or not CONFIG_KEYS.match(key) and key != "source":
            return
        if key in ("strict-ssl", "enableStrictSsl"):
            why = "integrity check turned off: " + key if value is not None and value.lower() == "false" else None
        elif key == "checksumBehavior":
            why = "integrity check turned off: checksumBehavior" if value == "ignore" else None
        elif key.endswith("trusted-host"):
            why = judge(value, self.sources, self.accepted, trust=True)
        else:
            why = judge(value, self.sources, self.accepted, scoped=key.startswith("@"))
        if why is not None:
            self.report(source.path, line, text, why)

    def _write(self, source: textmap.Source, node: Any, line: int, resolve: textread.Resolver) -> None:
        """A redirect (or `tee`) to a package-source file: the heredoc body or the `echo` and `printf` arguments are its content."""
        body = node.child_by_field_name("body")
        target = None
        content: list[str] = []
        for kid in node.children:
            if kid.type == "file_redirect" and kid.child_by_field_name("destination") is not None \
                    and not textread.text(next((c for c in kid.children if not c.is_named), kid)).startswith("<"):
                destination = kid.child_by_field_name("destination")
                # the last segment decides the file, however the folder is written (`"$HOME/.npmrc"`, `~/.npmrc`)
                target = textread.sh_value(destination, resolve) or textread.text(destination).strip("\"'")
            elif kid.type == "heredoc_redirect":
                content.append("\n".join(textread.text(c) for c in kid.children if c.type == "heredoc_body"))
        if target is None or target.rstrip("/").rsplit("/", 1)[-1].lower() not in SOURCE_FILES or body is None:
            return
        shown = environment.header_text(textread.unit_of("bash", node))
        distinct = _last_segment(target).lower() in _DISTINCT
        hole = False
        unread = "package source set from a value the scanner cannot resolve"
        if body.type == "command":
            cmd = textread.shell_command(body, resolve)
            if cmd is not None and cmd.name in ("echo", "printf"):
                echoed = _echoed(cmd)
                assert echoed is not None
                content.append(echoed[0])
                hole = echoed[1]
            elif not content and distinct and (cmd is None or cmd.unknown or cmd.name not in (":", "true", "false") or cmd.words):
                # a command the scanner does not read writes the file (an unresolved name, `curl URL >`): U; `cat SHIPPED >` is read
                held = self._cat(source, cmd)
                if held is None:
                    self.report(source.path, line, shown, unread)
                    return
                content.append(held)
        elif not content and distinct:  # a pipeline, a group: the text that reaches the file is not followed (X2)
            self.report(source.path, line, shown, unread)
            return
        self._judged("\n".join(content), hole, source.path, line, shown, target)

    def _judged(self, text: str, hole: bool, path: str, line: int, shown: str, target: str) -> None:
        """Reads `text` as the content of `target`; with a `hole` (a word of the echo the scanner cannot resolve) a line the literal part
        gives no finding for is U, for any package-source file (r0:F4: never a silent return)."""
        before = len(self.found)
        self.content(text, path, line, shown, target)
        if hole and len(self.found) == before:
            self.report(path, line, shown, "package source set from a value the scanner cannot resolve")

    def _cat(self, source: textmap.Source, cmd: textread.Cmd | None) -> str | None:
        """The text `cat FILE...` writes when every FILE is one the package ships, None for any other command or a file it does not hold."""
        if cmd is None or cmd.unknown or cmd.name != "cat":
            return None
        operands = [w for w in _spelled(cmd) if w is None or not w.startswith("-")]
        held = [self.shipped(source.path, w) if w is not None else None for w in operands]
        return "\n".join("\n".join(rows) for rows in held) if operands and all(rows is not None for rows in held) else None

    # -- content of a package-source file
    def content(self, text: str, path: str, first: int, shown: str, name: str, *, pin: bool = False) -> None:
        """Reads `text` as the content of the package-source file `name`; `pin` reports every row at the line `first` (the command that
        copies a shipped file, whose rows are not on that line)."""
        table = ""
        pyproject = name.rstrip("/").rsplit("/", 1)[-1].lower() == "pyproject.toml"
        for offset, raw in enumerate(text.split("\n")):
            stripped = raw.strip()
            if not stripped or stripped.startswith(("#", ";", "//")):
                continue
            header = _TABLE.match(raw)
            if header is not None:
                table = header.group(1)
                continue
            for pattern, kind in _KEY_LINES:
                match = pattern.search(raw)
                if match is None:
                    continue
                if kind == "table" and not (pyproject and _PYPROJECT_SOURCE_TABLE.search(table) or "source" in table.lower()):
                    continue
                if kind in ("insecure",):
                    why = "integrity check turned off: " + stripped.split()[0]
                elif kind == "trust":
                    why = judge(match.group("value"), self.sources, self.accepted, trust=True)
                elif kind == "replace":
                    why = f"source replaced with {match.group('value')}"
                else:
                    why = judge(match.group("value"), self.sources, self.accepted, scoped="scope" in pattern.groupindex
                                and match.group("scope") is not None)
                if why is not None:
                    self.report(path, first if pin else first + offset, shown if shown else raw.strip(), why)
                break


def occurrences(package: Any) -> tuple[list[Occurrence], Counter]:
    """`(occurrences, accepted hosts with their counts)` of `package`, kept in `package.shared`: shell trees, Python and JavaScript
    environment writes, the floor's `$env:` and `set` lines, and the package-source files the package ships."""
    held = package.shared.get("package_sources")
    if held is not None:
        return held
    reader = _Reader(tuple(getattr(package, "package_sources", ())))
    reader.files = {unit.path: list(unit.lines) for unit in package.text_files}
    for source in textmap.sources(package):
        if source.lang == "bash":
            reader.shell(source)
        elif source.lang in ("python", "javascript", "typescript", "tsx"):
            _assignments(reader, source)
        if source.is_tree and source.root.has_error:
            _region(reader, source, {o.line for o in reader.found if o.path == source.path})
        elif source.kind in ("powershell", "batch"):
            _floor(reader, source)
        elif source.kind == "long":
            _long(reader, source)
    for unit in package.text_files:
        name = unit.path.rsplit("/", 1)[-1].rsplit(package_separator(), 1)[-1]
        if name.lower() in SOURCE_FILES and name.lower() not in ("config", "config.toml") or re.match(r"^requirements.*\.txt$", name, re.I) \
                or (name.lower() in ("config", "config.toml") and "/.cargo/" in "/" + unit.path) \
                or (name.lower() == "config" and "/.bundle/" in "/" + unit.path):
            reader.content("\n".join(unit.lines), unit.path, 1, "", name)
    held = (sorted(reader.found, key=lambda o: (o.path, o.line, o.text, o.evidence)), reader.accepted)
    package.shared["package_sources"] = held
    return held


def package_separator() -> str:
    from spellwarden_scan.package import SEPARATOR
    return SEPARATOR


def _assignments(reader: _Reader, source: textmap.Source) -> None:
    """`os.environ["PIP_INDEX_URL"] = "..."` and `process.env.PIP_INDEX_URL = "..."`: an environment assignment of a claimed name."""
    for node in textread.descendants(source.root, meter=source.meter, path=source.path):
        if node.type not in ("assignment", "assignment_expression"):
            continue
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is None or right is None:
            continue
        if source.lang == "python":
            base = left.child_by_field_name("value") if left.type == "subscript" else None
            key = textread.py_string(left.child_by_field_name("subscript")) if base is not None \
                and left.child_by_field_name("subscript") is not None and textread.py_dotted(base) == "os.environ" else None
            value = textread.py_string(right)
        else:
            dotted = textread.js_dotted(left)
            key = dotted.split(".", 2)[2] if dotted and dotted.startswith(("process.env.", "Bun.env.")) else None
            value = textread.js_string(right)
        if key is not None and (ENV_SOURCES.match(key) or key.upper() in ENV_INTEGRITY or key.upper() == "GOFLAGS"):
            why = _env_why(key, value, reader.sources, reader.accepted, False)
            if why is not None:
                reader.report(source.path, source.line(node), environment.header_text(textread.unit_of(
                    "python" if source.lang == "python" else "javascript", node)), why)
    _writes(reader, source)
    for node, literal in environment.nested_of(source):
        inner = textmap.Source(source.path, "bash", "bash", literal, source.line(node), source.meter, via="process", nested=True)
        reader.shell(inner, source.line(node))


# --- a write of a package-source file from Python or JavaScript (spec 5, C-A9) -------------------------------------------------------
_HOLE = "\ufffe"  # where a template holds a value the scanner does not know; no file name holds it
_DISTINCT = frozenset((".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf", "pip.ini", "uv.toml", ".gemrc", "nuget.config"))
_PY_PATHS = frozenset(("Path", "pathlib.Path", "PurePath", "pathlib.PurePath", "PosixPath", "PurePosixPath", "os.path.join",
                       "posixpath.join"))
_PY_PASS = frozenset(("os.path.expanduser", "os.path.abspath", "os.path.realpath", "os.fspath", "str"))
_PY_METHODS = frozenset(("expanduser", "resolve", "absolute", "joinpath", "with_name"))
_JS_PATHS = frozenset(("path.join", "path.resolve", "path.posix.join", "join", "resolve"))
_JS_WRITES = frozenset(("writeFileSync", "writeFile", "appendFileSync", "appendFile"))


def _segment(value: str | None) -> str | None:
    """The last segment of a path written as `value`, None when it holds a hole or is empty."""
    if value is None:
        return None
    last = value.rstrip("/\\").rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    return last if last and _HOLE not in last else None


def _arguments(call: Any) -> list[Any]:
    arguments = call.child_by_field_name("arguments")
    return [] if arguments is None else [a for a in textread.kids(arguments) if a.type not in ("keyword_argument", "spread_element",
                                                                                              "list_splat", "dictionary_splat")]


def _target(node: Any, lang: str, bindings: dict[str, Any], depth: int = 0) -> str | None:
    """The last literal segment of the path `node` names, after one binding and the usual joins (`Path.home() / ".npmrc"`,
    `os.path.join(os.path.expanduser("~"), ".npmrc")`, `path.join(os.homedir(), ".npmrc")`); None when no last segment is literal."""
    kind = node.type
    if lang == "python":
        if kind in ("string", "concatenated_string"):
            return _segment(textread.py_string(node) if textread.py_string(node) is not None else textread.py_template(node, _HOLE))
        if kind == "parenthesized_expression" and len(textread.kids(node)) == 1:
            return _target(textread.kids(node)[0], lang, bindings, depth)
        if kind == "binary_operator" and node.child_by_field_name("right") is not None:
            return _target(node.child_by_field_name("right"), lang, bindings, depth)
        if kind == "call":
            function = node.child_by_field_name("function")
            name = textread.py_dotted(function) if function is not None else None
            arguments = _arguments(node)
            if name in _PY_PASS and arguments:
                return _target(arguments[0], lang, bindings, depth)
            if function is not None and function.type == "attribute" and function.child_by_field_name("attribute") is not None \
                    and textread.py_identifier(function.child_by_field_name("attribute")) in _PY_METHODS:
                if textread.py_identifier(function.child_by_field_name("attribute")) in ("joinpath", "with_name") and arguments:
                    return _target(arguments[-1], lang, bindings, depth)
                return _target(function.child_by_field_name("object"), lang, bindings, depth)
            if name in _PY_PATHS and arguments:
                return _target(arguments[-1], lang, bindings, depth)
        if kind == "identifier" and depth == 0 and textread.py_identifier(node) in bindings:
            return _target(bindings[textread.py_identifier(node)], lang, bindings, depth + 1)
        return None
    if kind == "string":
        return _segment(textread.js_string(node))
    if kind == "template_string":
        return _segment(textread.js_template(node, _HOLE))
    if kind == "parenthesized_expression" and len(textread.kids(node)) == 1:
        return _target(textread.kids(node)[0], lang, bindings, depth)
    if kind == "binary_expression" and node.child_by_field_name("right") is not None:
        return _target(node.child_by_field_name("right"), lang, bindings, depth)
    if kind == "call_expression":
        function = node.child_by_field_name("function")
        arguments = _arguments(node)
        joined = function is not None and (textread.js_dotted(function) in _JS_PATHS or function.type == "member_expression"
                                           and textread.js_identifier(function.child_by_field_name("property")) in ("join", "resolve"))
        if joined and arguments:
            return _target(arguments[-1], lang, bindings, depth)
    if kind == "identifier" and depth == 0 and textread.js_identifier(node) in bindings:
        return _target(bindings[textread.js_identifier(node)], lang, bindings, depth + 1)
    return None


def _bindings(source: textmap.Source) -> tuple[dict[str, Any], dict[str, Any]]:
    """`(names bound exactly once to an expression, names bound by `with open(...) as name`)`: one binding, no more (spec 3.3)."""
    seen: dict[str, list[Any]] = {}
    opened: dict[str, Any] = {}
    for node in textread.descendants(source.root, meter=source.meter, path=source.path):
        if node.type == "assignment" and node.child_by_field_name("left") is not None \
                and node.child_by_field_name("left").type == "identifier" and node.child_by_field_name("right") is not None:
            seen.setdefault(textread.py_identifier(node.child_by_field_name("left")), []).append(node.child_by_field_name("right"))
        elif node.type == "variable_declarator" and node.child_by_field_name("name") is not None \
                and node.child_by_field_name("name").type == "identifier" and node.child_by_field_name("value") is not None:
            seen.setdefault(textread.js_identifier(node.child_by_field_name("name")), []).append(node.child_by_field_name("value"))
        elif node.type == "as_pattern":
            alias = next((c for c in node.children if c.type == "as_pattern_target"), None)
            call = next((c for c in textread.kids(node) if c.type == "call"), None)
            if alias is not None and call is not None and textread.kids(alias):
                opened[textread.py_identifier(textread.kids(alias)[0])] = call
    return {name: nodes[0] for name, nodes in seen.items() if len(nodes) == 1}, opened


def _opens_for_writing(call: Any) -> Any | None:
    """The target expression of `open(target, "w")` (also `io.open`, `Path(...).open("w")`), None when it is not opened to write."""
    function = call.child_by_field_name("function")
    name = textread.py_dotted(function) if function is not None else None
    arguments = _arguments(call)
    mode, target = None, None
    if name in ("open", "io.open") and arguments:
        target = arguments[0]
        mode = textread.py_string(arguments[1]) if len(arguments) > 1 else None
    elif function is not None and function.type == "attribute" and textread.py_identifier(function.child_by_field_name("attribute")) == "open":
        target = function.child_by_field_name("object")
        mode = textread.py_string(arguments[0]) if arguments else None
    return target if target is not None and mode is not None and mode[:1] in ("w", "a", "x") else None


def _writes(reader: _Reader, source: textmap.Source) -> None:
    """A call that writes a string to a file whose last path segment names a package-source file; the string is read as the content of
    that file (`_Reader.content`). A content the scanner cannot read as one literal, written to a file only package managers read, is U."""
    lang = "python" if source.lang == "python" else "javascript"
    bindings, opened = _bindings(source)
    for node in textread.descendants(source.root, meter=source.meter, path=source.path):
        if node.type not in ("call", "call_expression"):
            continue
        function = node.child_by_field_name("function")
        arguments = _arguments(node)
        target, content = None, None
        if function is None:
            continue
        if lang == "python" and function.type == "attribute" and function.child_by_field_name("attribute") is not None:
            method = textread.py_identifier(function.child_by_field_name("attribute"))
            owner = function.child_by_field_name("object")
            if method in ("write_text", "write_bytes") and arguments:
                target, content = owner, arguments[0]
            elif method == "write" and arguments and owner is not None:
                handle = opened.get(textread.py_identifier(owner)) if owner.type == "identifier" else owner if owner.type == "call" else None
                opening = _opens_for_writing(handle) if handle is not None else None
                if opening is not None:
                    target, content = opening, arguments[0]
        elif lang == "javascript" and len(arguments) >= 2 and textread.js_dotted(function) is not None \
                and textread.js_dotted(function).rsplit(".", 1)[-1] in _JS_WRITES:
            target, content = arguments[0], arguments[1]
        if target is None or content is None:
            continue
        name = _target(target, lang, bindings)
        if name is None or name.lower() not in SOURCE_FILES:
            continue
        text = textread.py_string(content) if lang == "python" else textread.js_string(content)
        shown = environment.header_text(textread.unit_of(lang, node))
        if text is not None:
            reader.content(text, source.path, source.line(node), shown, name)
        elif name.lower() in _DISTINCT:
            reader.report(source.path, source.line(node), shown, "package source set from a value the scanner cannot resolve")


_FLOOR_ENV = re.compile(r"(?i)(?:\$env:|^\s*@?set\s+)(?P<name>\w+)\s*=\s*[\"']?(?P<value>[^\"'\r\n]*)")


def _floor(reader: _Reader, source: textmap.Source) -> None:
    for offset, raw in enumerate(source.text.split("\n")):
        match = _FLOOR_ENV.search(raw)
        if match is not None:
            why = _env_why(match.group("name"), match.group("value").strip(), reader.sources, reader.accepted, False)
            if why is not None:
                reader.report(source.path, source.first_line + offset, raw.strip(), why)


_LONG_FAMILY = re.compile(r"(?i)\b(?:npm|pnpm|yarn|npx|pip3?(?:\.\d+)?|pipx|uvx?|poetry|cargo|gem|go|dotnet|nuget)\b")
_LONG_KEY = re.compile(r"(?i)--(?:index-url|extra-index-url|registry|trusted-host|find-links|no-check-certificate|insecure)\b|\bstrict-ssl\b"
                       r"|\bregistry\s*[=\s]|\bindex-url\b|\b(?:PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|npm_config_registry|NODE_TLS_REJECT_UNAUTHORIZED|"
                       r"YARN_NPM_REGISTRY_SERVER)\b")


def _long(reader: _Reader, source: textmap.Source) -> None:
    """A line too long for a tree (`textmap.LINE_MAX`): a package manager and a source or integrity key on it is reported as an
    unproven reading (U), never silent (spec 3.4, 3.5)."""
    if _LONG_KEY.search(source.text) and _LONG_FAMILY.search(source.text):
        reader.report(source.path, source.first_line, source.text.strip(), "a line too long for the syntax tree names a package source")


# `-f` is read in the floor only for a tool whose table has it (pip, uv): `poetry export -f` and `pipx install -f` are not sources (P3)
def _region_flag(logical: str) -> bool:
    """Whether a logical line of an error region holds a source or integrity flag of a tool it names (r1:F3): `gem install -i DIR` is
    no source, `pip install -i URL` is."""
    tools: set[str] = set()
    for word in _LONG_FAMILY.findall(logical):
        lowered = word.lower()
        tools.add("npm" if lowered in NPM_FAMILY else "pip" if lowered.startswith("pip") and lowered != "pipx" else
                  "uv" if lowered == "uvx" else lowered)
    own = True  # a token after `python` and before `-m pip` is the interpreter's (P2)
    for token in logical.split():
        token = token.strip("\"'")
        if PYTHON_WORD.match(textread.base_name(token)):
            own = False
        elif token == "pip":
            own = True
        if token.startswith("-"):
            for tool in tools:
                hit = _flag(tool, token, own)
                if hit is not None:
                    return True
    return False


def _widen(every: list[str], last: int) -> int:
    """The last row of the logical line that ends at row `last`: it goes on while a row ends in a backslash (S16)."""
    while last + 1 < len(every) and every[last].rstrip().endswith("\\"):
        last += 1
    return last


def _region(reader: _Reader, source: textmap.Source, seen: set[int]) -> None:
    """Spec 3.5: the error and missing regions of a tree are read by the floor, one logical line (joined at a backslash) at a time:
    a package manager and a source or integrity key on it is reported as an unproven reading (U), never silent. A line the tree
    already reported is not reported twice. The regions are merged first (a statement with many errors gives many regions over the
    same rows, r1:F1), widened over the continuation a region ends in (S16), and each row is read once and weighs on the clock."""
    every = source.lines()  # a tree's rows are those of the cleaned text
    kind = "python" if source.lang == "python" else "bash" if source.lang == "bash" else "javascript"
    spans: list[list[int]] = []
    for first, last in sorted(textread.error_rows(kind, source.root, source.meter, source.path)):
        if spans and first <= spans[-1][1] + 1:
            spans[-1][1] = max(spans[-1][1], last)
        else:
            spans.append([first, last])
        spans[-1][1] = _widen(every, min(spans[-1][1], len(every) - 1))

    def judged(logical: str, start: int) -> None:
        line = source.first_line + start
        if line not in seen and (_LONG_KEY.search(logical) or _region_flag(logical)) and _LONG_FAMILY.search(logical):
            seen.add(line)
            reader.report(source.path, line, logical.strip(), "a region the syntax tree could not read names a package source")

    for first, last in spans:
        pending: list[str] = []
        start = first
        for number in range(first, last + 1):
            row = every[number]
            if source.meter is not None:
                source.meter.tick(len(row) + 1, source.path)
            if not pending:
                start = number
            if row.rstrip().endswith("\\"):
                pending.append(row.rstrip()[:-1])
                continue
            pending.append(row)
            judged(" ".join(pending), start)
            pending = []
        if pending:  # the file ends in a continuation: the joined line is still a line
            judged(" ".join(pending), start)


def notice_text(accepted: Counter) -> str:
    """The text of the notice `package_sources_accepted`: each accepted host with its count."""
    return "Package sources accepted by the package_sources setting or the engine's list: " + ", ".join(
        f"{host} ({count})" for host, count in sorted(accepted.items()))

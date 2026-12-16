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
# 1.35.0 release census (decision 14): whether the readings 1.35.0 added report a command they cannot tie to a package tool. Those
# readings are a make file read whole (a `*.mk` file, a make fence, the lines of a Makefile the lowering reads beyond the recipe
# lines 1.34.0 read, `$(shell ...)` and `!=`), a JSON command string (a `package.json` script, an agent hook), the body of a
# Dockerfile `RUN` here-document and a script a shell reads on its standard input (`Source.exact_floor`, `Source.fresh_rows`,
# `environment.fresh_nested_of`). Off: there a finding needs a command word that is a package tool the rule knows (pip, uv, npm,
# npx, pnpm, yarn, pipx, poetry, cargo, gem, go, dotnet, nuget, `python -m pip`, a `NAME=value` setting the rule lists); a command
# word the scanner cannot resolve (`$(GO)`, `"$b"`, `$(NODE)`, `$PM`) with its options, and a form only the line-by-line floor of
# such a reading finds, add none, as in 1.34.0, which did not read these places. A known tool with a value the scanner cannot
# resolve (`pip install --extra-index-url $(PIP_INDEX)`) is still reported. In those readings the `{` of a `${NAME}` expansion (make's
# `$(NAME)` as the lowering writes it) is no brace group, and the words after the package `npx` runs are that package's (`npx pnpm@8`
# runs pnpm). A command word whose last path segment is literal is that command (`$(VENV)/bin/pip` is pip, review of af8fc16). Every
# reading 1.34.0 had is unchanged. On: as 6edc6de.
NEW_READING_UNRESOLVED_TOOL_REPORTED = False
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
    (re.compile(r"^\s*strict-ssl\s*[=\s]\s*[\"']?(?P<value>[^\"'\s#;]*)"), "strict"),  # K6
    (re.compile(r"^\s*(?:enableStrictSsl\s*:\s*false|checksumBehavior\s*:\s*[\"']?ignore)\b"), "insecure"),
)
_BOOLEANS = frozenset(("true", "false", "yes", "no", "on", "off", "1", "0"))  # the words npm's parser reads as the value of a boolean option
_CAT_SHORT = frozenset("AbeEnstTuv")  # the options of `cat` (GNU and BSD): any other word that starts with `-` makes its output unknown
_CAT_LONG = frozenset(("--show-all", "--number-nonblank", "--show-ends", "--number", "--squeeze-blank", "--show-tabs", "--show-nonprinting"))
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
    if upper == "NPM_CONFIG_STRICT_SSL":  # K6: on only when literally true or 1; any other value is off or unresolved
        if value is None:
            return f"integrity check turned off: {name} from a value the scanner cannot resolve"
        return None if value.strip().lower() in ("true", "1") else f"integrity check turned off: {name}"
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


def _tool(name: str, words: list[str | None]) -> str | None:
    """The tool whose flags a command reads (r1:F3), None for a command that is no package manager of the claimed families. `words` are
    the words after the name; for `python` the tool is pip when `-m pip` stands anywhere among them (K8, C6), for `uv` it is `uv pip`
    only when `pip` is uv's command word past its global options (K3)."""
    if name in NPM_FAMILY:
        return "npm"
    if re.fullmatch(r"pip(?:3(?:\.\d+)?)?", name):
        return "pip"
    if PYTHON_WORD.match(name) and (_interpreter(words) is not None or _dash_m_pip(words) is not None):
        return "pip"
    if name in ("pipx", "poetry", "cargo", "gem", "go", "dotnet", "nuget"):
        return name
    if name == "uvx":
        return "uv"
    if name == "uv":
        at = _uv_command(words)
        return "uv-pip" if at is not None and words[at] == "pip" else "uv"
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


# K7: ONE walker for the one-letter options of every tool, and a table per tool of its letters: `plain` take no value, `valued` take the
# rest of the word or the next word, `source` are `-i` and `-f` (the rest of the word or the next word is the source), and a letter in
# none of the three is unknown. `lenient` tools (no source letter, or a command whose name is unresolved) read an unknown letter as one
# without a value; every other tool reports a word that an unknown letter leads, ahead of more letters, as ambiguous: it may hide a source
# flag behind it, so toward U, never a pass (P2). pip reads them as optparse does, `uv` and `uv pip` as clap, pipx as argparse.
# P4: a uv letter whose value behaviour depends on the subcommand is in neither set, so a group it leads is ambiguous (U): `-c` (`uv venv
# --clear`, `--constraints` elsewhere), `-r` (`uv python install --reinstall`, `uv add --requirements`), `-e` of `uv pip` (`uv pip list
# --editable`, `uv pip install --editable E`). `-m` of uv is a plain letter that names a module (`uv run -qm pip`, `_module`); `-f` and
# `-i` stay source letters wherever another subcommand reads them as a plain flag or another value (toward a finding).
_SHORT = {
    "pip": (frozenset("qvUIhVylou"), frozenset("rcetdbwCP"), frozenset("if"), False),
    "uv-pip": (frozenset("qvUhVnyl"), frozenset("rcbPCpowt"), frozenset("if"), False),
    "uv": (frozenset("nqvhVUesm"), frozenset("bCPpwt"), frozenset("if"), False),
    # P4 follow-up: where the subcommand is known, its own help decides (`uv pip install --help`: `-r`, `-e`, `-c` take a value; `uv add
    # --help`: `-r`, `-c`); a key `tool/subcommand` is read by `_walk` only, every other lookup takes the tool before the `/`
    "uv-pip/install": (frozenset("qvUhVnyl"), frozenset("rcebPCpowt"), frozenset("if"), False),
    "uv/add": (frozenset("nqvhVUesm"), frozenset("rcbCPpwt"), frozenset("if"), False),
    "pipx": (frozenset("hvqfe"), frozenset("pr"), frozenset("i"), False),
    "poetry": (frozenset("hqvVn"), frozenset("CP"), frozenset(), True),
    "npm": (frozenset(), frozenset("w"), frozenset(), True),
    "any": (frozenset(), frozenset(), frozenset("if"), True),
}


def _walk(tool: str, word: str) -> tuple[str, str, str | None]:
    """K7, the one cluster walker: `(kind, flag, rest of the word)` of a one-dash word of `tool`. Kind `source` (a source letter: the rest
    of the word, or the next word when there is none, is the value), `valued` (a letter that takes a value, which is no source), `ambiguous`
    (an unknown letter ahead of more letters), `unknown` (an unknown letter that ends the word: it may take the next word), or `plain`."""
    plain, valued, source, lenient = _SHORT.get(tool, (frozenset(), frozenset(), frozenset(), True))
    for index, letter in enumerate(word[1:], start=1):
        rest = word[index + 1:]
        if letter in source:
            return "source", "-" + letter, rest or None
        if letter in valued:
            return "valued", "-" + letter, rest or None
        if letter not in plain and not lenient:
            return ("ambiguous", word, None) if rest else ("unknown", word, None)
    return "plain", word, None


# The long options before the command a runner runs (`uv run`, `uvx`, `uv tool run`, `pipx run`, `poetry run`): the ones that take a value
# (`--from X`) and the ones that do not. An option in neither table may take the next word, so the runner's words are then all read as its own.
_UV_VALUE = frozenset((
    "--allow-insecure-host --build-constraints --cache-dir --color --config-file --config-setting --config-settings-package --constraints "
    "--default-index --directory --env-file --exclude-newer --exclude-newer-package --extra --extra-index-url --find-links --fork-strategy "
    "--from --group --index --index-strategy --index-url --keyring-provider --link-mode --no-binary-package --no-build-isolation-package "
    "--no-build-package --no-editable-package --no-extra --no-group --no-sources-package --only-group --overrides --package --prerelease "
    "--project --python --python-platform --python-preference --refresh-package --reinstall-package --resolution --torch-backend "
    "--upgrade-group --upgrade-package --with --with-editable --with-requirements").split())
_UV_PLAIN = frozenset((
    "--active --all-extras --all-groups --all-packages --compile-bytecode --exact --frozen --gui-script --help --isolated --lfs --locked "
    "--managed-python --module --native-tls --no-binary --no-build --no-build-isolation --no-cache --no-config --no-default-groups --no-dev "
    "--no-editable --no-env-file --no-index --no-managed-python --no-progress --no-project --no-python-downloads --no-sources --no-sync "
    "--no-verify-hashes --offline --only-dev --quiet --refresh --reinstall --script --system-certs --upgrade --verbose --version").split())
_PIPX_VALUE = frozenset(("--index-url", "--pip-args", "--preinstall", "--python", "--spec"))
_PIPX_PLAIN = frozenset(("--editable", "--fetch-missing-python", "--global", "--help", "--no-cache", "--pypackages", "--quiet",
                         "--system-site-packages", "--verbose", "--version"))
_POETRY_VALUE = frozenset(("--directory", "--project"))
_POETRY_PLAIN = frozenset(("--ansi", "--help", "--no-ansi", "--no-cache", "--no-interaction", "--no-plugins", "--quiet", "--verbose",
                           "--version"))
_RUNNER_OPTIONS = {"uv": (_UV_VALUE, _UV_PLAIN), "pipx": (_PIPX_VALUE, _PIPX_PLAIN), "poetry": (_POETRY_VALUE, _POETRY_PLAIN)}


def _first_operand(tool: str, words: list[str | None], start: int = 0) -> int | None:
    """The index of the first word from `start` on that is no option of `tool` and no value of one (`len(words)` when there is none; the
    word after `--`), None when the first operand is unknown: an option that the table of `tool` does not know could take the next word,
    or a word the scanner cannot resolve (`$OPTS`, `-{i,x}`, `-i"$U"`) stands where an option or the command is, and may be either."""
    valued, plain = _RUNNER_OPTIONS[tool]
    index = start
    while index < len(words):
        word = words[index]
        if word is None:
            return None
        if not word.startswith("-") or word == "-":
            return index
        if word == "--":
            return index + 1
        if word.startswith("--"):
            name, equals, _value = word.partition("=")
            if tool == "pipx":
                name, vague = _pipx_long(name)
                if vague:
                    return None
            if equals or name in plain:
                index += 1
            elif name in valued:
                index += 2
            else:
                return None
            continue
        kind, _flag_name, rest = _walk(tool, word)
        if kind in ("ambiguous", "unknown"):
            return None
        index += 2 if kind in ("source", "valued") and rest is None else 1
    return min(index, len(words))  # a valued option as the last word (`uv run --with`) has no value: no command is named


def _uv_command(words: list[str | None]) -> int | None:
    """K3: the index of the command word of `uv` (`pip`, `run`, `add`...) after its global options and their values (`uv --directory x
    --cache-dir y pip install -i URL`). When an option the scanner does not know could take the next word, the first `pip` among the
    first words is the command; None when there is no command word."""
    at = _first_operand("uv", words)
    if at is None:
        at = next((i for i, word in enumerate(words[:6]) if word == "pip"), None)
    return at if at is not None and at < len(words) else None


def _interpreter(words: list[str | None]) -> int | None:
    """K8: the index of the first word after `-m pip` when `words` (what follows `python`, `python3.12` or `py`) are the interpreter's own
    options and then `-m pip`: `-Wignore`, `-W ignore`, `-X dev`, `-Im pip`, `-mpip`. A word that is no option (a script) ends it with
    None: that `-m pip` is not the interpreter's, and no word before it is skipped. The code of `-c` is skipped as the value of `-W` is
    (C6): `python -c CODE -m pip install -i URL` is still read, toward the flags after pip."""
    index = 0
    while index < len(words):
        word = words[index]
        if word is None:
            index += 1
            continue
        if not word.startswith("-") or word == "-" or word == "--":
            return None
        if word == "--check-hash-based-pycs":
            index += 2
            continue
        if not word.startswith("--"):
            for at, letter in enumerate(word[1:], start=1):
                rest = word[at + 1:]
                if letter == "m":
                    module = rest or (words[index + 1] if index + 1 < len(words) else None)
                    return index + (1 if rest else 2) if module == "pip" else None
                if letter in "WXQc":  # C6: the code of `-c` is the interpreter's word like the value of `-W`; an `-m pip` after it is read
                    index += 0 if rest else 1
                    break
        index += 1
    return None


def _dash_m_pip(words: list[str | None]) -> int | None:
    """C6: the index of the first word after the first `-m pip`, `-mpip` or a letter group that ends in them (`-Im pip`) anywhere among
    `words` (what follows `python`): the words after it are read with pip's table, add-only, whether or not the words before it are the
    interpreter's (`python script.py -m pip install -i URL` is read too). `_interpreter` only decides which words are not pip's letters."""
    for index, word in enumerate(words):
        if word is None or len(word) < 2 or word[0] != "-" or word.startswith("--"):
            continue
        at = word.find("m", 1)
        if at == -1:
            continue
        rest = word[at + 1:]
        module = rest or (words[index + 1] if index + 1 < len(words) else None)
        if module == "pip":
            return index + (1 if rest else 2)
    return None


def _module(words: list[str | None], end: int) -> tuple[int, str | None, int] | None:
    """C1: `(index of the module flag, the module it names (None when unresolved), index of the first word after it)` for the first `-m X`,
    `-mX`, `--module X` or `--module=X` among `words[:end]` of `uv run`: the module and the words after it are its own, not uv's. P4: `-m`
    is found in a letter group too (`-qm pip`, `-vmpip`), behind any letter that takes no value of its own (an unknown letter too, add-only)."""
    _plain, valued, source, _lenient = _SHORT["uv"]
    for index in range(min(end, len(words))):
        word = words[index]
        if word is None:
            continue
        if word == "--module":
            return (index, words[index + 1], index + 2) if index + 1 < len(words) else None
        if word.startswith("--module="):
            return index, word[len("--module="):] or None, index + 1
        if len(word) < 2 or word[0] != "-" or word.startswith("--"):
            continue
        for at, letter in enumerate(word[1:], start=1):
            if letter == "m":
                rest = word[at + 1:]
                if rest:
                    return index, rest, index + 1
                return (index, words[index + 1], index + 2) if index + 1 < len(words) else None
            if letter in valued or letter in source:
                break  # the rest of the word is that letter's value
    return None


def _subcommand(tool: str, words: list[str | None]) -> str:
    """P4 follow-up: `tool/subcommand` when the letter table of that subcommand is known (`uv pip install`, `uv add`): the word right
    after `pip`, or uv's command word; `tool` itself when the subcommand cannot be determined, where a letter whose value depends on it
    stays ambiguous (U)."""
    if tool not in ("uv", "uv-pip"):
        return tool
    at = _uv_command(words)
    if at is None:
        return tool
    if tool == "uv-pip":
        at += 1
    key = f"{tool}/{words[at]}" if at < len(words) and words[at] is not None else tool
    return key if key in _SHORT else tool


def _own_words(name: str, tool: str, words: list[str | None]) -> int:
    """The index of the first word that is the package tool's own option or operand: `python -Wignore -m pip install` hands `-Wignore` to
    the interpreter, `uv --quiet pip install` hands `--quiet` to uv (P2). A word before it is not walked as pip's letters; every other
    word is (K8: `pip install -qi URL -m pip` is not an interpreter prefix)."""
    if tool == "pip" and PYTHON_WORD.match(name):
        return _interpreter(words) or 0
    if tool == "uv-pip":
        at = _uv_command(words)
        return at + 1 if at is not None else 0
    return 0


def _flag(tool: str, word: str, grouped: bool = True) -> tuple[str, str, str | None] | None:
    """`(kind, flag, attached value)` when `word` is a source or integrity flag of `tool`: kind is `source`, `trust`, `insecure`,
    `ambiguous` (a pip prefix or a grouped word that may hide a source flag), `strict-ssl` (npm's boolean, whose value says whether the
    check is on), `pip-args` (pipx's string of pip options) or `valued` (a flag that is no source but takes the next word as its value,
    so that word is never read as a flag, K1); None otherwise. A one-dash word is read by the one walker `_walk` (K7). `grouped` is False
    for a word that belongs to the interpreter in front of `-m pip` (`python -Wignore -m pip`), which is not walked as pip's letters."""
    if len(word) < 2 or word[0] != "-" or word == "--":
        return None
    short, tool = tool, tool.split("/", 1)[0]  # `uv-pip/install`: the letters of that subcommand, the flags of the tool
    table = TOOL_SOURCE_FLAGS.get(tool, frozenset())
    if not word.startswith("--"):
        if word in table:  # `-Source` of dotnet and nuget, and a bare `-i` or `-f`
            return "source", word, None
        if not grouped:
            return None
        kind, flag, rest = _walk(short, word)
        return None if kind in ("plain", "unknown") else (kind, flag, rest)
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
        strict = _strict_ssl(name)
        if strict is not None:  # C8: `--strict-ssl=` has an empty value, which is not the bare flag: the attached value stays ""
            return strict[0], strict[1], inline if _equals else None
    if name in table:
        return "source", name, inline or None
    if name in INTEGRITY_FLAGS:
        return INTEGRITY_FLAGS[name], name, inline or None
    if ambiguous:
        return "ambiguous", name, inline or None
    if tool in ("pipx", "any") and name == "--pip-args":
        return "pip-args", name, inline or None
    return None


def _strict_ssl(name: str) -> tuple[str, str] | None:
    """K6: `(kind, flag)` when the long option `name` is npm's `strict-ssl` or an abbreviation of it or of `no-strict-ssl` (npm takes any
    prefix of an option that names one option; `strict-peer-deps` shares the others). A prefix that fits more than one is ambiguous."""
    negated = name.startswith("--no-")
    core = "--" + name[5:] if negated else name
    if len(core) < 5 or not "--strict-ssl".startswith(core):
        return None
    if len(core) < len("--strict-s"):
        return "ambiguous", name
    return ("insecure", name) if negated else ("strict-ssl", "--strict-ssl")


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


def _variants(pattern: str) -> set[str]:
    """K9: the words in which one alternative of one brace group is read and every other group is `*`: `-{i,x}` gives `-i` and `-x`,
    `{-i,x}{a,b}` gives `-i*`, `x*`, `*a` and `*b`; a group that is a sequence (`{a..c}`) is `*`, and a group with no top-level comma and
    no `..` (`{a}`) is no group, as in the shell. The words are never multiplied (there is no expansion, so there is no cap to defeat):
    a word that could be a flag in any expansion is a word that one variant reads as that flag, or as a glob that matches it. A nested
    group is read by the same rule on its own text."""
    done: set[str] = set()
    work = [pattern]
    while work:
        word = work.pop()
        groups: list[tuple[int, int, list[int]]] = []  # start, end and top-level commas of each top-level group, left to right
        at = word.find("{")
        while at != -1:
            cuts, end = _group(word, at)
            if end != -1 and (cuts or ".." in word[at + 1:end]):
                groups.append((at, end, cuts))
                at = word.find("{", end + 1)
            else:
                at = word.find("{", at + 1)
        if not groups:
            done.add(word)
            continue
        # the text between the groups: groups[i] sits between texts[i] and texts[i + 1]
        texts = [word[:groups[0][0]], *(word[groups[i][1] + 1:groups[i + 1][0]] for i in range(len(groups) - 1)), word[groups[-1][1] + 1:]]
        for index, (start, end, cuts) in enumerate(groups):
            head, tail = "*".join(texts[:index + 1]), "*".join(texts[index + 1:])
            bounds = [start, *cuts, end]
            alternatives = [word[bounds[i] + 1:bounds[i + 1]] for i in range(len(bounds) - 1)] if cuts else ["*"]
            work.extend(head + alternative + tail for alternative in alternatives)
    return done


def _dash_in_group(pattern: str) -> bool:
    """K9: a brace group of `pattern` (a comma group, or a `..` sequence that is not just numbers) holds a `-` anywhere inside it."""
    at = pattern.find("{")
    while at != -1:
        cuts, end = _group(pattern, at)
        inside = pattern[at + 1:end] if end != -1 else ""
        if end != -1 and "-" in inside and (cuts or ".." in inside and not re.fullmatch(r"-?\d+\.\.-?\d+(\.\.-?\d+)?", inside)):
            return True
        at = pattern.find("{", at + 1)
    return False


def _glob_flag(tool: str, arg: Any, grouped: bool = True, alone: bool = False, new: bool = False) -> tuple[str, str, str | None] | None:
    """P5 (r0:F5), K9: a word that holds a glob or a brace group (`-{i,x}`, `-[i]`, `--ind{ex,ex-url}`, `-*i`, `{-i,x}`,
    `{--index-url=URL,x}`) can expand to a source or integrity flag of `tool`; the scanner cannot say which words it becomes, so it is read
    as such a flag with an unresolved value, toward U. Each alternative of a brace group is read as a word (an abbreviation or a grouped
    letter too, see `_variants`); a pattern with `*?[` is matched against the flags of the tool, as a whole or as an abbreviation of a long
    one. A part after a quote or an expansion is any text. None when no flag of the tool fits: `-{q,v}`, `-r*`, `--no-{cache-dir,deps}`
    are no finding. `new`: a reading 1.35.0 added (decision 14), where the `{` of a `${NAME}` expansion is no brace group either
    (`-o ${DIR}/x-static`, make's `$(DIR)` as the lowering writes it)."""
    short, tool = tool, tool.split("/", 1)[0]  # `uv-pip/install`: the letters of that subcommand, the flags of the tool
    raw = textread.text(arg)
    pattern = re.split(r"[$`\"'\\]", raw, maxsplit=1)[0]
    if not _GLOB.search(pattern) and raw != pattern:  # C5: quotes with no glob or expansion inside are removed after the braces: `''{-q,-i}` is `-q -i`
        plain = re.sub(r"'([^'$*?\[{]*)'|\"([^\"$`*?\[{\\]*)\"", lambda quoted: quoted.group(1) or quoted.group(2) or "", raw)
        if plain != raw:
            raw, pattern = plain, re.split(r"[$`\"'\\]", plain, maxsplit=1)[0]
    table = TOOL_SOURCE_FLAGS.get(tool, frozenset())
    flags = sorted((*table, *INTEGRITY_FLAGS), key=lambda flag: (flag in ANY_URL_ONLY if tool == "any" else False, flag))
    braced = raw
    while (shorter := re.sub(r"\$\{[^{}]*\}", "", braced)) != braced:
        braced = shorter
    named = re.sub(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", "", raw)  # only plain `${NAME}`: `${X:-a-b}` may expand to a dash, read as 1.34.0 did
    # spec 6: for a command of unresolved name, `-I${srcdir}/include` is a compiler's include flag (a capital letter is no source letter
    # of any tool): the `{` of a `${name}` expansion is no brace group. Every other word with an expansion and a `-` stays read toward U.
    include = alone and tool == "any" and re.fullmatch(r"-[A-Z]", pattern) is not None and "{" not in braced
    grouped_text = named if new else raw
    if pattern != raw and "{" in grouped_text and "-" in grouped_text and not include:  # C5: a brace group and a `-` in a word the scanner cannot read through (`$E{-q,-i}`,
        return "source", next(flag for flag in flags if flag not in ANY_URL_ONLY), None  # an expansion or a quote): a possible source flag
    if not _GLOB.search(pattern):
        return None
    if pattern != raw:
        pattern += "*"
    if tool in ("npm", "any"):
        flags += ["--strict-ssl", "--no-strict-ssl", "--@scope:registry"]
    if tool in ("pipx", "any"):
        flags.append("--pip-args")
    plain, _valued, source, _lenient = _SHORT.get(short, (frozenset(), frozenset(), frozenset(), True))
    grouped_flags = [f"-{head}{letter}" for head in ("", *plain, *(a + b for a in plain for b in plain)) for letter in source] \
        if grouped and source else []
    if pattern.startswith("{") and _dash_in_group(pattern):  # K9: a flag made across groups (`{,x}{-,y}-index-url`) is U, whatever the rest holds
        return "source", next(flag for flag in flags if flag not in ANY_URL_ONLY), None
    found: str | None = None
    for word in sorted(_variants(pattern)):
        if not word.startswith("-"):
            continue
        if not _GLOB.search(word):
            hit = _flag(short, word, grouped)
            if hit is not None and hit[0] != "valued":
                found = found or hit[1]
                if hit[1] not in ANY_URL_ONLY:  # for a command of unresolved name those flags count only with a URL: look for a better one
                    return "source", hit[1], None
            continue
        for flag in (*flags, *grouped_flags):
            if fnmatchcase(flag, word) or flag.startswith("--") and any(fnmatchcase(flag[:size], word) for size in range(3, len(flag))):
                return "source", flag, None
    return ("source", found, None) if found is not None else None


_NPX_PLAIN = frozenset(("--yes", "-y", "--no", "--no-install", "--ignore-existing", "--quiet", "-q", "--silent"))
_NPX_VALUE = frozenset(("-p", "--package", "-c", "--call", "--registry", "--cache", "--userconfig", "--shell", "--node-options",
                        "--prefix", "--loglevel"))


def _npx_operand(words: list[str | None]) -> int | None:
    """The index of the package `npx` runs (its first operand), when every word before it is an option of npx's that the scanner
    knows; None when a word before it is unresolved or unknown (it may take the next word): every word is then read as npm's."""
    index = 0
    while index < len(words):
        word = words[index]
        if word is None:
            return None
        if not word.startswith("-"):
            return index
        name, equals, _value = word.partition("=")
        if name in _NPX_VALUE:
            index += 1 if equals else 2
        elif name in _NPX_PLAIN and not equals:
            index += 1
        else:
            return None
    return None


# M2 (review of af8fc16): the command a package that npx runs names when that is not its package name
_PACKAGE_BINS = {"@pnpm/exe": "pnpm", "@yarnpkg/cli-dist": "yarn"}


def _package_bin(spec: str) -> str:
    """The command `npx` runs for the package `spec`: its name without a version (`pnpm@8` is pnpm) and a scoped package by the
    command it is known to install (`@pnpm/exe@9` is pnpm); any other scoped package keeps its spelling (no package tool)."""
    if spec.startswith("@"):
        scope, _slash, rest = spec.partition("/")
        package = scope + "/" + rest.split("@", 1)[0]
        return _PACKAGE_BINS.get(package.lower(), package)
    return textread.base_name(spec).split("@", 1)[0]


def _literal_tail(node: Any) -> str | None:
    """M1 (review of af8fc16): the command a word names whose directory holds an expansion and whose last path segment is literal
    (`$(VENV)/bin/pip`, `"$VENV/bin/pip"`, `$(npm bin)/pnpm`): that segment, as `_spelled` reads the last segment of a path; None
    for a word without a directory or with an expansion in its last segment (`$VENV/bin/$TOOL`)."""
    if node is None:
        return None
    raw = textread.text(node).strip()
    if "/" not in raw:
        return None
    tail = re.sub(r"[\\\"']", "", raw.rsplit("/", 1)[1])
    return tail if re.fullmatch(r"[A-Za-z0-9_.+-]+", tail) else None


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


def _runner(name: str, tool: str, words: list[str | None]) -> tuple[str, int] | None:
    """K2, K4: where a runner's own words end, for a run subcommand only (`uv run`, `uvx`, `uv tool run`, `pipx run`, `pipx runpip`,
    `poetry run`); None for every other subcommand (`pipx install npm --index-url URL` is pipx's, whatever package it names).
    `("at", k)`: the words before `k` are the runner's flags, `words[k]` is the command it runs and the words after it are that command's
    (`uvx mytool -i input.txt`); `k` is `len(words)` when no command is named. `("unsure", k)`: a flag the tables do not know could take the
    next word, so every word is the runner's and the first package tool from `k` on is read too. `("runpip", k)`: `pipx runpip PKG ...`,
    the words after the package `k` are pip's."""
    if name == "uvx":
        start = 0
    else:
        at = _first_operand(tool, words)
        if at is None:  # a flag the table does not know: the first run word among the first words
            at = next((i for i, word in enumerate(words[:6]) if word in ("run", "runpip", "run-pip")), None)
        if at is None or at >= len(words):
            return None
        sub = words[at]
        if tool == "pipx" and sub in ("runpip", "run-pip"):
            package = next((i for i in range(at + 1, len(words)) if words[i] is not None and not words[i].startswith("-")), None)
            return ("runpip", package) if package is not None else None
        if sub == "tool" and tool == "uv":
            nxt = _first_operand(tool, words, at + 1)
            if nxt is None or nxt >= len(words) or words[nxt] != "run":
                return None
            start = nxt + 1
        elif sub == "run":
            start = at + 1
        else:
            return None
    command = _first_operand(tool, words, start)
    return ("at", command) if command is not None else ("unsure", start)


def _loose_inner(tool: str, words: list[str | None], start: int) -> tuple[int, str] | None:
    """`(index of the first word from `start` on that names a package tool, that tool)`: the reading of a runner whose command position is
    unknown (`_runner` says `unsure`)."""
    for index in range(start, len(words)):
        word = words[index]
        if word is None or word.startswith("-"):
            continue
        inner = _tool(textread.base_name(word), words[index + 1:])
        if inner is not None and inner != tool:
            return index, inner
    return None


def _unit_of(source: textmap.Source, lang: str, node: Any) -> Any:
    """`textread.unit_of` through the tree's one parent index and unit memo (spec 6)."""
    aids = environment.aids_of(source)
    return textread.unit_of(lang, node, aids.memo, aids.index)


def _fed(node: Any, resolve: textread.Resolver, index: dict[int, Any] | None = None) -> bool:
    """Whether a command has input the scanner can see is there: a here-document, an `echo` before it, or a pipeline stage that is not
    the first."""
    if _piped_content(node, resolve, index) is not None:
        return True
    parent = textread.up(node, index)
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


def _piped_content(node: Any, resolve: textread.Resolver, index: dict[int, Any] | None = None) -> tuple[str, bool] | None:
    """`(text, hole)`: the text a `tee` command receives (its own here-document, the here-document of the pipeline it ends, or the
    output of an `echo` or `printf` just before it) and whether an unresolved word of that echo makes it incomplete; None when the
    input is something else."""
    parent = textread.up(node, index)
    if parent is None:
        return None
    here = parent if parent.type == "redirected_statement" else textread.up(parent, index) if parent.type == "pipeline" else None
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

    @staticmethod
    def new(source: textmap.Source, line: int) -> bool:
        """Decision 14: whether `line` of `source` is read by a reading 1.35.0 added, where a command that names no package tool the
        rule knows adds no finding (`NEW_READING_UNRESOLVED_TOOL_REPORTED`)."""
        return not NEW_READING_UNRESOLVED_TOOL_REPORTED and (source.exact_floor or line - source.first_line in source.fresh_rows)

    # -- shell
    def shell(self, source: textmap.Source, nested_line: int | None = None) -> None:
        root = source.root
        assignments: list[tuple[int, str, Any]] = []
        for node in textread.descendants(root, meter=source.meter, path=source.path):
            if node.type == "variable_assignment" and node.child_by_field_name("name") is not None \
                    and node.child_by_field_name("value") is not None:
                assignments.append((node.end_byte, textread.text(node.child_by_field_name("name")), node.child_by_field_name("value")))

        by_name: dict[str, list[tuple[int, Any]]] = {}  # the assignments of one name in order: a lookup reads those, not every assignment of the text
        for end, held, node in assignments:
            by_name.setdefault(held, []).append((end, node))

        def resolver(position: int) -> textread.Resolver:
            def value(name: str) -> str | None:
                for end, node in reversed(by_name.get(name, ())):
                    if end <= position:
                        return textread.sh_value(node)
                return None
            return value

        headers: dict[int, str] = {}  # a unit's header text, once per unit: a statement holds many commands (review F2a)
        aids = environment.aids_of(source)  # spec 6: one parent index and one unit memo for the tree

        def header(node: Any) -> str:
            unit = textread.unit_of("bash", node, aids.memo, aids.index)
            found = headers.get(unit.id)
            if found is None:
                found = headers[unit.id] = environment.header_text(unit)
            return found

        for node in textread.descendants(root, meter=source.meter, path=source.path):
            line = nested_line or source.line(node)
            text = header(node) if node.type in ("command", "variable_assignment", "declaration_command") else ""
            if node.type == "variable_assignment":
                name = textread.text(node.child_by_field_name("name")) if node.child_by_field_name("name") is not None else ""
                parent = textread.up(node, aids.index)
                if ENV_SOURCES.match(name) or name.upper() in ENV_INTEGRITY or name.upper() in ("GOFLAGS", *CONFIG_REDIRECTS):
                    held = node.child_by_field_name("value")  # `PIP_INDEX_URL=` has no value child: the empty word
                    value = textread.sh_value(held, resolver(node.start_byte)) if held is not None else ""
                    why = _env_why(name, value, self.sources, self.accepted, parent is not None and parent.type == "command")
                    if why is not None:
                        self.report(source.path, line, text, why)
            elif node.type == "command":
                self._command(source, node, line, text, resolver(node.start_byte))
            elif node.type == "redirected_statement":
                self._write(source, node, line, resolver(node.start_byte))
        fresh = environment.fresh_nested_of(source)
        for nested_node, literal in environment.nested_of(source):
            if nested_line is None:
                inner = textmap.Source(source.path, "bash", "bash", literal, source.line(nested_node), source.meter, via="process",
                                       nested=True, exact_floor=self.new(source, source.line(nested_node))
                                       or (nested_node.start_byte, nested_node.end_byte) in fresh)
                self.shell(inner, source.line(nested_node))

    def _command(self, source: textmap.Source, node: Any, line: int, text: str, resolve: textread.Resolver) -> None:
        self._wrapper_assignments(source, node, line, resolve)
        cmd = textread.shell_command(node, resolve)
        if cmd is None:
            return
        new = self.new(source, line)  # decision 14: an unresolved command (`_opaque`) adds nothing in a reading 1.35.0 added
        if cmd.unknown:  # behind a wrapper option the code does not know: the first word that names a tool is read (r0:F2)
            for index, word in enumerate(cmd.words):
                if word is None and new and len(cmd.args) == len(cmd.words):  # M1: `sudo -Z $(VENV)/bin/pip ...`
                    word = _literal_tail(cmd.args[index])
                if word is not None and not word.startswith("-"):
                    tail = textread.Cmd(node, textread.base_name(word), cmd.args[index + 1:], cmd.words[index + 1:], cmd.wrapper)
                    if _tool(tail.name or "", tail.words) is not None:
                        cmd = tail
                        break
                    if tail.name in ("tee", "cp", "mv", "install"):  # `install` may be a word of an unresolved package tool: read both (X2)
                        if not new:
                            self._opaque(source, node, cmd, line, text, resolve, writes=False)
                        cmd = tail
                        break
            else:
                if not new:
                    self._opaque(source, node, cmd, line, text, resolve)
                return
        if cmd.name is None:  # a name the scanner cannot resolve (`$PM install --registry URL`): the words after it are still read (X2)
            named = _literal_tail(cmd.head) if new else None  # M1: in a reading 1.35.0 added, `$(VENV)/bin/pip` is pip
            if named is None:
                if not new:
                    self._opaque(source, node, cmd, line, text, resolve)
                return
            if named in textread.SHELL_WRAPPERS:  # `$(BIN)/env pip ...`: the wrapper is taken off as a runner's tail is (F6)
                args = cmd.args if len(cmd.args) == len(cmd.words) else None
                self._handed(source, [named, *cmd.words], [cmd.head, *args] if args is not None else None, 0, line, text)
                return
            cmd = textread.Cmd(node, named, cmd.args, cmd.words, cmd.wrapper, head=cmd.head)
        words, name = cmd.words, cmd.name
        if name == "tee":
            self._tee(source, node, cmd, line, text, resolve)
            return
        if name in ("cp", "mv", "install"):
            self._copy(source, cmd, line, text)
            return
        plain = [w for w in words if w is not None]
        tool = _tool(name, words)
        if tool is None:
            return
        if tool == "npm" and any(w in NEVER_READ for w in plain[:1]) and drop("never_read_subcommand"):
            return
        args = cmd.args if len(cmd.args) == len(words) else None
        if new and name in ("npx", "pnpx") and (at := _npx_operand(words)) is not None:  # the words after the package it runs are its own
            inner = _package_bin(words[at] or "")  # M2: `npx pnpm@8`, `npx @pnpm/exe` run pnpm
            if _tool(inner, words[at + 1:]) is not None:  # unless it is a package tool: its words are read as a runner's tail (P2)
                self._handed(source, [*words[:at], inner, *words[at + 1:]], args, at, line, text)
                self._config(source, textread.Cmd(node, inner, cmd.args[at + 1:], words[at + 1:], cmd.wrapper),
                             [w for w in words[at + 1:] if w is not None], line, text)
            words, args, plain = words[:at], args[:at] if args is not None else None, [w for w in words[:at] if w is not None]
        self._tool_words(source, name, tool, words, args, line, text)
        self._config(source, cmd, plain, line, text)

    def _tool_words(self, source: textmap.Source, name: str, tool: str, words: list[str | None], args: list[Any] | None, line: int,
                    text: str) -> None:
        """The flags among the `words` that follow the command `name` of `tool`. A runner's own flags end at the command it runs (K2); the
        words after that command are its own, and are read only when it is a package tool (`poetry run pip install -i URL`, P2). A tool
        found loosely (behind an unknown command or an unresolved runner position) reads its flags as any tool does: nothing is dropped (C2)."""
        if tool == "pip" and PYTHON_WORD.match(name) and _interpreter(words) is None:
            after = _dash_m_pip(words)  # C6: `python script.py -m pip ...`: the words after `-m pip` are pip's (add-only)
            if after is not None:
                self._flags(source, tool, words[after:], line, text, args[after:] if args is not None else None)
            return
        run = _runner(name, tool, words) if tool in RUNNERS else None
        if run is None:
            self._flags(source, _subcommand(tool, words), words, line, text, args, _own_words(name, tool, words))
            return
        module = _module(words, len(words) if run[0] == "unsure" else run[1]) if name == "uv" else None
        if module is not None:  # C1: `uv run -m pip install -i URL`: the words before `-m` are uv's, the module and the words after it are its
            flag, given, start = module
            self._flags(source, tool, words[:flag], line, text, args[:flag] if args is not None else None)
            rest_args = args[start:] if args is not None else None
            if given is None:  # a module the scanner cannot resolve may be pip: its words are read as pip's, toward U
                self._flags(source, "pip", words[start:], line, text, rest_args)
            else:
                self._handed(source, [given, *words[start:]], [None, *rest_args] if rest_args is not None else None, 0, line, text)
            return
        kind, at = run
        if kind == "runpip":  # `pipx runpip PKG install -i URL`: the words after the package are pip's
            self._flags(source, tool, words[:at], line, text, args[:at] if args is not None else None)
            self._flags(source, "pip", words[at + 1:], line, text, args[at + 1:] if args is not None else None)
        elif kind == "at":
            self._flags(source, tool, words[:at], line, text, args[:at] if args is not None else None)
            if at < len(words):
                self._handed(source, words, args, at, line, text)
        else:  # a flag the tables do not know could take the next word: every word is read as the runner's, and a package tool as its own
            self._flags(source, tool, words, line, text, args)
            found = _loose_inner(tool, words, at)
            if found is not None:
                self._handed(source, words, args, found[0], line, text)

    def _handed(self, source: textmap.Source, words: list[str | None], args: list[Any] | None, at: int, line: int,
                text: str) -> None:
        """The words after the command `words[at]` that a runner runs: read as that command's flags when it is a package tool, nothing
        when it is another command (`uv run grep -f patterns.txt x`). The command is a resolved word: an unresolved one is no operand."""
        tail = words[at + 1:]
        tail_args = args[at + 1:] if args is not None else None
        word = words[at]
        if word is None and args is not None and self.new(source, line):  # M1: `uv run $(VENV)/bin/pip install -i URL`
            word = _literal_tail(args[at])
        if word is None:
            return
        name = textread.base_name(word)
        for _depth in range(textread._WRAPPER_DEPTH):  # F6: `uv run env pip install -i URL`, a wrapper is taken off as the top level takes it
            if name not in textread.SHELL_WRAPPERS:
                break
            index, _clears, spliced_args, spliced_words, unknown = textread._take_options(name, tail_args or [None] * len(tail), tail)
            if unknown or index >= len(spliced_words) or spliced_words[index] is None:  # no command behind it that is known: the tool is looked for
                found = _loose_inner("", spliced_words, 0)
                if found is not None:
                    rest = spliced_args if tail_args is not None else None
                    self._handed(source, spliced_words, rest, found[0], line, text)
                return
            name = textread.base_name(spliced_words[index])
            tail = spliced_words[index + 1:]
            tail_args = spliced_args[index + 1:] if tail_args is not None else None
        inner = _tool(name, tail)
        if inner is not None:
            self._tool_words(source, name, inner, tail, tail_args, line, text)
        else:  # an unknown command may run a package tool among its words (add-only): the first one named is read
            found = _loose_inner("", tail, 0)
            if found is not None:
                self._handed(source, tail, tail_args, found[0], line, text)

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
                self.report(source.path, line, environment.header_text(_unit_of(source, "bash", node)), why)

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
                and (len(operands) >= (3 if cmd.unknown else 2) or _fed(node, resolve, environment.aids_of(source).index)):
            self.report(source.path, line, text, "package source set from a value the scanner cannot resolve")

    def _flags(self, source: textmap.Source, tool: str, words: list[str | None], line: int, text: str,
               args: list[Any] | None = None, own: int = 0) -> None:
        """The source and integrity flags among `words` of one command of `tool`; the value is the attached one, or the next word, and a
        word taken as the value of a flag is never read as a flag itself (K1). A word that holds an expansion has no value, but its
        literal prefix may name a flag (`--registry=$R`, `-i"$U"`): the value is then unresolved, never a pass (S14). The first `own`
        words are the interpreter's or the runner's, not the tool's letters (P2, K8)."""
        taken = -1  # the index of the word that is the value of the flag before it
        # the include-flag exemption of `_glob_flag` holds only when no other word of the command is a source flag or a URL
        alone = not any(w is not None and ("://" in w or (h := _flag(tool, w, True)) is not None
                                           and not (tool == "any" and h[0] == "source" and h[1] in ANY_URL_ONLY))
                        for w in words)
        for index, word in enumerate(words):
            if index == taken:
                continue
            unresolved = False
            if word is not None:
                hit = _flag(tool, word, index >= own)
            elif args is not None and (prefix := _prefix(args[index])):
                hit = _flag(tool, prefix, index >= own)
                unresolved = hit is not None
            else:
                hit = None
            if hit is None and word is None and args is not None \
                    and (glob := _glob_flag(tool, args[index], index >= own, alone, self.new(source, line))) is not None:
                hit, unresolved = glob, True  # P5, K9: a glob or brace word that could expand to a source flag
            if hit is None:
                continue
            kind, name, attached = hit
            following = words[index + 1] if index + 1 < len(words) else ""
            takes = False  # whether the next word is this flag's value: it is skipped only once the hit is accepted (C4)
            if unresolved or kind == "strict-ssl" and attached == "":  # C8: an empty value is not one the scanner can read
                value_known, value = True, None
            elif attached:
                value_known, value = True, attached
            elif kind == "strict-ssl" and following is not None and following.lower() not in _BOOLEANS:
                value_known, value = True, "true"  # a bare `--strict-ssl` is on: the next word is no value but an operand
            elif index + 1 < len(words):
                value_known, value = True, words[index + 1]
                takes = kind in ("source", "trust", "pip-args", "valued", "strict-ssl") or name == "--allow-insecure-host"
            else:
                value_known, value = False, None
            if kind == "valued":
                taken = index + 1 if takes else taken
                continue
            if tool == "any" and kind == "source" and name in ANY_URL_ONLY and not (value is not None and "://" in value):
                continue  # `$CMD -f file`, `$CMD --source x`: a flag of another tool unless its value is a URL; its next word is read again
            if takes:  # C4: a discarded hit never eats the next word (`$CMD -f --index-url URL`)
                taken = index + 1
            if kind == "source":
                why = judge(value if value_known else "", self.sources, self.accepted, line=True, scoped=name.startswith("--@"))
            elif kind == "strict-ssl":  # K6: on only when literally true or 1; any other value is off or unresolved
                if value is None:
                    why = "integrity check turned off: --strict-ssl from a value the scanner cannot resolve"
                else:
                    why = None if value.strip().lower() in ("true", "1") else f"integrity check turned off: {name}"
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
        piped = _piped_content(node, resolve, environment.aids_of(source).index)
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
        if key == "strict-ssl":  # K6: on only when literally true or 1; any other value is off or unresolved
            why = None if value is not None and value.lower() in ("true", "1") else "integrity check turned off: " + key
        elif key == "enableStrictSsl":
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
        shown = environment.header_text(_unit_of(source, "bash", node))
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
                held = self._cat(source, cmd, _fed(body, resolve, environment.aids_of(source).index) or _fed(node, resolve, environment.aids_of(source).index))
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

    def _cat(self, source: textmap.Source, cmd: textread.Cmd | None, fed: bool = False) -> str | None:
        """K5: the text `cat FILE...` writes when every FILE is one the package ships, None for any other command and for a file it does not
        hold. None (so U) too when any of that is unknown: an operand `-`, `/dev/stdin` or `/dev/fd/N`, input that is piped or a
        here-document (`fed`), an option `cat` does not have, or a word the scanner cannot resolve. Only `cat`'s own options are
        stripped, and `--` ends them."""
        if cmd is None or cmd.unknown or cmd.name != "cat" or fed:
            return None
        operands: list[str | None] = []
        options = True
        for word in _spelled(cmd):
            if word is not None and options and word == "--":
                options = False
            elif word is not None and options and word.startswith("-") and word != "-":
                if word.startswith("--") and word not in _CAT_LONG or not word.startswith("--") and not set(word[1:]) <= _CAT_SHORT:
                    return None
            elif word is None or word == "-" or word == "/dev/stdin" or word.startswith(("/dev/fd/", "/proc/self/fd/")):
                return None
            else:
                operands.append(word)
        held = [self.shipped(source.path, word) for word in operands if word is not None]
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
                elif kind == "strict":  # K6: npm's strict-ssl is on only when literally true or 1
                    why = None if match.group("value").lower() in ("true", "1") else "integrity check turned off: strict-ssl"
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
        try:
            _read(reader, source)
        except RecursionError:  # a nesting the interpreter cannot follow: what the reader did not reach is unknown (U), not a crash
            reader.report(source.path, source.first_line, "(nesting too deep to read)", "the text nests too deeply for the reader")
    for unit in package.text_files:
        name = unit.path.rsplit("/", 1)[-1].rsplit(package_separator(), 1)[-1]
        if name.lower() in SOURCE_FILES and name.lower() not in ("config", "config.toml") or re.match(r"^requirements.*\.txt$", name, re.I) \
                or (name.lower() in ("config", "config.toml") and "/.cargo/" in "/" + unit.path) \
                or (name.lower() == "config" and "/.bundle/" in "/" + unit.path):
            try:
                reader.content("\n".join(unit.lines), unit.path, 1, "", name)
            except RecursionError:
                reader.report(unit.path, 1, "(nesting too deep to read)", "the text nests too deeply for the reader")
    held = (sorted(reader.found, key=lambda o: (o.path, o.line, o.text, o.evidence)), reader.accepted)
    package.shared["package_sources"] = held
    return held


def _read(reader: _Reader, source: textmap.Source) -> None:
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
                reader.report(source.path, source.line(node), environment.header_text(_unit_of(
                    source, "python" if source.lang == "python" else "javascript", node)), why)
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
        shown = environment.header_text(_unit_of(source, lang, node))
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
    unproven reading (U), never silent (spec 3.4, 3.5). In a reading 1.35.0 added only where a package tool stands as a command or a
    setting the rule lists is assigned (decision 14, `_floor_known`)."""
    if source.meter is not None:  # the line weighs on the clock before it is read (M3)
        source.meter.tick(len(source.text) + 1, source.path)
    if reader.new(source, source.first_line) and not _floor_known(source.text):
        return
    if _LONG_KEY.search(source.text) and _LONG_FAMILY.search(source.text):
        reader.report(source.path, source.first_line, source.text.strip(), "a line too long for the syntax tree names a package source")


# Decision 14: in the floor of a reading 1.35.0 added, a package tool counts where a command stands, or where a setting the rule
# lists is assigned; `echo "uv"`, `[ -f uv.lock ]` and a command whose name the scanner cannot resolve are no package tool. A command
# stands at the start of the line and after `;`, `&`, `|`, `(`, `)`, `{`, `}`, `!`, `$(`, `!=`, a backtick and the words `then`, `do`,
# `else`, `elif`, `if`, `while`, `until` and make's `shell`, behind `NAME=value` words and behind the wrappers the tree reading takes
# off with their options (`textread.SHELL_WRAPPERS`, `sudo -u root`, `timeout 60`); its word may start with `@`, a quote or a
# backslash and may have a directory (`$VENV/bin/pip`). The line is cut into tokens once (review of af8fc16, M3: the regex it
# replaces was quadratic): each token is read once, with at most `_FLOOR_WINDOW` words after a command word.
_FLOOR_TOKEN = re.compile(r"!=|\$\(|[;&|(){}`!]|[^\s;&|(){}`!]+")
_FLOOR_SEPARATORS = frozenset(("!=", "$(", ";", "&", "|", "(", ")", "{", "}", "`", "!"))
_FLOOR_KEYWORDS = frozenset(("then", "do", "else", "elif", "if", "while", "until", "shell"))
_FLOOR_REFERENCE = re.compile(r"\$[({]([A-Za-z_]\w*)[)}]")  # `$(VENV)` and `${VENV}` are one word, `$VENV`
_FLOOR_DEFAULT = re.compile(r"\$\{[A-Za-z_]\w*:?[-=]([^{}$`\s]*)\}")  # `${PIP:-pip}` is read as its default, as the tree reads it
_FLOOR_WINDOW = 32  # the words after a command word read for its options, a wrapper's or an interpreter's
_FLOOR_SETTING = re.compile(r"(?i)\b(?:PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|npm_config_registry|NODE_TLS_REJECT_UNAUTHORIZED|"
                            r"YARN_NPM_REGISTRY_SERVER)\s*=")


def _floor_word(token: str) -> str:
    return token.lstrip("@\"'\\").rstrip("\"'")


def _floor_name(word: str) -> str:
    """The command a word names in the floor, in any case and without a Windows suffix (`PIP`, `Pip.exe`, `Npm.cmd`), as the regex
    of 1.35.0's first floor test read it (security review of the floor commit)."""
    return re.sub(r"\.(?:exe|cmd|bat)$", "", textread.base_name(word).lower())


_PYTHON_VALUES = frozenset(("-W", "-X", "-Q", "-c", "--check-hash-based-pycs"))


def _floor_options_only(rest: list[str | None]) -> bool:
    """Whether every word of a cut window is an option of an interpreter or its value: the `-m pip` may stand past the window."""
    index = 0
    while index < len(rest):
        word = rest[index]
        if word is None or not word.startswith("-"):
            return False
        index += 2 if word in _PYTHON_VALUES else 1
    return True


def _floor_tool(name: str, rest: list[str | None], cut: bool = False) -> bool:
    """Whether the command `name` with the words `rest` after it is a package tool, its wrappers taken off as the tree reading takes
    them off (`textread._take_options`); behind a wrapper option the reading does not know, any word that names a package tool.
    `cut`: the window ended before the command did. When the wrapper reading or an interpreter's options reach the end of a cut
    window, the command is not found yet and the line is kept as one a package tool may stand on (fail closed, second review of
    the floor commit): scanning on to the separator for every word would be quadratic again."""
    for _depth in range(textread._WRAPPER_DEPTH):
        if name not in textread.SHELL_WRAPPERS:
            if _tool(name, rest) is not None:
                return True
            return cut and PYTHON_WORD.match(name) is not None and _floor_options_only(rest)
        index, _clears, _args, spliced, unknown = textread._take_options(name, [None] * len(rest), rest)
        if unknown:
            lowered = [_floor_name(w) if w is not None and not w.startswith("-") else w for w in spliced]
            return _loose_inner("", lowered, 0) is not None or cut
        if index >= len(spliced):
            return cut
        if spliced[index] is None:
            return False
        name, rest = _floor_name(spliced[index]), spliced[index + 1:]
    return cut


def _floor_known(logical: str) -> bool:
    """Decision 14: whether a line the floor of a reading 1.35.0 added reads names a package tool where a command stands, or
    assigns a setting the rule lists."""
    if _FLOOR_SETTING.search(logical) is not None:
        return True
    tokens = _FLOOR_TOKEN.findall(_FLOOR_REFERENCE.sub(r"$\1", _FLOOR_DEFAULT.sub(r"\1", logical)))
    command = True
    for index, token in enumerate(tokens):
        if token in _FLOOR_SEPARATORS:
            command = True
            continue
        if not command:
            continue
        word = _floor_word(token)
        if word.lower() in _FLOOR_KEYWORDS or textread.ASSIGNMENT_WORD.match(word):
            continue
        command = False
        rest: list[str | None] = []
        cut = False
        for after in tokens[index + 1:index + 2 + _FLOOR_WINDOW]:
            if after in _FLOOR_SEPARATORS:
                break
            if len(rest) == _FLOOR_WINDOW:  # a word past the window before the separator: the command may stand there
                cut = True
                break
            rest.append(_floor_word(after))
        if _floor_tool(_floor_name(word), rest, cut):
            return True
    return False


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
                if hit is not None and hit[0] != "valued":  # the one walker `_flag` reads the tokens, as it reads a tree's words (K7)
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
        if reader.new(source, line) and not _floor_known(logical):  # decision 14: there a package tool must stand as a command
            return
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

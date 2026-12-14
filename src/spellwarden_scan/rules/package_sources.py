"""SW-SKL-040 (engine 1.34.0, SR spec 6 and text reading model spec 5): where a skill changes the place packages install from, or
turns off their integrity checks. Reads the claimed places of SR 6.2 on the trees of `textmap.sources` (shell commands, environment
assignments, writes of package-source files, literal commands handed to a process) and in the package-source files a package ships.

The measurement of the labelled sets (M2a) withdrew every reason of SR 6.1 but U, so the rule ships with the one reason **U**: an
occurrence whose host is not accepted (the table below, or the organisation's `package_sources`), whose value one binding does not
resolve, or whose integrity check is turned off, is reported at medium with the shape in its evidence. An accepted host is dropped
and counted for the notice `package_sources_accepted`. Pure: no network, file system or environment; every walk iterative."""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from typing import Any

from spellwarden_scan.agentconfig import UrlParts, url_parts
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
SOURCE_FLAGS = {"-i": "source", "--index-url": "source", "--extra-index-url": "source", "--default-index": "source",
                "--index": "source", "-f": "source", "--find-links": "source", "--registry": "source", "--source": "source",
                "--add-source": "source", "-Source": "source"}
# The flags that name a package source differ by tool: -f is --force in npm and --framework in dotnet, -i is --install-dir in gem.
FAMILY_SOURCE_FLAGS = {
    "pip": frozenset(("-i", "--index-url", "--extra-index-url", "--default-index", "--index", "-f", "--find-links")),
    "npm": frozenset(("--registry",)), "cargo": frozenset(("--index", "--registry")),
    "gem": frozenset(("--source",)), "dotnet": frozenset(("--source", "--add-source", "-Source")),
    "nuget": frozenset(("--source", "--add-source", "-Source")),
}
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
    return None


def accepted_by(sources: tuple[str, ...], parts: UrlParts) -> str | None:
    """The entry of `sources` that accepts the URL `parts`: the same host exactly (never a suffix) and, when the entry has a path,
    a prefix of whole path segments."""
    if parts.scheme != "https":
        return None
    path = parts.path or "/"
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
    parts = url_parts(token)
    host = parts.host if parts is not None else token.split("/", 1)[0].lower()
    return host in RESERVED_HOSTS and host != "localhost" or host.endswith(RESERVED_SUFFIXES)


def _loopback(token: str) -> bool:
    """`loopback_host` (SR 6.5): `localhost`, `127.0.0.0/8`, `::1`."""
    parts = url_parts(token)
    host = parts.host if parts is not None else token.split("/", 1)[0].lower()
    return bool(LOOPBACK.match(host))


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
                  or any(parts.host == host and (path == prefix or path.startswith(prefix + "/")) for host, prefix in ACCEPTED_PATHS))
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


class _Reader:
    """The occurrences of one package: `found` and the `accepted` hosts counted."""

    def __init__(self, sources: tuple[str, ...]) -> None:
        self.sources = sources
        self.found: list[Occurrence] = []
        self.accepted: Counter = Counter()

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
        cmd = textread.shell_command(node, resolve)
        if cmd is None or cmd.name is None:
            return
        words, name = cmd.words, cmd.name
        family = None
        if name in NPM_FAMILY:
            family = "npm"
        elif PIP_FAMILY.match(name) or (PYTHON_WORD.match(name) and "-m" in [w for w in words if w] and "pip" in words):
            family = "pip"
        elif name in ("cargo", "gem", "go", "dotnet", "nuget"):
            family = name
        if family is None:
            return
        plain = [w for w in words if w is not None]
        if family == "npm" and any(w in NEVER_READ for w in plain[:1]) and drop("never_read_subcommand"):
            return
        index = 0
        while index < len(words):
            word = words[index]
            if word is None:
                index += 1
                continue
            flag, _, inline = word.partition("=") if word.startswith("--") else (word, "", "")
            value_known, value = (True, inline) if inline else ((True, words[index + 1]) if index + 1 < len(words) else (False, None))
            if flag in FAMILY_SOURCE_FLAGS.get(family, ()):
                why = judge(value if value_known else "", self.sources, self.accepted, line=True)
                if why is not None:
                    self.report(source.path, line, text, why)
            elif flag in INTEGRITY_FLAGS:
                if flag == "--trusted-host":
                    why = judge(value if value_known else None, self.sources, self.accepted, trust=True)
                else:
                    why = f"integrity check turned off: {flag}"
                if why is not None:
                    self.report(source.path, line, text, why)
            index += 1
        self._config(source, cmd, plain, line, text)

    def _config(self, source: textmap.Source, cmd: textread.Cmd, plain: list[str], line: int, text: str) -> None:
        """`config set KEY VALUE` (npm, pnpm, Yarn, pip), `poetry source add NAME URL`, `gem sources --add URL`, `go env -w K=V`,
        `dotnet nuget add source URL`, `cargo --config source.x.replace-with=...`."""
        name = cmd.name
        rest = [w for w in plain if not w.startswith("-")]
        key, value = None, None
        if "config" in rest and any(w in rest for w in ("set", "c")) or rest[:1] == ["set"] and name in ("npm", "pnpm", "yarn"):
            after = rest[rest.index("set") + 1:] if "set" in rest else []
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
        if body.type == "command":
            cmd = textread.shell_command(body, resolve)
            if cmd is not None and cmd.name in ("echo", "printf"):
                content.append(" ".join(w for w in cmd.words if w is not None and not w.startswith("-")).replace("\\n", "\n"))
        self.content("\n".join(content), source.path, line, environment.header_text(textread.unit_of("bash", node)), target)

    # -- content of a package-source file
    def content(self, text: str, path: str, first: int, shown: str, name: str) -> None:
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
                    self.report(path, first + offset, shown if shown else raw.strip(), why)
                break


def occurrences(package: Any) -> tuple[list[Occurrence], Counter]:
    """`(occurrences, accepted hosts with their counts)` of `package`, kept in `package.shared`: shell trees, Python and JavaScript
    environment writes, the floor's `$env:` and `set` lines, and the package-source files the package ships."""
    held = package.shared.get("package_sources")
    if held is not None:
        return held
    reader = _Reader(tuple(getattr(package, "package_sources", ())))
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
                or (name.lower() in ("config", "config.toml") and "/.cargo/" in "/" + unit.path):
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


# the flags of the tables of this rule, read on a line of an error region (`-f` is left out: it is too common a flag to name a source)
_REGION_FLAG = re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(flag) for flag in (*SOURCE_FLAGS, *INTEGRITY_FLAGS) if flag != "-f")
                          + r")(?![\w-])")


def _region(reader: _Reader, source: textmap.Source, seen: set[int]) -> None:
    """Spec 3.5: the error and missing regions of a tree are read by the floor, one logical line (joined at a backslash) at a time:
    a package manager and a source or integrity key on it is reported as an unproven reading (U), never silent. A line the tree
    already reported is not reported twice."""
    every = source.lines()  # a tree's rows are those of the cleaned text
    for first, last in textread.error_rows("python" if source.lang == "python" else "bash" if source.lang == "bash" else "javascript",
                                           source.root, source.meter, source.path):
        pending: list[str] = []
        start = first
        for number in range(first, min(last, len(every) - 1) + 1):
            if not pending:
                start = number
            if every[number].rstrip().endswith("\\"):
                pending.append(every[number].rstrip()[:-1])
                continue
            pending.append(every[number])
            logical = " ".join(pending)
            pending = []
            line = source.first_line + start
            if line not in seen and (_LONG_KEY.search(logical) or _REGION_FLAG.search(logical)) and _LONG_FAMILY.search(logical):
                seen.add(line)
                reader.report(source.path, line, logical.strip(), "a region the syntax tree could not read names a package source")


def notice_text(accepted: Counter) -> str:
    """The text of the notice `package_sources_accepted`: each accepted host with its count."""
    return "Package sources accepted by the package_sources setting or the engine's list: " + ", ".join(
        f"{host} ({count})" for host, count in sorted(accepted.items()))

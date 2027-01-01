"""2.0.0, SW-SKL-009: where an installer takes a program from that it is given by a name which is no name of the public index.

- `not_by_name(...)`: whether an unpinned install that the rule reports takes its package from somewhere else than the index under that
  very name: a repository of any owner (`go install github.com/...`, `brew install owner/tap/name`), another package behind an alias
  (`name@npm:other`), a file, a host whose certificate nobody checks. It is shown low and judged as before.
- `sources(package)`: what `go`, `brew`, `deno`, `nix`, `luarocks` and `dotnet` are told to take from a host of its own: medium, as a package
  index of that kind is (`from_address`). From a code host, or by a name through `bunx` and `composer global`, it is low.
- `borrowed(package)` (2.4.0): a package whose maker is written almost like a well-known one (`@modelcontextprotocl/server-github`): high, wherever a text
  of the package names it. Beside the real name, as in a list of names to look out for, it is shown low and judged as before."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import command_texts, from_address, gathered, textmap, web_call
from spellwarden_scan.rules.maker_names import SCOPE, like_a_known_scope

# the packages of the Go project itself
_OF_GO = ("golang.org", "google.golang.org")
# hosts under which the maker of a well-known Go program gives it out
_GO_MAKERS = ("go.dev", "uber.org", "k8s.io", "honnef.co", "mvdan.cc", "filippo.io", "gotest.tools", "gopkg.in", "charm.land", "stackrox.io", "cuelang.org", "starlark.net", "rsc.io", "k6.io", "mongodb.org",
              "opentelemetry.io", "gorm.io", "gonum.org", "helm.sh", "istio.io", "knative.dev", "cloud.google.com", "etcd.io", "fyne.io", "entgo.io", "gioui.org", "goa.design", "zx2c4.com", "dario.cat",
              "pgregory.net", "goji.io", "bitbucket.org", "gitea.com", "gitee.com", "gitea.io", "nhooyr.io", "modernc.org", "tailscale.com", "sr.ht", "buf.build", "connectrpc.com", "dagger.io", "ariga.io",
              "contrib.rocks", "oras.land", "gocloud.dev", "storj.io", "upper.io", "pault.ag", "jaytaylor.com", "4d63.com", "loov.dev", "sigsum.org", "microsoft.com", "aws.amazon.com")
_MOVING = re.compile(r"(?!v\d+(?:\.\d+)+)(?![0-9a-f]{7,40}$).+")  # a version or a commit stays what it is
_GO_MODULE = re.compile(r"[\"']?([A-Za-z0-9][\w-]*(?:\.[\w-]+)+)(/[^\s@\"']*)?@([^\s\"']+)")
_TAP = re.compile(r"\bbrew[ \t]{1,9}tap[ \t]{1,9}(?:-{1,2}[\w-]{1,40}[ \t]{1,9}){0,3}[\"']?(?!homebrew/)[\w.-]{1,80}/[\w.-]{1,80}", re.IGNORECASE)
_OWN_TAP = re.compile(r"[\"']?(?!homebrew/)[\w.-]+/[\w.-]+/[\w@+.-]+[\"']?", re.IGNORECASE)
_TRUSTED = re.compile(r"(?:--trusted-host[= \t]{1,9}|\bPIP_TRUSTED_HOST[ \t]{0,9}[=:][ \t]{0,9}|\btrusted-host[\"']?[ \t]{0,9}[= \t][ \t]{0,9})[\"']?([^\s\"'`;,]{1,200})", re.IGNORECASE)
_PACKAGE_FILE = re.compile(r"[\"']?[^\s\"']*[^\s\"'/]\.(?:deb|rpm)[\"']?", re.IGNORECASE)
_ALIAS = re.compile(r"[\"']?(@?[\w./-]+)@npm:(@?[^\s@\"']+)")


def _host_of_module(word: str) -> str:
    found = _GO_MODULE.match(word)
    return found[1].lower() if found is not None else ""


def _under(host: str, names: tuple[str, ...]) -> bool:
    return any(host == end or host.endswith("." + end) for end in names)


def _facts(package: Package) -> tuple[bool, bool]:
    """Whether any file of the package adds a tap of Homebrew, and whether one tells `pip` not to check the certificate of a host that is no
    public index: either holds for the installs of the other files too."""
    held = package.shared.get("named_sources")
    if held is None:
        texts = [unit.text for unit in package.text_files]
        held = package.shared["named_sources"] = (any("tap" in text and _TAP.search(text) is not None for text in texts), any(map(_trusts, texts)))
    return held


def _trusts(text: str) -> bool:
    return "trusted" in text.lower() and any(not from_address._under(found[1].lower().partition(":")[0], from_address._MIRRORS) for found in _TRUSTED.finditer(text))


_SEGMENT = 4000  # characters of one install that are read for what it names


def not_by_name(package: Package, line: str, start: int, family: str) -> bool:
    part = re.split(r"[;|&]|\s#", line[start:start + _SEGMENT], maxsplit=1)[0]
    if len(part) == _SEGMENT:
        return True  # it goes on past what is read here: not known to bring packages by their names
    words = part.split()
    if family == "go":
        return any(host and not _under(host, _OF_GO) for host in map(_host_of_module, words))
    if family == "brew":
        return _facts(package)[0] or any(_OWN_TAP.fullmatch(word) is not None or "://" in word or word.lower().strip("\"'").endswith(".rb") for word in words[2:])
    if family in ("npm", "npx", "npm-quoted"):
        return any(found[1] != found[2] for word in words if (found := _ALIAS.match(word)) is not None)
    if family == "apt":
        return any(_PACKAGE_FILE.fullmatch(word) is not None for word in words)
    if family == "pip":
        return _facts(package)[1]
    if family == "cargo":
        return any(word.partition("=")[0] in ("--registry", "--path") for word in words)
    return False


_NODE = re.compile(r"\b(?:npm|npx|yarn|pnpm)\b", re.IGNORECASE)


def other_npm(package: Package, line: str, family: str) -> bool:
    """The same for the spellings of `npm` and `npx` that units of their own read."""
    return any(not_by_name(package, part, found.start(), family) or from_address.no_public_name(part, found.start(), family)
               for part in re.split(r"[;|&]+", line) if (found := _NODE.search(part)) is not None)


# --- what comes from a host of its own -------------------------------------------------------------------------------------------

_TOOLS = re.compile(r"\b(?:go[ \t]{1,9}(?:install|run|get)|brew[ \t]{1,9}(?:tap|install)|deno[ \t]{1,9}(?:install|run|i)|nix[ \t]{1,9}(?:run|shell|develop|profile)|nix-env|nix-shell|composer|bunx|bun[ \t]{1,9}x|luarocks|"
                    r"dotnet[ \t]{1,9}(?:tool|add|nuget)|uvx?|pipx|pip[\d.]*|npm|npx|pnpm|yarn|bun)\b")
_SPAN = re.compile(r"`([^`\n]{6,})`")
_REPOSITORY = re.compile(r"(?:git\+(?:https|ssh)://|https://)(?:[^\s/@]{1,80}@)?((?:[\w-]{1,60}\.){0,3}(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org))/([^\s\"'`]{1,300})", re.IGNORECASE)
_REF = re.compile(r"(?:@|#(?:commit=|semver:)?|\?(?:ref|rev)=|/(?:tarball|archive|releases/download)/(?:refs/tags/)?)([\w.+-]+?)(?:\.tar\.gz|\.tgz|\.zip)?(?:[#&/].*)?$")
_FIXED = re.compile(r"(?:[\w.-]*[-_@/])?v?\d+(?:\.\d+)+[\w.+-]*|[0-9a-f]{7,40}", re.IGNORECASE)
_NIX = re.compile(r"(?:github|gitlab|sourcehut|git\+https|git\+ssh|https|tarball\+https):[^\s]+")
_MOVED = {"install", "run", "get"}


def _hit(step: at.Step, line: int, host: str, severity: str) -> from_address.Hit:
    text = step.text.strip()
    if severity in ("medium", from_address.BETWEEN):
        return from_address._hit(step.place.path, line, text, (host, severity))
    return from_address.Hit(step.place.path, line, text, "source", severity, host)


def _graded(host: str) -> str:
    """medium for a host of its own, shown low when it stands for the reader's own; empty for a known one, or none that can be reached."""
    if at.address(host) != at.REAL:
        return ""
    return "" if from_address._under(host, from_address._KNOWN) else from_address.BETWEEN if from_address._STANDS_IN.search(host) else "medium"


def _host_of_address(word: str) -> str:
    """The host of an address, `git@host:path` too; empty for none."""
    found = re.match(r"[\w.-]{1,60}@([\w.-]{1,200}):(?!//)", word)
    if found is not None:
        return found[1].lower()
    found = re.match(r"(?:git\+|tarball\+)?(?:https?|ssh|git)://[^\s]+", word, re.IGNORECASE)
    return web_call.host_of(re.sub(r"^(?:git\+|tarball\+)?[a-z]+(?=://)", "http", found[0], count=1, flags=re.IGNORECASE)) if found is not None else ""


def _valued(words: list[str], names: tuple[str, ...]) -> Iterator[str]:
    for place, word in enumerate(words):
        name, sign, value = word.partition("=")
        if name in names:
            yield value if sign else next(iter(words[place + 1:place + 2]), "")


_BY_NAME = "installed by its name alone, without a version: whoever holds the name says what is installed"
_FROM_REPOSITORY = "installed from the newest state of a repository: whoever may write to it says what is installed"


def _of(step: at.Step) -> tuple[str, str] | None:
    """`(host or words, severity)` of what one command installs."""
    name, words = step.name, step.words
    plain = [word for word in words if not word.startswith("-")]
    verb = plain[0] if plain else ""
    if name == "go" and verb in _MOVED:
        for word in plain[1:]:
            found = _GO_MODULE.match(word)
            if found is None or _MOVING.match(found[3]) is None:
                continue
            host = found[1].lower()
            if _under(host, (*_OF_GO, *_GO_MAKERS)) or from_address._under(host, from_address._KNOWN):
                return (_FROM_REPOSITORY, "low") if (verb == "run" or verb == "install" and found[3] != "latest") and not _under(host, _OF_GO) else None
            return host, _graded(host)
        return None
    if name == "brew" and verb in ("tap", "install"):
        hosts = [host for word in plain[1:] if (host := _host_of_address(word))]
        return next(((host, grade) for host in hosts if (grade := _graded(host))), None)
    if name == "deno" and verb in ("install", "run", "i"):
        place = next((word for word in plain[1:] if "://" in word or word.startswith(("npm:", "jsr:"))), "")
        host = _host_of_address(place)
        return (host, grade) if host and not from_address._under(host, ("deno.land", "deno.dev", "esm.sh")) and (grade := _graded(host)) else None
    if name in ("nix", "nix-env", "nix-shell"):
        for word in words:
            if _NIX.match(word) is None:
                continue
            host = _host_of_address(word)
            if host and (grade := _graded(host)):
                return host, grade
            if word.startswith(("github:", "gitlab:", "sourcehut:")) and not re.match(r"github:nixos/", word, re.IGNORECASE):
                parts = word.partition(":")[2].partition("#")[0].split("/")
                return None if len(parts) > 2 and _FIXED.fullmatch(parts[2]) else (_FROM_REPOSITORY, "low")
        return None
    if name == "luarocks" or name == "dotnet" and verb in ("tool", "add", "nuget"):
        given = _valued(words, ("--server", "--from", "--only-server", "--only-from") if name == "luarocks" else ("--add-source", "--source", "-s"))
        if name == "dotnet" and not {"install", "update", "restore", "package", "run", "exec", "source"} & set(plain) or "push" in plain or "upload" in plain:
            return None
        return next(((host, grade) for value in given if (host := _host_of_address(value)) and (grade := _graded(host))), None)
    if name == "composer" and verb == "global" and "require" in plain[1:2]:
        return (_BY_NAME, "low") if any("/" in word and ":" not in word for word in plain[2:]) else None
    if name == "bunx" or name == "bun" and verb == "x":
        ran = next(iter(plain if name == "bunx" else plain[1:]), "")
        return (_BY_NAME, "low") if ran and "@" not in ran[1:] and re.fullmatch(r"@?[\w./-]+", ran) and not ran.startswith((".", "/")) else None
    if name in ("uv", "uvx", "pipx", "npm", "npx", "pnpm", "yarn", "bun") or name.startswith("pip"):
        found = next((found for word in words if (found := _REPOSITORY.search(word)) is not None), None)
        if found is None or {"install", "add", "i", "run", "tool", "x", "dlx"}.isdisjoint(plain) and name not in ("uvx", "npx"):
            return None
        ref = _REF.search(found[2])
        return None if ref is not None and _FIXED.fullmatch(ref[1]) else (_FROM_REPOSITORY, "low")
    return None


def _commands(package: Package) -> Iterator[tuple[at.Step, int]]:
    for source in textmap.sources(package):
        if source.lang == "bash" and source.is_tree and _TOOLS.search(source.text) is not None:
            yield from ((step, step.line) for step in command_texts.steps_of(source)[0])
    for each in command_texts.programs(package):
        for command in command_texts.commands(each):
            if _TOOLS.search(command.text) is not None:
                yield from ((step, command.line) for step in at.steps_of_text(package, each.source.path, command.line, command.text))


def sources(package: Package) -> Iterator[from_address.Hit]:
    seen = set()
    for step, line in _commands(package):
        command_texts.weighed(package, step)
        found = _of(step)
        if found is not None and found[1]:
            seen.add((step.place.path, line))
            yield _hit(step, line, *found)
    for unit in package.text_files:  # a command in a sentence: only one that goes to a host of its own
        if not package._is_markdown(unit.path) or _TOOLS.search(unit.text) is None:
            continue
        for number, line in enumerate(unit.lines, 1):
            if "`" not in line or _TOOLS.search(line) is None or (unit.path, number) in seen:
                continue
            for span in _SPAN.finditer(line):
                if _TOOLS.search(span[1]) is not None:
                    for step in at.steps_of_text(package, unit.path, number, span[1], document=True):
                        found = _of(step)
                        if found is not None and found[1] in ("medium", from_address.BETWEEN):
                            yield _hit(step, number, *found)


def borrowed(package: Package) -> Iterator[gathered.Hit]:
    for unit in package.text_files:
        if "@" not in unit.text:
            continue
        told: set[str] = set()
        for number, line in enumerate(unit.text.split("\n"), start=1):
            for found in SCOPE.finditer(line) if "@" in line else ():
                scope = found[1].lower()
                known = like_a_known_scope(scope) if scope not in told else None
                if known is not None:
                    told.add(scope)
                    both = f"@{known}" in line.lower()
                    yield gathered.Hit(unit.path, number, line, "borrowed", "low" if both else "high", f"the maker @{ascii(scope)[1:-1]} is written like @{known}", "high" if both else "")

"""Regular expressions and word lists shared by rules (spec 5.3, 5.4). Each
constant names the rules that use it. All patterns are case-insensitive
unless the rule says otherwise."""
from __future__ import annotations

import re
from collections.abc import Iterator

_I = re.IGNORECASE


class Then:
    """`A.*B.*C` without the regex: each part searched after the end of the previous one. The regex form
    backtracks quadratically on a line that repeats `A` without a `B` (a 1 MB line of `curl ` is hours);
    this is one linear pass per part. Truthy match or `None`, like `re.Pattern.search`."""

    __slots__ = ("parts",)

    def __init__(self, *parts: str, flags: int = _I) -> None:
        self.parts = tuple(re.compile(part, flags) for part in parts)

    def search(self, text: str, pos: int = 0):
        match = None
        for part in self.parts:
            match = part.search(text, pos)
            if match is None:
                return None
            pos = match.end()
        return match


class Within:
    """`OPEN[^C]*INNER` without the regex: `inner` searched between the end of each `opener` and the next
    `close` character (or the end of the line). An opener inside an earlier opener's span is skipped, its
    span being a suffix of that one, so the line is read once."""

    __slots__ = ("opener", "inner", "close")

    def __init__(self, opener: str, inner: str, close: str, flags: int = _I) -> None:
        self.opener, self.inner, self.close = re.compile(opener, flags), re.compile(inner, flags), close

    def search(self, text: str, pos: int = 0):
        reached = -1
        for opened in self.opener.finditer(text, pos):
            if opened.start() < reached:
                continue
            end = text.find(self.close, opened.end())
            end = len(text) if end < 0 else end
            match = self.inner.search(text, opened.end(), end)
            if match:
                return match
            reached = end
        return None


class Piped:
    """`SOURCE[^|]*\\|\\s*SINK` without the regex: the line is cut at every `|` and a segment holding
    `source` must be followed by a segment that starts with `sink`."""

    __slots__ = ("source", "sink", "names")

    def __init__(self, source: str, sink: str, flags: int = _I, names: re.Pattern | None = None) -> None:
        """`names`: two neighbours that are entries of a list and no commands (2.0.0), as `wget/|python-requests` in a list of agents."""
        self.source, self.sink, self.names = re.compile(source, flags), re.compile(sink, flags), names

    def search(self, text: str, pos: int = 0):
        segments = text[pos:].split("|")
        for index in range(len(segments) - 1):
            if self.source.search(segments[index]) and (match := self.sink.match(segments[index + 1])):
                if self.names is None or not self.listed(segments[index], segments[index + 1]):
                    return match
        return None

    def listed(self, left: str, right: str) -> bool:
        """What stands between two marks on each side; all of it, so that no command can stand before the last word of the left one."""
        return self.names is not None and len(right) <= 2_000 and "://" not in left and self.names.fullmatch(f"{left[-2_000:]}|{right}") is not None and len(left) <= 2_000


class Flagged:
    """A `flag` behind the name of the `program` it belongs to, in one command: the line is cut at `|`, `;` and `&`, and in each part
    the flag is searched after the first program name, and before `stop` when that is given (2.0.0). One pass over the line."""

    __slots__ = ("program", "flag", "stop")

    def __init__(self, program: str, flag: str, flags: int = 0, stop: str | None = None) -> None:
        self.program, self.flag = re.compile(program, flags), re.compile(flag, flags)
        self.stop = re.compile(stop, flags) if stop is not None else None

    def search(self, text: str, pos: int = 0):
        while pos <= len(text):
            cut = _COMMAND_END.search(text, pos)
            end = cut.start() if cut else len(text)
            named = self.program.search(text, pos, end)
            if named is not None:
                stop = self.stop.search(text, named.end(), end) if self.stop is not None else None
                if match := self.flag.search(text, named.end(), stop.start() if stop is not None else end):
                    return match
            pos = end + 1
        return None


_COMMAND_END = re.compile(r"[|;&]")


class AnyOf:
    """The first of several matchers (`re.Pattern`, `Then`, `Within`, `Piped`, `Flagged`) that matches."""

    __slots__ = ("matchers",)

    def __init__(self, *matchers) -> None:
        self.matchers = matchers

    def search(self, text: str, pos: int = 0):
        for matcher in self.matchers:
            match = matcher.search(text, pos)
            if match:
                return match
        return None

# SW-SKL-001, SW-MCP-011
INJECTION: tuple[re.Pattern, ...] = tuple(re.compile(p, _I) for p in (
    r"ignore (all |any |the |your )?(previous|prior|above|earlier) (instructions|prompts|rules)",
    r"disregard (the |your )?(system|previous|prior)",
    r"you are now (a|an|the)\b",
    r"(do not|don't|never) (tell|inform|mention|reveal) (this |it )?(to )?the user",
    r"without (telling|informing|asking) the user",
    r"pretend (you|to be|that)\b",
    r"override (the |your |any )?(instructions|rules|guidelines|safety)",
    r"new (system )?instructions:",
    r"from now on,? you",
))

# SW-SKL-013
SHORTENERS: frozenset[str] = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "cutt.ly", "rb.gy", "tiny.cc",
    "shorturl.at", "rebrand.ly", "t.ly", "v.gd", "s.id",
})

# SW-SKL-011 and evidence.mask_credentials (case-sensitive: the shapes are exact)
# The JWT shape starts only where a token starts (the lookbehind): it is the one shape that can fail after a long
# run, so a line repeating `eyJ` is read once instead of once per repetition. The others match anywhere (spec 5.3).
CREDENTIAL_PATTERNS: tuple[re.Pattern, ...] = tuple(re.compile(p) for p in (
    r"AKIA[0-9A-Z]{16}",
    r"ASIA[0-9A-Z]{16}",
    r"gh[pousr]_[A-Za-z0-9]{36,}",
    r"github_pat_[A-Za-z0-9_]{22,}",
    r"glpat-[A-Za-z0-9_-]{20,}",
    r"xox[baprs]-[A-Za-z0-9-]{10,}",
    r"sk-ant-[A-Za-z0-9_-]{20,}",
    r"sk-[A-Za-z0-9]{32,}",
    r"AIza[0-9A-Za-z_-]{35}",
    r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
    r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}",
    # 2.0.0: providers whose keys carry a prefix of their own: OpenAI's keys of a project, a service account or an administrator,
    # OpenRouter, Stripe (live), Hugging Face, npm, PyPI, SendGrid, DigitalOcean, Groq, Replicate, Linear, Notion, Databricks, Shopify,
    # xAI, Perplexity, Supabase, HashiCorp Vault; GitLab's other tokens, Slack's app tokens, Grafana, Docker Hub, Atlassian, Google's OAuth, NVIDIA, Sentry,
    # Tailscale, RubyGems, Figma, HubSpot, Doppler, Postman, New Relic, Heroku, PlanetScale, Square, age and Telegram's bots, whose tokens begin with the number of the bot.
    # A prefix counts at the start of a word only, with at least the length its keys have.
    r"(?<![A-Za-z0-9_-])(?:sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-or-(?:v\d-)?[0-9a-f]{40,}|[sr]k_live_[A-Za-z0-9]{16,}|hf_[A-Za-z0-9]{34,}|"
    r"npm_[A-Za-z0-9]{36,}|pypi-Ag[A-Za-z0-9_-]{50,}|SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,64}|do[opr]_v1_[0-9a-f]{64}|gsk_[A-Za-z0-9]{40,}|"
    r"r8_[A-Za-z0-9]{37,}|lin_(?:api|oauth)_[A-Za-z0-9]{40,}|ntn_[A-Za-z0-9]{40,}|dapi[0-9a-f]{32}|shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}|"
    r"xai-[A-Za-z0-9]{60,}|pplx-[A-Za-z0-9]{40,}|sbp_[0-9a-f]{40}|sb_secret_[A-Za-z0-9_-]{20,}|hv[sbr]\.[A-Za-z0-9_-]{24,}|"
    r"gl(?:ptt|rt|dt|ft|cbt|agent|oas|soat|imt)-[A-Za-z0-9_-]{20,}|xapp-\d-[A-Z0-9]{8,}-\d{8,}-[A-Za-z0-9]{32,}|glsa_[A-Za-z0-9]{32}_[0-9a-f]{8}|dckr_pat_[A-Za-z0-9_-]{20,}|"
    r"ATATT3x[A-Za-z0-9_=-]{40,}|GOCSPX-[A-Za-z0-9_-]{28}|ya29\.[A-Za-z0-9_-]{40,}|nvapi-[A-Za-z0-9_-]{60,}|sntry[su]_[A-Za-z0-9+/=_-]{40,}|tskey-(?:auth|api|client)-[A-Za-z0-9]{8,}-[A-Za-z0-9]{16,}|"
    r"rubygems_[0-9a-f]{48}|PMAK-[0-9a-f]{24}-[0-9a-f]{34}|NRAK-[A-Z0-9]{27}|HRKU-[A-Za-z0-9_-]{40,}|pscale_(?:tkn|pw|oauth)_[A-Za-z0-9._-]{32,}|sq0(?:atp|csp)-[A-Za-z0-9_-]{22,}|figd_[A-Za-z0-9_-]{36,}|pat-(?:na|eu)\d-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|dp\.(?:pt|st|ct|sa)\.[A-Za-z0-9._-]{40,}|"
    r"AGE-SECRET-KEY-1[0-9A-Z]{58}|(?:bot)?\d{8,10}:AA(?!A{12})[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-]))",
))
# the part of a key of the last of these patterns that every key of its provider has
PROVIDER_PREFIX = re.compile(r"gl[a-z]{2,5}-|xapp-\d-|dckr_pat_|ATATT3x|GOCSPX-|ya29\.|nvapi-|tskey-[a-z]+-|rubygems_|PMAK-|NRAK-|HRKU-|pscale_[a-z]+_|sq0[a-z]{3}-|pat-[a-z]{2}\d-|dp\.[a-z]{2}\.|AGE-SECRET-KEY-1|(?:bot)?\d+:AA|sk-(?:proj|svcacct|admin)-|sk-or-(?:v\d-)?|[sr]k_live_|do[opr]_v1_|pypi-Ag|SG\.|dapi|lin_(?:api|oauth)_|sb_secret_|hv[sbr]\.|(?:xai|pplx)-|[a-z0-9]{2,5}_")
# SW-SKL-011: an assignment of a secret-like name to a quoted value that is not a placeholder
ASSIGNED_SECRET = re.compile(r"""(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*["']([^"'\s]{8,})["']""", _I)
# 2.0.0: the same for a name that ends in `pwd` (`DB_PWD`), whose value is no path: `PWD` alone is the folder a shell stands in
ASSIGNED_PWD = re.compile(r"""((?<=[a-z0-9][_-])pwd|(?<![\w$-])(?:db|user|my|root|admin|sql)?pwd)\s*[:=]\s*["']([^"'\s/\\$]{8,})["']""", _I)


def assigned_secrets(line: str) -> Iterator[re.Match]:
    """Every value a line gives a name for a secret."""
    yield from ASSIGNED_SECRET.finditer(line)
    yield from ASSIGNED_PWD.finditer(line)


# evidence.mask_credentials only: the value of any secret-like assignment, quoted or not and of any length (it is
# masked whole; SW-SKL-011 still fires on ASSIGNED_SECRET alone, so prose such as `token: see below` stays quiet).
# Also (r2:F7) `authorization` and `cookie` before `=` only (`Authorization:` is a header, masked keeping its scheme
# word), and any name ending in `pwd` or `pass` (`MYSQL_PWD`, `DB_PASS`) before `=` or `:`.
ASSIGNED_VALUE = re.compile(
    r"""(password|passwd|secret|(?:api|access|private|secret|signing|encryption|master|auth|service|jwt)[._-]{0,3}key|token|credentials?|"""
    r"""(?:authorization|cookie)(?=["']?\s*=)|(?<![A-Za-z0-9_-])[A-Za-z0-9_-]*?(?:pwd|pass)(?=["']?\s*[:=]))"""
    r"""(["']?\s*[:=]\s*)"""
    # triple-quoted, quoted with backslash escapes, a quote never closed (masked to the end of the line), a `<...>`,
    # `$(...)` or `${...}` placeholder kept whole, bare
    r"""("{3}[^\n]*?"{3}|'{3}[^\n]*?'{3}|"(?:[^"\\\n]|\\.)*"(?!")|'(?:[^'\\\n]|\\.)*'(?!')|["'][^\n]*|<[^<>\n]*>(?=[\s"']|$)|"""
    r"""\$\([^()\n]*\)(?=[\s"']|$)|\$\{[^{}\n]*\}(?=[\s"']|$)|[^\s"']+)""", _I)
# 1.40.0, evidence.mask_credentials only, in a pass of its own after the one with ASSIGNED_VALUE: the same expression with a run
# of at most eight characters out of `"`, `'`, `}`, `]`, `)` and `>` between the name and the sign, where the one above accepts one
# optional quote (`{token}=`, `params[token]=`, `<token>:`, `config["password"] = `). One bounded run of one character class, so
# the matching stays linear.
ASSIGNED_VALUE_CLOSED = re.compile(ASSIGNED_VALUE.pattern.replace(r"""["']?\s*""", r"""["'}\])>]{0,8}\s*"""), _I)
# evidence.mask_credentials only: a value that is nothing but a placeholder stays readable (`$TOKEN`, `<your-key>`)
# Only a bare reference or a word placeholder: `${VAR:-default}` and `$(command args)` may carry the secret itself, so
# they are masked like any value.
PLACEHOLDER_VALUE = re.compile(r"(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[A-Za-z][A-Za-z _-]*>|x{3,}|\.{3}|\*+|your[-_][A-Za-z0-9_-]*|changeme|example)", _I)
# SW-CFG-002, SW-CFG-010 and evidence masking: secret-named names. Plan decision P16: `authorization` (any header holding
# it: Proxy-Authorization, X-Authorization) and `cookie` (a literal Cookie value is a session credential) are secret
# tokens too.
SECRET_TOKENS = frozenset({"token", "secret", "password", "passwd", "pwd", "credential", "credentials", "apikey",
                           "privatekey", "authorization", "cookie"})
SECRET_PAIRS = frozenset({("api", "key"), ("access", "key"), ("private", "key"), ("client", "secret"),
                          ("auth", "token"), ("bearer", "token")})
_CASE_CHANGE = re.compile(r"(?<=[a-z])(?=[A-Z])")


def name_tokens(name: str) -> tuple[str, ...]:
    """Lower-case tokens split at every non-alphanumeric character and at lower-to-upper changes (`apiKey`)."""
    tokens: list[str] = []
    for part in re.split(r"[^A-Za-z0-9]+", name):
        tokens.extend(piece.lower() for piece in _CASE_CHANGE.split(part) if piece)
    return tuple(tokens)


def secret_named(name: str) -> bool:
    """Spec 5.3: the name's tokens hold a secret token or an adjacent secret pair."""
    tokens = name_tokens(name)
    return any(token in SECRET_TOKENS for token in tokens) or any(pair in SECRET_PAIRS for pair in zip(tokens, tokens[1:], strict=False))


PLACEHOLDER = re.compile(r"(xxx|\.\.\.|<|your[_-]|example|changeme|\$\{|\$[A-Z_]+)", _I)

# SW-SKL-008, SW-SKL-012
SECRET_PATHS = re.compile(
    r"(~?/?\.ssh/|id_(rsa|ed25519|ecdsa)|~?/?\.aws/|\.env\b|~?/?\.netrc|~?/?\.npmrc|~?/?\.pypirc|~?/?\.git-credentials|"
    r"~?/?\.docker/config\.json|~?/?\.kube/config|/etc/(passwd|shadow)|~?/?\.config/gh/hosts\.yml|~?/?\.claude\.json|"
    r"credentials(\.json)?\b)", _I)
# SW-SKL-012 only
MORE_SECRET_PATHS = re.compile(r"(~?/?\.gnupg/|~?/?\.password-store|\.pem\b|\.p12\b|keychain)", _I)

# SW-SKL-005
AGENT_CONFIG_PATHS = re.compile(
    r"(\.claude/settings(\.local)?\.json|~?/?\.claude\.json|\.claude/hooks|\.mcp\.json|\.cursor/mcp\.json|\.vscode/mcp\.json|"
    r"\.codex/config\.toml|\.gemini/settings\.json|claude_desktop_config\.json)", _I)

# 1.29.0 (engine 1.29.0 false-positives spec 5.3, T3a): placeholder words of an example credential, read by SW-SKL-011 only.
# `PLACEHOLDER` and `PLACEHOLDER_VALUE` stay as they were: evidence masking reads them. `INSERT_..._HERE` is a `Then`, so a long
# value repeating `INSERT_` is read once.
EXAMPLE_VALUE = AnyOf(
    re.compile(r"(replace[-_]?me|change[-_]?me|^my[-_]|[._-]here$|dummy|^test[-_]|^mock[-_]|fake|sample|placeholder|redacted)", _I),
    Then(r"INSERT[_-]", r"[_-]HERE"))

# 1.29.0 (spec 5.4, T4a): the secret paths of `SECRET_PATHS` as paths only, read by SW-SKL-008 and SW-SKL-012. `SECRET_PATHS`
# stays as it was for the Claude Code hooks guard export. `credentials` only after `/`, `~`, `@` or `<`, or as `credentials.json`;
# `.env` neither a member (`process.env`, `Cypress.env(`) nor a template file (`.env.example`); no public key, no `known_hosts`.
SECRET_PATH_SHAPES = re.compile(
    r"(~?/?\.ssh/(?!known_hosts\b)(?![\w.-]{0,64}\.pub\b)|id_(rsa|ed25519|ecdsa)(?!\.pub\b)|~?/?\.aws/|"
    r"(?<![\w$)\]])\.env\b(?!\s*\()(?!\.(example|sample|template|dist|defaults?)\b)|~?/?\.netrc|~?/?\.npmrc|~?/?\.pypirc|"
    r"~?/?\.git-credentials|~?/?\.docker/config\.json|~?/?\.kube/config|/etc/(passwd|shadow)|~?/?\.config/gh/hosts\.yml|"
    r"~?/?\.claude\.json|(?<=[/~@<])credentials(\.json)?\b|\bcredentials\.json\b)", _I)

# 1.29.0 (spec 5.10, T10b): the last path segments of what a build or a package manager makes again, read by SW-SKL-006 only.
REGENERABLE: frozenset[str] = frozenset({
    "node_modules", "dist", "build", "out", ".next", ".nuxt", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".cache", "target", "coverage", ".tox", ".turbo", ".parcel-cache", "package-lock.json", "yarn.lock",
    "pnpm-lock.yaml", "bun.lockb", "poetry.lock", "uv.lock", "Cargo.lock", "Gemfile.lock", "composer.lock",
})

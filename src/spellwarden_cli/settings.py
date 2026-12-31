"""`.spellwarden/config.yml` and the flag, environment, file, default
precedence (spec 6.3). Unknown keys are errors; `probe-private` is never a
settings key, so the scanned revision cannot grant itself private probing. The `connected` mapping (O3 spec 6.2) holds
the repository's statement about connected mode: `pack` and `required` have no flag and no environment variable. The `a2a`
mapping (O4 spec 6.2) names the agent cards to check (`cards`), the key file that is the only trust root for their signatures
(`keys`), the remote agents to fetch under `--probe` (`agents`) and, since 1.47.0, the file with the delegation policy
(`policy`), which judges the scan unless the organisation's pack holds a policy of its own; on a pull or merge request `keys`,
`agents` and `policy` are read from the base revision, even under `--config`.
The `preset` key (1.18.0) is one of `presets.PRESETS`, with the flag `--preset` and the variable `SPELLWARDEN_PRESET`; on a pull
or merge request it is read from the base revision with the rest of the file. The `analyze_form` key (2.3.0) is one of
`ANALYZE_FORMS`, with the flag `--analyze-form` and the variable `SPELLWARDEN_ANALYZE_FORM`, and is read as `preset` is."""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from spellwarden_cli import paths, presets, safe_yaml
from spellwarden_cli.report import RECOMMENDED
from spellwarden_scan.glob import glob_match
from spellwarden_scan.relpath import UnsafePath, contain
from spellwarden_scan.rules.agent_settings import MAX_HOSTS, host_problem
from spellwarden_scan.rules.package_sources import MAX_SOURCES, valid_source

CONFIG_PATH = ".spellwarden/config.yml"
FAIL_ON = (RECOMMENDED, "critical", "high", "medium", "low", "never")
ANALYZE_FORMS = ("normal", "short")  # the forms of the model-assisted review, as `analyzer` names them
_KEYS = ("version", "include", "exclude", "fail-on", "probe", "telemetry", "connected", "a2a", "instructions", "preset", "osv",
         "reviewed", "package_sources", "advisories", "model_hosts", "capabilities", "analyze_form", "dependency_folders")
_A2A_KEYS = ("cards", "keys", "agents", "policy")
A2A_MAX_CARDS = 50
A2A_MAX_AGENTS = 20
A2A_AGENT_URL_MAX = 1000  # so that `a2a-agent:<url>` stays within the backend's 1024-character `item` field
A2A_KEYS_MAX = 64 * 1024
A2A_POLICY_MAX = 262_144
_CONNECTED_KEYS = ("pack", "upload", "required")
# A pack id (`baseline` or 32 hex), optionally `@N.N` (O3 spec 6.2).
CONNECTED_PACK_RE = re.compile(r"^(baseline|[0-9a-f]{32})(@[0-9]+\.[0-9]+)?$")
_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off")


class SettingsError(ValueError):
    """Exit 2 with the error code `settings_invalid`; the message names the file (or variable) and the rule.

    1.47.0: `path` is the file at fault where that is not the one the run was given, and `plain` is what the message says after
    the name of the file without a word of that file, None for a refusal that has no such text (`request_a2a`)."""

    def __init__(self, message: str, *, path: str | None = None, plain: str | None = None) -> None:
        super().__init__(message)
        self.path = path
        self.plain = plain


def _own_words(name: str, said: str) -> SettingsError:
    """A refusal whose text holds nothing of the file `name`: numbers, positions and the names of the settings alone."""
    return SettingsError(f"{name}: {said}", plain=said)


@dataclass(frozen=True)
class Flags:
    fail_on: str | None = None
    probe: bool | None = None
    probe_private: bool | None = None
    telemetry: bool | None = None
    upload: bool | None = None  # --upload / --no-upload
    preset: str | None = None  # --preset (1.18.0)
    osv: bool | None = None  # --osv / --no-osv (1.31.0)
    osv_db: str | None = None  # --osv-db DIR (1.31.0)
    reviewed: bool | None = None  # --reviewed / --no-reviewed (1.32.0, reviewed lines spec 2026-12-07 section 5.5)
    package_sources: tuple[str, ...] | None = None  # --package-source URL, repeatable (1.34.0, engine 1.34.0 spec 5)
    advisories_live: bool | None = None  # --advisories-live / --no-advisories-live (1.37.0)
    model_hosts: tuple[str, ...] | None = None  # --model-host HOST, repeatable (2.0.0)
    capabilities: bool | None = None  # --capabilities / --no-capabilities (2.0.0)
    analyze_form: str | None = None  # --analyze-form (2.3.0)
    dependency_folders: bool | None = None  # --dependency-folders / --no-dependency-folders (2.3.0)


@dataclass(frozen=True)
class Connected:
    pack: str | None = None
    upload: bool = True
    required: bool = False


@dataclass(frozen=True)
class A2a:
    """The `a2a` mapping (O4 spec 6.2). `keys_bytes` is the key file as the reader that read `keys` holds it (the base
    revision on a pull or merge request, else the working tree), None when `keys` is set and the file is absent."""
    cards: tuple[str, ...] = ()
    keys: str | None = None
    agents: tuple[str, ...] = ()
    keys_bytes: bytes | None = field(default=None, compare=False, repr=False)
    # 1.47.0: the delegation policy file (`policy`), read as `keys` is but never refused here, because only the scan knows whether
    # the file is used: `policy_bytes` is its content, not parsed, and `policy_problem` says why it could not be read. With
    # `policy` set, both are None only when the revision read does not hold the file
    policy: str | None = None
    policy_bytes: bytes | None = field(default=None, compare=False, repr=False)
    policy_problem: str | None = field(default=None, compare=False, repr=False)
    # 1.47.0, on a request scanned with `--config` only: why the base revision's settings file could not be read, in words that
    # quote nothing of it, and what the `--config` file itself lists, which is not used (`delegation.of_the_config_file`), and
    # whether it names a policy, which is not used either (`delegation.policy_of_the_config_file`)
    base_problem: str | None = field(default=None, compare=False, repr=False)
    config_agents: tuple[str, ...] = field(default=(), compare=False, repr=False)
    config_policy: bool = field(default=False, compare=False, repr=False)


@dataclass(frozen=True)
class Settings:
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    fail_on: str = RECOMMENDED
    probe: bool = False
    probe_private: bool = False
    telemetry: bool = True
    connected: Connected = Connected()
    a2a: A2a = A2a()
    instructions: bool = True  # 1.13.0 (Phase 3 batch 1 spec 10.5): find, lock, scan and report instruction files
    # 1.18.0: the preset (`presets.PRESETS`), None when none is set; where it was set ("flag", "environment" or "file") and how
    # the notice names that place (`presets.origin_of`)
    preset: str | None = None
    preset_source: str | None = None
    preset_origin: str | None = None
    # 1.31.0 (engine 1.31.0 spec 5.1): the online OSV lookup (`--osv`, `SPELLWARDEN_OSV`, the key `osv`; off by default) and the
    # offline database's directory (`--osv-db`, `SPELLWARDEN_OSV_DB`; never a settings key, so the scanned revision cannot choose
    # the database the scan trusts)
    # 1.34.0 (engine 1.34.0 spec 12.2 E3, review M15): `osv` is three-valued, None when nothing says (the organisation's policy
    # may then choose a hosted lookup in a connected run), and `no_osv` is true when `--no-osv` or `SPELLWARDEN_OSV=false` says
    # no (it wins over `--osv`, `--osv-db` and the policy, whichever says it: spec 24, D82 amended; the repository's key `osv:
    # false` does not)
    osv: bool | None = None
    no_osv: bool = False
    osv_db: str | None = None
    # 1.32.0 (reviewed lines spec 2026-12-07 section 5.5): accept the findings of the lines on the shipped list of reviewed lines
    # (`--no-reviewed`, `SPELLWARDEN_REVIEWED=false` or the key `reviewed: false` count them); on by default
    reviewed: bool = True
    # 2.0.0: what each skill can do, in every report (`--capabilities`, `SPELLWARDEN_CAPABILITIES`, the key `capabilities`)
    capabilities: bool = False
    # 2.3.0: read the dependency folders (node_modules, .venv, venv) that the listing leaves out, as ordinary folders
    # (`--dependency-folders`, `SPELLWARDEN_DEPENDENCY_FOLDERS`, the key `dependency_folders`); off by default
    dependency_folders: bool = False
    # 1.34.0 (engine 1.34.0 spec 5): the package sources the organisation accepts for SW-SKL-040, `https://host` or
    # `https://host/path-prefix` each: the flag `--package-source` (repeatable), `SPELLWARDEN_PACKAGE_SOURCES` (comma separated),
    # the key `package_sources` (at most 100 entries), the first that is given, then none
    package_sources: tuple[str, ...] = ()
    # 2.0.0: the hosts the organisation named for its model traffic, which SW-CFG-016 then does not report: `--model-host`
    # (repeatable), `SPELLWARDEN_MODEL_HOSTS` (comma separated), the key `model_hosts` (at most 100), the first that is given
    model_hosts: tuple[str, ...] = ()
    # 1.37.0: read the public advisory feed together with the shipped advisories (`--advisories-live`,
    # `SPELLWARDEN_ADVISORIES_LIVE`, the key `advisories: {live: true}`); off by default. `advisories_live_origin` is which of
    # them switched it on, as the report names it
    advisories_live: bool = False
    advisories_live_origin: str | None = None
    # 2.3.0: the form of the review that `--analyze` asks for (`--analyze-form`, `SPELLWARDEN_ANALYZE_FORM`, the key
    # `analyze_form`); a scan without `--analyze` does not read it
    analyze_form: str = "normal"


def env_bool(value: str | None) -> bool | None:
    if value is None:
        return None
    folded = value.strip().lower()
    if folded in _TRUE:
        return True
    if folded in _FALSE:
        return False
    return None


def load_settings(root: str, *, config: str | None, flags: Flags, env: Mapping[str, str],
                  read: Callable[[str, int], bytes] | None = None,
                  connected_read: Callable[[str, int], bytes] | None = None,
                  connected_credential: bool = False) -> Settings:
    """`config` is the `--config` file (a path chosen by whoever runs the scanner); without it `.spellwarden/config.yml`
    is read, when it exists: through `read(relative, max_bytes)` when given (on a pull or merge request, the base
    revision's file, `ci.revision_source`; spec 6.3, D35), else from the working tree, contained. With `config` and
    `connected_read` (a request: the base revision's reader), `connected.pack` and `connected.required` come from the
    base revision's `.spellwarden/config.yml` and the rest of the settings from `config` (O3 spec 6.2, P47).
    `connected_credential` says a credential (`SPELLWARDEN_ORG` or a key) is present: the base mapping is then
    refused when invalid instead of defaulting (invariant 5)."""
    document, name = _read(root, config, read)
    values = _validate(document, name) if document is not None else {}
    mapping = values.get("connected", {})
    a2a_mapping = values.get("a2a", {})
    named_read = read  # the reader of the files `a2a` names: the one that read the setting
    not_used: dict = {}  # what `A2a` keeps of the base revision's file and the `--config` file for the notices about them
    if config is not None and connected_read is not None:
        base, base_problem = _base_document(root, connected_read, strict=connected_credential)
        base_mapping = _base_connected(base, strict=connected_credential)
        # O4 spec 6.2: on a request the base revision decides the agents, the keys and (1.47.0) the policy, `--config` the cards
        # alone: whatever else the base's mapping holds stays the base's
        not_used = {"base_problem": base_problem, "config_agents": tuple(a2a_mapping.get("agents", ())),
                    "config_policy": "policy" in a2a_mapping}
        a2a_mapping = {**_base_a2a(base), "cards": a2a_mapping.get("cards", [])}
        named_read = connected_read
    else:
        base_mapping = mapping
    fail_on = flags.fail_on or _env_choice(env, "SPELLWARDEN_FAIL_ON") or values.get("fail-on") or RECOMMENDED
    probe = _first(flags.probe, _env_flag(env, "SPELLWARDEN_PROBE"), values.get("probe"), False)
    probe_private = _first(flags.probe_private, _env_flag(env, "SPELLWARDEN_PROBE_PRIVATE"), False)
    # Telemetry is off when any source says so (spec 6.10: "off with any of").
    telemetry_off = (flags.telemetry is False or _env_flag(env, "SPELLWARDEN_TELEMETRY") is False
                     or env_bool(env.get("DO_NOT_TRACK")) is True or values.get("telemetry") is False)
    upload = _first(flags.upload, _env_flag(env, "SPELLWARDEN_UPLOAD"), mapping.get("upload"), True)
    connected = Connected(pack=base_mapping.get("pack"), upload=upload, required=base_mapping.get("required", False))
    keys, policy = a2a_mapping.get("keys"), a2a_mapping.get("policy")
    policy_bytes, policy_problem = _read_policy(root, policy, named_read) if policy else (None, None)
    a2a = A2a(cards=tuple(a2a_mapping.get("cards", ())), keys=keys, agents=tuple(a2a_mapping.get("agents", ())),
              keys_bytes=_read_named(root, "keys", keys, A2A_KEYS_MAX, named_read) if keys else None,
              policy=policy, policy_bytes=policy_bytes, policy_problem=policy_problem, **not_used)
    preset, preset_source = _preset(flags, env, values)
    # 1.34.0 (spec 24, D82 amended, r0:F10): an explicit off wins, privacy first: `--no-osv` or `SPELLWARDEN_OSV=false` beats
    # `--osv` and `SPELLWARDEN_OSV=true` whichever of the two says it, and (`dependencies.choice`) `--osv-db` and the policy
    env_osv = _env_flag(env, "SPELLWARDEN_OSV")
    no_osv = flags.osv is False or env_osv is False
    explicit_osv = False if no_osv else next((value for value in (flags.osv, env_osv) if value is not None), None)
    osv = explicit_osv if explicit_osv is not None else values.get("osv")
    osv_db = flags.osv_db or (env.get("SPELLWARDEN_OSV_DB") or "").strip() or None
    reviewed = _first(flags.reviewed, _env_flag(env, "SPELLWARDEN_REVIEWED"), values.get("reviewed"), True)
    capabilities = _first(flags.capabilities, _env_flag(env, "SPELLWARDEN_CAPABILITIES"), values.get("capabilities"), False)
    analyze_form = (flags.analyze_form or _env_choice(env, "SPELLWARDEN_ANALYZE_FORM", ANALYZE_FORMS)
                    or values.get("analyze_form") or "normal")
    dependency_folders = _first(flags.dependency_folders, _env_flag(env, "SPELLWARDEN_DEPENDENCY_FOLDERS"),
                                values.get("dependency_folders"), False)
    package_sources = _package_sources(flags, env, values)
    model_hosts = _model_hosts(flags, env, values)
    # 1.37.0: as for OSV, `--no-advisories-live` or `SPELLWARDEN_ADVISORIES_LIVE=false` wins, whichever source says on. The key
    # `live: false` only withdraws the file's own yes: a scanned repository cannot switch off what the operator asked for
    env_live = _env_flag(env, "SPELLWARDEN_ADVISORIES_LIVE")
    live_origin = None
    if flags.advisories_live is not False and env_live is not False:
        live_origin = ("--advisories-live" if flags.advisories_live else "SPELLWARDEN_ADVISORIES_LIVE" if env_live
                       else (CONFIG_PATH if config is None else "the --config file") if values.get("advisories", {}).get("live")
                       else None)
    return Settings(include=tuple(values.get("include", ())), exclude=tuple(values.get("exclude", ())),
                    fail_on=fail_on, probe=probe, probe_private=probe_private, telemetry=not telemetry_off,
                    connected=connected, a2a=a2a, instructions=values.get("instructions", True), preset=preset,
                    preset_source=preset_source,
                    preset_origin=presets.origin_of(preset_source, config) if preset_source is not None else None,
                    osv=osv, no_osv=no_osv, osv_db=osv_db, reviewed=reviewed, capabilities=capabilities,
                    dependency_folders=dependency_folders, package_sources=package_sources, model_hosts=model_hosts,
                    advisories_live=live_origin is not None, advisories_live_origin=live_origin,
                    analyze_form=analyze_form)


def _base_document(root: str, read: Callable[[str, int], bytes], *, strict: bool) -> tuple[dict, str | None]:
    """The base revision's settings file as a mapping, `{}` when it is absent or empty, and why it could not be read as one. The
    file is not the operator's choice under `--config` (1.1.1 never read it), so in free mode one that cannot be read or parsed
    gives the defaults rather than refusing a scan (invariant 1), and the reason is a notice of the scan (1.47.0). It is refused
    with a credential present (`strict`), where the defaults would weaken connected mode (invariant 5), and when it seems to name
    a delegation policy: a policy the team wrote must not turn into no policy. A refusal that is new in 1.47.0 (for the policy, or
    for a date that does not exist) says whose file it is; the others are as before."""
    try:
        document, name = _read(root, None, read)
        if document is not None and not isinstance(document, dict):
            raise _own_words(name, "the file must be a mapping with `version: 1`")
    except SettingsError as exc:
        if _may_name_a_policy(read) or (strict and exc.plain == _NOT_BUILT):
            raise _of_the_base(exc) from exc
        if strict:
            raise
        return {}, exc.plain or "the file cannot be used as settings"
    return document or {}, None


def _of_the_base(error: SettingsError) -> SettingsError:
    """`error`, whose text starts with CONFIG_PATH, as one about the base revision's file."""
    return SettingsError(f"the base revision's {error}", path=CONFIG_PATH, plain=error.plain)


def _base_connected(document: dict, *, strict: bool) -> dict:
    """The `connected` mapping alone of the base revision's file, validated on its own: a defect in another key of that file is no
    reason to refuse a scan with `--config`. The defaults must not weaken connected mode (invariant 5): with a credential present
    (`strict`), or when the mapping says `required` with a defect elsewhere in it, the defect is `settings_invalid` as without
    `--config`."""
    mapping = document.get("connected")
    if mapping is None:
        return {}
    try:
        _validate_connected(mapping, CONFIG_PATH)
    except SettingsError:
        if strict or (isinstance(mapping, dict) and bool(mapping.get("required"))):
            raise
        return {}
    return mapping


def _base_a2a(document: dict) -> dict:
    """The `a2a` mapping alone of the base revision's file, validated on its own (O4 spec 6.2). An invalid one is always
    `settings_invalid`: it is the base revision's own statement and the trust root of the signatures. As in `_base_document`, the
    refusal says whose file it is when the mapping names a policy."""
    mapping = document.get("a2a")
    if mapping is None:
        return {}
    try:
        return _validate_a2a(mapping, CONFIG_PATH)
    except SettingsError as exc:
        if isinstance(mapping, dict) and "policy" in mapping:
            raise _of_the_base(exc) from exc
        raise


# The quoted texts and the comments of a file that is no YAML, read in two ways, because nobody can say where a text ends that was
# not closed: each line by itself, a text ending at its closing quote or with the line, and as YAML has it, where a text starts
# only where a value can and may close on a later line. Beside each stands what is searched of it all the same: a text on one
# line, since a key may be quoted. Each repetition keeps what it took (`*+`), so the search follows the length of the file. A
# quote after a letter is an apostrophe and opens nothing.
_QUOTED_OR_COMMENT = (
    (re.compile(rb"""(?<![\w\x80-\xff])("(?:[^"\\\r\n]|\\[^\r\n])*+"?|'(?:[^'\r\n]|'')*+'?)|(?<!\S)#[^\r\n]*"""), rb"\1"),
    (re.compile(rb"""((?:(?<![^\r\n])|[\[{,:?-])[ \t]*+)(?:("(?:[^"\\\r\n]|\\[^\r\n])*+"|'(?:[^'\r\n]|'')*+')"""
                rb"""|"(?:[^"\\]|\\.)*+"|'(?:[^']|'')*+')|(?<!\S)#[^\r\n]*""", re.DOTALL), rb"\1\2"),
)
_POLICY_KEY = re.compile(rb"policy[\"']?\s*:")


def _may_name_a_policy(read: Callable[[str, int], bytes]) -> bool:
    """Whether the settings file, which could not be read as one, seems to have the key `policy`, that of the `a2a` mapping, in
    either reading of its quotes. The word in a comment is not the key, nor is one in a text of several lines. One whose bytes
    cannot be had, or that is over the limit of any file of a scan, may have it."""
    from spellwarden_cli.files import FILE_MAX  # here: that module reads the settings itself

    try:
        data = read(CONFIG_PATH, FILE_MAX)  # a file over the limit of settings is searched all the same
    except Exception:  # noqa: BLE001 -- whatever the reader raised for `_read`
        return True
    text = data.replace(b"\0", b"").lstrip(b"\xff\xfe\xef\xbb\xbf")  # without the zeros of UTF-16 and the mark of its order
    return any(_POLICY_KEY.search(pattern.sub(kept, text)) for pattern, kept in _QUOTED_OR_COMMENT)


def names_a_policy(root: str) -> str | None:
    """What the working tree's own settings file says of a delegation policy, as a verb: `names` when `a2a.policy` is set, `may
    name` when the file cannot be read and seems to set it, None otherwise. For a notice alone: on a request this file decides
    nothing."""
    def read(relative: str, max_bytes: int) -> bytes:
        return paths.read_contained(root, relative, max_bytes=max_bytes)[0]

    try:
        document, _ = _read(root, None, read)
    except SettingsError:
        return "may name" if _may_name_a_policy(read) else None
    mapping = document.get("a2a") if isinstance(document, dict) else None
    return "names" if isinstance(mapping, dict) and mapping.get("policy") is not None else None


def request_a2a(root: str) -> dict:
    """The `a2a` mapping alone of the working tree's own `.spellwarden/config.yml`, as `_validate_a2a` returns it; `{}` when the
    file or the mapping is absent. Raises `SettingsError` (`settings_invalid`, naming "the request's .spellwarden/config.yml").

    The error quotes nothing of the file. Whoever opened the request wrote it, and the error is printed, commented on the request
    and uploaded, so an address with a password in it, or any other text, would travel with it. The error says what is wrong and
    where, by position (`SettingsError.plain`); a refusal without such words says only that the file cannot be used."""
    name = f"the request's {CONFIG_PATH}"
    try:
        document, _ = _read(root, None, None, shown=name)
        if document is None:
            return {}
        if not isinstance(document, dict):
            raise _own_words(name, "the file must be a mapping with `version: 1`")
        return _validate_a2a(document["a2a"], name) if "a2a" in document else {}
    except SettingsError as error:
        said = error.plain
    raise _own_words(name, said or "the file cannot be used as settings")  # out of the handler, so no other error hangs on it


def _read_named(root: str, key: str, relative: str, limit: int, reader: Callable[[str, int], bytes] | None) -> bytes | None:
    """The file `relative` that `a2a.<key>` names, through the reader that read the setting; None when it is absent. A file that
    cannot be read is `settings_invalid`: a trusted key file that cannot be read must not silently become "no keys"."""
    try:
        if reader is not None:
            return reader(relative, limit)
        return paths.read_contained(root, relative, max_bytes=limit)[0]
    except FileNotFoundError:
        return None
    except paths.TooLarge as exc:
        raise SettingsError(f"a2a.{key}: {relative} is over {limit} bytes") from exc
    except (paths.UnsafePath, OSError) as exc:
        raise SettingsError(f"a2a.{key}: {relative} cannot be read ({exc})") from exc


def _read_policy(root: str, relative: str, reader: Callable[[str, int], bytes] | None) -> tuple[bytes | None, str | None]:
    """1.47.0: the content of the policy file and why it could not be read, both None when it is absent. The reason is kept for
    the scan, which reports it when the file is the policy in force: a policy that cannot be read is never "no policy"."""
    try:
        return _read_named(root, "policy", relative, A2A_POLICY_MAX, reader), None
    except SettingsError as exc:
        return None, str(exc)


def _first(*values):
    return next(value for value in values if value is not None)


def _env_flag(env: Mapping[str, str], name: str) -> bool | None:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return None
    value = env_bool(raw)
    if value is None:
        raise SettingsError(f"{name}: {raw!r} is not one of true, false, 1, 0, yes, no, on, off")
    return value


def reviewed_setting(flag: bool | None, env: Mapping[str, str]) -> bool:
    """`scan --user`, which reads no settings file (reviewed lines spec 2026-12-07 section 5.5): `--reviewed` or `--no-reviewed`,
    then `SPELLWARDEN_REVIEWED`, then True. A value of the variable that is not a boolean word is a `SettingsError`."""
    return _first(flag, _env_flag(env, "SPELLWARDEN_REVIEWED"), True)


def _package_sources(flags: Flags, env: Mapping[str, str], values: dict) -> tuple[str, ...]:
    """1.34.0 (engine 1.34.0 spec 5): the flag, then the environment variable (comma separated, blank entries left out), then the
    key of the file, then none; the first source that is given wins and is checked on its own. An entry that is not
    `https://host` or `https://host/path-prefix`, or more than `MAX_SOURCES` entries, is a `SettingsError` naming the
    source."""
    if flags.package_sources:
        return _checked_sources(list(flags.package_sources), "--package-source")
    raw = env.get("SPELLWARDEN_PACKAGE_SOURCES")
    if raw is not None and raw.strip():
        return _checked_sources([part.strip() for part in raw.split(",") if part.strip()], "SPELLWARDEN_PACKAGE_SOURCES")
    return tuple(values.get("package_sources", ()))


def _model_hosts(flags: Flags, env: Mapping[str, str], values: dict) -> tuple[str, ...]:
    """2.0.0: read as `_package_sources` reads its three places; an entry that is no host name is a `SettingsError`."""
    if flags.model_hosts:
        return _checked_hosts(list(flags.model_hosts), "--model-host")
    raw = env.get("SPELLWARDEN_MODEL_HOSTS")
    if raw is not None and raw.strip():
        return _checked_hosts([part.strip() for part in raw.split(",") if part.strip()], "SPELLWARDEN_MODEL_HOSTS")
    return tuple(values.get("model_hosts", ()))


def _checked_hosts(entries: list[str], where: str) -> tuple[str, ...]:
    if len(entries) > MAX_HOSTS:
        raise SettingsError(f"{where}: at most {MAX_HOSTS} hosts, not {len(entries)}")
    for entry in entries:
        problem = host_problem(entry)
        if problem is not None:
            raise SettingsError(f"{where}: {problem}")
    return tuple(entries)


def _checked_sources(entries: list[str], where: str) -> tuple[str, ...]:
    if len(entries) > MAX_SOURCES:
        raise SettingsError(f"{where}: at most {MAX_SOURCES} package sources, not {len(entries)}")
    for entry in entries:
        problem = valid_source(entry)
        if problem is not None:
            raise SettingsError(f"{where}: {problem}")
    return tuple(entries)


def _env_choice(env: Mapping[str, str], name: str, choices: tuple[str, ...] = FAIL_ON) -> str | None:
    raw = (env.get(name) or "").strip()
    if not raw:
        return None
    if raw not in choices:
        raise SettingsError(f"{name}: {raw!r} is not one of {', '.join(choices)}")
    return raw


def _preset(flags: Flags, env: Mapping[str, str], values: dict) -> tuple[str | None, str | None]:
    """1.18.0: the preset and where it was set, flag over environment over file, as every setting. The file is the one
    `load_settings` read: on a pull or merge request the base revision's, unless `--config` names one, which is read as given."""
    if flags.preset is not None:
        if flags.preset not in presets.PRESETS:
            raise SettingsError(f"--preset: {flags.preset!r} is not one of {', '.join(presets.PRESETS)}")
        return flags.preset, "flag"
    raw = (env.get("SPELLWARDEN_PRESET") or "").strip()
    if raw:
        if raw not in presets.PRESETS:
            raise SettingsError(f"SPELLWARDEN_PRESET: {raw!r} is not one of {', '.join(presets.PRESETS)}")
        return raw, "environment"
    if values.get("preset") is not None:
        return values["preset"], "file"
    return None, None


def _read(root: str, config: str | None, read: Callable[[str, int], bytes] | None, *,
          shown: str = CONFIG_PATH) -> tuple[object | None, str]:
    """The document of the settings file and the name its messages use: `config` as given, else `shown`. Every failure is a
    `SettingsError`, also (1.47.0) a scalar the YAML reader takes for a date or a number and cannot build."""
    if config is not None:
        name = config
        try:
            with open(config, "rb") as handle:
                data = handle.read(safe_yaml.CONFIG_MAX + 1)
        except OSError as exc:
            raise SettingsError(f"{name}: cannot be read ({exc.strerror})") from exc
    else:
        name = shown
        try:
            if read is not None:
                data = read(CONFIG_PATH, safe_yaml.CONFIG_MAX)
            else:
                data, _ = paths.read_contained(root, CONFIG_PATH, max_bytes=safe_yaml.CONFIG_MAX)
        except FileNotFoundError:
            return None, name
        except paths.TooLarge as exc:
            raise _own_words(name, f"refused (too_large): more than {safe_yaml.CONFIG_MAX} bytes") from exc
        except paths.UnsafePath as exc:
            raise SettingsError(f"{name}: cannot be read ({exc})",
                                plain="cannot be read (a link in its path, or not a regular file)") from exc
        except OSError as exc:
            raise SettingsError(f"{name}: cannot be read ({exc})",
                                plain=f"cannot be read ({exc.strerror or 'the system gave no reason'})") from exc
    try:
        return safe_yaml.loads(data, max_bytes=safe_yaml.CONFIG_MAX, name=name), name
    except safe_yaml.YamlRefused as exc:
        raise SettingsError(str(exc), plain=_refused_yaml(exc)) from exc
    except (ValueError, ArithmeticError) as exc:  # the constructor's own error, which may quote the value
        raise _own_words(name, _NOT_BUILT) from exc


# What is said of a date that does not exist, or of another scalar the YAML reader cannot build
_NOT_BUILT = "refused (not_yaml): it holds a value that looks like a date or a number and is none; put it in quotes"
# What was refused in a YAML file, in words that quote nothing of it
_YAML_REFUSALS = {
    "too_large": f"more than {safe_yaml.CONFIG_MAX} bytes", "alias": "it holds a YAML alias", "anchor": "it holds a YAML anchor",
    "tag": "it holds a YAML tag", "merge_key": "it holds the YAML merge key",
    "scalar_too_long": f"it holds a value of more than {safe_yaml.MAX_SCALAR} characters",
    "too_deep": f"it is nested deeper than {safe_yaml.MAX_DEPTH}",
    "too_many_entries": f"it holds a collection of more than {safe_yaml.MAX_ENTRIES} entries",
}


def _refused_yaml(error: safe_yaml.YamlRefused) -> str:
    words = ("not UTF-8" if isinstance(error.__cause__, UnicodeDecodeError)
             else _YAML_REFUSALS.get(error.rule, "the text is not YAML the scanner reads"))
    return f"refused ({error.rule}): {words}{f', line {error.line}' if error.line is not None else ''}"


def _validate(document: object, name: str) -> dict:
    """Hand-written check of `schemas/settings.schema.json` (no run-time JSON Schema dependency)."""
    if not isinstance(document, dict):
        raise SettingsError(f"{name}: the file must be a mapping with `version: 1`")
    for key in document:
        if key == "probe-private":
            raise SettingsError(f"{name}: unknown key 'probe-private' (private probing is set by --probe-private, "
                                "never by the scanned revision)")
        if key not in _KEYS:
            raise SettingsError(f"{name}: unknown key {str(key)!r}")
    if document.get("version") != 1 or isinstance(document.get("version"), bool):
        raise SettingsError(f"{name}: `version` must be 1")
    for key in ("include", "exclude"):
        value = document.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise SettingsError(f"{name}: `{key}` must be a list of non-empty strings")
    if "fail-on" in document and document["fail-on"] not in FAIL_ON:
        raise SettingsError(f"{name}: `fail-on` must be one of {', '.join(FAIL_ON)}")
    if "preset" in document and document["preset"] not in presets.PRESETS:
        raise SettingsError(f"{name}: `preset` must be one of {', '.join(presets.PRESETS)}")
    if "analyze_form" in document and document["analyze_form"] not in ANALYZE_FORMS:
        raise SettingsError(f"{name}: `analyze_form` must be one of {', '.join(ANALYZE_FORMS)}")
    for key in ("probe", "telemetry", "instructions", "osv", "reviewed", "capabilities", "dependency_folders"):
        if key in document and not isinstance(document[key], bool):
            raise SettingsError(f"{name}: `{key}` must be true or false")
    if "package_sources" in document:
        listed = document["package_sources"]
        if not isinstance(listed, list) or not all(isinstance(item, str) for item in listed):
            raise SettingsError(f"{name}: `package_sources` must be a list of strings")
        _checked_sources(listed, f"{name}: `package_sources`")
    if "model_hosts" in document:  # 2.0.0
        listed = document["model_hosts"]
        if not isinstance(listed, list) or not all(isinstance(item, str) for item in listed):
            raise SettingsError(f"{name}: `model_hosts` must be a list of strings")
        _checked_hosts(listed, f"{name}: `model_hosts`")
    if "advisories" in document:  # 1.37.0
        mapping = document["advisories"]
        if not isinstance(mapping, dict) or set(mapping) - {"live"} or not isinstance(mapping.get("live", False), bool):
            raise SettingsError(f"{name}: `advisories` must be a mapping with the key `live`, true or false")
    if "connected" in document:
        _validate_connected(document["connected"], name)
    values = dict(document)
    if "a2a" in document:
        values["a2a"] = _validate_a2a(document["a2a"], name)
    return values


def _validate_a2a(mapping: object, name: str) -> dict:
    """The `a2a` mapping of `schemas/settings.schema.json`: `cards` (at most 50 relative paths inside the scan root), `keys`
    and `policy` (one such path each) and `agents` (at most 20 absolute http or https URLs of at most 1000 characters, without
    userinfo, a fragment or `${`). An `http://` agent is accepted here and never fetched (O4 spec 6.2)."""
    if not isinstance(mapping, dict):
        raise _own_words(name, f"`a2a` must be a mapping with the keys {', '.join(_A2A_KEYS)}")
    for position, key in enumerate(mapping, 1):
        if key not in _A2A_KEYS:
            raise SettingsError(f"{name}: a2a: unknown key {str(key)!r}",
                                plain=f"a2a: unknown key at position {position}; the keys are {', '.join(_A2A_KEYS)}")
    for key, limit in (("cards", A2A_MAX_CARDS), ("agents", A2A_MAX_AGENTS)):
        value = mapping.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise _own_words(name, f"`a2a.{key}` must be a list of non-empty strings")
        if len(value) > limit:
            raise _own_words(name, f"`a2a.{key}` lists {len(value)} entries; at most {limit}")
    for key in ("keys", "policy"):
        if key in mapping and (not isinstance(mapping[key], str) or not mapping[key]):
            raise _own_words(name, f"`a2a.{key}` must be one relative path")
    values = dict(mapping)
    # (r0:F5) the setting keeps the normalised path `contain` returns, which is how the file set names a file:
    # `./deploy/card.json` is `deploy/card.json`, so a listed card is found and a key file read through the base reader.
    if "cards" in values:
        values["cards"] = [_contained(name, "cards", relative, f"entry {position}")
                           for position, relative in enumerate(values["cards"], 1)]
    for key in ("keys", "policy"):
        if key in values:
            values[key] = _contained(name, key, values[key], "its value")
    for position, url in enumerate(mapping.get("agents", []), 1):
        _check_agent_url(url, name, position)
    return values


def _contained(name: str, key: str, relative: str, place: str) -> str:
    """`relative` normalised. `place` is where in the setting it stands, for the text that does not quote it; the reasons of
    `contain` are fixed words."""
    try:
        return contain("", relative)
    except UnsafePath as exc:
        raise SettingsError(f"{name}: `a2a.{key}`: {relative!r} is not a path inside the scan root ({exc})",
                            plain=f"`a2a.{key}`: {place} is not a path inside the scan root ({exc})") from exc


def agent_url_problem(url: str) -> str | None:
    """Why `a2a.agents` refuses this address, in words that quote nothing of it; None for one it accepts."""
    problem = None
    if len(url) > A2A_AGENT_URL_MAX:
        problem = f"is longer than {A2A_AGENT_URL_MAX} characters"
    elif "${" in url:
        problem = "holds a ${...} reference"
    else:
        try:
            parts = urlsplit(url)
            host = parts.hostname
            port = parts.port
        except ValueError:
            parts, host, port = None, None, None
        if parts is None or parts.scheme not in ("http", "https") or not host:
            problem = "is not an absolute http or https URL"
        elif parts.username is not None or parts.password is not None or "@" in parts.netloc:
            problem = "holds userinfo"
        elif "#" in url:
            problem = "holds a fragment"
        elif port == 0:
            problem = "has port 0"
    return problem


def _check_agent_url(url: str, name: str, position: int = 1) -> None:
    problem = agent_url_problem(url)
    if problem is not None:
        raise SettingsError(f"{name}: `a2a.agents`: {url[:80]!r} {problem}", plain=f"`a2a.agents`: entry {position} {problem}")


def _validate_connected(mapping: object, name: str) -> None:
    if not isinstance(mapping, dict):
        raise SettingsError(f"{name}: `connected` must be a mapping with the keys {', '.join(_CONNECTED_KEYS)}")
    for key in mapping:
        if key not in _CONNECTED_KEYS:
            raise SettingsError(f"{name}: connected: unknown key {str(key)!r}")
    pack = mapping.get("pack")
    if "pack" in mapping and (not isinstance(pack, str) or CONNECTED_PACK_RE.fullmatch(pack) is None):
        raise SettingsError(f"{name}: `connected.pack` must be baseline or a 32 character pack id, optionally followed "
                            "by @ and a version such as 1.4")
    for key in ("upload", "required"):
        if key in mapping and not isinstance(mapping[key], bool):
            raise SettingsError(f"{name}: `connected.{key}` must be true or false")


__all__ = ["A2A_KEYS_MAX", "A2A_MAX_AGENTS", "A2A_MAX_CARDS", "A2A_POLICY_MAX", "A2a", "CONFIG_PATH", "CONNECTED_PACK_RE",
           "FAIL_ON", "Connected", "Flags", "Settings", "SettingsError", "agent_url_problem", "env_bool", "glob_match",
           "load_settings", "names_a_policy", "request_a2a",
           "reviewed_setting"]

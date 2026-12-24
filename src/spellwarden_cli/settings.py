"""`.spellwarden/config.yml` and the flag, environment, file, default
precedence (spec 6.3). Unknown keys are errors; `probe-private` is never a
settings key, so the scanned revision cannot grant itself private probing. The `connected` mapping (O3 spec 6.2) holds
the repository's statement about connected mode: `pack` and `required` have no flag and no environment variable. The `a2a`
mapping (O4 spec 6.2) names the agent cards to check (`cards`), the key file that is the only trust root for their signatures
(`keys`), the remote agents to fetch under `--probe` (`agents`) and, since 1.47.0, the file with the delegation policy
(`policy`); on a pull or merge request `keys`, `agents` and `policy` are read from the base revision, even under `--config`.
The `preset` key (1.18.0) is one of `presets.PRESETS`, with the flag `--preset` and the variable `SPELLWARDEN_PRESET`; on a pull
or merge request it is read from the base revision with the rest of the file."""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from spellwarden_cli import paths, presets, safe_yaml
from spellwarden_scan.glob import glob_match
from spellwarden_scan.relpath import UnsafePath, contain
from spellwarden_scan.rules.package_sources import MAX_SOURCES, valid_source

CONFIG_PATH = ".spellwarden/config.yml"
FAIL_ON = ("critical", "high", "medium", "low", "never")
_KEYS = ("version", "include", "exclude", "fail-on", "probe", "telemetry", "connected", "a2a", "instructions", "preset", "osv",
         "reviewed", "package_sources", "advisories")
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
    """Exit 2 with the error code `settings_invalid`; the message names the file (or variable) and the rule."""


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


@dataclass(frozen=True)
class Settings:
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    fail_on: str = "high"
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
    # 1.34.0 (engine 1.34.0 spec 5): the package sources the organisation accepts for SW-SKL-040, `https://host` or
    # `https://host/path-prefix` each: the flag `--package-source` (repeatable), `SPELLWARDEN_PACKAGE_SOURCES` (comma separated),
    # the key `package_sources` (at most 100 entries), the first that is given, then none
    package_sources: tuple[str, ...] = ()
    # 1.37.0: read the public advisory feed together with the shipped advisories (`--advisories-live`,
    # `SPELLWARDEN_ADVISORIES_LIVE`, the key `advisories: {live: true}`); off by default. `advisories_live_origin` is which of
    # them switched it on, as the report names it
    advisories_live: bool = False
    advisories_live_origin: str | None = None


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
    if config is not None and connected_read is not None:
        base_mapping = _base_connected(root, connected_read, strict=connected_credential)
        # O4 spec 6.2: on a request the base revision decides the agents, the keys and (1.47.0) the policy, `--config` the cards
        # alone: whatever else the base's mapping holds stays the base's
        base_a2a = _base_a2a(root, connected_read, strict=connected_credential)
        a2a_mapping = {**base_a2a, "cards": a2a_mapping.get("cards", [])}
        named_read = connected_read
    else:
        base_mapping = mapping
    fail_on = flags.fail_on or _env_choice(env, "SPELLWARDEN_FAIL_ON") or values.get("fail-on") or "high"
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
              policy=policy, policy_bytes=policy_bytes, policy_problem=policy_problem)
    preset, preset_source = _preset(flags, env, values)
    # 1.34.0 (spec 24, D82 amended, r0:F10): an explicit off wins, privacy first: `--no-osv` or `SPELLWARDEN_OSV=false` beats
    # `--osv` and `SPELLWARDEN_OSV=true` whichever of the two says it, and (`dependencies.choice`) `--osv-db` and the policy
    env_osv = _env_flag(env, "SPELLWARDEN_OSV")
    no_osv = flags.osv is False or env_osv is False
    explicit_osv = False if no_osv else next((value for value in (flags.osv, env_osv) if value is not None), None)
    osv = explicit_osv if explicit_osv is not None else values.get("osv")
    osv_db = flags.osv_db or (env.get("SPELLWARDEN_OSV_DB") or "").strip() or None
    reviewed = _first(flags.reviewed, _env_flag(env, "SPELLWARDEN_REVIEWED"), values.get("reviewed"), True)
    package_sources = _package_sources(flags, env, values)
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
                    osv=osv, no_osv=no_osv, osv_db=osv_db, reviewed=reviewed,
                    package_sources=package_sources, advisories_live=live_origin is not None, advisories_live_origin=live_origin)


def _base_connected(root: str, read: Callable[[str, int], bytes], *, strict: bool) -> dict:
    """The `connected` mapping alone of the base revision's file, validated on its own. The rest of that file is not
    the operator's choice under `--config` (1.1.1 never read it), so in free mode a base file that cannot be read or
    parsed, or whose other keys are invalid, gives the defaults rather than refusing a scan (invariant 1). The
    defaults must not weaken connected mode (invariant 5): with a credential present (`strict`), or when the base
    mapping says `required` with a defect elsewhere in it, the defect is `settings_invalid` as without `--config`."""
    try:
        document, name = _read(root, None, read)
    except SettingsError:
        if strict:
            raise
        return {}
    if document is None:
        return {}
    if not isinstance(document, dict):
        if strict:
            raise SettingsError(f"{name}: the file must be a mapping with `version: 1`")
        return {}
    mapping = document.get("connected")
    if mapping is None:
        return {}
    try:
        _validate_connected(mapping, name)
    except SettingsError:
        if strict or (isinstance(mapping, dict) and bool(mapping.get("required"))):
            raise
        return {}
    return mapping


def _base_a2a(root: str, read: Callable[[str, int], bytes], *, strict: bool) -> dict:
    """The `a2a` mapping alone of the base revision's file, validated on its own (O4 spec 6.2): the rest of that file is not the
    operator's choice under `--config`. A base file that cannot be read or parsed, or that has no `a2a` mapping, gives no
    agents, no keys and no policy; with a credential present (`strict`), or when the file may name a policy (1.47.0), an
    unreadable one is refused instead, because a policy the team wrote must not turn into no policy. An invalid `a2a` mapping is
    always `settings_invalid`: it is the base revision's own statement and the trust root of the signatures."""
    try:
        document, name = _read(root, None, read)
    except SettingsError:
        if strict or _may_name_a_policy(read):
            raise
        return {}
    if not isinstance(document, dict) or document.get("a2a") is None:
        return {}
    return _validate_a2a(document["a2a"], name)


def _may_name_a_policy(read: Callable[[str, int], bytes]) -> bool:
    """Whether the settings file, which could not be parsed, has something like the key `policy`, the key of the `a2a` mapping. A
    file whose bytes cannot be had may."""
    try:
        data = read(CONFIG_PATH, safe_yaml.CONFIG_MAX)
    except Exception:  # whatever the reader raised for `_read`
        return True
    return re.search(rb"policy[\"']?\s*:", data.replace(b"\0", b"")) is not None  # without the zeros of UTF-16


# The address a refused entry of `a2a.agents` is quoted as in a message: a Python string literal
_QUOTED = r"""(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")"""
_QUOTED_AGENT = re.compile(rf"(`a2a\.agents`: ){_QUOTED}")
# What a refusal quotes of an address in another place of the file: a value or a key in quotes, or a YAML tag, which has none.
_QUOTED_VALUE = re.compile(_QUOTED)
_TAG = re.compile(r"(refused \(tag\): )\S.*", re.DOTALL)
_ADDRESS = re.compile(r"://|[@?]")


def request_a2a(root: str) -> dict:
    """The `a2a` mapping alone of the working tree's own `.spellwarden/config.yml`, as `_validate_a2a` returns it; `{}` when the
    file or the mapping is absent. Raises `SettingsError` (`settings_invalid`, naming "the request's .spellwarden/config.yml").

    The words of the refusal are the reader's own but for an address, which reads `an address`: the error is uploaded with a
    connected report, and what is quoted is the entry as written, cut, so its user name, password and query could be in it. The
    whole quote goes: a cut address no longer tells its user name from its host. An address in the wrong place of the file
    (`a2a.cards`, a key, a tag) goes the same way: any quote that holds `://`, `@` or `?`. The name of the file stands apart: the
    apostrophe in it opens no quote."""
    try:
        return _request_a2a(root)
    except SettingsError as error:
        name, _, said = str(error).partition(": ")
    said = _QUOTED_AGENT.sub(r"\1an address", said, count=1)
    said = _QUOTED_VALUE.sub(lambda quote: "an address" if _ADDRESS.search(quote[0]) else quote[0], said)
    said = _TAG.sub(lambda tag: tag[1] + "an address" if _ADDRESS.search(tag[0]) else tag[0], said)
    raise SettingsError(f"{name}: {said}")


def _request_a2a(root: str) -> dict:
    name = f"the request's {CONFIG_PATH}"
    try:
        document, _ = _read(root, None, None, shown=name)
    except SettingsError:
        raise
    except ValueError as exc:  # a scalar the YAML reader takes for a date or a number and cannot build (`2026-13-45`)
        raise SettingsError(f"{name}: refused (not_yaml): {exc}") from exc
    if document is None:
        return {}
    if not isinstance(document, dict):
        raise SettingsError(f"{name}: the file must be a mapping with `version: 1`")
    return _validate_a2a(document["a2a"], name) if "a2a" in document else {}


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


def _checked_sources(entries: list[str], where: str) -> tuple[str, ...]:
    if len(entries) > MAX_SOURCES:
        raise SettingsError(f"{where}: at most {MAX_SOURCES} package sources, not {len(entries)}")
    for entry in entries:
        problem = valid_source(entry)
        if problem is not None:
            raise SettingsError(f"{where}: {problem}")
    return tuple(entries)


def _env_choice(env: Mapping[str, str], name: str) -> str | None:
    raw = (env.get(name) or "").strip()
    if not raw:
        return None
    if raw not in FAIL_ON:
        raise SettingsError(f"{name}: {raw!r} is not one of {', '.join(FAIL_ON)}")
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
    """The document of the settings file and the name its messages use: `config` as given, else `shown`."""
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
            raise SettingsError(f"{name}: refused (too_large): more than {safe_yaml.CONFIG_MAX} bytes") from exc
        except (paths.UnsafePath, OSError) as exc:
            raise SettingsError(f"{name}: cannot be read ({exc})") from exc
    try:
        return safe_yaml.loads(data, max_bytes=safe_yaml.CONFIG_MAX, name=name), name
    except safe_yaml.YamlRefused as exc:
        raise SettingsError(str(exc)) from exc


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
    for key in ("probe", "telemetry", "instructions", "osv", "reviewed"):
        if key in document and not isinstance(document[key], bool):
            raise SettingsError(f"{name}: `{key}` must be true or false")
    if "package_sources" in document:
        listed = document["package_sources"]
        if not isinstance(listed, list) or not all(isinstance(item, str) for item in listed):
            raise SettingsError(f"{name}: `package_sources` must be a list of strings")
        _checked_sources(listed, f"{name}: `package_sources`")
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
        raise SettingsError(f"{name}: `a2a` must be a mapping with the keys {', '.join(_A2A_KEYS)}")
    for key in mapping:
        if key not in _A2A_KEYS:
            raise SettingsError(f"{name}: a2a: unknown key {str(key)!r}")
    for key, limit in (("cards", A2A_MAX_CARDS), ("agents", A2A_MAX_AGENTS)):
        value = mapping.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise SettingsError(f"{name}: `a2a.{key}` must be a list of non-empty strings")
        if len(value) > limit:
            raise SettingsError(f"{name}: `a2a.{key}` lists {len(value)} entries; at most {limit}")
    for key in ("keys", "policy"):
        if key in mapping and (not isinstance(mapping[key], str) or not mapping[key]):
            raise SettingsError(f"{name}: `a2a.{key}` must be one relative path")
    values = dict(mapping)
    # (r0:F5) the setting keeps the normalised path `contain` returns, which is how the file set names a file:
    # `./deploy/card.json` is `deploy/card.json`, so a listed card is found and a key file read through the base reader.
    if "cards" in values:
        values["cards"] = [_contained(name, "cards", relative) for relative in values["cards"]]
    for key in ("keys", "policy"):
        if key in values:
            values[key] = _contained(name, key, values[key])
    for url in mapping.get("agents", []):
        _check_agent_url(url, name)
    return values


def _contained(name: str, key: str, relative: str) -> str:
    try:
        return contain("", relative)
    except UnsafePath as exc:
        raise SettingsError(f"{name}: `a2a.{key}`: {relative!r} is not a path inside the scan root ({exc})") from exc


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


def _check_agent_url(url: str, name: str) -> None:
    problem = agent_url_problem(url)
    if problem is not None:
        raise SettingsError(f"{name}: `a2a.agents`: {url[:80]!r} {problem}")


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
           "load_settings", "request_a2a",
           "reviewed_setting"]

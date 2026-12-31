"""The identities the registry gate and the attestation writer both judge. One definition of each: the
gate's candidates (`_Candidate`, `_skill_candidates`, `_config_candidates`) were assembled in `connected.py` until 1.42.0 and are
moved here unchanged; `connected.py` imports them back under the same names. Since 1.47.0 `_agent_candidates` gives the gate the
A2A agents of `a2a.agents`, which no statement asks for. Since 1.43.0 `statement_identities` adds what the
attestation needs of them: every kind whatever the organisation's gate settings, the servers declared in framework code, local
plugin directories and agent cards, each with its digest form and the reason an item has none."""
from __future__ import annotations

import dataclasses
import hashlib
import os
import posixpath
import re
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from spellwarden_scan import attestation as att
from spellwarden_scan import gate as gates
from spellwarden_scan import identity as ident
from spellwarden_scan.evidence import mask_credentials
from spellwarden_scan.frontmatter import metadata_of

from spellwarden_cli import ci, paths, skill_identity
from spellwarden_cli.agents import reduced
from spellwarden_cli.report import AgentReport, Notice, ProbeReport, ReportFinding
from spellwarden_cli.settings import request_a2a

if TYPE_CHECKING:
    from spellwarden_scan.model import ConfigDocument

    from spellwarden_cli.ci import CiContext
    from spellwarden_cli.discover import Discovery, SkillPackage
    from spellwarden_cli.files import FileSet
    from spellwarden_cli.run import ScanOptions


_EXPORT_ATTRIBUTE = re.compile(r"(?<![\w-])-?export-(?:ignore|subst)\b")
_LAUNCHER_FAMILY = {**ident.LAUNCHER_FAMILY, "pnpm": "npm", "pipx": "python", "docker": "docker"}


@dataclass
class _Candidate:
    """One thing the gate judges. `identity` is None when it cannot be judged (`reason` says why, `binding` ties an
    acceptance to the entry as it stands, P48). `url` is a server's own URL, or the address an agent's card is read at: it
    completes a request link, without its query, and never leaves the runner."""
    kind: str
    path: str
    line: int | None
    name: str
    item: str
    identity: str | None = None
    reason: str | None = None
    binding: str | None = None
    label: str | None = None                 # the name the evidence of an SW-REG-003 finding carries (first offending path)
    raw: str | None = None                   # the entry's raw_sha256 (configuration entries), or the listed address's (agents)
    links: bool = False                      # skills: the package followed a member link
    source_url: str | None = None            # plugins and marketplaces
    pin: str | None = None
    url: str | None = None                   # servers and agents
    family: str | None = None                # stdio: the launcher family (5.1)
    skill: SkillPackage | None = None
    enabled: tuple[str, ...] = ()            # marketplaces: the enabledPlugins entries naming it, from every document
    enabled_in: dict[str, tuple[str, ...]] = field(default_factory=dict)  # marketplaces: those entries per document path
    in_scope: bool = True
    admitted: bool | None = None
    not_admitted_reason: str | None = None   # servers, 1.40.0, and agents: `unreachable`, the only reason the registry gives
    request_url: str | None = None

    def body(self) -> dict:
        entry: dict = {"path": self.path, "name": self.name, "identity": self.identity}
        if self.kind == "skill":
            entry["links"] = self.links
            return entry
        if self.line is not None:
            entry["line"] = self.line
        if self.kind in ("plugin", "marketplace"):
            entry["source_url"], entry["pin"] = self.source_url, self.pin
        return entry

    def report_item(self) -> dict:
        item: dict = {"kind": self.kind, "path": self.path, "name": self.name, "identity": self.identity,
                      "in_scope": self.in_scope, "admitted": self.admitted, "request_url": self.request_url}
        if self.identity is None and self.reason is not None:
            item["reason"] = self.reason
        if self.not_admitted_reason is not None:
            item["not_admitted_reason"] = self.not_admitted_reason
        if self.kind == "marketplace" and self.enabled:
            item["enabled_plugins"] = list(self.enabled)
        return item


def _under(path: str, directory: str, nested: tuple[str, ...] = ()) -> bool:
    """`path` is in the package at `directory` ("." is the scan root) and not in a skill nested in it."""
    inside = directory == "." or path == directory or path.startswith(directory + "/")
    return inside and not any(path == inner or path.startswith(inner + "/") for inner in nested)


def _resolver_bytes(fileset: FileSet | None, path: str) -> bytes:
    """What a `resolver_override` acceptance binds for one resolver file (P48: a changed resolver file is a new finding):
    its bytes; for a link, its target; for a file over `FILE_MAX`, the digest of all of it; and for a file nobody can
    read, a value no stored fingerprint matches, so the acceptance fails closed."""
    if fileset is None:
        return b""
    try:
        return fileset.read(path)
    except paths.TooLarge:
        try:
            digest = hashlib.sha256()
            with open(os.path.join(fileset.root, path), "rb") as handle:
                for chunk in iter(lambda: handle.read(65536), b""):
                    digest.update(chunk)
            return b"\0large\0" + digest.hexdigest().encode("ascii")
        except OSError:
            return b"\0unreadable\0" + os.urandom(16)
    except (paths.UnsafePath, OSError):
        try:  # a link: its text and the bytes of the file it reaches inside the scan root, which is what the tool reads
            target = fileset.link_target(path)
            text = target.decode("utf-8", "replace")
            segments = text.split("/")
            climbs_back = any(segment == ".." and any(earlier not in ("..", ".", "") for earlier in segments[:index])
                              for index, segment in enumerate(segments))  # `a/../x`: what `a` is decides what is read
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), text))
            if climbs_back or resolved.startswith("../") or resolved == ".." or posixpath.isabs(resolved) or "\\" in resolved:
                return b"\0unreadable\0" + os.urandom(16)
            return b"\0link\0" + target + b"\0" + _resolver_bytes(fileset, resolved)
        except (paths.UnsafePath, paths.TooLarge, OSError, RecursionError):
            return b"\0unreadable\0" + os.urandom(16)


def _reader(fileset: FileSet) -> Callable[[str], bytes]:
    def read(path: str) -> bytes:
        try:
            return fileset.read(path)
        except (OSError, ValueError) as exc:  # too large, a link: `resolver_files` counts what it cannot read
            raise OSError(str(exc)) from exc
    return read


def _gitattributes_hits(fileset: FileSet, read: Callable[[str], bytes]) -> list[str]:
    """Outside a work tree (or where git cannot answer): the `.gitattributes` files under the scan root whose text names
    `export-ignore` or `export-subst` (P55). A file that cannot be read counts: a gate that cannot look says no."""
    hits = []
    for path in sorted(fileset.paths()):
        if path.rpartition("/")[2] != ".gitattributes":
            continue
        try:
            text = read(path).decode("utf-8", errors="replace")
        except OSError:
            hits.append(path)
            continue
        if any(_EXPORT_ATTRIBUTE.search(line) for line in text.splitlines() if not line.lstrip().startswith("#")):
            hits.append(path)
    return hits


def _in_its_packages(skill: SkillPackage, path: str) -> bool:
    """2.3.0: whether `path`, in a folder that the setting `dependency_folders` had read, is among the skill's added files."""
    return _under(path, skill.path) and skill.is_added_file(path)


def _skill_candidates(found: Discovery, options: ScanOptions, read: Callable[[str], bytes] | None) -> list[_Candidate]:
    fileset = found.fileset
    members = sorted({path for skill in found.skills for path in skill.files})
    attributed = ci.export_attribute_paths(options.root, members, git=None, env=options.env) if members else []
    fallback = ([] if attributed is not None or fileset is None or read is None else _gitattributes_hits(fileset, read))
    # 2.3.0: one that only the setting `dependency_folders` lists counts only for the skills that only the setting finds
    added = {entry.path for entry in fileset.entries if entry.added} if fallback and fileset is not None else frozenset()
    candidates = []
    for skill in found.skills:
        root = "" if skill.path == "." else skill.path
        package = ident.package_files(skill.files, root, skill.nested)
        offending = set(package.unhashable)
        if fileset is not None:
            # 2.3.0: a file too large to be read counts for a skill that only the setting `dependency_folders` finds. The identity
            # of any other skill is what it was: there the error of the scan alone says that the file was not read
            large = fileset.too_large if skill.added else ()
            offending.update(skill_identity.unread(fileset, skill, fileset.skipped_dirs, fileset.deselected, large))
            if not fileset.git_listed:  # outside git a `__pycache__` counts: these are the ones that `skipped_dirs` cannot have
                offending.update(path for path in skill_identity.unread(fileset, skill, fileset.opened_caches)
                                 if not _in_its_packages(skill, path))
        offending |= {path for path in (attributed or ()) if path in skill.files}
        offending.update(path for path in fallback
                         if path not in added or (skill.added and not _in_its_packages(skill, path)))
        candidate = _Candidate("skill", skill.path, None, skill.name, skill.path, links=bool(skill.targets), skill=skill)
        if not offending:
            # 1.30.1 (engine 1.30.1 spec 5.1.6): the identity the hosted registry holds, each accepted directory link folded in;
            # a link it cannot hash or would leave uncovered makes the skill unhashable, named by that link
            try:
                candidate.identity = skill_identity.skill_hashes(found, skill).package_sha256
            except ident.LinkRefused as refused:
                offending = {refused.link}
            if candidate.identity is None and not offending:  # an unhashable package already has `offending`: never here
                offending = set(package.unhashable[:1]) or {skill.path}
        if offending:
            candidate.reason = "unhashable"
            candidate.binding = gates.unhashable_binding(package.files, offending)
            candidate.label = f"{skill.name} ({sorted(offending)[0]})"
        candidates.append(candidate)
    return sorted(candidates, key=lambda candidate: candidate.path)


def _family_of(command: str, parsed_launcher: str | None) -> str | None:
    if parsed_launcher is not None:
        return ident.LAUNCHER_FAMILY.get(parsed_launcher)
    name = posixpath.basename(command.replace("\\", "/")).lower()
    for suffix in (".cmd", ".exe", ".bat"):
        name = name.removesuffix(suffix)
    return _LAUNCHER_FAMILY.get(name)


def _config_candidates(found: Discovery, gate: dict, resolvers: dict[str, tuple[str, ...]],
                       notices: list[Notice], documents: Sequence[ConfigDocument] | None = None) -> list[_Candidate]:
    """The candidates of the configuration documents of `found` (1.43.0: or of `documents`, which the attestation passes the
    servers declared in framework code as)."""
    documents = found.documents if documents is None else documents
    candidates: list[_Candidate] = []
    readable = [doc for doc in documents if doc.error in (None, "truncated")]
    declared = {decl.name for doc in readable for decl in doc.marketplaces}
    # 6.6: the enabledPlugins entries naming a marketplace are listed under it, whichever settings document holds them
    enabled_in: dict[str, dict[str, tuple[str, ...]]] = {}
    for doc in readable:
        for name in {entry.marketplace for entry in doc.enabled_plugins if entry.enabled}:
            plugins = tuple(sorted(entry.plugin for entry in doc.enabled_plugins if entry.marketplace == name and entry.enabled))
            enabled_in.setdefault(name, {})[doc.path] = plugins
    for doc in documents:
        if doc.error not in (None, "truncated"):
            continue
        for server in doc.servers:
            item = f"{doc.path}#{server.name}"
            if server.transport in ("http", "sse") and server.url is not None:
                candidate = _Candidate("server", doc.path, server.line, server.name, item, raw=server.raw_sha256, url=server.url)
                if "${" in server.url:
                    candidate.reason = "unresolved"
                elif server.url.lower().startswith("http://"):
                    candidate.reason = "insecure"
                else:
                    candidate.identity = ident.server_identity(server.url)
                    candidate.reason = None if candidate.identity is not None else "unresolved"
            elif server.transport == "stdio" and gate["stdio"] and server.command is not None:
                candidate = _Candidate("stdio", doc.path, server.line, server.name, item, raw=server.raw_sha256)
                result = ident.command_identity(server.command, server.args, server.env)
                launcher = ident.parse_command_identity(result.identity).launcher if result.identity else None
                candidate.family = _family_of(server.command, launcher)
                candidate.identity, candidate.reason = result.identity, result.reason
                if result.identity is not None and candidate.family in resolvers:
                    bound = {path: _resolver_bytes(found.fileset, path) for path in resolvers[candidate.family]}
                    candidate.identity, candidate.reason = None, "resolver_override"
                    candidate.binding = gates.resolver_binding(server.raw_sha256, bound)
            else:
                continue
            if candidate.identity is None and candidate.binding is None:
                candidate.binding = server.raw_sha256
            candidates.append(candidate)
        if not gate["plugins"]:
            continue
        for plugin in doc.plugins:
            if plugin.source.kind == "local":
                continue
            candidate = _Candidate("plugin", doc.path, plugin.line, plugin.name, f"{doc.path}#{plugin.name}",
                                   raw=plugin.raw_sha256)
            _remote_identity(candidate, plugin.source, plugin.raw_sha256)
            candidates.append(candidate)
        for decl in doc.marketplaces:
            if decl.source.kind == "local":
                continue
            per_document = enabled_in.get(decl.name, {})
            candidate = _Candidate("marketplace", doc.path, decl.line, decl.name, f"{doc.path}#{decl.name}", raw=decl.raw_sha256,
                                   enabled=tuple(sorted({plugin for plugins in per_document.values() for plugin in plugins})),
                                   enabled_in=per_document)
            _remote_identity(candidate, decl.source, decl.raw_sha256)
            candidates.append(candidate)
        for entry in doc.enabled_plugins:
            if entry.marketplace not in declared:
                notices.append(Notice("plugin_marketplace_unknown", doc.path, f"{entry.plugin}@{entry.marketplace} is enabled, "
                                      "but its marketplace is not declared in this repository: it lives in the user's own "
                                      "settings, which no repository scan sees."))
    return candidates


def listed_sha256(url: str) -> str:
    """The SHA-256 hex of an agent's address as the settings list it: what tells two entries without an identity apart."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def _agent_candidates(options: ScanOptions, ctx: CiContext) -> list[_Candidate]:
    """1.47.0: the A2A agents the gate judges, in the order they are listed: `a2a.agents` of the settings in force, and on a pull
    or merge request that of the request's own `.spellwarden/config.yml`, read for the addresses alone: nothing here fetches one,
    looks its host up or reads a key. Raises `SettingsError` when that file or its `a2a` mapping is invalid."""
    from spellwarden_cli.run import settings_location  # here: `run` imports the modules of the gate

    listed = request_a2a(options.root).get("agents", ()) if ctx.is_request else options.settings.a2a.agents
    location = settings_location(options, ctx)
    candidates = []
    for url in listed:
        name, raw = reduced(url) or "", listed_sha256(url)
        candidate = _Candidate("agent", location, None, name, f"a2a-agent:{name}", identity=ident.agent_identity(url), raw=raw,
                               url=ident.resolved_card_url(url))
        if candidate.identity is None:
            candidate.reason, candidate.binding = "unresolved", raw
        candidates.append(candidate)
    return candidates


def _remote_identity(candidate: _Candidate, source, raw: str) -> None:
    identity = ident.plugin_identity(source)
    if identity is None:
        candidate.reason, candidate.binding = "unpinned", raw
        return
    candidate.identity = identity
    candidate.source_url = ident.canonical_repo_url(source)
    candidate.pin = identity.rsplit("@", 1)[1]


# --- the identities of an attestation (1.43.0) ----------------------------------------------------------------------------

ALL_KINDS = {"stdio": True, "plugins": True}  # the statement asks for every kind, whatever the organisation's gate settings
_GATE_KIND = {"server": "mcp-server", "stdio": "mcp-command", "plugin": "plugin", "marketplace": "marketplace"}
_SUFFIX = 12  # hex characters of a digest that tell two items of one name apart


def clean(text: str) -> str:
    """`text` without control, format and surrogate characters, and with a credential masked: what a subject name, an item name
    or a path may be in a statement."""
    kept = "".join(char for char in text if unicodedata.category(char) not in ("Cc", "Cf", "Cs"))
    return mask_credentials(kept)


@dataclass(frozen=True)
class Identified:
    """One item of an attestation: its subject name, digest and digest form, the gate identity and commit where they are not
    the digest, and where the run files what it found about it: `keys` are the report's item keys, `entries` the
    `(document, line)` of the configuration entries that make it, `scope` the paths whose errors and notices are its own.
    `tools` is a probed server's `{"read", "complete", "kind_hashes"}`."""
    kind: str
    subject: str
    name: str
    digest: str
    digest_form: str
    identity: str | None = None
    commit: str | None = None
    keys: tuple[str, ...] = ()
    entries: tuple[tuple[str, int], ...] = ()
    scope: tuple[str, ...] = ()
    tools: Mapping[str, object] | None = None
    # a package item (a skill or a plugin folder): where its folder is, the files its digest counts (relative to the folder), the
    # skill folders nested inside it, and the digest it would have if every text file had LF line endings (None: it has no CRLF)
    folder: str | None = None
    counted: tuple[str, ...] = ()
    nested: tuple[str, ...] = ()
    lf_digest: str | None = None
    # 1.43.1: the accepted directory links the digest folds in (a skill's and those of the skills nested in it), relative to the
    # folder; the digest covers them, so a link is never a file beside the digest
    links: tuple[str, ...] = ()
    # 1.45.0: a skill that is the scan root itself (`.`): the name it has when the folder above it is given. Read by
    # `verify_judge.judge` only, to tell a changed item from one without a statement; no output holds it. A plugin folder that is
    # the scan root has none: its digest does not tell unchanged content from changed content
    alias: str | None = None


@dataclass(frozen=True)
class Identities:
    """What a run can name by digest, sorted by subject, and what it found but cannot: `(kind, path, reason)`."""
    items: tuple[Identified, ...] = ()
    unidentified: tuple[tuple[str, str, str], ...] = ()


@dataclass(frozen=True)
class AttestationInput:
    """What `--format attestation` needs beyond the report: the identities, the findings as the run had them before the preset
    dropped or changed any (the preset never makes a statement look better), and the run and settings blocks of the predicate."""
    identities: Identities
    findings: tuple[ReportFinding, ...]
    run: Mapping[str, object]
    settings: Mapping[str, object]
    found: Discovery | None = field(default=None, compare=False, repr=False)  # 1.46.0: for `verify`, never in a statement


def _lf(files: Mapping[str, bytes]) -> dict[str, bytes] | None:
    """`files` with CRLF turned into LF in every text file (one without a NUL byte); None when no file changes."""
    changed = {path: content.replace(b"\r\n", b"\n") for path, content in files.items()
               if b"\r\n" in content and b"\x00" not in content}
    return {**files, **changed} if changed else None


def _digest(chunks) -> str:
    sha = hashlib.sha256()
    for chunk in chunks:
        sha.update(chunk)
    return sha.hexdigest()


def _merge(rows: Sequence[Identified]) -> tuple[Identified, ...]:
    """One name, one subject: rows of one subject name and one digest are one item holding every key, entry and scope; rows of one
    name and several digests each get `@` and the first 12 hex characters of their digest."""
    by_name: dict[str, dict[str, Identified]] = {}
    for row in rows:
        same = by_name.setdefault(row.subject, {})
        held = same.get(row.digest)
        same[row.digest] = row if held is None else Identified(
            held.kind, held.subject, held.name, held.digest, held.digest_form, held.identity, held.commit,
            tuple(dict.fromkeys((*held.keys, *row.keys))), tuple(dict.fromkeys((*held.entries, *row.entries))),
            tuple(dict.fromkeys((*held.scope, *row.scope))), held.tools or row.tools, held.folder, held.counted, held.nested,
            held.lf_digest, alias=held.alias or row.alias)
    merged = []
    for name, digests in by_name.items():
        for digest, row in digests.items():
            suffix = f"@{digest[:_SUFFIX]}" if len(digests) > 1 else ""
            merged.append(dataclasses.replace(row, subject=name + suffix))
    return tuple(sorted(merged, key=lambda row: row.subject))


def _tools(report: ProbeReport | None) -> tuple[str, Mapping[str, object] | None]:
    """The digest of the listing a probe read and its `tools` block; `("", None)` when no listing was read."""
    listing = report.listing if report is not None and report.status == "probed" else None
    if listing is None:
        return "", None
    complete = {kind: listed.complete for kind, listed in listing.kinds.items()}
    return listing.digest, {"read": list(listing.kinds), "complete": complete, "kind_hashes": listing.kind_hashes()}


def _config_rows(candidates: Sequence[_Candidate],
                 probes: Mapping[str, ProbeReport]) -> tuple[list[Identified], list[tuple[str, str, str]]]:
    rows: list[Identified] = []
    lost: list[tuple[str, str, str]] = []
    for candidate in candidates:
        kind = _GATE_KIND[candidate.kind]
        if candidate.identity is None:
            lost.append((kind, clean(candidate.item), candidate.reason or "unpinned"))
            continue
        name = clean(candidate.name)
        key = scope = (candidate.item,)
        entry = ((candidate.path, candidate.line),) if candidate.line is not None else ()
        if candidate.kind == "server":
            digest, tools = _tools(probes.get(candidate.item))
            form = "spellwarden-tools-v1" if tools is not None else "spellwarden-server-v1"
            rows.append(Identified(kind, f"mcp-server:{candidate.identity}", name, digest or candidate.identity, form,
                                   candidate.identity, None, key, entry, scope, tools))
        elif candidate.kind == "stdio":
            rows.append(Identified(kind, clean(f"mcp-command:{candidate.item}"), name,
                                   _digest([candidate.identity.encode("utf-8")]), "spellwarden-command-v1", candidate.identity,
                                   None, key, entry, scope))
        else:
            rows.append(Identified(kind, clean(f"{candidate.kind}:{candidate.source_url}"), name,
                                   ident.plugin_identity_digest(candidate.identity), "spellwarden-git-identity-v1",
                                   candidate.identity, candidate.pin, key, entry, scope))
    return rows, lost


def _folded_links(found: Discovery, skill) -> tuple[str, ...]:
    """The paths, from the scan root, of the accepted directory links `skill_identity` folds into `skill`'s digest: its own and
    those of every skill nested under it, from the very inputs its digest is computed with."""
    return tuple(link for link, _target in skill_identity.package_inputs(found, skill)[3])


def _own_name(root: str, skill: SkillPackage) -> str | None:
    """The name of the skill that is the scan root itself: the `name` of its front matter, else (a front matter without a name or
    one that cannot be read) the name of the folder `root`; None when neither leaves a visible one."""
    names = [os.path.basename(root)]
    try:
        names.insert(0, metadata_of(skill.engine_files()).name or "")
    except ValueError:  # past a limit (`FrontmatterLimit`), or a value YAML cannot build: it gives no name
        pass
    return next((name for name in (clean(name).strip()[:att.NAME_MAX] for name in names) if name), None)


def statement_identities(found: Discovery, options: ScanOptions, probes: Mapping[str, ProbeReport],
                         agents: Sequence[AgentReport]) -> Identities:
    """Every item of `found` that has a digest, by its digest form, and the items that have none with the gate's reason. A skill
    and a pinned command, plugin or marketplace are judged by the code the connected gate uses, whatever the organisation's gate
    settings are; servers declared in framework code, local plugin directories and the agent cards of the run are added. `probes`
    maps a server's item key to its probe report; `agents` are the run's agent reports."""
    fileset = found.fileset
    read = _reader(fileset) if fileset is not None else None
    resolvers = ident.resolver_files(fileset.paths(), read) if fileset is not None and read is not None else {}
    rows: list[Identified] = []
    lost: list[tuple[str, str, str]] = []
    for candidate in _skill_candidates(found, options, read):
        packaged = skill_identity.skill_preimage(found, candidate.skill) if candidate.identity is not None else None
        digest = _digest(packaged[1]) if packaged is not None else None
        if candidate.skill is None or digest is None or digest != candidate.identity:
            lost.append(("skill", clean(candidate.path), candidate.reason or "unhashable"))
            continue
        root = "" if candidate.skill.path == "." else candidate.skill.path
        counted = tuple(sorted(ident.package_files(candidate.skill.files, root, candidate.skill.nested).files))
        links = tuple(sorted(posixpath.relpath(link, root) if root else link for link in _folded_links(found, candidate.skill)))
        flat = _lf(candidate.skill.files)
        lf = skill_identity.skill_preimage(found, dataclasses.replace(candidate.skill, files=flat)) if flat else None
        rows.append(Identified("skill", clean(f"skill:{candidate.path}"), clean(candidate.name), digest, packaged[0],
                               keys=(candidate.path,), scope=(candidate.path,), folder=candidate.path, counted=counted,
                               nested=tuple(candidate.skill.nested), lf_digest=_digest(lf[1]) if lf else None, links=links,
                               alias=_own_name(options.root, candidate.skill) if candidate.path == "." else None))
    notices: list[Notice] = []
    for documents in (None, found.code_documents):  # configuration files, then servers declared in framework code
        built, missing = _config_rows(_config_candidates(found, ALL_KINDS, resolvers, notices, documents), probes)
        rows.extend(built)
        lost.extend(missing)
    for directory in found.plugin_dirs:
        root = "" if directory.path == "." else directory.path  # 1.45.0: with ".", no file was under the root
        nested = ident.nested_skill_roots(directory.files, root)
        packaged = ident.package_preimage(directory.files, root, nested, ())
        if packaged is None:
            lost.append(("plugin-dir", clean(directory.path), "unhashable"))
            continue
        name = clean(posixpath.basename(directory.path) or ".")
        counted = tuple(sorted(ident.package_files(directory.files, root, nested).files))
        flat = _lf(directory.files)
        lf = ident.package_preimage(flat, root, nested, ()) if flat else None
        rows.append(Identified("plugin-dir", clean(f"plugin-dir:{directory.path}"), name, _digest(packaged[1]), packaged[0],
                               keys=(directory.path,), scope=(directory.path,), folder=directory.path, counted=counted,
                               nested=tuple(nested), lf_digest=_digest(lf[1]) if lf else None))
    cards = {card.path: card for card in found.agent_cards}
    for agent in agents:
        subject, where = ("agent-card:", agent.item.partition(":")[2])
        if agent.status != "checked":
            lost.append(("agent-card", clean(where), agent.fail_reason or agent.skip_reason or "unreadable"))
        elif agent.source == "remote" and agent.card_sha256 is not None:
            rows.append(Identified("agent-card", clean(subject + where), clean(where), agent.card_sha256, "spellwarden-card-v1",
                                   keys=(agent.item,), scope=(agent.item,)))
        elif agent.source != "remote" and where in cards and cards[where].read_error is None:
            digest = hashlib.sha256(cards[where].content).hexdigest()
            rows.append(Identified("agent-card", clean(subject + where), clean(where), digest, "file-sha256-v1",
                                   keys=(agent.item,), scope=(where, agent.item)))
        else:
            lost.append(("agent-card", clean(where), "unreadable"))
    return Identities(_merge(rows), tuple(sorted(set(lost))))


def run_block(context) -> dict[str, object]:
    """The `run` object of the predicate from the CI context `ci.detect` made (None: a local run)."""
    where = {"github": "github", "gitlab": "gitlab", "other": "other_ci"}.get(getattr(context, "provider", None) or "", "local")
    if context is None or context.provider is None:
        return {"where": "local"}
    ref = f"refs/heads/{context.ref_name}" if context.ref_name else None
    return {"where": where, "repository": context.repository_identity, "commit": context.sha, "ref": ref,
            "event": context.event, "run_url": context.run_url}


def settings_block(options: ScanOptions, report) -> dict[str, object]:
    """The `settings` object of the predicate: what the run applied. The policy names no pack id, no pack version and no
    organisation rule id (a public repository's statement is public); `pack_sha256` and the rule count say which rules judged."""
    policy = (report.connected or {}).get("policy") or {}
    ids = policy.get("org_rule_ids") or []
    lookups = report.dependencies
    live = options.settings.advisories_live
    complete = not any(notice.code == "advisories_not_looked_up" for notice in report.notices)
    return {
        "fail_on": report.fail_on, "preset": options.settings.preset, "probe": options.settings.probe,
        "baseline": any(row.baseline is not None for row in report.findings), "reviewed": options.settings.reviewed,
        "lookups": {
            "dependencies": None if lookups is None else {
                "source": lookups["lookup"], "database": lookups.get("database") or None,
                "complete": bool(lookups.get("complete", False))},
            "advisories": {"source": "feed" if live else "shipped", "complete": complete}},
        "policy": {"source": policy.get("source", "baseline"), "pack_id": None, "pack_version": None,
                   "pack_sha256": policy.get("sha256"), "org_rule_ids": [], "org_rule_count": len(ids)}}


def attestation_input(found: Discovery, options: ScanOptions, report, context) -> AttestationInput:
    """The `AttestationInput` of a finished run, made before `presets.apply`, so `report.findings` are still the rules' own."""
    probes = {probe.item: probe for probe in report.probes}
    return AttestationInput(statement_identities(found, options, probes, report.agents), report.findings, run_block(context),
                            settings_block(options, report), found)

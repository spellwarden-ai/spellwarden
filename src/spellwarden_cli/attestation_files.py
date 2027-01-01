"""What `scan --save-attestations` (1.45.0) asks Spellwarden for, and the check and the file name of one bundle it answers.
Nothing here reaches the network or writes a file.

The answer is a remote party's, and both the name and the content of a file come from it. So a bundle is checked first and named
second: it must be a bundle a verifier reads, hold a statement a verifier accepts, and be the statement that was asked for (its
kind, its digest and its organisation; for a scan statement, the id the admission names). Only then are the parts of the name
taken from it, each reduced to plain letters, digits and hyphens, and the finished name is checked once more as a whole.

No signature is checked here and no key list is read: a file that passes is the one asked for, not one to trust. `spellwarden
verify` checks signatures, with the keys and the day its reader chooses."""
from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from spellwarden_scan import attestation as att
from spellwarden_scan._json import Refused, load_json
from spellwarden_scan.identity import plugin_identity_digest
from spellwarden_scan.jcs import JcsError, jcs_canonicalize
from spellwarden_scan.sigbundle import BUNDLE_MAX_BYTES, BundleError, parse_bundle

from spellwarden_cli import distant_links
from spellwarden_cli.identities import _Candidate, clean

IDENTITY_MAX = 1024  # characters of an identity the service takes
SHORT_NAME_MAX = 40
INSIDE = ("{file} lies inside {path}, so it is part of that content and changes its digest. Keep attestation files in a "
          "directory outside it.")

_FILE_NAME = re.compile(r"spellwarden-(admission|scan)-[a-z-]+-[a-z0-9-]{1,40}-[0-9a-f]{12}-[0-9]{8}\.sigstore\.json")


class InvalidBundle(ValueError):
    """A bundle that is not the one asked for, or not one a verifier reads. The text says why and never quotes the answer."""


@dataclass(frozen=True)
class Wanted:
    """One identity to ask for. `kind` is the request's word for it and `statement_kind` the statement's; `digest` is the SHA-256
    its admission must name; `items` are the report's item keys that hold it, sorted."""
    kind: str
    identity: str
    digest: str
    statement_kind: str
    items: tuple[str, ...]


@dataclass(frozen=True)
class NamedFile:
    name: str
    content: bytes


def _sha256(identity: str) -> str:
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


# a candidate's kind: the request's word for it, the statement's word for it, and the digest its admission names. The identity of
# a skill and of a server is that digest already.
_KINDS = {
    "skill": ("skill", "skill", str),
    "server": ("server", "mcp-server", str),
    "stdio": ("command", "mcp-command", _sha256),
    "plugin": ("plugin", "plugin", plugin_identity_digest),
    "marketplace": ("marketplace", "marketplace", plugin_identity_digest),
}


def wanted(candidates: Iterable[_Candidate]) -> tuple[tuple[Wanted, ...], tuple[str, ...]]:
    """What to ask for, one entry for each kind and identity in the order of both, and the cleaned item keys of the candidates
    that cannot be asked for: they have no identity, or one longer than `IDENTITY_MAX`."""
    held: dict[tuple[str, str], set[str]] = {}
    left: set[str] = set()
    for candidate in candidates:
        if not candidate.identity or len(candidate.identity) > IDENTITY_MAX:
            left.add(clean(candidate.item))
        else:
            held.setdefault((candidate.kind, candidate.identity), set()).add(candidate.item)
    asked = []
    for (kind, identity), items in held.items():
        wire_kind, statement_kind, digest_of = _KINDS[kind]
        asked.append(Wanted(wire_kind, identity, digest_of(identity), statement_kind, tuple(sorted(items))))
    return tuple(sorted(asked, key=lambda one: (one.kind, one.identity))), tuple(sorted(left))


def _statement(answered: object) -> tuple[dict[str, Any], bytes]:
    """The statement in the bundle whose file text is `answered`, and the bytes of that file. Every rule by which `verify` reads a
    file Spellwarden signed, but the signature."""
    if not isinstance(answered, str):
        raise InvalidBundle("it is not the text of a bundle file")
    try:
        content = answered.encode("utf-8")
        bundle = parse_bundle(content)
        document = load_json(bundle.payload, strict=True, max_depth=32, max_bytes=BUNDLE_MAX_BYTES)
    except (UnicodeEncodeError, BundleError, Refused):
        raise InvalidBundle("it cannot be read as a bundle") from None
    if bundle.kind != "key":
        raise InvalidBundle("it is not signed with a published key")
    try:
        canonical = jcs_canonicalize(document) == bundle.payload
    except JcsError:
        canonical = False
    if not canonical:  # two byte strings must not carry one statement
        raise InvalidBundle("its payload is not in the canonical form")
    if att.check_statement(document):
        raise InvalidBundle("its payload does not follow the published schema")
    return document, content


def _short(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:SHORT_NAME_MAX].rstrip("-") or "item"


def _named(what: str, kind: str, item_name: str, document: dict[str, Any], made_at: str, content: bytes) -> NamedFile:
    digest = document["subject"][0]["digest"]["sha256"]
    name = f"spellwarden-{what}-{kind}-{_short(item_name)}-{digest[:12]}-{made_at[:10].replace('-', '')}.sigstore.json"
    if _FILE_NAME.fullmatch(name) is None:
        raise InvalidBundle("no file name can be made from it")
    return NamedFile(name, content)


def admission_file(answered: object, asked: Wanted, org: str) -> tuple[NamedFile, str | None]:
    """The file of the admission statement `answered` for `asked` by the organisation `org`, and the id of the scan statement it
    names, None when it names none. Raises `InvalidBundle` for anything else."""
    document, content = _statement(answered)
    if document["predicateType"] != att.ADMISSION_PREDICATE_TYPE:
        raise InvalidBundle("it is not an admission")
    predicate, subject = document["predicate"], document["subject"][0]  # an admission has exactly one
    if predicate["subject_kind"] != asked.statement_kind or subject["digest"]["sha256"] != asked.digest:
        raise InvalidBundle("it is about other content")
    if predicate["registry"]["organisation"]["slug"] != org:
        raise InvalidBundle("it is from another registry")
    named = _named("admission", predicate["subject_kind"], subject["name"].partition(":")[2], document, predicate["issued_at"],
                   content)
    scan = predicate["facts"].get("scan_statement_id")
    return named, scan if isinstance(scan, str) else None


def scan_file(answered: object, statement_id: str | None) -> NamedFile:
    """The file of the scan statement `answered`, which must be the one an admission names by `statement_id`. Raises
    `InvalidBundle` for anything else, and always when the admission names none."""
    document, content = _statement(answered)
    if document["predicateType"] not in (att.SCAN_PREDICATE_TYPE, att.SCAN_INCOMPLETE_PREDICATE_TYPE):
        raise InvalidBundle("it is not a scan")
    predicate, first = document["predicate"], document["subject"][0]["name"]
    if predicate["signer"] != "spellwarden" or statement_id is None or predicate["statement_id"] != statement_id:
        raise InvalidBundle("its admission does not name it")
    entry = next((entry for entry in predicate["items"] if entry["subject"] == first), None)
    if entry is None:
        raise InvalidBundle("it does not describe its first subject")
    return _named("scan", entry["kind"], entry["name"], document, predicate["scanned_at"], content)


def lies_inside(target: str, folder: str, root: str) -> bool:
    """Whether `target` is `folder` (relative to `root`) or lies in it, by their real paths: a link into the folder is inside it.
    Neither has to exist. Where the file system ignores case, a name written in another case is the same folder."""
    from spellwarden_cli.advisories import holds

    place = distant_links.real(os.path.join(root, folder))
    path = distant_links.real(target)
    return path == place or path.startswith(place.rstrip(os.sep) + os.sep) or holds(place, path)

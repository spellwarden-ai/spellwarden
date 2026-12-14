"""`spellwarden pins pull --org SLUG` (engine 1.34.0 spec 12.2 E7, hosted spec 4.2): fetch the organisation's approved pins for
this workstation and keep them where `spellwarden guard --org-pins` reads them.

One `GET /v1/orgs/{slug}/registry/pins?install_id=<id>` with the workstation key (`SPELLWARDEN_WORKSTATION_KEY`, the one a fleet
shares; the server limits requests per device) and the device's random `install_id` from the workstation state (made and saved
when the device has none yet). The answer replaces `org-pins.json` of the organisation directory (`statedir.org_state`: from the
account, never a variable, and never inside the working directory; spec 24, E6 amended) atomically (a new file of mode 0600
beside it, fsynced, then renamed over it), only after the document validates (`orgpins.parse_document`), names the organisation
asked for, and its `digest` is the SHA-256 of the JCS of its `pins` member. A `403`, `404` or `429` is a notice and leaves the old
file; a `304` says it is current; any other failure is an error (exit 2) that leaves it too. A success records `pins_served`
in the workstation state, which is what lets the next `scan --user --upload` send its `guard` block (an older server would
answer `200` and drop that field, losing the events)."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import secrets
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from spellwarden_scan.jcs import JcsError, jcs_canonicalize

from spellwarden_cli import api, escape, orgpins, statedir, workstation
from spellwarden_cli.secret import Credentials, read_credentials
from spellwarden_cli.statedir import state_directory

KEPT_STATUSES = (403, 404, 429)  # the answers that are a notice: the old file stays and nothing fails


@dataclass(frozen=True)
class Pulled:
    """`kind` is `pulled`, `current`, `kept` (a notice: the old file stays) or `failed` (an error); `message` is one line;
    `status` the server's HTTP status when it answered with an error status (`kept` and `current`), else None."""
    kind: str
    message: str
    status: int | None = None

    @property
    def exit_code(self) -> int:
        return 2 if self.kind == "failed" else 0


def _write_atomically(directory: str, data: bytes) -> None:
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, orgpins.FILE_NAME)
    temporary = f"{path}.{secrets.token_hex(4)}.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.replace(temporary, path)
    except OSError:
        try:
            os.remove(temporary)
        except OSError:
            pass
        raise


def _validated(answer: Mapping, org: str) -> orgpins.OrgPinsFile:
    """The document of the answer; raises `orgpins.OrgPinsInvalid` (with the reason) when it is not one for `org`."""
    document = orgpins.parse_document(answer)
    if document.org != org:
        raise orgpins.OrgPinsInvalid(f"it is for the organisation {document.org}, not {org}")
    try:
        digest = hashlib.sha256(jcs_canonicalize(answer["pins"])).hexdigest()
    except JcsError:
        raise orgpins.OrgPinsInvalid("its pins cannot be canonicalised") from None
    if digest != document.digest:
        raise orgpins.OrgPinsInvalid("its digest is not the SHA-256 of its pins")
    return document


def pull(org: str, key, env: Mapping[str, str], home: str, *, platform: str, log: Callable[[str], None] = lambda _line: None
         ) -> Pulled:
    """One pull; never raises. `platform` is `sys.platform` (the state directory depends on it). The message is already through
    `escape.terminal` (S-H4): it can quote the server (an error message, an organisation or launch identity of an answer that
    does not validate), and every caller prints it to a terminal, `scan --user --upload` included."""
    result = _pull(org, key, env, home, platform=platform, log=log)
    return dataclasses.replace(result, message=escape.terminal(result.message))


def _pull(org: str, key, env: Mapping[str, str], home: str, *, platform: str, log: Callable[[str], None]) -> Pulled:
    pins_directory, refusal = statedir.org_state(platform, os.getcwd())  # the guard's own (spec 24, E6 amended)
    if refusal is not None:
        return Pulled("failed", f"the pins were not pulled: {refusal}")
    directory = state_directory(platform, env, home)  # the install id and the record that the server serves pins
    state = workstation.load_state(directory)
    install_id = state.get("install_id") or secrets.token_hex(16)
    client = workstation.client_for(key, env, log)
    try:
        answer = client.get(f"/v1/orgs/{org}/registry/pins", {"install_id": install_id})
    except api.ApiError as error:
        if error.status == 304:
            return Pulled("current", f"the organisation's pins in {pins_directory} are current", 304)
        if error.status in KEPT_STATUSES:
            why = {403: "this key may not read the pins",
                   404: "the server has no pins for this organisation, or does not serve them",
                   429: "too many requests; try again later"}[error.status]
            return Pulled("kept", f"the pins were not pulled ({error.status}: {why}); the file you have is kept", error.status)
        return Pulled("failed", f"the pins were not pulled: {error.message}")
    except Exception as exc:  # noqa: BLE001 -- a pull never fails a run, whatever it was
        return Pulled("failed", f"the pins were not pulled: internal error: {type(exc).__name__}")
    try:
        document = _validated(answer, org)
        _write_atomically(pins_directory, json.dumps(answer, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n")
        workstation.save_state(directory, install_id, state.get("device_label", ""), pins_served=True)
    except orgpins.OrgPinsInvalid as exc:
        return Pulled("failed", f"the pins were not pulled: the answer does not validate: {exc}; the file you have is kept")
    except OSError as exc:
        return Pulled("failed", f"the pins were not pulled: {pins_directory} cannot be written: "
                      f"{exc.strerror or type(exc).__name__}")
    count = len(document.pins)
    return Pulled("pulled", f"pulled {count} approved {'pin' if count == 1 else 'pins'} of {org}, current until "
                  f"{document.expires_at.strftime('%Y-%m-%dT%H:%M:%SZ')}")


def add_parser(commands: argparse._SubParsersAction) -> None:
    parser = commands.add_parser("pins", help="Keep your organisation's approved MCP tool pins on this workstation.")
    actions = parser.add_subparsers(dest="pins_command", required=True, parser_class=type(parser))
    pulled = actions.add_parser("pull", help="Pull the pins `spellwarden guard --org-pins` checks servers against.")
    pulled.add_argument("--org", required=True, metavar="SLUG", help="your organisation's slug (the dashboard address after "
                                                                      "dash.spellwarden.ai/)")
    pulled.set_defaults(handler=cmd_pull)


def cmd_pull(args: argparse.Namespace) -> int:
    credentials: Credentials = read_credentials(os.environ)  # first: the key leaves the environment
    if workstation.ORG_RE.fullmatch(args.org) is None:
        print("spellwarden: error: --org is not an organisation slug (2 to 64 lower-case letters, digits and hyphens)",
              file=sys.stderr)
        return 2
    key = credentials.workstation_key
    if key is None or workstation.KEY_RE.fullmatch(key.value) is None:
        print("spellwarden: error: SPELLWARDEN_WORKSTATION_KEY is not set to a Spellwarden key (swk_ and 40 characters): create "
              "one with access Workstation under Settings, API keys", file=sys.stderr)
        return 2
    result = pull(args.org, key, dict(os.environ), os.path.expanduser("~"), platform=workstation._platform())
    prefix = "error" if result.kind == "failed" else "notice" if result.kind == "kept" else "ok"
    print(f"spellwarden: {prefix}: {escape.terminal(result.message)}", file=sys.stderr if result.kind != "pulled" else sys.stdout)
    return result.exit_code


__all__ = ["KEPT_STATUSES", "Pulled", "add_parser", "cmd_pull", "pull"]

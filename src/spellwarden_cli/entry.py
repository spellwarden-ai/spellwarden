"""The `spellwarden` console entry point (engine 1.31.0 spec 4.6): `spellwarden guard ...` goes to `spellwarden_cli.guard.main`
without importing `spellwarden_cli.main`, which imports `api` (a network module), `run` and the commands at its top, so a guard
process holds no network module (claim B12) and starts sooner (its start is added to every server start in every client; the
engine package's own import stays, README "`spellwarden guard`"). Everything else goes to `spellwarden_cli.main.main`."""
from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    words = list(sys.argv[1:] if argv is None else argv)
    if words[:1] == ["guard"]:
        from spellwarden_cli import guard

        return guard.main(words[1:])
    from spellwarden_cli import main as command

    return command.main(words)

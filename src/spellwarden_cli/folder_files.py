"""What a folder holds beside the files a package hash counts (`spellwarden hash`, `spellwarden verify`)."""
from __future__ import annotations

import os


def beside(path: str, counted: tuple[str, ...], links: tuple[str, ...] = ()) -> tuple[str, ...]:
    """What the folder holds that is not in `counted`, without `.git` at its top. `links` (1.43.1) are directory links a digest
    folds in, relative to the folder: they and the folders above them are covered, never listed."""
    known = set(counted) | set(links)
    above = {name[:index] for name in (*counted, *links) for index, char in enumerate(name) if char == "/"}
    found: list[str] = []
    for directory, directories, names in os.walk(path):
        below = os.path.relpath(directory, path).replace(os.sep, "/")
        prefix = "" if below == "." else below + "/"
        for name in list(directories):
            if prefix + name not in above:
                directories.remove(name)
                if prefix + name != ".git" and prefix + name not in known:
                    found.append(prefix + name + "/")
        found.extend(prefix + name for name in names if prefix + name not in known and prefix + name != ".git")
    return tuple(sorted(found))

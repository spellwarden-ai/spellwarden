"""Writes src/spellwarden_scan/popular_names.py: `update_popular_names.py PYPI_TSV NPM_TOP_DOWNLOAD_JS NPM_TOP_DEPENDENT_JS`.

PYPI_TSV holds the most downloaded projects of the last months, one `name<TAB>downloads` a line, from PyPI's public download
logs (https://docs.pypi.org/api/bigquery/, also served by ClickHouse as `pypi.pypi_downloads_per_month`). The two other files
are `lib/top-download.js` and `lib/top-dependent.js` of the npm package `npm-high-impact` (MIT). Run it when a rules version
is made."""

from __future__ import annotations

import re
import sys
import textwrap
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from spellwarden_scan.osv import normalise  # noqa: E402

TARGETS = 5000
SHORTEST = 5
# Honest packages that are not widely used and that public skills install, read by hand
MEANT = {"npm": ["@prisma/adapter-ppg"], "PyPI": ["phack"]}


def slips(name: str) -> set[str]:
    """The names one slip away: two neighbours swapped, a letter doubled, one of a double letter left out."""
    found = {name[:i] + name[i + 1] + name[i] + name[i + 2 :] for i in range(len(name) - 1)}
    found |= {name[:i] + name[i] + name[i:] for i in range(len(name))}
    found |= {name[:i] + name[i + 1 :] for i in range(len(name) - 1) if name[i] == name[i + 1]}
    return found - {name}


def main() -> None:
    pypi = [
        normalise("PyPI", line.split("\t")[0])
        for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
        if "\t" in line
    ]
    npm, dependent = (re.findall(r"^  '([^']+)'", Path(name).read_text(encoding="utf-8"), re.MULTILINE) for name in sys.argv[2:4])
    out = [
        '"""2.0.0: the names SW-DEP-003 compares with, made by scripts/update_popular_names.py on '
        + date.today().isoformat()
        + ".\n\n"
        "`POPULAR`: the most downloaded packages of each registry. `KNOWN`: other widely used packages whose name is one slip from one\n"
        "of those, which are therefore never reported. PyPI: its public download logs. npm: the package npm-high-impact (MIT,\n"
        '(c) Titus Wormer)."""\n\nPOPULAR = {'
    ]
    known = {}
    for ecosystem, names, more in (("PyPI", pypi, []), ("npm", npm, dependent)):
        targets = [name for name in names[:TARGETS] if len(name) >= SHORTEST and name.isascii()]
        chosen = set(targets)
        known[ecosystem] = sorted(name for name in {*names, *more} - chosen if slips(name) & chosen)
        known[ecosystem] += sorted(name for name in chosen if slips(name) & chosen)
        known[ecosystem] = sorted({*known[ecosystem], *MEANT[ecosystem]})
        lines = textwrap.wrap(" ".join(targets), 124, break_long_words=False, break_on_hyphens=False)
        out.append(f'    "{ecosystem}": frozenset("""\n' + "\n".join(lines) + '\n""".split()),')
    out.append("}\nKNOWN = {")
    for ecosystem, names in known.items():
        lines = textwrap.wrap(" ".join(names), 124, break_long_words=False, break_on_hyphens=False)
        out.append(f'    "{ecosystem}": frozenset("""\n' + "\n".join(lines) + '\n""".split()),')
    out.append("}\n")
    target = Path(__file__).resolve().parents[1] / "src" / "spellwarden_scan" / "popular_names.py"
    target.write_text("\n".join(out), encoding="utf-8")
    print({ecosystem: len(names) for ecosystem, names in known.items()}, target.stat().st_size, "bytes")


if __name__ == "__main__":
    main()

"""Engine 1.31.0, the review of area `osv` (P6-8): the engine's side of items M3, M4, M5, m1, m2 and m7. pip's own reading is
written here as fixed expected outputs (taken from pip 24.0's `req_file`), never run at test time; names are fictitious."""
from __future__ import annotations

import pytest

from spellwarden_scan.manifests import read_manifest


def deps(result):
    return [(d.name, d.version, d.line) for d in result.dependencies]


# --- M3: the requirements reader reads as pip does ------------------------------------------------------------------------------

@pytest.mark.parametrize("text, expected, includes, not_registry", [
    # pip never continues a comment line: the next line is a requirement (pip: [(2, 'sw-fixture-evilpy==0.0.1')])
    ("# pinned for the build \\\nsw-fixture-evilpy==0.0.1\n", [("sw-fixture-evilpy", "0.0.1", 2)], (), 0),
    ("   # indented \\\nsw-fixture-evilpy==0.0.1\n", [("sw-fixture-evilpy", "0.0.1", 2)], (), 0),
    # a continued line ending in a comment line: the comment is cut, the requirement kept
    ("sw-fixture-a==1.0 \\\n# a note\n", [("sw-fixture-a", "1.0", 1)], (), 0),
    # pip joins continued lines with nothing between them
    ("sw-fixture-a==0.0.\\\n1\n", [("sw-fixture-a", "0.0.1", 1)], (), 0),
    # -r wherever it stands on an option line, quoted, attached, or as an abbreviation of --requirement
    ("-i https://pypi.org/simple -r hidden/evil.txt\n", [], ("hidden/evil.txt",), 0),
    ('-r "hidden/my reqs.txt"\n', [], ("hidden/my reqs.txt",), 0),
    ("--requirem hidden/evil.txt\n--requirem=hidden/two.txt\n-rhidden/three.txt\n", [],
     ("hidden/evil.txt", "hidden/two.txt", "hidden/three.txt"), 0),
    ("-r a.txt -r b.txt\n", [], ("a.txt", "b.txt"), 0),
    # a word left over on an option line is not installed by pip
    ("-r a.txt sw-fixture-a==1.0\n", [], ("a.txt",), 0),
    ("-e ./local --no-index\n", [], (), 1),
    ("sw-fixture-a==1.0 --hash=sha256:aaaa --hash sha256:bbbb\n", [("sw-fixture-a", "1.0", 1)], (), 0),
    ("-c constraints.txt\n--pre\n--prefer-binary\n-C key=value\n", [], (), 0),
])
def test_m3_lines_are_read_as_pip_reads_them(text, expected, includes, not_registry):
    result = read_manifest("requirements.txt", text.encode())
    assert (deps(result), result.includes, result.not_registry, result.not_read) == (expected, includes, not_registry, ())


@pytest.mark.parametrize("line", [
    "--re hidden/evil.txt",  # ambiguous: --requirement and --require-hashes (pip: an error)
    "--sw-unknown-option hidden/evil.txt",  # pip does not know it
    "-r",  # no value
    '-r "unclosed',  # no closing quote
    "--pre=yes",  # a value given to a flag
    "-x hidden/evil.txt",
])
def test_m3_an_option_line_pip_would_refuse_is_not_read_never_nothing(line):
    result = read_manifest("requirements.txt", f"sw-fixture-a==1.0\n{line}\n".encode())
    assert deps(result) == [("sw-fixture-a", "1.0", 1)] and result.includes == ()
    assert result.not_read == ("line 2, an option line pip would refuse or the scanner cannot read as pip does",)

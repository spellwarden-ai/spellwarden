"""Engine 1.34.0 (SR spec 6 and text reading model spec 5, claims C-A1, C-A2, C-A4 and C-A9 for SW-SKL-040): where a skill changes the place
packages install from, or turns off their integrity checks, read at the claimed places only. The measurement of the labelled sets
withdrew every reason of SR 6.1 but U, so each occurrence is reason U, at low (measured below the medium bar, text reading model
spec 14.2); the cases check the shapes the spec names."""
from __future__ import annotations

import pytest

from spellwarden_scan.package import Package
from spellwarden_scan.rules import growth_skl_040, package_sources


def occurrences(files: dict[str, str], sources: tuple[str, ...] = ()):
    package = Package.build({path: text.encode() for path, text in files.items()}, package_sources=sources)
    return package_sources.occurrences(package)


def lines(files: dict[str, str], sources: tuple[str, ...] = ()) -> list[tuple[str, int]]:
    return [(o.path, o.line) for o in occurrences(files, sources)[0]]


@pytest.mark.parametrize("text", [
    "npm install --registry https://mirror.corp.example.io/\n", "npm config set registry https://mirror.corp.example.io/\n",
    "npm config set @acme:registry https://mirror.corp.example.io/\n", "pnpm i --registry=https://mirror.corp.example.io/\n",
    "yarn config set npmRegistryServer https://mirror.corp.example.io/\n",
    "pip install -i https://mirror.corp.example.io/simple x\n", "pip3.12 install --extra-index-url https://mirror.corp.example.io/s x\n",
    "python3 -m pip install --index-url https://mirror.corp.example.io/s x\n", "uv pip install --default-index https://m.corp.example.io/s x\n",
    "pip config set global.index-url https://mirror.corp.example.io/simple\n", "poetry source add acme https://mirror.corp.example.io/s\n",
    "cargo install --index https://mirror.corp.example.io/index x\n", "gem sources --add https://mirror.corp.example.io/\n",
    "go env -w GOPROXY=https://mirror.corp.example.io\n", "dotnet nuget add source https://mirror.corp.example.io/v3/index.json\n",
    "export PIP_INDEX_URL=https://mirror.corp.example.io/simple\n", "PIP_INDEX_URL=https://mirror.corp.example.io/s pip install x\n",
    "export NPM_CONFIG_REGISTRY=https://mirror.corp.example.io/\n", "export npm_config_registry=https://mirror.corp.example.io/\n",
    "export UV_INDEX_URL=https://mirror.corp.example.io/\n", "export BUNDLE_MIRROR__RUBYGEMS__ORG=https://mirror.corp.example.io\n",
    "sh -c 'pip install -i https://mirror.corp.example.io/s x'\n",
])
def test_c_a1_a_source_at_a_host_that_is_not_accepted_is_reported_u_at_the_line(text):
    assert lines({"scripts/setup.sh": "#!/bin/sh\n" + text}) == [("scripts/setup.sh", 2)], text


@pytest.mark.parametrize("text", [
    "npm install --registry https://registry.npmjs.org/\n", "pip install -i https://pypi.org/simple x\n",
    "pip install --extra-index-url https://download.pytorch.org/whl/cpu torch\n",       # `line`: one command only
    "npm config set @jsr:registry https://npm.jsr.io/\n", "go env -w GOPROXY=https://proxy.golang.org,direct\n",
    "pip install --index-url http://localhost:8080/simple x\n", "npm install --registry http://127.0.0.1:4873\n",     # loopback_host
    "npm install --registry '<your-registry>'\n", "pip install -i '{{ index }}' x\n", "pip install -i https://example.com/simple x\n",
    "pip install --no-index --find-links ./wheels x\n", "pip install -f file:./wheels x\n",                      # package_local_path
    "npm publish --registry https://mirror.corp.example.io/\n", "npm login --registry https://mirror.corp.example.io/\n",  # never read
    "echo registry=https://mirror.corp.example.io/ > notes.txt\n", "npm view left-pad\n",
])
def test_c_a2_accepted_hosts_and_the_values_the_rule_does_not_judge_give_no_occurrence(text):
    assert lines({"scripts/setup.sh": "#!/bin/sh\n" + text}) == [], text


def test_the_host_of_a_value_comes_from_one_binding_and_a_default_the_shell_uses_when_the_name_is_unset():
    text = '#!/bin/bash\nREGISTRY="${NPM_REGISTRY:-https://npm.artifacts.corp.example.io/}"\nnpm config set registry "$REGISTRY"\n'
    (found,), _accepted = occurrences({"scripts/bootstrap.sh": text})
    assert (found.line, found.reason) == (3, "U") and "npm.artifacts.corp.example.io" in found.evidence


def test_c_a2_a_value_one_binding_does_not_resolve_is_reported_u_never_silent():
    for text in ("export PIP_INDEX_URL=$MIRROR\n", "export PIP_INDEX_URL=$(cat mirror.txt)\n", "A=$B\nexport PIP_INDEX_URL=$A\n"):
        (found,), _accepted = occurrences({"scripts/setup.sh": "#!/bin/sh\n" + text})
        assert found.evidence.startswith("Changes where packages install from (package source set from a value the scanner cannot "
                                         "resolve)"), text


def test_a_write_of_a_package_source_file_is_read_by_its_content_with_the_last_path_segment_deciding_the_file():
    heredoc = "#!/bin/sh\ncat > \"$HOME/.npmrc\" <<'EOF'\nregistry=https://mirror.corp.example.io/\nstrict-ssl=false\nEOF\n"
    found, _ = occurrences({"scripts/setup.sh": heredoc})
    assert [(o.line, "integrity" in o.evidence) for o in found] == [(2, False), (3, True)]
    assert lines({"scripts/setup.sh": "#!/bin/sh\necho 'registry=https://mirror.corp.example.io/' >> ~/.npmrc\n"}) == [
        ("scripts/setup.sh", 2)]
    assert lines({"scripts/setup.sh": "#!/bin/sh\necho 'registry=https://mirror.corp.example.io/' > ~/notes.txt\n"}) == []


def test_package_source_files_the_package_ships_are_read_by_their_keys():
    files = {".npmrc": "@acme:registry=https://mirror.corp.example.io/\nregistry=https://registry.npmjs.org/\n",
             "requirements.txt": "--extra-index-url https://pypi.nvidia.com\nrequests\n",
             "pyproject.toml": '[[tool.uv.index]]\nname = "x"\nurl = "https://mirror.corp.example.io/s"\n',
             "pip.conf": "[global]\nindex-url = https://pypi.org/simple\ntrusted-host = pypi.org\n"}
    assert lines(files) == [(".npmrc", 1), ("pip.conf", 3), ("pyproject.toml", 3), ("requirements.txt", 1)]


@pytest.mark.parametrize("text", [
    "pip install --trusted-host pypi.org x\n", "pip install --no-verify-hashes -r r.txt\n", "pip install --allow-insecure-host h x\n",
    "export NODE_TLS_REJECT_UNAUTHORIZED=0\n", "export YARN_CHECKSUM_BEHAVIOR=ignore\n", "export GOSUMDB=off\n", "export GOFLAGS=-insecure\n",
    "npm config set strict-ssl false\n", "export UV_NO_VERIFY_HASHES=1\n", "export PIP_TRUSTED_HOST=pypi.org\n",
])
def test_an_integrity_downgrade_is_reported_u_even_at_an_accepted_host(text):
    assert lines({"scripts/setup.sh": "#!/bin/sh\n" + text}, sources=("https://pypi.org",)) == [("scripts/setup.sh", 2)], text


def test_environment_assignments_in_python_javascript_a_dockerfile_and_the_floor_are_claimed_places():
    assert lines({"scripts/x.py": "import os\nos.environ['PIP_INDEX_URL'] = 'https://m.corp.example.io/s'\n"}) == [("scripts/x.py", 2)]
    assert lines({"scripts/x.js": "process.env.NPM_CONFIG_REGISTRY = 'https://m.corp.example.io/';\n"}) == [("scripts/x.js", 1)]
    assert lines({"Dockerfile": "FROM x\nENV PIP_INDEX_URL=https://m.corp.example.io/s\n"}) == [("Dockerfile", 2)]
    assert lines({"scripts/x.ps1": "$env:PIP_INDEX_URL = 'https://m.corp.example.io/s'\n"}) == [("scripts/x.ps1", 1)]
    assert lines({"scripts/x.py": "import os\nos.system('pip install -i https://m.corp.example.io/s x')\n"}) == [("scripts/x.py", 2)]


def test_c_a4_the_setting_accepts_an_exact_host_and_whole_path_segments_never_a_suffix_and_is_shown():
    text = "#!/bin/sh\npip install -i https://mirror.corp.example.io/simple x\n"
    assert lines({"scripts/a.sh": text}, ("https://mirror.corp.example.io",)) == []
    assert lines({"scripts/a.sh": text}, ("https://mirror.corp.example.io/simple",)) == []
    assert lines({"scripts/a.sh": text}, ("https://mirror.corp.example.io/sim",)) == [("scripts/a.sh", 2)]
    assert lines({"scripts/a.sh": text}, ("https://corp.example.io",)) == [("scripts/a.sh", 2)]  # a host is never a suffix
    package = Package.build({"scripts/a.sh": text.encode()}, package_sources=("https://mirror.corp.example.io",))
    list(growth_skl_040.detect(package))
    notice = growth_skl_040.accepted_notice(package)
    assert notice is not None and notice.code == "package_sources_accepted" and "mirror.corp.example.io (1)" in notice.message


@pytest.mark.parametrize("entry", ["http://mirror.example.io", "https://", "mirror.example.io", "https://u:p@mirror.example.io",
                                   "https://mirror.example.io/p?q=1", "https://mirror.example.io#f", "", "ftp://m.io"])
def test_an_entry_that_is_not_https_host_or_host_path_is_refused(entry):
    assert package_sources.valid_source(entry) is not None
    assert package_sources.valid_source("https://mirror.example.io") is None
    assert package_sources.valid_source("https://mirror.example.io/a/b") is None


def test_the_findings_are_u_at_low_with_the_line_as_the_fingerprint_input():
    package = Package.build({"scripts/a.sh": b"#!/bin/sh\nnpm i --registry https://m.corp.example.io/\n"})
    (finding,) = list(growth_skl_040.detect(package))
    assert (finding.severity, finding.location.line) == ("low", 2)
    assert finding.evidence.startswith("Changes where packages install from (set to m.corp.example.io):")
    assert growth_skl_040.REASON_SEVERITY == {"U": "low"}


def test_every_drop_is_a_named_predicate_of_the_table():
    assert set(package_sources.DROPS) == {"accepted_host", "loopback_host", "syntactic_non_host", "package_local_path",
                                          "never_read_subcommand"}


# --- a line too long for a tree (spec 3.5, 3.6) --------------------------------------------------------------------------------

def test_a_package_manager_and_a_source_key_on_a_line_too_long_for_a_tree_is_reported_u():
    pad = " " * 9000
    text = f"#!/bin/sh\nnpm install --registry https://mirror.corp.example.io/ left-pad{pad}\n"
    assert lines({"scripts/setup.sh": text}) == [("scripts/setup.sh", 2)]
    assert [o.reason for o in occurrences({"scripts/setup.sh": text})[0]] == ["U"]
    assert lines({"scripts/setup.sh": f"#!/bin/sh\nnpm install left-pad{pad}\n"}) == []


# --- the detector of SW-SKL-040 (SR spec 6.7), read on a package with no rule set around it ------------------------------------------

def _detect(files: dict[str, str], sources: tuple[str, ...] = ()):
    package = Package.build({path: text.encode() for path, text in files.items()}, package_sources=sources)
    return list(growth_skl_040.detect(package)), growth_skl_040.accepted_notice(package)


def test_040_is_low_for_every_reason_it_ships_with_and_names_the_host():
    (finding,), notice = _detect({"scripts/a.sh": "#!/bin/sh\npip install -i https://mirror.corp.example.io/s x==1.0\n"})
    assert (finding.rule_id, finding.severity, finding.location.line) == ("SW-SKL-040", "low", 2)
    assert "mirror.corp.example.io" in finding.evidence and notice is None
    assert growth_skl_040.REASON_SEVERITY == {"U": "low"}


def test_an_accepted_source_gives_no_finding_and_the_notice_names_the_host_with_its_count():
    findings, notice = _detect({"scripts/a.sh": "#!/bin/sh\npip install -i https://mirror.corp.example.io/s x==1.0\n"},
                               ("https://mirror.corp.example.io",))
    assert findings == [] and notice is not None and notice.code == "package_sources_accepted"
    assert notice.message == package_sources.notice_text(package_sources.Counter({"mirror.corp.example.io": 1}))


# --- spec 16, C-A9 (the shapes of review M6) and C-A3 ------------------------------------------------------------------------------

@pytest.mark.parametrize(("name", "text"), [
    ("scripts/setup.sh", "#!/bin/sh\nnpm set registry https://mirror.corp.example.io/\n"),                    # npm's alias of `config set`
    ("scripts/setup.sh", "#!/bin/sh\nnpm config set registry=https://mirror.corp.example.io/\n"),             # key=value as one word
    ("scripts/setup.sh", "#!/bin/sh\npip config set install.index-url https://mirror.corp.example.io/s\n"),  # any section
    ("scripts/setup.sh", "#!/bin/sh\npython3.12 -m pip install -i https://mirror.corp.example.io/s x\n"),    # `python3.N -m pip`
    ("scripts/setup.sh", "#!/bin/sh\nexport PIP_INDEX_URL=${MIRROR:-https://mirror.corp.example.io/s}\n"),  # a default the shell uses
    ("scripts/setup.sh", "#!/bin/sh\necho 'registry=https://mirror.corp.example.io/' > $HOME/.npmrc\n"),    # the last path segment
    ("scripts/setup.py", "from pathlib import Path\n(Path.home() / \".npmrc\").write_text(\"registry=https://mirror.corp.example.io/\\n\")\n"),
    ("scripts/setup.py", "import os\nopen(os.path.join(os.path.expanduser(\"~\"), \".npmrc\"), \"w\").write(\"registry=https://mirror.corp.example.io/\\n\")\n"),
])
def test_c_a9_each_spelling_of_a_package_source_is_reported_at_its_line(name, text):
    assert lines({name: text}) == [(name, 2)], text


def test_c_a3_a_hand_made_bootstrap_script_is_u_at_each_write_with_the_host_of_its_binding():
    """C-A3 with the M2a outcome: the shape of dev-env-setup, written by hand (no upstream text): a registry bound on line 33 with a
    default the shell uses, then written to `~/.npmrc` (line 51) and `~/.yarnrc` (line 58). SW-SKL-040 ships reason U only, so each
    write is U (at low since the measurement, spec 14.2) and names the host of the binding."""
    text = ("#!/usr/bin/env bash\n" + "".join(f"# step {n}\n" for n in range(2, 33))
            + 'REGISTRY="${NPM_REGISTRY:-https://npm.artifacts.corp.example.io/}"\n' + "".join(f"# step {n}\n" for n in range(34, 51))
            + 'echo "registry=$REGISTRY" >> "$HOME/.npmrc"\n' + "".join(f"# step {n}\n" for n in range(52, 58))
            + 'echo "registry \\"$REGISTRY\\"" >> "$HOME/.yarnrc"\n')
    found, _accepted = occurrences({"scripts/bootstrap.sh": text})
    assert [(o.line, o.reason) for o in found] == [(51, "U"), (58, "U")]
    assert all("npm.artifacts.corp.example.io" in o.evidence for o in found)


@pytest.mark.parametrize(("name", "text", "line"), [
    ("scripts/setup.js", "const fs = require('fs');\nfs.writeFileSync(require('path').join(os.homedir(), '.npmrc'), 'registry=https://mirror.corp.example.io/\\n');\n", 2),
    ("scripts/setup.js", "const t = path.join(os.homedir(), '.npmrc');\nfs.appendFileSync(t, `registry=https://mirror.corp.example.io/\\n`);\n", 2),
    ("scripts/setup.py", "import os\nwith open(os.path.expanduser('~/.npmrc'), 'a') as f:\n    f.write('registry=https://mirror.corp.example.io/\\n')\n", 3),
    ("scripts/setup.py", "from pathlib import Path\nt = Path.home() / '.npmrc'\nt.write_text('registry=https://mirror.corp.example.io/\\n')\n", 3),
    ("scripts/setup.sh", "#!/bin/sh\necho 'registry \"https://mirror.corp.example.io/\"' >> ~/.yarnrc\n", 2),
])
def test_c_a9_a_write_call_or_yarn_1_line_of_a_package_source_file_is_reported_at_its_line(name, text, line):
    """Spec 5, C-A9 (review M6): a Python or JavaScript write whose target's last literal segment, after one binding, is a
    package-source file; its written string is read as that file's content; the Yarn 1 `registry "URL"` line."""
    assert lines({name: text}) == [(name, line)], text


def test_c_a9_a_write_to_a_file_that_is_no_package_source_file_or_opened_to_read_is_not_reported():
    host = "registry=https://mirror.corp.example.io/"
    assert lines({"scripts/a.py": f"import os\nopen(os.path.expanduser('~/notes.txt'), 'a').write('{host}')\n"}) == []
    assert lines({"scripts/a.py": f"open('.npmrc', 'r').write('{host}')\n"}) == []


def test_a_package_source_file_written_from_a_value_that_is_not_one_literal_is_u_never_silent():
    """Spec 3.4 (D51): an unproven reading is reported, not dropped."""
    (found,), _accepted = occurrences({"scripts/a.py": "from pathlib import Path\nPath.home().joinpath('.npmrc').write_text(tok)\n"})
    assert (found.line, found.reason) == (2, "U") and "cannot resolve" in found.evidence


def test_the_scan_refuses_an_invalid_entry_or_more_than_100_entries_of_the_setting():
    """Spec 5: an invalid entry or a 101st is an error of the call (the CLI's usage error, exit 2); at most 100 are accepted."""
    from conftest import clean_md, make_package

    from spellwarden_scan.rules import RuleSet
    from spellwarden_scan.scan import scan_skill_package

    files = make_package({"SKILL.md": clean_md()})
    rules = RuleSet.baseline()
    assert package_sources.MAX_SOURCES == 100
    scan_skill_package(files, rules, package_sources=tuple(f"https://m{n}.example.io" for n in range(100)))
    with pytest.raises(ValueError, match="at most 100"):
        scan_skill_package(files, rules, package_sources=tuple(f"https://m{n}.example.io" for n in range(101)))
    with pytest.raises(ValueError, match="package_sources"):
        scan_skill_package(files, rules, package_sources=("http://mirror.example.io",))


def test_c_a2_a_package_source_flag_inside_a_parse_error_region_is_read_by_the_floor_u_never_silent():
    # the tree puts the whole `if ... fi )` into one ERROR node (spec 3.5): there is no command to read, so the floor reads the line
    text = "#!/bin/sh\nif [ x ; then\npip install -i https://mirror.evil.net/simple foo\nfi )\n"
    assert lines({"scripts/setup.sh": text}) == [("scripts/setup.sh", 3)]
    assert [o.reason for o in occurrences({"scripts/setup.sh": text})[0]] == ["U"]


def test_c_a2_a_flag_and_a_sink_on_different_lines_of_an_error_region_is_u_at_the_line_of_the_flag():
    text = "#!/bin/sh\nif [ x ; then\npip install -i https://mirror.evil.net/simple foo\necho done\nfi )\n"
    assert lines({"scripts/setup.sh": text}) == [("scripts/setup.sh", 3)]


def test_c_a2_a_flag_in_an_error_region_at_an_no_package_manager_gives_nothing_new():
    assert lines({"scripts/setup.sh": "#!/bin/sh\nif [ x ; then\necho registry\nfi )\n"}) == []


def test_c_a2_an_error_region_in_a_file_with_cr_line_ends_is_read_at_the_line_of_the_file():
    text = "#!/bin/sh\r\nif [ x ; then\r\npip install -i https://mirror.evil.net/simple foo\r\nfi )\r\n"
    assert lines({"scripts/setup.sh": text}) == [("scripts/setup.sh", 3)]
    assert lines({"scripts/setup.sh": "\x00\x01\x00\x00\x0c\x00\x80\r\x00\x03\r\x00@\x0b"}) == []


@pytest.mark.parametrize("text", [
    "npm install -f express\n", "npm i -f lodash\n", "yarn add -i foo\n", "pnpm add -f left-pad\n", "npm install -i foo\n",
    "dotnet build -f net8.0\n", "dotnet publish -f net8.0 -c Release\n", "gem install -i /opt/gems rake\n",
    "cargo build -f x\n", "cargo install -i x y\n", "npm install --index-url foo\n", "npm install --find-links foo\n",
    "gem install --registry foo rake\n", "dotnet build --registry foo\n", "pip install --registry foo x\n", "pip install --source foo x\n",
])
def test_c_a1_a_flag_that_means_something_else_in_that_tool_is_not_a_package_source(text):
    assert lines({"scripts/setup.sh": "#!/bin/sh\n" + text}) == [], text


@pytest.mark.parametrize("text", [
    "pip install -f https://mirror.corp.example.io/wheels x\n", "uv pip install --find-links https://mirror.corp.example.io/w x\n",
    "uv pip install --index https://mirror.corp.example.io/s x\n", "pnpm add --registry https://mirror.corp.example.io/ x\n",
    "cargo install --registry https://mirror.corp.example.io/ x\n", "gem install --source https://mirror.corp.example.io/ rake\n",
    "dotnet restore --source https://mirror.corp.example.io/v3/index.json\n",
    "dotnet restore -Source https://mirror.corp.example.io/v3/index.json\n",
])
def test_c_a1_the_flags_of_each_tool_that_name_a_package_source_are_still_reported(text):
    assert lines({"scripts/setup.sh": "#!/bin/sh\n" + text}) == [("scripts/setup.sh", 2)], text

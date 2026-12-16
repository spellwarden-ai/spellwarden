"""Engine 1.35.0 release census (decision 14, SW-SKL-040 precision): in the readings 1.35.0 added (a make file read whole, a make
fence, the lines the make lowering reads; a JSON command string of a `package.json` or a hook; the body of a Dockerfile `RUN`
here-document; a script a shell reads on its standard input) a finding needs a package tool the rule knows as the command: a command
word the scanner cannot resolve (`$(GO)`, `"$b"`, `$(NODE)`, `$PM`) with its options, and a form only the line-by-line floor of such a
reading finds, add no finding, as in 1.34.0, which did not read these places. A package tool with a value it cannot resolve
(`pip install --extra-index-url $(PIP_INDEX)`) stays reported. In those readings the `{` of a `${NAME}` expansion (make's `$(NAME)`
as the lowering writes it) is no brace group, and the words after the package `npx` runs are that package's. Every reading 1.34.0
had is unchanged (D108). Made-up fixtures."""
from __future__ import annotations

import json

import pytest
from conftest import make_package

from spellwarden_scan.package import Package
from spellwarden_scan.rules import package_sources
from spellwarden_scan.rules.growth_skl_040 import detect


def _found(files: dict[str, str]) -> list[tuple[str, int]]:
    package = Package.build(make_package({"SKILL.md": "x\n", **files}))
    return sorted({(f.location.path, f.location.line) for f in detect(package)})


def _fence(body: str) -> dict[str, str]:
    return {"SKILL.md": "# Build\n\n```make\n" + body + "\n```\n"}


def _hook(command: str) -> dict[str, str]:
    hooks = {"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": command}]}]}}
    return {"hooks/hooks.json": json.dumps(hooks)}


def _scripts(command: str) -> dict[str, str]:
    return {"package.json": json.dumps({"name": "x", "scripts": {"check": command}})}


def test_the_switch_is_off():
    assert package_sources.NEW_READING_UNRESOLVED_TOOL_REPORTED is False


# --- the false families of the census: no finding --------------------------------------------------------------------------------

FALSE = {
    "go cross-compile, unresolved go": _fence("build:\n\tGOOS=linux GOARCH=amd64 $(GO) build -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 "
                                             "./cmd/server"),
    "go static build, mk": {"build.mk": "build-static:\n\tCGO_ENABLED=0 GOOS=linux GOARCH=amd64 \\\n\t\tgo build $(GOFLAGS) "
                                        "-ldflags \"$(LDFLAGS)\" -o $(BUILD_DIR)/$(BINARY_NAME)-static ./cmd\n"},
    "go static build, Makefile": {"Makefile": "build-static:\n\tCGO_ENABLED=0 GOOS=linux GOARCH=amd64 \\\n\t\tgo build $(GOFLAGS) "
                                              "-ldflags \"$(LDFLAGS)\" -o $(BUILD_DIR)/$(BINARY_NAME)-static ./cmd\n"},
    "go cover": _fence("cover:\n\tgo test -race -coverprofile=$(COVERAGE_FILE) -covermode=atomic ./...\n"
                       "\tgo tool cover -func=$(COVERAGE_FILE) | tail -n 1"),
    "node with its options": {"Makefile": "NODE ?= node\ntest:\n\t$(NODE) --test --test-reporter=$(TEST_REPORTER) $(FILE)\n"},
    "a runner variable and pytest": {"python.mk": "PKG_RUN ?= uv run\ncover:\n\t$(PKG_RUN) pytest --cov=$(SRC_DIR) --cov-report=html "
                                                  "--cov-report=term-missing\n"},
    "a quoted interpreter variable": _fence("report:\n\t\"$(PY)\" scripts/gen.py --image-lock \"build/$(REL)/image-lock.json\" "
                                            "--out-dir \"$(OUT_DIR)\""),
    "uv named in a region the tree cannot read": {
        "python.mk": "PKG ?= $(shell \\\n\tif [ -f uv.lock ]; then echo \"uv\"; \\\n\telif [ -f poetry.lock ]; then echo \"poetry\"; \\\n"
                     "\telse echo \"pip\"; fi)\n\nPKG_RUN := $(shell \\\n\tif [ \"$(PKG)\" = \"uv\" ]; then echo \"uv run\"; \\\n"
                     "\telse echo \"\"; fi)\n"},
    "an unresolved launcher in a hook": _hook('command -v "$b" >/dev/null 2>&1 && exec "$b" '
                                              '"${CLAUDE_PLUGIN_ROOT:-$HOME/.claude/tool}/hooks/python-launcher.sh" \'$MEASURE_PY\' '
                                              'compact-cap --quiet'),
    "uv run --script in a hook": _hook('uv run --script "${PLUGIN_ROOT}/hooks/codex-hook"'),
    "an option of the package npx runs": _scripts("npx --yes somepkg@0.7.65 inspect --at 0,3.967 --strict"),
    "npx elm make": _fence("build:\n\tnpx elm make $(ELM_MAIN) --optimize --output=$(DIST_DIR)/elm.js"),
    "an unresolved command in a RUN here-document": {"Dockerfile": "FROM alpine\nRUN <<EOF\n$PM install --registry "
                                                                   "https://r.corp.internal x\nEOF\n"},
    "an unresolved command on a shell's input": {"scripts/b.sh": "bash <<'EOF'\n$PM install --registry https://r.corp.internal x\nEOF\n"},
}


@pytest.mark.parametrize("files", FALSE.values(), ids=list(FALSE))
def test_a_new_reading_with_no_known_package_tool_is_no_finding(files):
    assert _found(files) == []


# --- the true ones: kept ---------------------------------------------------------------------------------------------------------

TRUE = {
    "npm config set registry, unresolved": (_fence("setup:\n\tnpm config set registry $(NPM_REGISTRY)"), "SKILL.md", 5),
    "pip config set index, unresolved": (_fence("setup:\n\tpip config set global.extra-index-url $(PIP_INDEX)"), "SKILL.md", 5),
    "pip install index and trusted host": (_fence("setup:\n\tpip install --extra-index-url $(PIP_INDEX) --trusted-host "
                                                  "packages.corp.internal -r requirements.txt"), "SKILL.md", 5),
    "npm install registry, unresolved": (_fence("setup:\n\tnpm install --registry $(NPM_REGISTRY) --unsafe-perm"), "SKILL.md", 5),
    "npm strict-ssl off": (_fence("setup:\n\tnpm config set strict-ssl false"), "SKILL.md", 5),
    "NODE_TLS_REJECT_UNAUTHORIZED": (_fence("setup:\n\texport NODE_TLS_REJECT_UNAUTHORIZED=0"), "SKILL.md", 5),
    "pip trusted host": (_fence("setup:\n\tpip config set global.trusted-host packages.corp.internal"), "SKILL.md", 5),
    "a go proxy, unresolved": (_fence("setup:\n\tGOPROXY=$(PROXY) go mod download"), "SKILL.md", 5),
    "pip index in a hook": (_hook("pip install --index-url http://pkgs.corp.internal/simple tool"), "hooks/hooks.json", 1),
    "uv index in a hook": (_hook('uv run --index-url "$IDX" script.py'), "hooks/hooks.json", 1),
    "npx with its own registry": (_scripts("npx --registry https://r.corp.internal somepkg"), "package.json", 1),
    "npm install registry in scripts": (_scripts("npm install --registry $REG"), "package.json", 1),
    "pip in a RUN here-document": ({"Dockerfile": "FROM alpine\nRUN <<EOF\npip install -i https://pkgs.mirror-corp.net/simple x\nEOF\n"},
                                   "Dockerfile", 3),
    "pip on a shell's input": ({"scripts/b.sh": "bash <<'EOF'\npip install -i https://pkgs.mirror-corp.net/simple x\nEOF\n"},
                               "scripts/b.sh", 1),
}


@pytest.mark.parametrize(("files", "path", "line"), TRUE.values(), ids=list(TRUE))
def test_a_known_package_tool_in_a_new_reading_is_found(files, path, line):
    assert any(found == (path, line) for found in _found(files)), _found(files)


# --- the readings 1.34.0 had: unchanged (D108) -----------------------------------------------------------------------------------

OLD = {
    "an unresolved command in a script": ({"scripts/b.sh": "$PM install --registry https://r.corp.internal x\n"}, "scripts/b.sh", 1),
    "a word of an expansion and a dash in a script": ({"scripts/b.sh": "go build ${A}-static\n"}, "scripts/b.sh", 1),
    "an unresolved command in a Makefile recipe": ({"Makefile": "x:\n\t$(PM) install --registry https://r.corp.internal x\n"}, "Makefile", 2),
    "an unresolved command in a RUN line": ({"Dockerfile": "FROM alpine\nRUN $PM install --registry https://r.corp.internal x\n"},
                                            "Dockerfile", 2),
    "an unresolved command under sh -c": ({"scripts/b.sh": "sh -c '$PM install --registry https://r.corp.internal x'\n"},
                                          "scripts/b.sh", 1),
}


@pytest.mark.parametrize(("files", "path", "line"), OLD.values(), ids=list(OLD))
def test_a_reading_1_34_0_had_is_unchanged(files, path, line):
    assert any(found == (path, line) for found in _found(files)), _found(files)


def test_goos_and_goarch_name_no_package_source():
    assert _found({"scripts/b.sh": "GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o bin/x ./cmd\n"}) == []
    assert _found(_fence("build:\n\tGOOS=linux GOARCH=amd64 go build -o bin/x ./cmd")) == []


# --- security review of 42e2e38: three fail-opens closed --------------------------------------------------------------------------

MIRROR = "https://pkgs.mirror-corp.net"  # no reserved name (`.example` is one): a host that is not accepted


def test_a_package_tool_npx_runs_reads_its_own_flags():
    # npx runs pnpm: the words after it are pnpm's command, read as a runner's tail is (`poetry run pip`, P2)
    assert ("package.json", 1) in _found(_scripts(f"npx -y pnpm install --registry {MIRROR}"))
    assert ("package.json", 1) in _found(_scripts(f"pnpx npm config set registry {MIRROR}"))


def test_the_floor_of_a_new_reading_keeps_a_package_tool_where_a_command_stands():
    # `case x in ;` is a region the tree cannot read: the floor reads the line, and pip stands where a command does
    assert ("build.mk", 2) in _found({"build.mk": f"setup:\n\tcase x in ; pip install --index-url {MIRROR}/simple x\n"})


@pytest.mark.parametrize("operator", [":-", "-", ":=", "=", ":+", "+", ":?"])
def test_an_expansion_with_an_operator_keeps_the_1_34_0_brace_reading(operator):
    # `${OUT:-$D}` may expand to anything with a dash: read as 1.34.0 read it (toward U); a plain `${OUT}` is no brace group
    assert ("hooks/hooks.json", 1) in _found(_hook(f'go build -o "${{OUT{operator}$D}}/x-static" ./cmd'))


def test_a_plain_expansion_is_no_brace_group():
    assert _found(_hook('go build -o "${OUT}/x-static" ./cmd')) == []


# --- review of af8fc16: a package tool stays read in the readings 1.35.0 added ---------------------------------------------------
# M1: a command word whose last path segment is literal is that tool, whatever the directory before it (`$(VENV)/bin/pip`).

_VENV_SHELL = {
    "venv": f"$VENV/bin/pip install --index-url {MIRROR}/simple foo",
    "braced venv": f"${{VENV}}/bin/pip install --index-url {MIRROR}/simple foo",
    "quoted venv": f"\"$VENV/bin/pip\" install --index-url {MIRROR}/simple foo",
    "home": f"$HOME/.local/bin/pip install --index-url {MIRROR}/simple foo",
    "npm bin": f"$(npm bin)/pnpm install --registry {MIRROR}/simple",
    "venv python -m pip": f"$VENV/bin/python -m pip install --index-url {MIRROR}/simple foo",
}
_VENV_MAKE = {
    "venv": f"$(VENV)/bin/pip install --index-url {MIRROR}/simple foo",
    "braced venv": f"${{VENV}}/bin/pip install --index-url {MIRROR}/simple foo",
    "quoted venv": f"\"$(VENV)/bin/pip\" install --index-url {MIRROR}/simple foo",
    "home": f"$(HOME)/.local/bin/pip install --index-url {MIRROR}/simple foo",
    "npm bin": f"$$(npm bin)/pnpm install --registry {MIRROR}/simple",
    "venv python -m pip": f"$(VENV)/bin/python -m pip install --index-url {MIRROR}/simple foo",
}
_SHELL_READINGS = {
    "package.json": (_scripts, "package.json", 1),
    "hook": (_hook, "hooks/hooks.json", 1),
    "RUN here-document": (lambda c: {"Dockerfile": f"FROM alpine\nRUN <<EOF\n{c}\nEOF\n"}, "Dockerfile", 3),
    "a shell's input": (lambda c: {"scripts/b.sh": f"bash <<'EOF'\n{c}\nEOF\n"}, "scripts/b.sh", 1),  # the line of the shell
}
_MAKE_READINGS = {
    "make fence": (lambda c: _fence(f"setup:\n\t{c}"), "SKILL.md", 5),
    "mk file": (lambda c: {"build.mk": f"setup:\n\t{c}\n"}, "build.mk", 2),
}
_M1 = [(f"{spelling} in {reading}", reading_of(command), path, line)
       for spelling, command in _VENV_SHELL.items() for reading, (reading_of, path, line) in _SHELL_READINGS.items()]
_M1 += [(f"{spelling} in {reading}", reading_of(command), path, line)
        for spelling, command in _VENV_MAKE.items() for reading, (reading_of, path, line) in _MAKE_READINGS.items()]


@pytest.mark.parametrize("files, path, line", [case[1:] for case in _M1], ids=[case[0] for case in _M1])
def test_a_tool_behind_an_unresolved_directory_is_that_tool(files, path, line):
    assert (path, line) in _found(files)


@pytest.mark.parametrize("files", [_scripts("$VENV/bin/pytest --cov=$SRC --index-url-ish x"),
                                   _fence("test:\n\t$(VENV)/bin/pytest --cov=$(SRC_DIR) -k slow"),
                                   _scripts(f"$VENV/bin/$TOOL install --index-url {MIRROR}/simple foo")],
                         ids=["pytest", "pytest in make", "an unresolved last segment"])
def test_an_unresolved_directory_before_another_command_or_an_unresolved_name_is_no_finding(files):
    assert _found(files) == []


# M2: the package npx runs, with a version or a scope, is the tool it names (`npx pnpm@8`, `npx @pnpm/exe`)

_NPX = {
    "pnpm@8": f"npx pnpm@8 install --registry {MIRROR}",
    "npm@10": f"npx -y npm@10 install --registry {MIRROR}",
    "yarn@1": f"npx yarn@1 add foo --registry {MIRROR}",
    "@pnpm/exe": f"npx -y @pnpm/exe install --registry {MIRROR}",
    "@pnpm/exe@9": f"npx @pnpm/exe@9 install --registry {MIRROR}",
    "pnpx npm@10": f"pnpx npm@10 config set registry {MIRROR}",
    "pnpm dlx": f"pnpm dlx pnpm@8 install --registry {MIRROR}",
    "yarn dlx": f"yarn dlx npm@10 install --registry {MIRROR}",
    "npm exec": f"npm exec -- pnpm@8 install --registry {MIRROR}",
}
_M2 = [(f"{spelling} in {reading}", reading_of(command), path, line)
       for spelling, command in _NPX.items() for reading, (reading_of, path, line) in _SHELL_READINGS.items()]
_M2 += [(f"{spelling} in {reading}", reading_of(command), path, line)
        for spelling, command in _NPX.items() for reading, (reading_of, path, line) in _MAKE_READINGS.items()]


@pytest.mark.parametrize("files, path, line", [case[1:] for case in _M2], ids=[case[0] for case in _M2])
def test_a_versioned_or_scoped_package_tool_npx_runs_reads_its_own_flags(files, path, line):
    assert (path, line) in _found(files)


def test_a_versioned_package_npx_runs_that_is_no_package_tool_keeps_its_options():
    assert _found(_scripts("npx --yes somepkg@0.7.65 inspect --registry-ish x --strict")) == []


# M4: the floor of a new reading (a line longer than the tree reads, or a region it cannot read) knows the wrappers and prefixes
# the tree reading resolves

_PAD = " x" * 4200  # past textmap.LINE_MAX (8,192)
_FLOOR_SPELLINGS = {
    "sudo -E": "sudo -E pip", "sudo -u root": "sudo -u root pip", "env -i": "env -i pip", "nice -n 5": "nice -n 5 pip",
    "timeout 60": "timeout 60 pip", "xargs -n1": "xargs -n1 pip", "double quotes": "\"pip\"", "backslash": "\\pip",
    "brace group": "{ pip", "bang": "! pip", "at": "@pip", "venv": "$VENV/bin/pip", "env NAME=value": "env A=1 pip",
    "a default value": "${PIP:-pip}",
}


def _floor_cases() -> list[tuple[str, dict[str, str], str, int]]:
    cases = []
    for spelling, head in _FLOOR_SPELLINGS.items():
        command = f"{head} install --index-url {MIRROR}/simple foo"
        make = head.replace("$", "$$")
        cases += [
            (f"{spelling}, long package.json", _scripts(command + _PAD), "package.json", 1),
            (f"{spelling}, broken package.json", _scripts(command + " ; if ( then"), "package.json", 1),
            (f"{spelling}, long mk", {"build.mk": f"all:\n\t{make} install --index-url {MIRROR}/simple foo{_PAD}\n"}, "build.mk", 2),
            (f"{spelling}, broken mk", {"build.mk": f"all:\n\t{make} install --index-url {MIRROR}/simple foo ; if ( then\n"},
             "build.mk", 2),
        ]
        if spelling not in ("at", "brace group", "bang"):  # make's `$(shell ...)` and `!=` hand the line to a shell
            cases += [
                (f"{spelling}, long $(shell)", {"build.mk": f"X := $(shell {make} install --index-url {MIRROR}/simple foo{_PAD})\n"},
                 "build.mk", 1),
                (f"{spelling}, long !=", {"build.mk": f"X != {make} install --index-url {MIRROR}/simple foo{_PAD}\n"}, "build.mk", 1),
            ]
    return cases


@pytest.mark.parametrize("files, path, line", [case[1:] for case in _floor_cases()], ids=[case[0] for case in _floor_cases()])
def test_the_floor_of_a_new_reading_knows_the_wrappers_and_prefixes_of_the_tree_reading(files, path, line):
    assert (path, line) in _found(files)


@pytest.mark.parametrize("command", ["echo pip install --index-url URL", "[ -f uv.lock ] && echo uv --index-url URL",
                                     "$PM install --registry URL", "printf '%s' npm --registry URL"])
def test_the_floor_of_a_new_reading_still_needs_a_package_tool_as_the_command(command):
    assert _found(_scripts(command.replace("URL", MIRROR) + _PAD)) == []


# Security review of the floor commit: the regex the floor's test replaced matched a tool name in any case and with a Windows
# suffix (`PIP`, `Pip.exe`, `Npm.cmd`, `SUDO -E pip`, on a case-insensitive file system), so the test does too

@pytest.mark.parametrize("head", ["PIP", "Pip.exe", "SUDO -E pip", "sudo -E PIP", "Python -m pip", "uv.EXE pip"])
@pytest.mark.parametrize("shape", ["long package.json", "broken mk"])
def test_the_floor_of_a_new_reading_reads_a_tool_name_in_any_case(head, shape):
    command = f"{head} install --index-url {MIRROR}/simple foo"
    if shape == "long package.json":
        assert ("package.json", 1) in _found(_scripts(command + _PAD))
    else:
        assert ("build.mk", 2) in _found({"build.mk": f"all:\n\t{command} ; if ( then\n"})


@pytest.mark.parametrize("shape", ["long package.json", "broken mk"])
def test_the_floor_of_a_new_reading_reads_npm_cmd(shape):
    command = f"Npm.cmd install --registry {MIRROR}"
    if shape == "long package.json":
        assert ("package.json", 1) in _found(_scripts(command + _PAD))
    else:
        assert ("build.mk", 2) in _found({"build.mk": f"all:\n\t{command} ; if ( then\n"})


# Second review of the floor commit: the window of words read after a command word ended before the wrapper's options did (`sudo`
# and 40 options): when the window ends before the command is found, the line is kept as one a package tool may stand on

@pytest.mark.parametrize("head", ["sudo" + " -E" * 40 + " pip", "env" + " A=1" * 40 + " pip", "timeout -v" + " -v" * 40 + " 60 pip",
                                  "python" + " -W ignore" * 30 + " -m pip"])
@pytest.mark.parametrize("shape", ["long package.json", "broken mk"])
def test_the_floor_keeps_a_wrapper_whose_options_run_past_its_window(head, shape):
    command = f"{head} install --index-url {MIRROR}/simple foo"
    if shape == "long package.json":
        assert ("package.json", 1) in _found(_scripts(command + _PAD))
    else:
        assert ("build.mk", 2) in _found({"build.mk": f"all:\n\t{command} ; if ( then\n"})


def test_a_short_wrapper_before_another_command_stays_quiet_on_the_floor():
    assert _found(_scripts(f"sudo -E make install pip --index-url {MIRROR}/simple" + _PAD)) == []
    assert _found(_scripts("echo" + " x" * 40 + f" pip --index-url {MIRROR}/simple" + _PAD)) == []

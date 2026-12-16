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

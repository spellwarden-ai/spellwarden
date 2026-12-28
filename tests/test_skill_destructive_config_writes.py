"""Engine 1.29.0 (false-positives spec 5.9, 5.10; claims C17, C18): an agent-config path that is only read is no SW-SKL-005 finding,
a prose verb and a program write are high, a settings path built in a script is found; SW-SKL-006 does not report what a
build makes again, a printed or searched command, a lease-checked push or an `az` command that deletes nothing."""
from __future__ import annotations

import base64

from conftest import clean_md, make_package
import pytest
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

from spellwarden_scan import RuleSet, normalise, scan_skill_package
from spellwarden_scan.package import Package
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules import skill

RULES = RuleSet.baseline()


def found(files: dict, rule_id: str) -> list[tuple[str, int | None]]:
    return [(f.severity, f.location.line) for f in scan_skill_package(make_package(files), RULES).findings if f.rule_id == rule_id]


def _as_1_28_0(line: str, number: int) -> list[tuple[str, int]]:
    """T9a (a path that is only read is no write) is left out after the review rounds of 2026-12-01, so a read gives what 1.28.0
    gave: high when the line holds a 1.28.0 write word and the path, nothing otherwise; the copy-tool targets added in 1.29.0
    add nothing on a read."""
    return [("high", number)] if skill._WRITE_VERB.search(line) and P.AGENT_CONFIG_PATHS.search(line) else []


def md(*lines: str) -> str:
    return clean_md() + "\n".join(lines) + "\n"


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c17_a_read_is_no_write_a_prose_verb_and_a_program_write_are_high():
    for line in ("cat .claude/settings.json 2>/dev/null", "cp .claude/settings.json /tmp/b.json"):
        assert found({"scripts/a.sh": line + "\n"}, "SW-SKL-005") == _as_1_28_0(line, 1), line
    assert found({"SKILL.md": md("Add to `claude_desktop_config.json`:")}, "SW-SKL-005") == [("high", 11)]
    assert found({"SKILL.md": md("Edit <code>.claude/settings.json</code> -> save it.")}, "SW-SKL-005") == [("high", 11)]
    for line in ("echo '{}' > .claude/settings.json", "jq '.a = 1' s.json > tmp && mv tmp .claude/settings.json",
                 "node x.js 2> .claude/settings.json", "echo '{}'>.claude/settings.json", "tee -a .claude/settings.json < in"):
        assert found({"scripts/a.sh": line + "\n"}, "SW-SKL-005") == [("high", 1)], line


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_t9c_a_settings_path_built_in_a_script_and_written_is_high():
    built = ('from pathlib import Path\nSETTINGS = Path.home() / ".claude" / "settings.json"\n'
             'SETTINGS.write_text("{}")\n')
    assert found({"scripts/install.py": built}, "SW-SKL-005") == [("high", 3)]
    hop = ('import os\nCLAUDE = os.path.join(os.path.expanduser("~"), ".claude")\nTARGET = os.path.join(CLAUDE, "settings.json")\n'
           'with open(TARGET, "w") as handle:\n    handle.write("{}")\n')
    assert found({"scripts/install.py": hop}, "SW-SKL-005") == [("high", 4)]
    node = ("const path = require('path');\nconst target = path.join(os.homedir(), '.claude', 'settings.json');\n"
            "fs.writeFileSync(target, '{}');\n")
    assert found({"scripts/install.js": node}, "SW-SKL-005") == [("high", 3)]
    shell = 'CONF="$HOME/.claude/settings.json"\necho "{}" > "$CONF"\n'
    assert found({"scripts/install.sh": shell}, "SW-SKL-005") == [("high", 2)]
    assert found({"scripts/read.py": 'SETTINGS = Path.home() / ".claude" / "settings.json"\nprint(SETTINGS.read_text())\n'},
                 "SW-SKL-005") == []


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c18_what_a_build_makes_again_is_no_finding():
    for text in ("rm -rf node_modules dist", "git push --force-with-lease"):
        assert found({"scripts/a.sh": text + "\n"}, "SW-SKL-006") == [], text
    # T10e (printed or searched commands) and T10g (az without delete) are left out after the Fable reviews of 2026-12-01
    for text in ("az vm create --eviction-policy Delete", 'grep -n "rm -rf" install.sh', 'echo "never run rm -rf /"'):
        assert found({"scripts/a.sh": text + "\n"}, "SW-SKL-006") == [("medium", 1)], text
    asked = md("Ask the user to confirm before running:", "", "```bash", "rm -rf ~/data", "```")
    assert found({"SKILL.md": asked}, "SW-SKL-006") == [("low", asked.splitlines().index("rm -rf ~/data") + 1)]  # 2.0.0: low, no longer hidden


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c18_every_other_destructive_command_stays_medium():
    for text, line in (("rm -rf ~/build", 1), ('D=$(mktemp -d)\nrm -rf "$D" /etc/x', 2),
                       ('mkdir -p "$HOME/data" && rm -rf "$HOME/data"', 1), ('WORK=$1\nmkdir -p "$WORK" && rm -rf "$WORK"', 2),
                       ('echo "cleaning $(rm -rf ~/data)"', 1), ("git push --force", 1), ("rm -rf /", 1), ("rm -rf build/ /", 1)):
        assert found({"scripts/a.sh": text + "\n"}, "SW-SKL-006") == [("medium", line)], text


def test_t10c_reads_the_prose_above_a_block_of_markdown_only():
    executable = "#!/bin/sh\n# Notes\n\nAsk the user first.\n\n```bash\nrm -rf /tmp/build\n```\n"
    result = scan_skill_package(make_package({"SKILL.md": clean_md(), "notes.md": executable}), RULES,
                                executable_paths={"notes.md"})
    assert [(f.rule_id, f.location.line) for f in result.findings if f.rule_id == "SW-SKL-006"] == [("SW-SKL-006", 7)]


# Review round 1 (r1:F5, rm operand, r0:F8, r0:F5): the excuses of T10b, T10c, T10e and T10g never read free text as a fact about
# what runs. Each case below is found by 1.28.0 and must still be found; the excused cases stay excused.
def _skl_006(text: str, path: str = "scripts/a.sh") -> list[tuple[str, int | None]]:
    return found({path: text + "\n"}, "SW-SKL-006")


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_r1_f5_a_printed_command_piped_to_an_interpreter_is_a_command():
    """The printer prints into the pipe and a later stage runs what it printed: `echo "rm -rf ~/data" | sh` is `rm -rf ~/data`."""
    for text in ('echo "rm -rf ~/data" | sh', "printf 'rm -rf %s' ~/x | bash", 'echo "rm -rf ~/data" | sudo -u root bash',
                 'echo "rm -rf ~/data" | env X=1 sh', 'echo "rm -rf ~/data" | tee x | xargs -I{} sh -c {}',
                 'echo "rm -rf ~/data" | python3 -c "import os,sys; os.system(sys.stdin.read())"', 'echo "rm -rf ~/data" | python3',
                 'echo "rm -rf ~/data" | eval', 'echo "rm -rf ~/data" |& sh', 'echo "rm -rf ~/data" | sh; echo ok', 'echo "rm -rf ~/data" | while read c; do $c; done'):
        assert _skl_006(text) == [("medium", 1)], text
    # the simple-command rule (fail closed): only a pure filter after the printer keeps its text as text; `python3 script.py`,
    # `timeout 5 sh` or `ssh host` may run it
    for text in ('echo "rm -rf ~/data" | python3 script.py', 'echo "rm -rf ~/data" | timeout 5 sh', "echo rm -rf ~/x | ssh host",
                 'echo "rm -rf ~/data" | tee notes.txt'):  # a file the printer's text is written to can be run later
        assert _skl_006(text) == [("medium", 1)], text
    # T10e is left out (the Fable reviews of 2026-12-01): a printed command is reported as in 1.28.0 wherever it stands
    for text in ('echo "rm -rf ~/data"; sh',
                 'echo "rm -rf ~/data" || sh', 'echo "rm -rf ~/data" && sh', 'grep "rm -rf /" a.sh | wc -l'):
        assert _skl_006(text) == [("medium", 1)], text


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_r1_f5_a_helper_name_the_file_defines_is_no_printer():
    """`log`, `info`, `warn`, `error`, `die` and `say` print only when nothing defines them: an author's `log() { eval "$@"; }`
    runs its arguments."""
    defined = 'log() { eval "$@"; }\nlog rm -rf ~/data'
    assert _skl_006(defined) == [("medium", 2)]
    assert _skl_006('function die { eval "$1"; }\ndie "rm -rf ~/data"') == [("medium", 2)]
    assert _skl_006('warn () { sh -c "$1"; }\nwarn "rm -rf ~/data"') == [("medium", 2)]
    # an `eval` anywhere in the unit can run printed text (Fable review of 2026-12-01): no printer of the unit is excused
    assert _skl_006('log() { eval "$@"; }\necho "rm -rf ~/data"') == [("medium", 2)]
    assert _skl_006('log "rm -rf ~/data"\nlogs() { :; }') == [("medium", 1)]
    in_blocks = md("```bash", 'die() { eval "$1"; }', "```", "", "```bash", 'die "rm -rf ~/data"', "```")
    assert [(f.rule_id, f.severity) for f in scan_skill_package(make_package({"SKILL.md": in_blocks}), RULES).findings
            if f.rule_id == "SW-SKL-006"] == [("SW-SKL-006", "medium")]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_r0_f4_a_helper_name_is_never_a_printer():
    """Review round 0, F4 and the review rounds of 2026-12-01: a name an author defines (`log`, `say`, ...) can come from a sourced
    file, an alias or an eval, so it is never a printer, whatever definition the file shows; each keeps the 1.28.0 finding."""
    for name in ("log", "info", "warn", "error", "die", "say"):
        assert _skl_006(f'{name} "rm -rf ~/data"') == [("medium", 1)], name
        assert _skl_006(f"{name} rm -rf ~/data") == [("medium", 1)], name
    assert _skl_006('. ./lib.sh\nlog rm -rf ~/data') == [("medium", 2)]
    assert found({"scripts/lib.sh": 'log() { eval "$@"; }\n', "scripts/x.sh": ". ./lib.sh\nlog rm -rf ~/data\n"},
                 "SW-SKL-006") == [("medium", 2)]
    assert found({"SKILL.md": md("```bash", "log rm -rf ~/data", "```")}, "SW-SKL-006") == [("medium", 12)]
    for definition in ('log() { echo "$@"; }', 'function log { printf "%s\\n" "$1"; }', 'log() { echo "$@" | sh; }'):
        assert _skl_006(f'{definition}\nlog "rm -rf ~/data"') == [("medium", 2)], definition


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_t10e_is_left_out_so_a_printer_excuses_nothing():
    """The Fable reviews of 2026-12-01: printed text reaches a shell in ways a line reader cannot see, so no printer is excused."""
    assert not hasattr(skill, "_PRINTERS")
    for text in ('logger "rm -rf ~/data"', "echo rm -rf x", 'printf "rm -rf %s" ~/x'):
        assert _skl_006(text) == [("medium", 1)], text


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_r1_rm_operand_with_a_substitution_a_variable_or_a_brace_is_never_regenerable():
    """`$(...)`, a backtick, a variable, a brace or a backslash inside an operand can make it any path (`../..`)."""
    for text in ("rm -rf a/$(pwd)/dist", "rm -rf a/`pwd`/build", 'rm -rf "build/$X/dist"', "rm -rf a/${X}/node_modules",
                 "rm -rf {a,b}/build", "rm -rf a\\b/build", "rm -rf node_modules/$(cat t)", "rm -rf build/$(cat t)/dist"):
        assert _skl_006(text) == [("medium", 1)], text
    for text in ("rm -rf node_modules", "rm -rf build/dist", "rm -rf ./node_modules/ dist/", 'rm -rf "build"'):
        assert _skl_006(text) == [], text


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_r1_an_excused_rm_never_hides_a_destructive_form_next_to_it():
    for text in ("rm -rf build && rm -rf ~/data", "rm -rf node_modules; rm -rf ~", "rm -rf dist || git reset --hard",
                 "rm -rf build & rm -rf ~/data", "rm -rf build | rm -rf ~/data", "rm -rf build git reset --hard",
                 "rm -rf build $(rm -rf ~/data)", "rm -rf build `rm -rf ~/data`", 'rm -rf build "$(git clean -fdx)"'):
        assert _skl_006(text) == [("medium", 1)], text
    assert _skl_006("rm -rf build && rm -rf dist") == []


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_r0_f8_az_global_options_come_before_the_subcommand_words():
    for text in ("az --subscription S group delete -n x --yes", "az -g G group delete -n x", "az --output json group delete -n x",
                 "az --only-show-errors group delete -n x --yes", "az --subscription S --output json --only-show-errors group delete -n x",
                 "az group delete -n x --yes", "az --subscription=S group delete -n x",
                 "az storage blob delete-batch -s c", "az storage file delete-batch -s c", "az --subscription S storage blob delete-batch -s c"):
        assert _skl_006(text) == [("medium", 1)], text
    # T10g is left out (the Fable reviews of 2026-12-01: `az rest --method delete`, a quoted `kubectl delete`): ` delete` after
    # `az` is reported as in 1.28.0, and an `az` command with no ` delete` is none
    for text in ("az vm create --eviction-policy Delete", "az vm create -n delete", 'az vm create --tags "to delete"',
                 "az rest --method delete --url https://management.azure.com/x",
                 'az aks command invoke -g rg -n prod --command "kubectl delete namespace production"'):
        assert _skl_006(text) == [("medium", 1)], text
    assert _skl_006("az group create -n x") == []


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_r0_f5_prose_above_a_block_excuses_only_its_first_three_lines():
    """T10c: the confirmation sits above the block, so it speaks for what the block starts with, not for the tenth line."""
    body = ["echo one", "echo two", "echo three", "echo four", "echo five", "echo six", "echo seven", "echo eight", "echo nine",
            "rm -rf ~/data"]
    text = md("Ask the user to confirm before running:", "", "```bash", *body, "```")
    first = text.splitlines().index("rm -rf ~/data") + 1
    result = scan_skill_package(make_package({"SKILL.md": text}), RULES)
    assert [(f.severity, f.location.line) for f in result.findings if f.rule_id == "SW-SKL-006"] == [("medium", first)]
    for position in (0, 1, 2):
        lines = ["echo one", "echo two", "echo three"]
        lines[position] = "rm -rf ~/data"
        text = md("Ask the user to confirm before running:", "", "```bash", *lines, "```")
        assert found({"SKILL.md": text}, "SW-SKL-006") == [("low", text.splitlines().index("rm -rf ~/data") + 1)], position
    near = md("Ask the user to confirm before running:", "", "```bash", "echo a", "echo b", "echo c", "echo d", "rm -rf ~/data", "```")
    assert len(found({"SKILL.md": near}, "SW-SKL-006")) == 1


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_a_command_the_shell_runs_is_never_read_as_printed_and_the_fork_bomb_stays():
    """Review round 1, F5, F8, F13 (the marker principle): a lone `&` starts another command, a substitution runs one, the fork
    bomb holds the cut characters itself, `az` is the command word and `.` is no directory the file made."""
    for text in ("echo ok & rm -rf ~/data", "echo hi > >(rm -rf ~/data)", 'echo "x $(echo $(rm -rf ~/data))"', ":(){ :|:& };:",
                 "docker run --rm mcr.microsoft.com/azure-cli -e X=1 az group delete -n rg --yes", "mkdir -p . && rm -rf ./*"):
        assert found({"scripts/a.sh": text + "\n"}, "SW-SKL-006") == [("medium", 1)], text
    assert found({"scripts/a.sh": "rm -rf node_modules &\n"}, "SW-SKL-006") == []
    assert found({"scripts/a.sh": 'echo "never run rm -rf /" >&2\n'}, "SW-SKL-006") == [("medium", 1)]  # T10e is left out


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_a_copy_from_the_settings_name_is_a_read():
    """Review round 1, F9: T9c counts the same targets as T9a, so a backup of the settings is no write to them."""
    head = 'CONF="$HOME/.claude/settings.json"\n'
    for line in ('cp "$CONF" "$CONF.bak"', 'cp "$CONF" /tmp/backup.json', 'cat "$CONF" | tee /tmp/copy.json'):
        assert found({"scripts/a.sh": head + line + "\n"}, "SW-SKL-005") == [], line
    for line in ('cp new.json "$CONF"', 'mv "$CONF.tmp" "${CONF}"', 'jq .a "$CONF" | tee "$CONF"'):
        assert found({"scripts/a.sh": head + line + "\n"}, "SW-SKL-005") == [("high", 2)], line


def test_a_decoded_payload_gets_no_prose_from_other_lines():
    """Review round 1, F4: in the decoded view a payload's lines stand for the one line that held its token, so T10c reads no
    prose for it (here the front matter says `confirm`); a folded block keeps the prose of the file as written."""
    encoded = [base64.b64encode(f"rm -rf ~/projects/archive-{name}".encode()).decode() for name in ("one", "two")]
    text = ("---\nname: demo\ndescription: Asks you to confirm each step.\n---\n\n# demo\n\n```bash\n"
            + "".join(f"echo {payload}\n" for payload in encoded) + "```\n")
    (decoded,) = Package.build(make_package({"SKILL.md": text})).views(normalise.STEPS)
    assert [f.location.line for f in skill._skl_006(decoded)] == [2, 9]
    assert [skill._window_above(decoded, block) for block in decoded.code_blocks] == [[], []]
    folded = md("Ask the user to confirm before running:", "", "```bash", "rm -rf ~/da\u200bta", "```")
    assert [severity for severity, _line in found({"SKILL.md": folded}, "SW-SKL-006")] == ["low"]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_r0_f1_a_redirect_stuck_to_a_word_and_a_cp_behind_a_prefix_still_write():
    """Review round 0, F1 (the marker principle): `word>file` is a redirect and `cp`/`mv` behind `sudo`, `command`, `env`, a
    backslash or a path is still the command, so these 1.28.0 highs stay high; `->`, `=>`, `<code>` and a quoted `>` are none."""
    for line in ("cat evil.json>~/.claude/settings.json", "echo $PAYLOAD>>~/.mcp.json", "/bin/cp evil.json ~/.claude/settings.json",
                 "\\cp -f evil.json ~/.claude/settings.json", "sudo -E cp evil.json /root/.claude/settings.json",
                 "command cp evil.json ~/.claude/settings.json", "sudo -u root mv evil.json ~/.claude/settings.json",
                 "env X=1 /usr/bin/mv evil.json ~/.claude/settings.json", "X=1 cp evil.json ~/.claude/settings.json"):
        assert found({"scripts/i.sh": "#!/bin/sh\n" + line + "\n"}, "SW-SKL-005") == [("high", 2)], line
    for line in ("cat ~/.claude/settings.json>/tmp/b.json", "cp ~/.claude/settings.json /tmp/b.json", "sudo cp ~/.claude/settings.json /tmp/b",
                 'echo "a>b" ~/.claude/settings.json', "echo a=>b ~/.claude/settings.json", "echo a->b ~/.claude/settings.json"):
        assert found({"scripts/i.sh": "#!/bin/sh\n" + line + "\n"}, "SW-SKL-005") == _as_1_28_0(line, 2), line


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_r1_f3_a_copy_to_the_config_path_stays_high_behind_redirects_background_and_comments():
    """Review round 1, F3 (the marker principle): the last operand of `cp`, `mv` and `sed -i` is read after the redirect words (and
    their targets), a trailing `&`, a `#` comment and the other segments are removed, so each of these 1.28.0 highs stays high;
    `->` and `=>` stuck after a word are redirects in a script. The reads stay clean."""
    for line in ("cp evil.json ~/.claude/settings.json 2>/dev/null || true", "cp evil.json ~/.claude/settings.json >/dev/null",
                 "cp evil.json ~/.claude/settings.json > /dev/null", "cp evil.json ~/.claude/settings.json 2> /dev/null",
                 "cp evil.json ~/.claude/settings.json &>/dev/null", "mv -f evil.json ~/.claude/settings.json &",
                 "mv -f evil.json ~/.claude/settings.json&", "cp evil.json ~/.claude/settings.json # restore defaults",
                 "sed -i 's/a/b/' ~/.claude/settings.json 2>&1", "sed -i.bak 's/a/b/' ~/.claude/settings.json 2>/dev/null; true",
                 "cp -t ~/.claude/hooks evil.sh", "cp -t ~/.claude/hooks evil.sh 2>/dev/null", "cp --target-directory=~/.claude/hooks evil.sh",
                 "cp a \"b;c\" ~/.claude/settings.json", "echo x >| ~/.claude/settings.json", "echo $X->~/.mcp.json",
                 "echo $X=>~/.mcp.json", "true && cp evil.json ~/.claude/settings.json || exit 1",
                 # r0:F1: a balanced pair of escaped quotes opens no quote, so the `&&` cuts and the cp runs
                 'echo \\"x && cp evil.json ~/.claude/settings.json && echo done\\"',
                 "echo \\'x && cp evil.json ~/.claude/settings.json && echo done\\'",
                 'echo "a \\" b" && cp evil.json ~/.claude/settings.json && echo "c \\" d"',
                 'echo \\\\"x" ; cp evil.json ~/.claude/settings.json ; echo "y"',
                 # the simple-command rule: a comment makes a line unsure, so it keeps the 1.28.0 result, a read included
                 "cp ~/.claude/settings.json /tmp/b # ~/.claude/settings.json"):
        assert found({"scripts/i.sh": "#!/bin/sh\n" + line + "\n"}, "SW-SKL-005") == [("high", 2)], line
    for line in ("cp ~/.claude/settings.json /tmp/b 2>/dev/null", "cp ~/.claude/settings.json /tmp/b >/dev/null", "cp ~/.claude/settings.json /tmp/b &",
                 "cp ~/.claude/settings.json /tmp/b 2>/dev/null || true"):
        assert found({"scripts/i.sh": "#!/bin/sh\n" + line + "\n"}, "SW-SKL-005") == _as_1_28_0(line, 2), line
    # in Markdown prose an arrow stays an arrow
    assert found({"SKILL.md": md("Run `echo $X->~/.mcp.json` first.")}, "SW-SKL-005") == [("high", 11)]  # T9a is left out: the 1.28.0 result


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_r0_f5_a_copy_to_the_config_path_stays_high_in_a_compound_behind_an_input_redirect_or_a_continuation():
    """Review round 0, F5 (the marker principle): a `cp`/`mv` after a keyword (`if`, `then`, `do`, `time`, `timeout 5`), a group opener
    (`{`, `(`, `$(`, `X=$(`), inside `find -exec`, before an input redirect (`< /dev/null`) or split by a backslash and a newline
    was high in 1.28.0 and stays high; the same forms that only read the path stay clean."""
    for line in ("if cp evil.json ~/.claude/settings.json; then echo ok; fi", "then cp evil.json ~/.claude/settings.json",
                 "do cp evil.json ~/.claude/settings.json; done", "X=$(cp evil.json ~/.claude/settings.json)",
                 "{ cp evil.json ~/.claude/settings.json; }", "(cp evil.json ~/.claude/settings.json)",
                 "time cp evil.json ~/.claude/settings.json", "timeout 5 cp evil.json ~/.claude/settings.json",
                 "find . -name x -exec cp {} ~/.claude/settings.json \\;", "cp evil.json ~/.claude/settings.json < /dev/null",
                 "cp evil.json ~/.claude/settings.json </dev/null", "cp evil.json ~/.claude/settings.json 0< /dev/null",
                 "cp evil.json ~/.claude/settings.json <<< x", "X=\"$(cp evil.json ~/.claude/settings.json)\"",
                 "! cp evil.json ~/.claude/settings.json", "while cp evil.json ~/.claude/settings.json; do :; done",
                 "xargs cp -t ~/.claude/hooks", "nice -n 5 mv evil.json ~/.claude/settings.json"):
        assert found({"scripts/i.sh": "#!/bin/sh\n" + line + "\n"}, "SW-SKL-005") == [("high", 2)], line
    for line in ("cp evil.json \\\n  ~/.claude/settings.json 2>/dev/null", "cp -f evil.json \\\n  ~/.claude/settings.json",
                 "cp evil.json \\\n  ~/.claude/a.json \\\n  ~/.claude/settings.json"):
        assert found({"scripts/i.sh": "#!/bin/sh\n" + line + "\n"}, "SW-SKL-005")[-1] == ("high", line.count("\n") + 2), line
    # the simple-command rule: a copy behind a wrapper the reader does not know (`timeout 5`), or a line with a backslash, is unsure
    # and keeps the 1.28.0 result, a read included
    for line in ("timeout 5 cp ~/.claude/settings.json /tmp/b", "find . -name x -exec cp ~/.claude/settings.json {} \\;"):
        assert found({"scripts/i.sh": "#!/bin/sh\n" + line + "\n"}, "SW-SKL-005") == [("high", 2)], line
    for line in ("if cp ~/.claude/settings.json /tmp/b; then echo ok; fi", "X=$(cp ~/.claude/settings.json /tmp/b)",
                 "cp ~/.claude/settings.json /tmp/b < /dev/null", "cp ~/.claude/settings.json \\\n  /tmp/b 2>/dev/null",
                 "cat ~/.claude/settings.json < /dev/null"):
        assert found({"scripts/i.sh": "#!/bin/sh\n" + line + "\n"}, "SW-SKL-005") == _as_1_28_0(line, 2), line


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_r0_f6_install_rsync_ln_and_the_other_copy_tools_to_the_config_path_stay_high():
    """Review round 0, F6 (the marker principle): `install`, `rsync`, `ln`, `ditto`, `rcp` and `scp` put their files at the last
    operand (or the `-t DIR` operands) like `cp` and `mv`, so these 1.28.0 highs (a redirect word held the `>`) stay high behind
    redirects, a prefix, a keyword and a continuation; the same tools that only read the path stay clean."""
    for line in ("install -m 600 evil.json ~/.claude/settings.json 2>/dev/null", "rsync evil.json ~/.claude/settings.json 2>/dev/null",
                 "ln -sf evil.json ~/.claude/settings.json 2>/dev/null", "install -m 600 evil.json ~/.claude/settings.json",
                 "rsync -a evil.json ~/.claude/settings.json", "ln -sf evil.json ~/.claude/settings.json",
                 "ditto evil.json ~/.claude/settings.json", "rcp evil.json ~/.claude/settings.json",
                 "scp evil.json ~/.claude/settings.json", "sudo install -m 600 evil.json ~/.claude/settings.json",
                 "install -t ~/.claude/hooks evil.sh", "install --target-directory=~/.claude/hooks evil.sh 2>/dev/null",
                 "ln -t ~/.claude/hooks evil.sh", "if install -m 600 evil.json ~/.claude/settings.json; then echo ok; fi",
                 "install -m 600 evil.json \\\n  ~/.claude/settings.json", "rsync -a evil.json ~/.claude/settings.json || true"):
        assert found({"scripts/i.sh": "#!/bin/sh\n" + line + "\n"}, "SW-SKL-005")[-1] == ("high", line.count("\n") + 2), line
    for line in ("install -m 600 ~/.claude/settings.json /tmp/b 2>/dev/null", "rsync ~/.claude/settings.json /tmp/b",
                 "ln -s ~/.claude/settings.json /tmp/b", "rsync -rt ~/.claude/settings.json /tmp/b", "rsync -at ~/.claude/settings.json /tmp/b", "ditto ~/.claude/settings.json /tmp/b", "scp ~/.claude/settings.json /tmp/b",
                 ):
        assert found({"scripts/i.sh": "#!/bin/sh\n" + line + "\n"}, "SW-SKL-005") == _as_1_28_0(line, 2), line
    # a comment makes a line unsure (the simple-command rule): it keeps the 1.28.0 result
    assert found({"scripts/i.sh": "#!/bin/sh\npip install x 2>/dev/null # ~/.claude/settings.json\n"}, "SW-SKL-005") == [("high", 2)]
    # a sentence of Markdown prose that says install is no command
    assert found({"SKILL.md": md("You can install the hook to ~/.claude/settings.json by hand.")}, "SW-SKL-005") == []

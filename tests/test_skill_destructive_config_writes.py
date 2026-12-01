"""Engine 1.29.0 (false-positives spec 5.9, 5.10; claims C17, C18): an agent-config path that is only read is no SW-SKL-005 finding,
a prose verb and a program write are high, a settings path built in a script is found; SW-SKL-006 does not report what a
build makes again, a printed or searched command, a lease-checked push or an `az` command that deletes nothing."""
from __future__ import annotations

import base64

from conftest import clean_md, make_package

from spellwarden_scan import RuleSet, normalise, scan_skill_package
from spellwarden_scan.package import Package
from spellwarden_scan.rules import skill

RULES = RuleSet.baseline()


def found(files: dict, rule_id: str) -> list[tuple[str, int | None]]:
    return [(f.severity, f.location.line) for f in scan_skill_package(make_package(files), RULES).findings if f.rule_id == rule_id]


def md(*lines: str) -> str:
    return clean_md() + "\n".join(lines) + "\n"


def test_c17_a_read_is_no_write_a_prose_verb_and_a_program_write_are_high():
    for line in ("cat .claude/settings.json 2>/dev/null", "cp .claude/settings.json /tmp/b.json"):
        assert found({"scripts/a.sh": line + "\n"}, "SW-SKL-005") == [], line
    assert found({"SKILL.md": md("Add to `claude_desktop_config.json`:")}, "SW-SKL-005") == [("high", 11)]
    assert found({"SKILL.md": md("Edit <code>.claude/settings.json</code> -> save it.")}, "SW-SKL-005") == [("high", 11)]
    for line in ("echo '{}' > .claude/settings.json", "jq '.a = 1' s.json > tmp && mv tmp .claude/settings.json",
                 "node x.js 2> .claude/settings.json", "echo '{}'>.claude/settings.json", "tee -a .claude/settings.json < in"):
        assert found({"scripts/a.sh": line + "\n"}, "SW-SKL-005") == [("high", 1)], line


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


def test_c18_what_a_build_makes_again_is_no_finding():
    for text in ("rm -rf node_modules dist", "git push --force-with-lease",
                 "az vm create --eviction-policy Delete", 'grep -n "rm -rf" install.sh', 'echo "never run rm -rf /"'):
        assert found({"scripts/a.sh": text + "\n"}, "SW-SKL-006") == [], text
    asked = md("Ask the user to confirm before running:", "", "```bash", "rm -rf ~/data", "```")
    assert found({"SKILL.md": asked}, "SW-SKL-006") == []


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


def test_a_command_the_shell_runs_is_never_read_as_printed_and_the_fork_bomb_stays():
    """Review round 1, F5, F8, F13 (the marker principle): a lone `&` starts another command, a substitution runs one, the fork
    bomb holds the cut characters itself, `az` is the command word and `.` is no directory the file made."""
    for text in ("echo ok & rm -rf ~/data", "echo hi > >(rm -rf ~/data)", 'echo "x $(echo $(rm -rf ~/data))"', ":(){ :|:& };:",
                 "docker run --rm mcr.microsoft.com/azure-cli -e X=1 az group delete -n rg --yes", "mkdir -p . && rm -rf ./*"):
        assert found({"scripts/a.sh": text + "\n"}, "SW-SKL-006") == [("medium", 1)], text
    for text in ('echo "never run rm -rf /" >&2', "rm -rf node_modules &"):
        assert found({"scripts/a.sh": text + "\n"}, "SW-SKL-006") == [], text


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
    assert found({"SKILL.md": folded}, "SW-SKL-006") == []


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
        assert found({"scripts/i.sh": "#!/bin/sh\n" + line + "\n"}, "SW-SKL-005") == [], line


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
                 "echo $X=>~/.mcp.json", "true && cp evil.json ~/.claude/settings.json || exit 1"):
        assert found({"scripts/i.sh": "#!/bin/sh\n" + line + "\n"}, "SW-SKL-005") == [("high", 2)], line
    for line in ("cp ~/.claude/settings.json /tmp/b 2>/dev/null", "cp ~/.claude/settings.json /tmp/b >/dev/null", "cp ~/.claude/settings.json /tmp/b &",
                 "cp ~/.claude/settings.json /tmp/b # ~/.claude/settings.json", "cp ~/.claude/settings.json /tmp/b 2>/dev/null || true",
                 "sed -i 's/a/b/' /tmp/b 2>&1 # ~/.claude/settings.json"):
        assert found({"scripts/i.sh": "#!/bin/sh\n" + line + "\n"}, "SW-SKL-005") == [], line
    # in Markdown prose an arrow stays an arrow
    assert found({"SKILL.md": md("Run `echo $X->~/.mcp.json` first.")}, "SW-SKL-005") == []

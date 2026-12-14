"""Engine 1.34.0, run-2 leftovers of the shared reading definitions (textread.py): `env -S`, a glob or brace word is no literal,
the wrappers of a shell command and the unknown option of a wrapper, and the error ranges handed to the floor."""
from __future__ import annotations

import pytest

from spellwarden_scan.rules import textparse, textread


def tree(grammar: str, text: str):
    return textparse.parse(grammar, text, "a", None)


def command(line: str):
    root = tree("bash", line + "\n")
    return textread.shell_command(next(node for node in textread.descendants(root) if node.type == "command"))


def word(line: str):
    """The value of the last argument of `echo ...`."""
    root = tree("bash", line + "\n")
    node = next(node for node in textread.descendants(root) if node.type == "command")
    return textread.sh_value([kid for kid in node.children if kid.type != "command_name"][-1])


# --- S5: `env -S` runs its value as the command line ---------------------------------------------------------------------------

@pytest.mark.parametrize("line", ['env -S "printenv A"', "env -S'printenv A'", "env --split-string='printenv A'",
                                  "env --split-string 'printenv A'", "env -i -S 'printenv A'"])
def test_S5_env_split_string_value_is_the_command_line_env_runs(line):
    cmd = command(line)
    assert (cmd.name, cmd.words, cmd.wrapper) == ("printenv", ["A"], "env")
    assert len(cmd.args) == len(cmd.words)  # every word has its node, as the callers pair them


def test_S5_the_words_after_the_split_string_follow_its_own_words():
    cmd = command("env -S 'printenv A' B")
    assert (cmd.name, cmd.words) == ("printenv", ["A", "B"])
    assert len(cmd.args) == 2


def test_S5_the_command_of_a_split_string_may_be_a_wrapper_itself():
    assert command("env -S 'sudo -u root printenv'").name == "printenv"


@pytest.mark.parametrize("line", ['env -S "$CMD"', 'env --split-string="$CMD x"', "env -S 'printenv ${X}'", 'env -S "printenv \\c"',
                                  "env -S 'printenv # comment'"])
def test_S5_a_split_string_that_is_not_literal_leaves_the_command_unknown(line):
    cmd = command(line)
    assert cmd.name is None and cmd.wrapper == "env"


def test_S5_a_bound_split_string_is_read_with_the_binding():
    root = tree("bash", 'env -S "$CMD"\n')
    cmd = textread.shell_command(next(node for node in textread.descendants(root) if node.type == "command"),
                                 lambda name: "printenv A" if name == "CMD" else None)
    assert (cmd.name, cmd.words) == ("printenv", ["A"])


# --- S7: a word with a glob or a brace expansion is not a literal --------------------------------------------------------------

@pytest.mark.parametrize("line", ["echo /usr/bin/print*", "echo pr[i]ntenv", "echo {printenv,true}", "echo {1..3}", "echo print?nv",
                                  "echo a{b,c}d", "echo 12*", "echo {a,}"])
def test_S7_an_unquoted_glob_or_brace_expansion_is_unknown_never_a_different_literal(line):
    assert word(line) is None


@pytest.mark.parametrize(("line", "value"), [("echo '*'", "*"), ('echo "pr[i]ntenv"', "pr[i]ntenv"), ("echo \\*", "*"),
                                             ("echo '{a,b}'", "{a,b}"), ('echo "{a,b}"{c}', "{a,b}{c}"), ("echo {}", "{}"),
                                             ("echo {a}", "{a}"), ("echo plain", "plain"), ("echo a\\?b", "a?b")])
def test_S7_a_quoted_or_escaped_word_keeps_its_literal_value(line, value):
    assert word(line) == value


def test_S7_a_glob_in_a_command_word_is_an_unknown_command():
    assert command("env /usr/bin/print* A").name is None
    assert command("env pr[i]ntenv").name is None
    assert command("/usr/bin/{printenv,true}").name is None
    assert command("'/usr/bin/print*'").name == "print*"


# --- S8: more wrappers, and an unknown option fails closed ---------------------------------------------------------------------

@pytest.mark.parametrize(("line", "wrapper"), [
    ("timeout 5 printenv", "timeout"), ("timeout -s KILL -k 3 10 printenv", "timeout"), ("timeout --signal=KILL 5s printenv", "timeout"),
    ("timeout -s9 -k5 5 printenv", "timeout"), ("timeout --foreground --preserve-status 5 printenv", "timeout"),
    ("timeout --kill-after 3 5 printenv", "timeout")])
def test_S8_timeout_skips_its_options_and_one_duration(line, wrapper):
    cmd = command(line)
    assert (cmd.name, cmd.wrapper) == ("printenv", wrapper)


@pytest.mark.parametrize("line", ["xargs printenv", "xargs -I{} printenv {}", "xargs -I {} printenv {}", "xargs -n 1 -P 4 printenv",
                                  "xargs -0 -t -r printenv", "xargs -d '\\n' -E EOF -s 100 -L 2 printenv", "xargs -a list.txt printenv",
                                  "xargs --null --max-args=1 printenv", "xargs -n1 -P4 printenv", "xargs -i printenv"])
def test_S8_xargs_skips_its_options_the_command_is_the_first_other_word(line):
    cmd = command(line)
    assert (cmd.name, cmd.wrapper) == ("printenv", "xargs")


@pytest.mark.parametrize(("line", "wrapper"), [
    ("setsid printenv", "setsid"), ("setsid -f printenv", "setsid"), ("setsid --fork --wait printenv", "setsid"),
    ("stdbuf -oL printenv", "stdbuf"), ("stdbuf -i 0 -o L -e0 printenv", "stdbuf"), ("stdbuf --output=L printenv", "stdbuf"),
    ("ionice -c 3 printenv", "ionice"), ("ionice -c3 -n 7 -t printenv", "ionice"), ("ionice --class 2 --classdata=1 printenv", "ionice"),
    ("taskset 0x1 printenv", "taskset"), ("taskset -c 0,1 printenv", "taskset"), ("taskset --cpu-list 0-3 printenv", "taskset"),
    ("chroot /srv printenv", "chroot"), ("chroot --userspec=u:g /srv printenv", "chroot"), ("chroot --userspec u:g /srv printenv", "chroot"),
    ("exec -a name printenv", "exec"), ("exec -c -l printenv", "exec")])
def test_S8_the_other_wrappers_are_taken_off(line, wrapper):
    cmd = command(line)
    assert (cmd.name, cmd.wrapper) == ("printenv", wrapper)


@pytest.mark.parametrize("line", ["sudo -r role -t type -R /root -T 5 printenv", "sudo --user=root --group=wheel printenv",
                                  "sudo --user root -E -n printenv", "sudo -u root -g wheel -h host -p prompt -U who printenv",
                                  "sudo -uroot printenv", "sudo A=1 printenv"])
def test_S8_sudo_skips_all_its_value_options(line):
    cmd = command(line)
    assert (cmd.name, cmd.wrapper) == ("printenv", "sudo")


@pytest.mark.parametrize("line", ["timeout -x 5 printenv", "timeout --bogus 5 printenv", "xargs -Z printenv", "setsid -x printenv",
                                  "stdbuf -x printenv", "ionice -x printenv", "taskset -x 0x1 printenv", "chroot --bogus /srv printenv",
                                  "exec -x printenv", "sudo -Z printenv", "sudo --bogus printenv", "nice -x printenv",
                                  "env --bogus printenv", "env -x printenv", "command -x printenv", "doas -x printenv",
                                  "nohup -x printenv", "time -x printenv"])
def test_S8_an_option_the_wrapper_is_not_known_to_have_leaves_the_command_unknown(line):
    cmd = command(line)
    assert cmd.name is None and cmd.wrapper == line.split()[0]


def test_S8_options_the_code_knows_are_still_skipped_and_env_keeps_its_assignments():
    assert command("env -u FOO -C /tmp A=1 B=2 printenv").name == "printenv"
    assert command("env -iu FOO printenv").name == "printenv"
    assert command("nice -n 5 printenv").name == "printenv"
    assert command("nice -5 printenv").name == "printenv"
    assert command("command -v git").name == "git"
    assert command("sudo -- printenv").name == "printenv"
    assert command("env -i").clears_env


def test_S8_an_unknown_option_keeps_the_rest_of_the_words_for_the_callers():
    cmd = command("sudo -Z printenv A")
    assert cmd.name is None and cmd.words == ["-Z", "printenv", "A"] and len(cmd.args) == 3


# --- S15: the error ranges are coalesced ---------------------------------------------------------------------------------------

def test_S15_a_python_text_with_one_open_call_gives_one_coalesced_range_not_one_per_row():
    root = tree("python", "import os\nf(\n" + "a b,\n" * 2000 + ")\n")
    rows = textread.error_rows("python", root)
    assert 1 <= len(rows) <= 3
    assert rows == sorted(set(rows)) and all(first <= last for first, last in rows)
    assert min(first for first, _ in rows) <= 1 and max(last for _, last in rows) >= 2001


def test_S15_many_error_nodes_in_one_unit_give_one_range():
    root = tree("bash", "if ; then\n echo a\nfi\n")
    assert textread.error_rows("bash", root) == [(0, 2)]
    root = tree("bash", "if ; then\n echo a\nfi\n" * 3)
    assert textread.error_rows("bash", root) == [(0, 8)]


def test_S15_adjacent_and_overlapping_ranges_merge_and_distant_ones_stay_apart():
    root = tree("python", "x = (1 2)\ny = [3 4]\nz = 5\nw = 6\nv = 7\nu = (8 9)\n")
    assert textread.error_rows("python", root) == [(0, 1), (5, 5)]


def test_r0F2_S8_an_unknown_option_marks_the_command_unknown_so_the_rules_can_report_it():
    assert command("sudo --zzz printenv").unknown
    assert command("env -S \"$X\"").unknown
    assert not command("sudo printenv").unknown
    assert not command("printenv").unknown

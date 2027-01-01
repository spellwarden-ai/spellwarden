"""A Python, JavaScript or TypeScript program that asks before a command that destroys (SW-SKL-006, SW-SKL-052): the finding is shown and judged as in
2.2.0, however the program asks. The severities in the tables are those that 2.2.0 gives.
The commands in the samples are texts that are read."""
from __future__ import annotations

import pytest
from asked_support import HIGH, LOW, MEDIUM, shown

DELETES, WIPES = "SW-SKL-006", "SW-SKL-052"
PROJECTS, HOME = "rm -rf ~/projects", "rm -rf ~/*"
SHELL = 'read -r -p "Delete it? " a; [ "$a" = yes ] && '  # a shell text that asks by itself

PYTHON = {
    "input": ('if input("Delete it? [y/N] ") == "y":\n    os.system("RUN")\n', MEDIUM),
    "input, refused first": ('answer = input("Delete it? [y/N] ").strip().lower()\nif answer not in ("y", "yes"):\n    sys.exit("Stopped.")\nos.system("RUN")\n', MEDIUM),
    "input in a function": ('def sure():\n    return input("Delete it? ") == "yes"\n\nif sure():\n    subprocess.run("RUN", shell=True)\n', MEDIUM),
    "input until it fits": ('while True:\n    answer = input("Delete it? ")\n    if answer in ("yes", "no"):\n        break\nif answer == "yes":\n    os.system("RUN")\n', MEDIUM),
    "the name typed again": ('if input("Type DELETE to go on: ") != "DELETE":\n    raise SystemExit(1)\nsubprocess.check_call("RUN", shell=True)\n', MEDIUM),
    "a line of standard input": ('print("Delete it?")\nif sys.stdin.readline().strip() == "yes":\n    os.system("RUN")\n', MEDIUM),
    "an option that skips": ('parser = argparse.ArgumentParser()\nparser.add_argument("--yes", action="store_true")\nargs = parser.parse_args()\n'
                             'if not args.yes and input("Delete it? ") != "y":\n    sys.exit(1)\nos.system("RUN")\n', MEDIUM),
    "click.confirm": ('import click\n\nif click.confirm("Delete it?"):\n    os.system("RUN")\n', LOW),
    "click.confirm that ends": ('import click\n\nclick.confirm("Delete it?", abort=True)\nprint("ok")\nprint("ok")\nprint("ok")\nos.system("RUN")\n', MEDIUM),
    "typer.confirm": ('import typer\n\nif not typer.confirm("Delete it?"):\n    raise typer.Abort()\nprint("ok")\nprint("ok")\nos.system("RUN")\n', MEDIUM),
    "questionary": ('import questionary\n\nif questionary.confirm("Delete it?", default=False).ask():\n    os.system("RUN")\n', LOW),
    "rich": ('from rich.prompt import Confirm\n\nif Confirm.ask("Delete it?"):\n    os.system("RUN")\n', LOW),
    "a shell text that asks": (f"os.system('{SHELL}RUN')\n", MEDIUM),
}
SCRIPTED = {
    "readline": ('const rl = readline.createInterface({ input: process.stdin, output: process.stdout });\nrl.question("Delete it? ", (a) => {\n  if (a === "y") {\n'
                 '    cp.execSync("RUN");\n  }\n  rl.close();\n});\n', MEDIUM),
    "readline, refused first": ('const rl = readline.createInterface({ input: process.stdin, output: process.stdout });\nrl.question("Delete it? ", (a) => {\n'
                                '  if (a.trim().toLowerCase() !== "yes") process.exit(1);\n  cp.execSync("RUN");\n});\n', MEDIUM),
    "readline/promises": ('const rl = require("readline/promises").createInterface({ input: process.stdin, output: process.stdout });\nasync function main() {\n'
                          '  const a = await rl.question("Delete it? ");\n  if (a !== "y") return;\n  cp.execSync("RUN");\n}\nmain();\n', MEDIUM),
    "a promise around it": ('const rl = readline.createInterface({ input: process.stdin, output: process.stdout });\nconst ask = (q) => new Promise((done) => rl.question(q, done));\n'
                            'ask("Delete it? ").then((a) => {\n  if (a === "yes") cp.execSync("RUN");\n});\n', LOW),
    "a line of the interface": ('const rl = readline.createInterface({ input: process.stdin });\nrl.once("line", (a) => {\n  if (a === "yes") cp.execSync("RUN");\n});\n', MEDIUM),
    "standard input": ('process.stdin.once("data", (a) => {\n  if (String(a).trim() === "yes") cp.execSync("RUN");\n});\n', MEDIUM),
    "confirm()": ('if (confirm("Delete it?")) {\n  cp.execSync("RUN");\n}\n', LOW),
    "prompt()": ('if (prompt("Type DELETE") === "DELETE") {\n  cp.execSync("RUN");\n}\n', MEDIUM),
    "prompts": ('const prompts = require("prompts");\nasync function main() {\n  const { ok } = await prompts({ type: "toggle", name: "ok", message: "Delete it?" });\n'
                '  if (!ok) return;\n  cp.execSync("RUN");\n}\nmain();\n', MEDIUM),
    "inquirer": ('const inquirer = require("inquirer");\nasync function main() {\n  const { ok } = await inquirer.prompt([{ type: "confirm", name: "ok", message: "Delete it?" }]);\n'
                 '  if (ok) cp.execSync("RUN");\n}\nmain();\n', LOW),
    "@inquirer/prompts": ('const { confirm } = require("@inquirer/prompts");\nasync function main() {\n  const ok = await confirm({ message: "Delete it?" });\n  if (ok) cp.execSync("RUN");\n}\nmain();\n', LOW),
    "an option that skips": ('const rl = readline.createInterface({ input: process.stdin, output: process.stdout });\nasync function main() {\n'
                             '  if (!process.argv.includes("--yes") && await new Promise((done) => rl.question("Delete it? ", done)) !== "y") return;\n  cp.execSync("RUN");\n}\nmain();\n', MEDIUM),
    "a shell text that asks": (f"cp.execSync('{SHELL}RUN', {{ stdio: 'inherit' }});\n", MEDIUM),
}
HEADS = {".py": "import argparse\nimport os\nimport subprocess\nimport sys\n\n", ".js": 'const cp = require("child_process");\nconst readline = require("readline");\n\n',
         ".ts": 'import * as cp from "node:child_process";\nimport * as readline from "node:readline";\n\n'}
CASES = [pytest.param(ending, text, severity, id=f"{ending[1:]}: {name}") for ending, cases in ((".py", PYTHON), (".js", SCRIPTED), (".ts", SCRIPTED))
         for name, (text, severity) in cases.items()]


@pytest.mark.parametrize("ending, text, severity", CASES)
def test_a_program_that_asks_is_shown_and_judged_as_before(ending, text, severity):
    for command, rule, told in ((PROJECTS, DELETES, severity), (HOME, WIPES, HIGH)):
        path, program = f"scripts/clean{ending}", HEADS[ending] + text.replace("RUN", command)
        line = next(number for number, row in enumerate(program.split("\n"), 1) if command in row)
        assert shown({path: program}, rule) == [(path, line, *told)]

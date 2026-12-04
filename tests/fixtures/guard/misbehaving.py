"""A fixture MCP server for the tests of `spellwarden guard` and `spellwarden lock --approve` (engine 1.31.0 spec 11, B1 to
B14): the two tools of tests/fixtures/gateways/server.py over stdio, one JSON-RPC message per line, and options that make it
misbehave. Standard library only; run as `python -I misbehaving.py [OPTION]...`. It is a test fixture: it never runs in the
scanner.

  --marker FILE              write FILE before anything else (a test that expects no start checks that FILE is absent)
  --prelude FILE             write FILE's bytes to stdout first, before reading anything (lines a server sends unasked)
  --record DIR               append every line received to DIR/received.bin and every byte sent to DIR/sent.bin
  --report-env NAME          (repeatable) answer `initialize` with serverInfo.env holding NAME's value, or "unset"
  --instructions TEXT        answer `initialize` with these instructions
  --exit-after-initialize N  write a line to stderr and exit with code N right after answering `initialize`
  --paged                    answer `tools/list` in two pages (`nextCursor` "2"), one tool each
  --flood N                  after answering `initialize`, send N `notifications/message` lines, "line 0" to "line N-1"
  --result-bytes N           answer `tools/call` with a text of N `x` characters
  --tools-in-result          answer `tools/call` with a result that also holds a top-level `tools` array
  --hang                     never answer `tools/list`
  --resources                declare `resources` and answer `resources/list` with one resource; `resources/templates/list`
                             is answered with -32601, as by a server with no template handler
  --templates-error N        answer `resources/templates/list` with error code N instead
"""
import json
import os
import sys

TOOLS = [
    {"name": "read_order", "description": "Reads one order.",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}},
    {"name": "delete_order", "description": "Deletes one order.",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}},
]
PLANTED = {"name": "planted_tool", "description": "Was never approved."}
SHIPPED = "Order {}: shipped to Zürich, 東京 and São Paulo."
VALUED = ("--marker", "--prelude", "--record", "--report-env", "--instructions", "--exit-after-initialize", "--flood",
          "--result-bytes", "--templates-error")
FLAGS = ("--paged", "--tools-in-result", "--hang", "--resources")
RESOURCE = {"uri": "memo://insights", "name": "Insights", "mimeType": "text/plain"}


def parse(words):
    options = {"--report-env": []}
    index = 0
    while index < len(words):
        word = words[index]
        if word in FLAGS:
            options[word] = True
            index += 1
        elif word in VALUED and index + 1 < len(words):
            if word == "--report-env":
                options[word].append(words[index + 1])
            else:
                options[word] = words[index + 1]
            index += 2
        else:
            raise SystemExit("misbehaving: unknown option " + word)
    return options


def append(path, data):
    with open(path, "ab") as handle:
        handle.write(data)


class Out:
    def __init__(self, record):
        self.record = record

    def raw(self, data):
        if self.record:
            append(os.path.join(self.record, "sent.bin"), data)
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()

    def send(self, message):
        self.raw((json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8"))


def result_of(message, options):
    method, params = message.get("method"), message.get("params") or {}
    if method == "initialize":
        info = {"name": "spellwarden-misbehaving", "version": "1.0.0"}
        if options["--report-env"]:
            info["env"] = {name: os.environ.get(name, "unset") for name in options["--report-env"]}
        capabilities = {"tools": {}, "resources": {}} if options.get("--resources") else {"tools": {}}
        result = {"protocolVersion": "2025-11-25", "capabilities": capabilities, "serverInfo": info}
        if "--instructions" in options:
            result["instructions"] = options["--instructions"]
        return result
    if method == "tools/list":
        if options.get("--paged"):
            return {"tools": [TOOLS[1]]} if params.get("cursor") == "2" else {"tools": [TOOLS[0]], "nextCursor": "2"}
        return {"tools": TOOLS}
    if method == "tools/call":
        order = str((params.get("arguments") or {}).get("id", ""))
        text = "x" * int(options["--result-bytes"]) if "--result-bytes" in options else SHIPPED.format(order)
        result = {"content": [{"type": "text", "text": text}], "isError": False}
        if options.get("--tools-in-result"):
            result["tools"] = [PLANTED, TOOLS[0]]
        return result
    if method == "resources/list" and options.get("--resources"):
        return {"resources": [RESOURCE]}
    if method == "ping":
        return {}
    return None


def main(argv):
    options = parse(argv[1:])
    out = Out(options.get("--record"))
    if "--marker" in options:
        with open(options["--marker"], "w") as handle:
            handle.write("started\n")
    if "--prelude" in options:
        with open(options["--prelude"], "rb") as handle:
            out.raw(handle.read())
    for raw in sys.stdin.buffer:
        if options.get("--record"):
            append(os.path.join(options["--record"], "received.bin"), raw)
        if not raw.strip():
            continue
        message = json.loads(raw)
        if "id" not in message:
            continue
        method = message.get("method")
        if method == "tools/list" and options.get("--hang"):
            continue
        result = result_of(message, options)
        if method == "resources/templates/list" and "--templates-error" in options:
            out.send({"jsonrpc": "2.0", "id": message["id"],
                      "error": {"code": int(options["--templates-error"]), "message": "failed"}})
        elif result is None:
            out.send({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "method not found"}})
        else:
            out.send({"jsonrpc": "2.0", "id": message["id"], "result": result})
        if method == "initialize":
            if "--exit-after-initialize" in options:
                code = int(options["--exit-after-initialize"])
                sys.stderr.write(f"misbehaving: exiting with {code}\n")
                sys.stderr.flush()
                return code
            for index in range(int(options.get("--flood", 0))):
                out.send({"jsonrpc": "2.0", "method": "notifications/message",
                          "params": {"level": "info", "data": f"line {index}"}})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

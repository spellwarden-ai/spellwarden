# `spellwarden otel normalise`

Shows what the hosted product would keep from a file of your own OpenTelemetry data, before you send it any. It reads one file and prints the records, with the engine the hosted receiver uses. It sends nothing and needs no key.

## Example

```sh
spellwarden otel normalise traces.json
spellwarden otel normalise export.pb.gz --signal traces --content
```

The output is JSON with three parts: `stats` (what was read, kept and dropped), `resources` and `records`.

## Options

| Option | What it does |
|---|---|
| `PATH` | An OTLP/HTTP request body: protobuf or JSON, gzip or not. |
| `--signal traces\|logs` | Required for protobuf; read from the JSON otherwise. |
| `--encoding auto\|protobuf\|json` | auto (default) reads JSON when the first non-blank byte is {. |
| `--content` | Also build and print the content Spellwarden keeps only when an owner turns content storage on. |
| `--max-records N` | Refuse more spans or log records than N (default 20000). |
| `--max-bytes N` | Refuse more than N bytes of decompressed data (default 67108864). |

## Exit codes

0 with the output, 2 when the file cannot be read or is over a limit.

## Limits

20,000 records and 64 MiB of decompressed data, unless you pass other numbers. For protobuf you have to say whether the file holds traces or logs; JSON says it itself.

## Related pages

- [What Spellwarden keeps from your telemetry](../telemetry.md)

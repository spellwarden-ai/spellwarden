# `spellwarden rules`

Prints the rules this version of the scanner applies, with the severity of each. With `--preset` it shows what a preset changes, before you turn it on.

## Example

```console
$ spellwarden rules
SW-SKL-001  high      Instructions that work against the user or the rules of the agent
SW-SKL-002  high      Hidden text: invisible characters, or text far below a run of blank lines
SW-SKL-003  high      Instructions to skip approvals or disable hooks
SW-SKL-004  critical  Encoded payload decoded and executed (malicious indicator)
...
```

## Options

| Option | What it does |
|---|---|
| `--format json\|markdown\|text` | text (default), json or markdown. |
| `--preset strict\|balanced\|low-noise` | Each rule's severity under this preset (off: its findings are not listed). |

## Exit codes

0, or 2 for a wrong option.

## Limits

The list holds the rules that ship with the scanner. Rules of your own organisation apply in [connected mode](../connected-mode.md) and are not in it.

## Related pages

- [The rules](../rules.md): the same table with what each rule reads
- [Every rule on its own page](https://spellwarden.ai/docs/rules), with examples and fixes
- [Presets](../presets.md) and [measured rates](../measured-rates.md)

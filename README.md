# detection-rule-runner

One small offline Python 3 script (standard library only) that loads one
detection rule and tests it against synthetic log events. Each event file is
either positive (must alert) or negative (must stay quiet). The script writes a
plain-text pass/fail matrix.

The script reads files only. It does not connect to a SIEM and does not run
rules on live logs. It supports a small rule subset, not the full Sigma syntax.
A PASS shows that the rule behaves as the fixtures expect.

## Usage

```
python3 detection_rule_runner.py --rule RULE [--events DIR] [--output FILE]
```

- `RULE`: a `.json` rule, or a `.yml`/`.yaml` rule in the YAML subset.
- `DIR`: the fixture folder. Default: `fixtures/` next to the rule, then
  `fixtures/` in the parent folder. The folder holds `<rule-name>/positive/`
  and `<rule-name>/negative/`, or `positive/` and `negative/` directly.
  `<rule-name>` is the rule file name without its extension.
- Without `--output` the matrix goes to standard output.

## Rule subset

- `detection` holds named selections and a `condition`.
- Field modifiers: none (equals), `|contains`, `|startswith`, `|endswith`.
  String matches ignore case.
- A list of values is OR. Different fields in one selection are AND. A list of
  maps in one selection is OR of the maps.
- `*` matches any text. `null` matches a missing field or a null value.
- Conditions use `and`, `or`, `not`, parentheses, `1 of name*`,
  `all of name*`, `1 of them` and `all of them`.
- YAML: block maps, block lists, plain and quoted scalars, comments and `---`.
  Flow maps, flow lists, anchors, tags and multi-line scalars are rejected.

## Exit codes

- 0: all events pass.
- 1: at least one event fails.
- 2: an input, rule or fixture error, for example an unsupported construct.

See `samples/sample-matrix.txt` and `runbook.txt`.

## Tests

```
python3 -m unittest discover -s tests
```

## Licence

MIT. See `LICENSE`.

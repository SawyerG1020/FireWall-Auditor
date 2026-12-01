# Firewall Rule Auditor

Security Project #2, Group 1: Sawyer Guarisco, Drake Potier, John Hannen Winn, Charlie Kemner

A Python command-line tool that reads an iptables ruleset (`iptables-save` format) and flags
overly permissive, shadowed, and duplicate rules. Each finding has a severity
(Critical/High/Medium/Low), a plain-language explanation, and a recommended fix.

## Requirements

Python 3.8 or newer. Standard library only, so there is nothing to install.

All commands below are run from this folder (the project root).

## Running the auditor

```text
python audit.py samples/insecure.rules
```

This prints the report to the terminal. Options:

```text
python audit.py samples/sloppy.rules --output report.txt   # save the report to a file instead
python audit.py samples/sloppy.rules --log mylog.log       # write the log to a different file
```

To audit a real Linux firewall, save its rules first and then run the tool on the file:

```text
sudo iptables-save > my.rules
python audit.py my.rules
```

Sample rulesets to try:

| File | What it is |
|---|---|
| `samples/good.rules` | Well configured (0 findings) |
| `samples/sloppy.rules` | Messy: duplicates, shadowed rules, broad rules |
| `samples/insecure.rules` | Deliberately insecure |
| `results/fixed/sloppy_fixed.rules` | sloppy.rules after applying the tool's fixes (0 findings) |
| `results/fixed/insecure_fixed.rules` | insecure.rules after applying the tool's fixes (0 findings) |

## Running the tests

```text
python tests/test-parser.py     # parser tests
python tests/test-checks.py     # detection check tests
python evaluate.py              # checks that the 3 sample rulesets parse as expected
```

Each test file prints `OK` when all tests pass. Add `-v` to see each test by name.

## Files created when you run it

| File | Created by | Notes |
|---|---|---|
| `audit.log` | `audit.py` | A timestamped copy of each report is added to the end on every run. |
| the `--output` file | `audit.py --output` | The report. Overwritten on each run. |
| `__pycache__/` | Python | Compiled cache. Safe to delete. |

## Severity rules

| Severity | When it applies |
|---|---|
| Critical | A default policy accepts unmatched traffic, or an earlier ACCEPT rule shadows a later DROP or REJECT rule. |
| High | An ACCEPT rule leaves at least one checked field unrestricted. |
| Medium | An earlier rule shadows a later rule in any other case. |
| Low | A rule duplicates an earlier rule. |

## Project files

| File | Purpose |
|---|---|
| `audit.py` | Command-line entry point |
| `parser.py` | Reads the ruleset into Rule objects |
| `checks.py` | Permissive, duplicate, and shadowed rule checks |
| `report.py` | Severity, explanations, fixes, and report text |
| `evaluate.py` | Parser evaluation on the sample rulesets |
| `samples/` | The 3 sample rulesets and `expected_findings.md` |
| `results/` | Evaluation reports, fixed rulesets, and `results_summary.md` |
| `tests/` | Unit tests |

## Limitations

- Only the `filter` table and IPv4 addresses are audited. Other tables and IPv6 rules are skipped with a warning.
- Rules with conditions the parser does not model (`!`, `-m state`, `-i`/`-o`, `--sport`, and so on) are left out of the duplicate and shadow checks.
- The permissive check does not look at interfaces or connection state, so it may flag safe rules like `-i lo -j ACCEPT`.

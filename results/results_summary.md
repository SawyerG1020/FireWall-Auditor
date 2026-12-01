# Results Summary

We compared the auditor's findings against `samples/expected_findings.md`, which was written
before the tool was run.

- **Found**: we expected it and the tool flagged it.
- **Missed**: we expected it but the tool did not flag it.
- **False alarms**: the tool flagged something we did not expect.

Rule numbers are positions within each chain, matching the order of rules in each file.

## Round 1: first run

| Ruleset        | Expected | Tool findings | Found  | Missed | False alarms |
|----------------|----------|---------------|--------|--------|--------------|
| good.rules     | 0        | 0             | 0      | 0      | 0            |
| sloppy.rules   | 5        | 6             | 5      | 0      | 1            |
| insecure.rules | 13       | 15            | 13     | 0      | 2            |
| **Total**      | **18**   | **21**        | **18** | **0**  | **3**        |

All three false alarms had the same cause. When a rule was an exact copy of an earlier rule,
the tool reported it as a **Duplicate** and also as **Shadowed**:

| Ruleset        | Extra finding                   | Also reported as        |
|----------------|---------------------------------|-------------------------|
| sloppy.rules   | Shadowed, INPUT 3 → 4 (Medium)  | Duplicate, INPUT 3 → 4  |
| insecure.rules | Shadowed, INPUT 1 → 5 (Medium)  | Duplicate, INPUT 1 → 5  |
| insecure.rules | Shadowed, OUTPUT 3 → 4 (Medium) | Duplicate, OUTPUT 3 → 4 |

**Fix:** `check_shadowed` in `checks.py` now skips a pair of rules that are exact duplicates,
because `check_duplicates` already reports them. A unit test covers this
(`test_duplicate_is_not_also_shadowed`). We kept the expected-findings list as written and
did not change it to match the tool.

## Round 2: after fixing the tool

| Ruleset        | Expected | Tool findings | Found  | Missed | False alarms |
|----------------|----------|---------------|--------|--------|--------------|
| good.rules     | 0        | 0             | 0      | 0      | 0            |
| sloppy.rules   | 5        | 5             | 5      | 0      | 0            |
| insecure.rules | 13       | 13            | 13     | 0      | 0            |
| **Total**      | **18**   | **18**        | **18** | **0**  | **0**        |

Detection rate: 18 / 18 (100%), with no false alarms.

## Applying the recommended fixes

We applied the tool's recommended fixes to copies of the messy rulesets (`results/fixed/`)
and ran the tool again. Each fixed file lists the changes in its header comments.

| Ruleset              | Findings before | Findings after |
|----------------------|-----------------|----------------|
| sloppy_fixed.rules   | 5               | 0              |
| insecure_fixed.rules | 13              | 0              |

Every problem the tool reported was resolved after we applied its recommendations.

## Limitations

- The sample rulesets only use features the parser fully models. On real servers, the
  permissive check also flags common safe rules such as `-i lo -j ACCEPT` and
  `-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`, because it does not look at
  interfaces or connection state.
- Rules with conditions the parser does not model (`has_extra`) are left out of the duplicate
  and shadow checks, so some real shadowing involving those rules is not reported.

## Files

- `results/*_report.txt`: the full auditor report for each ruleset
- `results/fixed/sloppy_fixed.rules`, `results/fixed/insecure_fixed.rules`: the corrected rulesets

To reproduce:

```text
python audit.py samples/sloppy.rules
python audit.py results/fixed/sloppy_fixed.rules
```

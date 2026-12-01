# Firewall Rule Auditor

Security Project #2, Group 1: Sawyer Guarisco, Drake Potier, John Hannen Winn, Charlie Kemner

## What it does

A Python command-line tool that reads an iptables ruleset (`iptables-save` format) and finds:

- **Overly permissive rules**: rules or default policies that allow too much traffic
- **Shadowed rules**: rules that can never run because an earlier rule already catches their traffic
- **Duplicate rules**: rules that repeat an earlier rule

Each finding has a severity (Critical, High, Medium, or Low), a plain-language explanation, and a recommended fix.

## How to run it

1. Install Python 3.8 or newer. Nothing else is needed.

2. Open a terminal in the project folder:

   ```text
   cd FirewWall-Auditer
   ```

3. Run the auditor on a ruleset:

   ```text
   python audit.py samples/insecure.rules
   ```

   The other sample rulesets are `samples/good.rules` and `samples/sloppy.rules`.

4. (Optional) Save the report to a file:

   ```text
   python audit.py samples/sloppy.rules --output report.txt
   ```

5. Run the tests:

   ```text
   python tests/test-parser.py
   python tests/test-checks.py
   python evaluate.py
   ```

   The test files print `OK` when every test passes. `evaluate.py` prints `All parser evaluations passed.`

Each run of `audit.py` also adds a copy of its report to `audit.log`.

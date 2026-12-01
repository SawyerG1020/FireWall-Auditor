# FireWall-Auditer
Security Project #2

Firewall Rule Auditor

A Python CLI tool that reads an iptables ruleset, finds risky, redundant, and shadowed rules, and reports each finding with a severity level, a plain-language explanation, and a recommended fix.

Project #2, Group 1: Sawyer Guarisco, Drake Potier, John Hannen Winn, Charlie Kemner

This project continues our SecureFileVault work (safe file parsing and writing alerts to a log) and applies it to the network security part of the course.

Why this exists

iptables checks rules top to bottom and the first match wins. That means one rule can quietly allow traffic that a later rule was written to block, and a permissive default policy can undo everything above it. Nothing warns the admin when this happens, so a firewall can look like it works until someone exploits the gap. Reviewing a large ruleset by hand is slow and error-prone, and enterprise audit tools like Tufin are expensive and don't teach how firewall errors work. This tool is a simple, explainable alternative.

What the tool detects
Problem	Description
Overly permissive ("any") rules	Rules that allow any source, destination, port, or protocol, or a permissive default policy
Shadowed rules	A rule that can never match because an earlier rule already catches all of its traffic
Duplicate rules	Rules that repeat an earlier rule

Each finding includes:

Severity: Critical, High, Medium, or Low
Explanation: what is wrong, in plain language
Recommended fix: what to change
How it works
iptables ruleset file --> [Parser] --> structured rules --> [Checks] --> findings --> [Report/CLI]
The parser turns every rule into a structured form.
The checks run independently on those rules (including overlap analysis of address ranges, port ranges, and protocols).
The report layer assigns severity, explains each finding, and suggests a fix.
Team plan

Each person owns one part. The parts connect through two agreed interfaces so we can work in parallel:

Rule object: a simple Python class or dict that the parser outputs (fields: position, chain, protocol, source, destination, ports, target, raw text).
Finding object: a simple Python class or dict that each check outputs (fields: type, rule position(s), severity, explanation, fix).

Agree on these two shapes in week 1 and don't change them without telling the group.

Part 1: Parser and rule model — DONE

Goal: read an iptables ruleset and turn each rule into a structured Rule object.

Define the Rule object (shared with the group).
Parse a saved ruleset file (iptables-save format): chains, default policies, and each rule's protocol, source, destination, ports, and target.
Handle bad or unexpected lines safely (skip and log them instead of crashing), reusing what we learned about safe file parsing in SecureFileVault.
Normalize values so the checks can compare them (for example, any and 0.0.0.0/0 mean the same thing, port ranges become low/high numbers, CIDR becomes an address range).
Write a few unit tests for the parser.

Deliverable: parser.py plus tests. Output is an ordered list of Rule objects.

Part 2: Detection checks — DONE

Goal: find the three kinds of risky rules.

Permissive check: flag "any" rules and a permissive default policy (ACCEPT).
Duplicate check: flag rules that repeat an earlier rule.
Shadowed check: use overlap analysis (address ranges, port ranges, protocols) plus rule order to decide whether an earlier rule makes a later one unreachable.
Keep each check independent, one function each, taking the list of Rules and returning Finding objects.
Document the parameters and assumptions we pick as our research continues.

Deliverable: checks.py plus tests. Output is a list of Finding objects (type and affected rules; Part 3 adds severity, explanation, and fix text).

Part 3: Reporting and CLI — John Hannen Winn

Goal: make the tool usable and the output clear.

Build the command-line interface (python audit.py <ruleset file>), with options such as output to the terminal or a file.
Assign severity (Critical, High, Medium, Low) with a simple, documented scoring rule.
Write the plain-language explanation and recommended fix for each finding type.
Print a readable report (grouped or sorted by severity) and a short summary count.
Write findings to a log file, reusing the alert-logging approach from SecureFileVault.

Deliverable: audit.py (CLI) and report.py. Ties Parts 1 and 2 together end to end.

#### Severity rules

| Severity | When it applies |
| --- | --- |
| Critical | A default policy accepts unmatched traffic, or an earlier ACCEPT rule shadows a later DROP or REJECT rule. |
| High | An ACCEPT rule leaves at least one checked field unrestricted. |
| Medium | An earlier rule shadows a later rule in any other case. |
| Low | A rule duplicates an earlier rule. |

The report lists findings from highest to lowest severity and includes an explanation,
a recommended fix, and counts by severity.

```text
python audit.py path/to/ruleset.rules
python audit.py path/to/ruleset.rules --output report.txt --log audit.log
```

By default, the report prints to the terminal. Use `--output` to save it to a file.
Each run appends a timestamped report to `audit.log` unless `--log` specifies a different path.

Part 4: Test rulesets and evaluation — Charlie Kemner

Goal: prove the tool's results can be trusted.

Write 3 sample rulesets: well-configured, sloppy, and severely/deliberately insecure.
Before running the tool, write down what it should find in each ruleset (the expected-findings list).
Run the tool and compare actual findings to expected findings (found, missed, false alarms).
Apply the tool's recommended fixes to the messy rulesets, re-run the tool, and confirm the problems are gone (or note any that remain).
Write up results in a short table for the final report/presentation.

Deliverable: samples/ folder with the 3 rulesets, expected_findings file, an evaluation script or checklist, and a results summary.

Suggested timeline

We have about a month, so roughly:

Week	Goal
1	Agree on Rule and Finding objects; Part 4 drafts sample rulesets and expected findings
2	Parser working; first checks working on sample input
3	All checks, severity, explanations, and CLI working end to end
4	Run the evaluation, apply fixes and re-run, fix bugs, write final report
Repo layout

    ├── README.md
    ├── audit.py          # CLI entry point (Part 3)
    ├── parser.py         # Part 1
    ├── checks.py         # Part 2
    ├── report.py         # Part 3
    ├── samples/          # Part 4: good, sloppy, insecure rulesets
    ├── tests/            # tests from all parts
    └── results/          # Part 4: evaluation output
Usage
python audit.py samples/sloppy.rules
Success criteria
The tool runs end to end on any iptables ruleset file.
Every finding has a severity, a plain-language explanation, and a recommended fix.
On our 3 sample rulesets, the tool's findings match what we decided to expect beforehand, and we report how closely.
After applying the tool's fixes to the messy rulesets and re-running, the problems it reported are resolved.

"""Part 4 evaluation: compare the auditor's findings to the expected findings.

The expected findings were written by hand in samples/expected_findings.md
before the tool was run. This script reads that file, runs the same checks
that audit.py runs, and prints what was found, missed, and falsely flagged.
"""
from pathlib import Path

from checks import check_duplicates, check_permissive, check_shadowed
from parser import parse_file

HERE = Path(__file__).resolve().parent
EXPECTED_FILE = HERE / "samples" / "expected_findings.md"
SAMPLES = ["good.rules", "sloppy.rules", "insecure.rules"]
FIXED = ["sloppy_fixed.rules", "insecure_fixed.rules"]


def load_expected():
    """Read the tables in expected_findings.md into {file: set of findings}.

    Each finding is (chain, type, rule), for example ("INPUT", "shadowed", "2").
    Default-policy findings use "Default" as the rule, like the .md file does.
    """
    expected = {name: set() for name in SAMPLES}
    current = None
    for line in EXPECTED_FILE.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            # Headings look like "## 2. Sloppy Ruleset (sloppy.rules)".
            # Any other heading (like the summary) ends the current table.
            current = next((name for name in SAMPLES if f"({name})" in line), None)
        elif current and line.startswith("|"):
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            chain, rule, kind = cells[0], cells[1], cells[2]
            if chain == "Chain" or chain.startswith("-"):
                continue  # skip the header row and the |----| row
            expected[current].add((chain, kind.lower(), rule))
    return expected


def tool_findings(path):
    """Run the three checks and turn each finding into (chain, type, rule)."""
    ruleset = parse_file(path)
    found = set()
    for f in check_permissive(ruleset) + check_duplicates(ruleset) + check_shadowed(ruleset):
        if f.type == "permissive_policy":
            found.add((f.chain, "permissive policy", "Default"))
        elif f.type == "permissive_rule":
            found.add((f.chain, "permissive", str(f.positions[0])))
        else:
            # Duplicate and shadowed findings store [earlier, later].
            # The later rule is the one with the problem.
            found.add((f.chain, f.type, str(f.positions[-1])))
    return found


def show(label, rows):
    print(f"  {label}: {len(rows)}")
    for chain, kind, rule in sorted(rows):
        print(f"    {chain} rule {rule}: {kind}")


def main():
    expected = load_expected()
    table = []
    for name in SAMPLES:
        found = tool_findings(HERE / "samples" / name)
        hits = expected[name] & found            # expected and flagged
        missed = expected[name] - found          # expected but not flagged
        false_alarms = found - expected[name]    # flagged but not expected
        print(f"\n{name}")
        show("Found", hits)
        show("Missed", missed)
        show("False alarms", false_alarms)
        table.append((name, len(expected[name]), len(hits), len(missed), len(false_alarms)))

    print("\nSummary")
    print(f"{'Ruleset':<16}{'Expected':>9}{'Found':>7}{'Missed':>8}{'False alarms':>14}")
    for row in table:
        print(f"{row[0]:<16}{row[1]:>9}{row[2]:>7}{row[3]:>8}{row[4]:>14}")

    print("\nAfter applying the recommended fixes")
    for name in FIXED:
        before = len(tool_findings(HERE / "samples" / name.replace("_fixed", "")))
        after = len(tool_findings(HERE / "results" / "fixed" / name))
        print(f"  {name}: {before} findings before, {after} after")


if __name__ == "__main__":
    main()

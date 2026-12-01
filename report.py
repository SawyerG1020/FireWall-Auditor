from collections import Counter

SEVERITIES = ("Critical", "High", "Medium", "Low")


def build_report(ruleset, findings):
    """Assign severity and format the audit results."""
    rules = {(rule.chain, rule.position): rule for rule in ruleset.rules}

    for finding in findings:
        describe_finding(finding, rules)

    ordered = sorted(findings, key=lambda finding: SEVERITIES.index(finding.severity))
    counts = Counter(finding.severity for finding in ordered)

    lines = [
        "Firewall Rule Audit",
        f"Parsed rules: {len(ruleset.rules)}",
        f"Findings: {len(ordered)}",
        "Summary: " + ", ".join(f"{level}: {counts[level]}" for level in SEVERITIES),
    ]

    for finding in ordered:
        positions = ", ".join(str(position) for position in finding.positions)
        location = (
            f"{finding.chain} rule positions {positions}"
            if positions
            else f"{finding.chain} default policy"
        )
        title = finding.type.replace("_", " ").title()
        lines.extend([
            "",
            f"[{finding.severity}] {title} ({location})",
            f"  Explanation: {finding.explanation}",
            f"  Recommended fix: {finding.fix}",
        ])

    if ruleset.warnings:
        lines.extend(["", f"Parser warnings: {len(ruleset.warnings)}"])
        lines.extend(f"  {warning}" for warning in ruleset.warnings)

    return "\n".join(lines) + "\n"


def describe_finding(finding, rules):
    if finding.type == "permissive_policy":
        finding.severity = "Critical"
        finding.explanation = "Traffic that reaches the end of this chain is accepted."
        finding.fix = (
            "Identify and allow required traffic explicitly, then test a DROP policy."
        )

    elif finding.type == "permissive_rule":
        finding.severity = "High"
        finding.explanation = (
            "This ACCEPT rule leaves at least one checked field unrestricted. "
            "Additional rule conditions may limit which traffic actually matches."
        )
        finding.fix = (
            "Review the rule and restrict addresses, protocol, or destination ports "
            "to what the service requires."
        )

    elif finding.type == "duplicate":
        earlier, later = finding.positions
        finding.severity = "Low"
        finding.explanation = (
            f"Rule {later} repeats the match criteria and action of rule {earlier}."
        )
        finding.fix = f"Verify the rules are equivalent, then remove rule {later}."

    elif finding.type == "shadowed":
        earlier, later = finding.positions
        earlier_rule = rules[(finding.chain, earlier)]
        later_rule = rules[(finding.chain, later)]
        allows_before_block = (
            earlier_rule.target == "ACCEPT" and later_rule.target in {"DROP", "REJECT"}
        )
        finding.severity = "Critical" if allows_before_block else "Medium"
        finding.explanation = (
            f"Rule {earlier} matches all traffic covered by rule {later} and "
            f"takes the {earlier_rule.target} action first."
        )
        finding.fix = (
            f"If rule {later} should take priority, move it before rule {earlier} "
            f"or narrow rule {earlier}. Remove rule {later} if it is redundant."
        )
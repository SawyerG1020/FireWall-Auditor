
from pathlib import Path
from parser import parse_file

SAMPLES_DIR = Path(__file__).resolve().parent / "samples"

# Expected parser results for each sample ruleset
EXPECTED = {
    "good.rules": {
        "rules": 5,
        "policies": {
            "INPUT": "DROP",
            "FORWARD": "DROP",
            "OUTPUT": "DROP"
        },
        "findings": 0
    },
    "sloppy.rules": {
        "rules": 8,
        "policies": {
            "INPUT": "DROP",
            "FORWARD": "DROP",
            "OUTPUT": "DROP"
        },
        "findings": 5
    },
    "insecure.rules": {
        "rules": 11,
        "policies": {
            "INPUT": "ACCEPT",
            "FORWARD": "ACCEPT",
            "OUTPUT": "DROP"
        },
        "findings": 13
    }
}


def evaluate_parser(filename, expected):
    ruleset = parse_file(SAMPLES_DIR / filename)

    # Check rule count, default policies, and warnings
    rule_check = len(ruleset.rules) == expected["rules"]
    policy_check = ruleset.policies == expected["policies"]
    warning_check = len(ruleset.warnings) == 0

    # Verify rule positions within each chain
    positions = {}
    position_check = True

    for rule in ruleset.rules:
        positions[rule.chain] = positions.get(rule.chain, 0) + 1

        if rule.position != positions[rule.chain]:
            position_check = False

    checks = {
        "Rule count": rule_check,
        "Default policies": policy_check,
        "No parsing warnings": warning_check,
        "Rule positions": position_check
    }

    print(f"\nEvaluating {filename}")
    print("-" * 40)

    for name, passed in checks.items():
        status = "PASS" if passed else "FAIL"
        print(f"{name}: {status}")

    print(f"Rules parsed: {len(ruleset.rules)}")
    print(f"Expected security findings: {expected['findings']}")

    if ruleset.warnings:
        print("Parser warnings:", ruleset.warnings)

    return all(checks.values())


def main():
    print("Firewall Rule Auditor - Parser Evaluation")
    print("=" * 40)

    passed = 0

    for filename, expected in EXPECTED.items():
        if evaluate_parser(filename, expected):
            passed += 1

    print("\n" + "=" * 40)
    print(f"Rulesets passed: {passed}/{len(EXPECTED)}")

    if passed == len(EXPECTED):
        print("All parser evaluations passed.")
    else:
        print("One or more parser evaluations failed.")


if __name__ == "__main__":
    main()

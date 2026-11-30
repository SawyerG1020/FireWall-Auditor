# Expected Findings

## Purpose

Three sample iptables rulesets were created to evaluate the accuracy of the Firewall Rule Auditor. Each ruleset represents a different level of firewall configuration quality. The expected findings were determined through manual inspection before running the detection algorithms.

## Testing Assumptions

- Rules are evaluated in order within their respective chains.
- An earlier terminating rule must completely cover a later rule's matching conditions for the later rule to be considered shadowed.
- ACCEPT rules with unrestricted sources, destinations, protocols, or ports are considered overly permissive for these test configurations.
- Default ACCEPT policies are considered permissive.
- Duplicate rules are counted separately and are not also counted as shadowed rules.
- Each permissive rule is counted as one finding, even if multiple fields are unrestricted.
- Rule positions are numbered independently within each chain.

## 1. Well-Configured Ruleset (good.rules)

This ruleset uses restrictive default policies and explicitly defines the source, destination, protocol, and destination port for each rule. No duplicate or shadowed rules are present.

**Total rules:** 5

**Expected findings:** 0

## 2. Sloppy Ruleset (sloppy.rules)

This ruleset represents a firewall with several common configuration mistakes, including unnecessary permissions, duplicate entries, and incorrectly ordered rules.

**Total rules:** 8

| Chain  | Rule | Finding Type | Explanation |
|--------|------|--------------|-------------|
| INPUT  | 1    | Permissive   | Allows SSH traffic from any source. |
| INPUT  | 2    | Shadowed     | SSH restriction is covered by rule 1. |
| INPUT  | 4    | Duplicate    | Identical to INPUT rule 3. |
| INPUT  | 6    | Shadowed     | Port 8080 is already permitted by rule 5. |
| OUTPUT | 1    | Permissive   | Allows DNS requests to any destination. |

**Expected findings:** 5

## 3. Insecure Ruleset (insecure.rules)

This ruleset represents a severely misconfigured firewall containing unrestricted access, permissive default policies, redundant rules, and ineffective security restrictions.

**Total rules:** 11

| Chain   | Rule    | Finding Type      | Explanation |
|---------|---------|-------------------|-------------|
| INPUT   | Default | Permissive Policy | Unmatched incoming traffic is accepted. |
| FORWARD | Default | Permissive Policy | Unmatched forwarded traffic is accepted. |
| INPUT   | 1       | Permissive        | Allows all incoming traffic. |
| INPUT   | 2       | Shadowed          | SSH restriction is covered by rule 1. |
| INPUT   | 3       | Shadowed          | Telnet restriction is covered by rule 1. |
| INPUT   | 4       | Shadowed          | HTTPS traffic is already accepted by rule 1. |
| INPUT   | 5       | Duplicate         | Identical to INPUT rule 1. |
| INPUT   | 5       | Permissive        | Allows all incoming traffic. |
| FORWARD | 1       | Permissive        | Allows all forwarded traffic. |
| FORWARD | 2       | Shadowed          | Forwarding restriction is covered by rule 1. |
| OUTPUT  | 1       | Permissive        | Allows all TCP destination ports between two hosts. |
| OUTPUT  | 2       | Shadowed          | Ports 23 and 445 are already permitted by rule 1. |
| OUTPUT  | 4       | Duplicate         | Identical to OUTPUT rule 3. |

**Expected findings:** 13

## Expected Findings Summary

| Ruleset  | Permissive Rules | Permissive Policies | Duplicates | Shadowed | Total |
|----------|------------------|---------------------|------------|----------|-------|
| Good     | 0                | 0                   | 0          | 0        | 0     |
| Sloppy   | 2                | 0                   | 1          | 2        | 5     |
| Insecure | 4                | 2                   | 2          | 5        | 13    |
| Total    | 6                | 2                   | 3          | 7        | 18    |

## Evaluation Method

Once the detection checks and reporting components are completed, each ruleset will be processed through the auditor. Actual findings will be compared against the expected findings to identify correctly detected issues, missed issues, and false positives.

Recommended fixes will then be applied to copies of the sloppy and insecure rulesets. The corrected rulesets will be evaluated again to determine whether the identified problems have been resolved.

Any differences between expected and actual findings will be documented and investigated.
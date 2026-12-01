from dataclasses import dataclass, field
from parser import ANY_ADDRESS


@dataclass
class Finding:
    type: str
    chain: str
    positions: list = field(default_factory=list)
    severity: str = ""
    explanation: str = ""
    fix: str = ""

def check_permissive(ruleset):
    findings = []

    #Checks for permissive default policies
    for chain, policy in ruleset.policies.items():
        if policy == "ACCEPT":
            findings.append(Finding(
                type="permissive_policy",
                chain=chain
            ))

    #Check for overly permissive rules
    for rule in ruleset.rules:
        if rule.target != "ACCEPT":
            continue

        if (rule.source == ANY_ADDRESS or
            rule.destination == ANY_ADDRESS or
            not rule.dports or
            rule.protocol == "all"):

            findings.append(Finding(
                type="permissive_rule",
                chain=rule.chain,
                positions=[rule.position]
            ))

    return findings

#True if two rules match the same traffic and take the same action
def same_match(rule, earlier):
    return (rule.chain == earlier.chain and
            rule.protocol == earlier.protocol and
            rule.source == earlier.source and
            rule.destination == earlier.destination and
            rule.dports == earlier.dports and
            rule.target == earlier.target)

def check_duplicates(ruleset):
    findings = []

    for i, rule in enumerate(ruleset.rules):
        for earlier in ruleset.rules[:i]:

            #Skip the rules with unsupported conditions
            if rule.has_extra or earlier.has_extra:
                continue

            #Compare the rule fields
            if same_match(rule, earlier):

                findings.append(Finding(
                    type="duplicate",
                    chain=rule.chain,
                    positions=[earlier.position, rule.position]
                ))

                break

    return findings

#compare the address ranges
def address_contains(earlier, later):
    return earlier[0] <= later[0] and earlier[1] >= later[1]

    #compare port ranges

def ports_contain(earlier, later):
    # No port restriction means all ports
    if not earlier:
        return True

    if not later:
        later = [(0, 65535)]

    for low, high in later:
        if not any(a <= low and b >= high for a, b in earlier):
            return False

    return True


    #detect the shadowed rules
def check_shadowed(ruleset):
    findings = []

    for i, rule in enumerate(ruleset.rules):
        for earlier in ruleset.rules[:i]:

            if rule.chain != earlier.chain:
                continue

            if rule.has_extra or earlier.has_extra:
                continue

            if earlier.target not in ("ACCEPT", "DROP", "REJECT"):
                continue

            #Exact duplicates are already reported by check_duplicates,
            #so don't report them a second time as shadowed
            if same_match(rule, earlier):
                break

            if (earlier.protocol == "all" or
                earlier.protocol == rule.protocol):

                if (address_contains(earlier.source, rule.source) and
                    address_contains(earlier.destination, rule.destination) and
                    ports_contain(earlier.dports, rule.dports)):

                    findings.append(Finding(
                        type="shadowed",
                        chain=rule.chain,
                        positions=[earlier.position, rule.position]
                    ))

                    break

    return findings
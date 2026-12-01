import ipaddress
import shlex
from dataclasses import dataclass, field

ANY_ADDRESS = (0, 2**32 - 1)

# iptables save sometimes writes protocol numbers instead of names.
PROTOCOL_NUMBERS = {"1": "icmp", "6": "tcp", "17": "udp"}


@dataclass
class Rule:
    position: int            # 1 = first rule in its chain (first match wins)
    chain: str               # INPUT, OUTPUT, FORWARD, ...
    protocol: str = "all"    # "all", "tcp", "udp", "icmp"
    source: tuple = ANY_ADDRESS
    destination: tuple = ANY_ADDRESS
    dports: list = field(default_factory=list)   # [(low, high), ...]
    target: str = ""         # ACCEPT, DROP, REJECT, ...
    has_extra: bool = False  # True if the rule has conditions we don't model
                             # (like "-m state" or "!"). Checks should be
                             # careful with these rules.
    raw: str = ""            # the original line, for reports
    line_no: int = 0         # line number in the file, for reports


@dataclass
class Ruleset:
    rules: list = field(default_factory=list)
    policies: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)


def parse_address(text):
    """'10.0.0.0/8', '1.2.3.4', or 'any' -> (start, end) numbers."""
    if text.lower() == "any":
        return ANY_ADDRESS
    # IPv4Network (not ip_network) so IPv6 addresses raise ValueError and get skipped
    network = ipaddress.IPv4Network(text, strict=False)   # raises ValueError if bad
    return int(network.network_address), int(network.broadcast_address)


def parse_ports(text):
    ranges = []
    for part in text.split(","):
        if ":" in part:
            low, high = part.split(":")
        else:
            low = high = part
        low, high = int(low), int(high)
        if not (0 <= low <= high <= 65535):
            raise ValueError("bad port: " + part)
        ranges.append((low, high))
    return ranges


def parse_rule(line, position, line_no):
    # shlex keeps quoted text together, so --comment "allow ssh" stays one word.
    words = shlex.split(line)
    rule = Rule(position=position, chain=words[1], raw=line, line_no=line_no)

    i = 2
    while i < len(words):
        word = words[i]
        if word == "-p":
            protocol = words[i + 1].lower()
            rule.protocol = PROTOCOL_NUMBERS.get(protocol, protocol)
            i += 2
        elif word == "-s":
            rule.source = parse_address(words[i + 1])
            i += 2
        elif word == "-d":
            rule.destination = parse_address(words[i + 1])
            i += 2
        elif word in ("--dport", "--dports"):
            rule.dports = parse_ports(words[i + 1])
            i += 2
        elif word in ("-j", "--jump", "-g", "--goto"):
            # -g (goto) also sends the packet to another chain
            rule.target = words[i + 1]
            i += 2
        elif word == "-m" and words[i + 1] in ("tcp", "udp", "multiport"):
            i += 2   # these just describe ports
        elif word == "-m" and words[i + 1] == "comment":
            i += 4   
        else:
            rule.has_extra = True   
            i += 1

    return rule


def parse_text(text):
    result = Ruleset()
    count_per_chain = {}
    table = "filter"   # files without a *table line are treated as the filter table

    for line_no, line in enumerate(text.splitlines(), start=1):
        line = line.strip()

        # Ignore blank lines, comments and COMMIT.
        if not line or line.startswith("#") or line == "COMMIT":
            continue

        if line.startswith("*"):
            table = line[1:]
            if table != "filter":
                result.warnings.append(
                    f"line {line_no}: skipped table {line} (only the filter table is audited)")
            continue

        if table != "filter":
            continue

        if line.startswith(":"):
            parts = line[1:].split()
            if len(parts) >= 2:
                result.policies[parts[0]] = parts[1]

        elif line.startswith("-A "):
            try:
                chain = line.split()[1]
                position = count_per_chain.get(chain, 0) + 1
                rule = parse_rule(line, position, line_no)
            except (ValueError, IndexError) as error:
                # skip it and remember why, instead of crashing.
                result.warnings.append(f"line {line_no}: skipped ({error})")
            else:
                count_per_chain[chain] = position
                result.rules.append(rule)

        else:
            result.warnings.append(f"line {line_no}: skipped (unrecognized line)")

    return result


def parse_file(path):
    """Read an iptables-save file and parse it."""
    with open(path, encoding="utf-8", errors="replace") as handle:
        return parse_text(handle.read())


if __name__ == "__main__":
    import sys

    ruleset = parse_file(sys.argv[1])
    for rule in ruleset.rules:
        print(rule)
    for warning in ruleset.warnings:
        print("WARNING:", warning)
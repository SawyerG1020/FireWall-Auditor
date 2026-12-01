import argparse
from datetime import datetime
from pathlib import Path

from checks import check_duplicates, check_permissive, check_shadowed
from parser import parse_file
from report import build_report


def main():
    parser = argparse.ArgumentParser(description="Audit a saved iptables ruleset.")
    parser.add_argument("ruleset", type=Path, help="Path to the saved ruleset")
    parser.add_argument(
        "-o", "--output", type=Path, help="Write the report to this file"
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=Path("audit.log"),
        help="Append audit results to this file (default: audit.log)",
    )
    args = parser.parse_args()

    try:
        paths = [args.ruleset, args.log]
        if args.output is not None:
            paths.append(args.output)

        for index, path in enumerate(paths):
            for previous in paths[:index]:
                same_path = path.resolve() == previous.resolve()
                same_file = (
                    path.exists() and previous.exists() and path.samefile(previous)
                )
                if same_path or same_file:
                    parser.error("The ruleset, report, and log must use different files.")

        ruleset = parse_file(args.ruleset)
        findings = (
            check_permissive(ruleset)
            + check_duplicates(ruleset)
            + check_shadowed(ruleset)
        )
        report = build_report(ruleset, findings)

        if args.output is not None:
            args.output.write_text(report, encoding="utf-8")

        timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
        with args.log.open("a", encoding="utf-8") as log_file:
            log_file.write(f"[{timestamp}] {args.ruleset}\n{report}\n")

        if args.output is None:
            print(report, end="")
        else:
            print(f"Report written to {args.output}")

    except OSError as error:
        parser.exit(1, f"Audit failed: {error}\n")


if __name__ == "__main__":
    main()
"""Command-line interface for the YARA triage engine.

Usage:
    python -m triage scan <file> [--json out.json] [--verbose]
    python -m triage batch <directory> [--csv out.csv]
"""

import argparse
import os
import sys

from triage.report import (build_report, write_json, print_summary,
                           report_to_row, write_csv)

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
DEFAULT_RULES = os.path.join(_ROOT, "rules")
DEFAULT_IOCS = os.path.join(_ROOT, "data", "iocs.json")


def _add_common(parser):
    parser.add_argument("--rules", default=DEFAULT_RULES,
                        help="YARA rules directory (default: ./rules)")
    parser.add_argument("--iocs", default=DEFAULT_IOCS,
                        help="IOC JSON file (default: ./data/iocs.json)")
    parser.add_argument("--min-str-len", type=int, default=4,
                        help="minimum string length to extract (default: 4)")
    parser.add_argument("--verbose", action="store_true",
                        help="show the risk-score breakdown")
    parser.add_argument("--quiet", action="store_true",
                        help="suppress the console summary")


def cmd_scan(args):
    if not os.path.isfile(args.target):
        print(f"error: not a file: {args.target}", file=sys.stderr)
        return 2
    report = build_report(args.target, args.rules, args.iocs, args.min_str_len)
    if not args.quiet:
        print_summary(report, verbose=args.verbose)
    if args.json:
        write_json(report, args.json)
        if not args.quiet:
            print(f"[+] JSON report written to {args.json}")
    return 0


def cmd_batch(args):
    if not os.path.isdir(args.directory):
        print(f"error: not a directory: {args.directory}", file=sys.stderr)
        return 2
    rows = []
    for name in sorted(os.listdir(args.directory)):
        target = os.path.join(args.directory, name)
        if os.path.isfile(target):
            report = build_report(target, args.rules, args.iocs, args.min_str_len)
            rows.append(report_to_row(report))
            if not args.quiet:
                print_summary(report, verbose=args.verbose)
    out = args.csv or "triage_batch.csv"
    write_csv(rows, out)
    print(f"[+] Batch CSV written to {out} ({len(rows)} file(s))")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="triage",
        description="Static file triage + YARA detection (never executes the target).")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="triage a single file")
    scan.add_argument("target", help="file to analyze")
    scan.add_argument("--json", help="write the full JSON report to this path")
    _add_common(scan)
    scan.set_defaults(func=cmd_scan)

    batch = sub.add_parser("batch", help="triage every file in a directory")
    batch.add_argument("directory", help="directory of files to analyze")
    batch.add_argument("--csv", help="write the batch summary CSV to this path")
    _add_common(batch)
    batch.set_defaults(func=cmd_batch)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

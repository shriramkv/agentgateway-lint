"""Command line interface for agentgateway-lint."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__, report
from .finding import ERROR, WARNING
from .loader import ConfigError, load
from .rules import lint

_GRADE_RANK = {"A": 4, "B": 3, "C": 2, "D": 1, "F": 0}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentgateway-lint",
        description="Static linter for agentgateway configuration files.",
    )
    parser.add_argument("config", help="path to an agentgateway config (YAML or JSON)")
    parser.add_argument(
        "--format",
        choices=["console", "json", "markdown", "badge"],
        default="console",
        help="output format (default: console)",
    )
    parser.add_argument(
        "--min-grade",
        choices=list(_GRADE_RANK),
        help="exit non-zero if the grade is below this (CI gate)",
    )
    parser.add_argument(
        "--max-errors",
        type=int,
        default=None,
        help="exit non-zero if error count exceeds this",
    )
    parser.add_argument(
        "--max-warnings",
        type=int,
        default=None,
        help="exit non-zero if warning count exceeds this",
    )
    parser.add_argument(
        "--no-color", action="store_true", help="disable console symbols styling"
    )
    parser.add_argument("--version", action="version", version="agentgateway-lint %s" % __version__)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = load(args.config)
    except FileNotFoundError:
        sys.stderr.write("error: no such file: %s\n" % args.config)
        return 2
    except ConfigError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 2

    result = lint(config)

    if args.format == "json":
        print(report.as_json(result, args.config))
    elif args.format == "markdown":
        print(report.markdown(result, args.config))
    elif args.format == "badge":
        print(report.badge_json(result))
    else:
        print(report.console(result, args.config, color=not args.no_color))

    counts = result.counts()
    gate_failed = False
    if args.min_grade and _GRADE_RANK[result.grade()] < _GRADE_RANK[args.min_grade]:
        gate_failed = True
    if args.max_errors is not None and counts[ERROR] > args.max_errors:
        gate_failed = True
    if args.max_warnings is not None and counts[WARNING] > args.max_warnings:
        gate_failed = True

    if gate_failed:
        return 1
    # Default behaviour: any error fails the run so plain CI use is meaningful.
    if args.min_grade is None and args.max_errors is None and counts[ERROR] > 0:
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

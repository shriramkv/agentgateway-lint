"""Reporters: console, JSON, Markdown, and a shields.io badge."""

from __future__ import annotations

import json
from typing import Any, Dict

from .finding import ERROR, INFO, WARNING, Result

_SYMBOL = {ERROR: "x", WARNING: "!", INFO: "i"}
_BADGE_COLOR = {"A": "brightgreen", "B": "green", "C": "yellow", "D": "orange", "F": "red"}


def to_dict(result: Result, source: str) -> Dict[str, Any]:
    counts = result.counts()
    return {
        "source": source,
        "grade": result.grade(),
        "score": result.score(),
        "counts": counts,
        "findings": [
            {
                "rule": f.rule,
                "severity": f.severity,
                "message": f.message,
                "where": f.where,
            }
            for f in result.sorted()
        ],
    }


def console(result: Result, source: str, color: bool = True) -> str:
    lines = []
    lines.append("agentgateway-lint  %s" % source)
    for f in result.sorted():
        lines.append(
            "  [%s] %-38s %s  (%s)"
            % (_SYMBOL.get(f.severity, "?"), f.rule, f.message, f.where)
        )
    counts = result.counts()
    if not result.findings:
        lines.append("  no issues found")
    lines.append("")
    lines.append(
        "grade %s  score %d/100   errors %d  warnings %d  info %d"
        % (
            result.grade(),
            result.score(),
            counts[ERROR],
            counts[WARNING],
            counts[INFO],
        )
    )
    return "\n".join(lines)


def markdown(result: Result, source: str) -> str:
    counts = result.counts()
    lines = []
    lines.append("# agentgateway-lint report")
    lines.append("")
    lines.append("**Source:** `%s`" % source)
    lines.append("")
    lines.append(
        "**Grade:** %s  **Score:** %d/100  "
        "(errors: %d, warnings: %d, info: %d)"
        % (result.grade(), result.score(), counts[ERROR], counts[WARNING], counts[INFO])
    )
    lines.append("")
    if not result.findings:
        lines.append("No issues found.")
        return "\n".join(lines)
    lines.append("| Severity | Rule | Where | Message |")
    lines.append("| --- | --- | --- | --- |")
    for f in result.sorted():
        lines.append(
            "| %s | `%s` | `%s` | %s |"
            % (f.severity, f.rule, f.where, f.message.replace("|", "\\|"))
        )
    return "\n".join(lines)


def badge(result: Result) -> Dict[str, Any]:
    grade = result.grade()
    return {
        "schemaVersion": 1,
        "label": "agentgateway-lint",
        "message": "%s (%d)" % (grade, result.score()),
        "color": _BADGE_COLOR.get(grade, "lightgrey"),
    }


def as_json(result: Result, source: str) -> str:
    return json.dumps(to_dict(result, source), indent=2, sort_keys=True)


def badge_json(result: Result) -> str:
    return json.dumps(badge(result), indent=2, sort_keys=True)

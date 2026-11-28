# Baysöz Labs <baysozlabs@proton.me>
# Baysöz Labs <baysozlabs@proton.me>
""" SARIF 2.1.0, JSON and human-readable report renderers.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from typing import Any

from .model import ATTRIBUTION
from .rules import RULES, Analysis

_VERSION = "0.1.0"
_REPOSITORY = "https://github.com/yazilimbaysoz-svg/baysoz-indexproof"
_SARIF_LEVELS = {"error": "error", "warning": "warning", "info": "note"}
_THRESHOLDS = {
    "error": frozenset({"error"}),
    "warning": frozenset({"error", "warning"}),
    "info": frozenset({"error", "warning", "info"}),
    "none": frozenset(),
}


def has_blocking_findings(analysis: Analysis, fail_on: str) -> bool:
    blocking = _THRESHOLDS[fail_on]
    return any(finding.level in blocking for finding in analysis.findings)


def sarif_report(analysis: Analysis) -> dict[str, Any]:
    """Build a deterministic SARIF 2.1.0 document."""

    driver_rules = [
        {
            "id": rule.rule_id,
            "name": rule.title,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "defaultConfiguration": {"level": _SARIF_LEVELS[rule.level]},
            "help": {"text": rule.remediation},
            "helpUri": f"{_REPOSITORY}#rules",
        }
        for rule in RULES
    ]
    results = [
        {
            "ruleId": finding.rule_id,
            "level": _SARIF_LEVELS[finding.level],
            "message": {"text": finding.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "bundle.json"},
                    },
                    "logicalLocation": {"fullyQualifiedName": finding.location},
                }
            ],
            "properties": {"remediation": finding.remediation},
        }
        for finding in analysis.findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-indexproof",
                        "version": _VERSION,
                        "fullName": f"baysoz-indexproof by {ATTRIBUTION}",
                        "informationUri": _REPOSITORY,
                        "rules": driver_rules,
                    }
                },
                "results": results,
                "properties": {
                    "attribution": ATTRIBUTION,
                    "policy": analysis.policy_summary,
                    "selected": analysis.resolution.selected,
                    "candidates": list(analysis.resolution.candidates),
                },
            }
        ],
    }


def json_report(analysis: Analysis, failed: bool) -> dict[str, Any]:
    return {
        "attribution": ATTRIBUTION,
        "tool": "baysoz-indexproof",
        "version": _VERSION,
        "bundle": analysis.bundle_source,
        "requested_platform": str(analysis.resolution.requested),
        "selected": analysis.resolution.selected,
        "candidates": list(analysis.resolution.candidates),
        "policy": analysis.policy_summary,
        "counts": {
            "error": analysis.count("error"),
            "warning": analysis.count("warning"),
            "info": analysis.count("info"),
        },
        "status": "FAIL" if failed else "PASS",
        "findings": [
            {
                "rule_id": finding.rule_id,
                "level": finding.level,
                "message": finding.message,
                "location": finding.location,
                "remediation": finding.remediation,
            }
            for finding in analysis.findings
        ],
    }


def text_report(analysis: Analysis, failed: bool) -> str:
    lines = [
        f"baysoz-indexproof {_VERSION} — {ATTRIBUTION}",
        f"bundle: {analysis.bundle_source}",
        f"requested platform: {analysis.resolution.requested}",
        f"resolved digest: {analysis.resolution.selected or 'none'}",
        f"policy: {analysis.policy_summary}",
        (
            "findings: "
            f"{len(analysis.findings)} "
            f"(error={analysis.count('error')}, "
            f"warning={analysis.count('warning')}, "
            f"info={analysis.count('info')})"
        ),
    ]
    for finding in analysis.findings:
        lines.append(
            f"[{finding.level.upper():7}] {finding.rule_id} {finding.location}: "
            f"{finding.message}"
        )
    lines.append(f"STATUS: {'FAIL' if failed else 'PASS'}")
    lines.append(f"Attribution: {ATTRIBUTION}")
    return "\n".join(lines)


def dumps(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

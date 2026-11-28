# Baysöz Labs <baysozlabs@proton.me>
"""Report renderer tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from baysoz_indexproof.model import ATTRIBUTION, Platform
from baysoz_indexproof.policy import DEFAULT_POLICY
from baysoz_indexproof.report import (
    has_blocking_findings,
    json_report,
    sarif_report,
    text_report,
)
from baysoz_indexproof.rules import RULES, Analysis, analyze
from helpers import clean_bundle, require


def analysis_for_clean() -> Analysis:
    return analyze(clean_bundle(), DEFAULT_POLICY, Platform.parse("linux/amd64"))


def test_sarif_report_contains_full_rule_metadata() -> None:
    analysis = analysis_for_clean()
    payload = sarif_report(analysis)
    require(payload["version"] == "2.1.0", "wrong SARIF version")
    run = payload["runs"][0]
    driver = run["tool"]["driver"]
    require(driver["name"] == "baysoz-indexproof", "wrong tool name")
    require(len(driver["rules"]) == len(RULES), "rule metadata is incomplete")
    require(ATTRIBUTION in driver["fullName"], "driver lacks attribution")
    require(run["properties"]["attribution"] == ATTRIBUTION, "run lacks attribution")
    require(run["results"] == [], "clean analysis produced results")


def test_sarif_results_reference_the_failing_rule() -> None:
    from baysoz_indexproof.rules import analyze as run_rules
    from helpers import mutated_bundle

    bundle = mutated_bundle(
        lambda payload: payload["documents"][payload["root"]]["manifests"][0].update(
            {"digest": "sha1:" + "a" * 40}
        )
    )
    analysis = run_rules(bundle, DEFAULT_POLICY, Platform.parse("linux/amd64"))
    results = sarif_report(analysis)["runs"][0]["results"]
    require(len(results) >= 1, "no SARIF result emitted")
    require(results[0]["ruleId"] == "IDX002", "wrong rule referenced")
    require(results[0]["level"] == "error", "wrong SARIF level")


def test_json_and_text_reports_include_status_and_attribution() -> None:
    analysis = analysis_for_clean()
    payload = json_report(analysis, failed=False)
    require(payload["status"] == "PASS", "clean status is not PASS")
    require(payload["attribution"] == ATTRIBUTION, "JSON lacks attribution")
    require(payload["counts"]["error"] == 0, "unexpected error count")
    rendered = text_report(analysis, failed=False)
    require("STATUS: PASS" in rendered, "text status missing")
    require(ATTRIBUTION in rendered, "text lacks attribution")


def test_fail_on_thresholds_are_applied() -> None:
    from baysoz_indexproof.rules import analyze as run_rules
    from helpers import mutated_bundle

    bundle = mutated_bundle(
        lambda payload: payload["documents"][payload["root"]]["manifests"][0].update(
            {"size": 1}
        )
    )
    analysis = run_rules(bundle, DEFAULT_POLICY, Platform.parse("linux/amd64"))
    require(not has_blocking_findings(analysis, "error"), "warning failed error gate")
    require(has_blocking_findings(analysis, "warning"), "warning passed warning gate")
    require(not has_blocking_findings(analysis, "none"), "none gate failed")

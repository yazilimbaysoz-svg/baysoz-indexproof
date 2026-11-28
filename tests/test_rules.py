# Baysöz Labs <baysozlabs@proton.me>
"""Adversarial rule-engine tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Callable

from baysoz_indexproof.model import Bundle, Platform
from baysoz_indexproof.policy import DEFAULT_POLICY
from baysoz_indexproof.rules import RULES, Analysis, analyze
from helpers import clean_bundle, mutated_bundle, nested_bundle, require

Mutation = Callable[[dict[str, Any]], None]


def ids(analysis: Analysis) -> set[str]:
    return {finding.rule_id for finding in analysis.findings}


def root_index(payload: dict[str, Any]) -> dict[str, Any]:
    return payload["documents"][payload["root"]]


def amd_descriptor(payload: dict[str, Any]) -> dict[str, Any]:
    return root_index(payload)["manifests"][0]


def amd_manifest(payload: dict[str, Any]) -> dict[str, Any]:
    return payload["documents"][amd_descriptor(payload)["digest"]]


def run_mutation(
    mutation: Mutation,
    policy: Any = DEFAULT_POLICY,
    requested: str = "linux/amd64",
    tag: str | None = None,
    baseline: Bundle | None = None,
) -> Analysis:
    return analyze(
        mutated_bundle(mutation),
        policy,
        Platform.parse(requested),
        tag=tag,
        baseline=baseline,
    )


def test_all_declared_rules_are_implemented() -> None:
    require(len(RULES) == 18, "rule catalogue changed")
    require(len({rule.rule_id for rule in RULES}) == 18, "duplicate rule identifiers")


def test_clean_bundle_has_zero_findings() -> None:
    analysis = analyze(clean_bundle(), DEFAULT_POLICY, Platform.parse("linux/amd64"))
    require(not analysis.findings, f"clean bundle produced findings: {ids(analysis)}")
    require(analysis.resolution.selected is not None, "clean bundle did not resolve")


def test_structural_corruption_is_detected() -> None:
    def mutation(payload: dict[str, Any]) -> None:
        amd_manifest(payload).pop("schemaVersion")

    require("IDX001" in ids(run_mutation(mutation)), "IDX001 did not fire")


def test_weak_and_malformed_digests_are_detected() -> None:
    def weak(payload: dict[str, Any]) -> None:
        amd_descriptor(payload)["digest"] = "sha1:" + "a" * 40

    def malformed(payload: dict[str, Any]) -> None:
        amd_descriptor(payload)["digest"] = "not-a-digest"

    require("IDX002" in ids(run_mutation(weak)), "IDX002 did not fire")
    require("IDX003" in ids(run_mutation(malformed)), "IDX003 did not fire")


def test_digest_mismatch_size_mismatch_and_dangling_reference() -> None:
    def mismatch(payload: dict[str, Any]) -> None:
        original = amd_descriptor(payload)["digest"]
        document = payload["documents"].pop(original)
        forged = "sha256:" + "d" * 64
        payload["documents"][forged] = document
        amd_descriptor(payload)["digest"] = forged

    def wrong_size(payload: dict[str, Any]) -> None:
        amd_descriptor(payload)["size"] = 1

    def dangling(payload: dict[str, Any]) -> None:
        amd_descriptor(payload)["digest"] = "sha256:" + "f" * 64

    require("IDX004" in ids(run_mutation(mismatch)), "IDX004 did not fire")
    require("IDX005" in ids(run_mutation(wrong_size)), "IDX005 did not fire")
    require("IDX006" in ids(run_mutation(dangling)), "IDX006 did not fire")


def test_conflicting_platform_descriptors_are_detected() -> None:
    def mutation(payload: dict[str, Any]) -> None:
        duplicate = dict(amd_descriptor(payload))
        duplicate["digest"] = root_index(payload)["manifests"][1]["digest"]
        root_index(payload)["manifests"].append(duplicate)

    detected = ids(run_mutation(mutation))
    require("IDX007" in detected, "IDX007 did not fire")
    require("IDX011" in detected, "IDX011 did not fire")


def test_attestation_shadowing_and_orphan_subject_are_detected() -> None:
    def shadow(payload: dict[str, Any]) -> None:
        root_index(payload)["manifests"][2]["platform"] = {
            "os": "linux",
            "architecture": "amd64",
        }

    def orphan(payload: dict[str, Any]) -> None:
        attestation = payload["documents"][root_index(payload)["manifests"][2]["digest"]]
        attestation["annotations"]["vnd.docker.reference.digest"] = "sha256:" + "b" * 64

    require("IDX008" in ids(run_mutation(shadow)), "IDX008 did not fire")
    require("IDX009" in ids(run_mutation(orphan)), "IDX009 did not fire")


def test_required_platform_policy_is_enforced() -> None:
    policy = replace(
        DEFAULT_POLICY,
        required_platforms=(Platform.parse("linux/ppc64le"),),
    )
    analysis = analyze(clean_bundle(), policy, Platform.parse("linux/amd64"))
    require("IDX010" in ids(analysis), "IDX010 did not fire")


def test_requested_platform_without_image_is_rejected() -> None:
    analysis = analyze(
        clean_bundle(), DEFAULT_POLICY, Platform.parse("linux/ppc64le")
    )
    require("IDX011" in ids(analysis), "IDX011 did not fire")


def test_digest_pinning_and_baseline_drift_are_enforced() -> None:
    pinned = replace(DEFAULT_POLICY, require_digest_pin=True)
    pinned_analysis = analyze(
        clean_bundle(), pinned, Platform.parse("linux/amd64"), tag="app:1.0.0"
    )
    require("IDX012" in ids(pinned_analysis), "IDX012 did not fire")

    baseline = mutate_baseline()
    analysis = analyze(
        clean_bundle(),
        DEFAULT_POLICY,
        Platform.parse("linux/amd64"),
        tag="app:1.0.0",
        baseline=baseline,
    )
    require("IDX013" in ids(analysis), "IDX013 did not fire")


def mutate_baseline() -> Bundle:
    def change(payload: dict[str, Any]) -> None:
        payload["tags"]["app:1.0.0"] = "sha256:" + "c" * 64

    return mutated_bundle(change)


def test_foreign_layer_config_type_and_unknown_media_type() -> None:
    def foreign(payload: dict[str, Any]) -> None:
        amd_manifest(payload)["layers"][0]["mediaType"] = (
            "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip"
        )

    def config_type(payload: dict[str, Any]) -> None:
        amd_manifest(payload)["config"]["mediaType"] = "application/x-unknown-config"

    def descriptor_type(payload: dict[str, Any]) -> None:
        amd_descriptor(payload)["mediaType"] = "application/x-vendor-manifest"

    require("IDX014" in ids(run_mutation(foreign)), "IDX014 did not fire")
    require("IDX015" in ids(run_mutation(config_type)), "IDX015 did not fire")
    require("IDX017" in ids(run_mutation(descriptor_type)), "IDX017 did not fire")


def test_embedded_config_platform_mismatch_is_detected() -> None:
    def mutation(payload: dict[str, Any]) -> None:
        config_digest = amd_manifest(payload)["config"]["digest"]
        payload["documents"][config_digest]["architecture"] = "arm64"

    require("IDX016" in ids(run_mutation(mutation)), "IDX016 did not fire")


def test_index_depth_budget_is_enforced() -> None:
    policy = replace(DEFAULT_POLICY, max_index_depth=1)
    analysis = analyze(nested_bundle(levels=3), policy, Platform.parse("linux/amd64"))
    require("IDX018" in ids(analysis), "IDX018 did not fire")


def test_findings_are_sorted_deterministically() -> None:
    def mutation(payload: dict[str, Any]) -> None:
        amd_manifest(payload).pop("schemaVersion")
        amd_descriptor(payload)["size"] = 1
        amd_descriptor(payload)["digest"] = "sha1:" + "a" * 40

    first = run_mutation(mutation)
    second = run_mutation(mutation)
    require(first.findings == second.findings, "findings are not deterministic")
    keys = [(item.rule_id, item.location, item.message) for item in first.findings]
    require(keys == sorted(keys), "findings are not sorted")

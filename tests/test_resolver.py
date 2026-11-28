# Baysöz Labs <baysozlabs@proton.me>
"""Platform resolution tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from dataclasses import replace

from baysoz_indexproof.model import Platform
from baysoz_indexproof.policy import DEFAULT_POLICY
from baysoz_indexproof.resolver import resolve_platform
from helpers import clean_bundle, nested_bundle, require


def test_clean_bundle_resolves_both_platforms() -> None:
    bundle = clean_bundle()
    amd = resolve_platform(bundle, Platform.parse("linux/amd64"), DEFAULT_POLICY)
    arm = resolve_platform(bundle, Platform.parse("linux/arm64"), DEFAULT_POLICY)
    require(len(amd.candidates) == 1, "amd64 did not resolve uniquely")
    require(len(arm.candidates) == 1, "arm64 did not resolve uniquely")
    require(amd.candidates != arm.candidates, "platforms resolved to the same image")
    require(amd.selected == amd.candidates[0], "selected digest was not recorded")


def test_resolution_trace_skips_attestation_descriptors() -> None:
    resolution = resolve_platform(
        clean_bundle(), Platform.parse("linux/amd64"), DEFAULT_POLICY
    )
    require("skip:attestation" in resolution.trace, "attestation was not skipped")
    require(resolution.trace[0].startswith("root="), "trace lacks root digest")


def test_unavailable_platform_has_no_candidates() -> None:
    resolution = resolve_platform(
        clean_bundle(), Platform.parse("linux/ppc64le"), DEFAULT_POLICY
    )
    require(resolution.selected is None, "unavailable platform resolved")
    require(not resolution.candidates, "unexpected candidates")


def test_nested_index_is_resolved_within_depth_budget() -> None:
    bundle = nested_bundle(levels=2)
    resolution = resolve_platform(bundle, Platform.parse("linux/amd64"), DEFAULT_POLICY)
    require(len(resolution.candidates) == 1, "nested manifest was not resolved")
    require(sum(1 for line in resolution.trace if line.startswith("descend:")) == 2,
            "nested index traversal was not traced")


def test_deep_index_traversal_respects_depth_budget() -> None:
    strict = replace(DEFAULT_POLICY, max_index_depth=1)
    resolution = resolve_platform(
        nested_bundle(levels=5), Platform.parse("linux/amd64"), strict
    )
    require(not resolution.candidates, "depth budget did not stop traversal")
    require(any(line.startswith("skip:depth:") for line in resolution.trace),
            "depth skip was not traced")

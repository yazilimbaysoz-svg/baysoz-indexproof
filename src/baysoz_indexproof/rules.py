# Baysöz Labs <baysozlabs@proton.me>
# Baysöz Labs <baysozlabs@proton.me>
"""Deterministic rule engine for OCI image-index deployment readiness.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Iterator

from .model import (
    ATTESTATION_KIND_KEY,
    ATTESTATION_SUBJECT_KEY,
    CONFIG_MEDIA_TYPES,
    FOREIGN_LAYER_MEDIA_TYPES,
    INDEX_MEDIA_TYPES,
    MANIFEST_MEDIA_TYPES,
    Bundle,
    Platform,
    canonical_bytes,
    descriptor_platform,
    digest_algorithm,
    digest_is_canonical,
    document_digest,
    document_media_type,
    is_attestation,
)
from .policy import Policy
from .resolver import Resolution, resolve_platform

LEVELS = frozenset({"error", "warning", "info"})
_ALLOWED_ALGORITHMS = frozenset({"sha256", "sha512"})


@dataclass(frozen=True)
class Rule:
    """Public rule metadata referenced by SARIF output and documentation."""

    rule_id: str
    title: str
    level: str
    description: str
    remediation: str


RULES: tuple[Rule, ...] = (
    Rule(
        "IDX001",
        "OCI document structure is valid",
        "error",
        "Every embedded document declares schemaVersion 2 and a recognized media type, "
        "with well-formed descriptor fields.",
        "Regenerate manifests with a conformant OCI builder and re-seal the bundle.",
    ),
    Rule(
        "IDX002",
        "Digest algorithm is deployment-safe",
        "error",
        "Descriptor and tag digests use sha256 or sha512 only.",
        "Rebuild artifacts with sha256 digests and update all referring descriptors.",
    ),
    Rule(
        "IDX003",
        "Digest syntax is canonical",
        "error",
        "Digests are lowercase hex with the exact length required by their algorithm.",
        "Replace malformed digests with canonical registry-issued digest strings.",
    ),
    Rule(
        "IDX004",
        "Embedded document digest matches descriptor",
        "error",
        "The canonical bytes of an embedded document hash to the digest that references it.",
        "Re-seal the bundle so descriptors match the exact published blob bytes.",
    ),
    Rule(
        "IDX005",
        "Descriptor size matches embedded bytes",
        "warning",
        "Descriptor size equals the canonical byte length of the embedded document.",
        "Publish the correct size with each descriptor or re-seal the bundle.",
    ),
    Rule(
        "IDX006",
        "Referenced manifests and tags are resolvable",
        "error",
        "Every index child, manifest config and tag target has an embedded document.",
        "Include the missing blobs in the offline bundle before gating a release.",
    ),
    Rule(
        "IDX007",
        "Platform descriptors are unambiguous",
        "error",
        "A platform tuple never maps to two distinct runtime image digests.",
        "Remove stale platform entries or publish a single authoritative manifest.",
    ),
    Rule(
        "IDX008",
        "Attestation descriptors cannot shadow runtime images",
        "error",
        "Attestation manifests are bound to a subject and never claim a deployable platform.",
        "Restore unknown/unknown platform and the subject annotation on attestation descriptors.",
    ),
    Rule(
        "IDX009",
        "Attestation subjects exist in the index",
        "error",
        "Every attestation subject digest points to a runtime manifest in the same index.",
        "Rebuild attestations against the exact subject digest present in the index.",
    ),
    Rule(
        "IDX010",
        "Required platforms are deployable",
        "error",
        "Every platform required by policy resolves to one runtime image.",
        "Build and publish the missing platform variant before release.",
    ),
    Rule(
        "IDX011",
        "Requested platform resolves deterministically",
        "error",
        "The requested platform resolves to exactly one candidate image digest.",
        "Select an unambiguous platform tuple or fix conflicting index descriptors.",
    ),
    Rule(
        "IDX012",
        "Deployment references are digest-pinned",
        "error",
        "When policy requires pinning, deployment references must be digests rather than "
        "mutable tags.",
        "Replace mutable tags with immutable sha256 digests in deployment manifests.",
    ),
    Rule(
        "IDX013",
        "Tag digest matches the approved baseline",
        "error",
        "A release tag does not drift from the baseline bundle supplied to the gate.",
        "Investigate the registry mutation and re-approve the new digest explicitly.",
    ),
    Rule(
        "IDX014",
        "Foreign layers carry retrieval URLs",
        "warning",
        "Non-distributable layers include the urls array required by the OCI specification.",
        "Add authoritative layer URLs or rebuild the image without foreign layers.",
    ),
    Rule(
        "IDX015",
        "Image config media type is recognized",
        "warning",
        "The config descriptor declares an OCI or Docker image config media type.",
        "Regenerate the manifest with a spec-conformant config media type.",
    ),
    Rule(
        "IDX016",
        "Embedded config platform matches descriptor",
        "error",
        "The config blob os, architecture and variant agree with the index descriptor platform.",
        "Rebuild the image for the declared platform or correct the index descriptor.",
    ),
    Rule(
        "IDX017",
        "Descriptor media types are known",
        "warning",
        "All descriptors declare a media type from the OCI or Docker ecosystem allowlist.",
        "Replace proprietary media types or extend policy.allow_media_types deliberately.",
    ),
    Rule(
        "IDX018",
        "Nested index depth stays bounded",
        "error",
        "Index nesting does not exceed the policy depth budget.",
        "Flatten nested indexes or raise policy.max_index_depth with justification.",
    ),
)

RULES_BY_ID = {rule.rule_id: rule for rule in RULES}


@dataclass(frozen=True)
class Finding:
    """A single deterministic, machine-readable finding."""

    rule_id: str
    level: str
    message: str
    location: str
    remediation: str


@dataclass(frozen=True)
class Analysis:
    """The complete result of one offline gate invocation."""

    findings: tuple[Finding, ...]
    resolution: Resolution
    bundle_source: str
    policy_summary: str

    def count(self, level: str) -> int:
        return sum(1 for finding in self.findings if finding.level == level)


@dataclass(frozen=True)
class Context:
    bundle: Bundle
    policy: Policy
    resolution: Resolution
    baseline: Bundle | None
    tag: str | None


def _finding(rule_id: str, message: str, location: str) -> Finding:
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.rule_id,
        level=rule.level,
        message=message,
        location=location,
        remediation=rule.remediation,
    )


def _descriptors(bundle: Bundle) -> Iterator[tuple[str, str, int, dict[str, Any]]]:
    for owner in sorted(bundle.documents):
        document = bundle.documents[owner]
        media_type = document_media_type(document)
        if media_type in INDEX_MEDIA_TYPES:
            entries = document.get("manifests")
            if isinstance(entries, list):
                for position, descriptor in enumerate(entries):
                    if isinstance(descriptor, dict):
                        yield owner, "manifests", position, descriptor
        elif media_type in MANIFEST_MEDIA_TYPES:
            config = document.get("config")
            if isinstance(config, dict):
                yield owner, "config", 0, config
            layers = document.get("layers")
            if isinstance(layers, list):
                for position, layer in enumerate(layers):
                    if isinstance(layer, dict):
                        yield owner, "layers", position, layer


def _location(owner: str, field: str, position: int, descriptor: dict[str, Any]) -> str:
    digest = descriptor.get("digest")
    if isinstance(digest, str):
        return digest
    return f"{owner}#{field}[{position}]"


def _rule_structure(context: Context) -> list[Finding]:
    findings: list[Finding] = []
    for digest in sorted(context.bundle.documents):
        document = context.bundle.documents[digest]
        if document.get("schemaVersion") != 2:
            findings.append(_finding("IDX001", "schemaVersion must be 2", digest))
        media_type = document_media_type(document)
        if not media_type:
            findings.append(_finding("IDX001", "document mediaType is missing", digest))
        elif media_type not in context.policy.allow_media_types:
            findings.append(
                _finding("IDX001", f"document mediaType is unknown: {media_type}", digest)
            )
        if media_type in INDEX_MEDIA_TYPES and not isinstance(
            document.get("manifests"), list
        ):
            findings.append(_finding("IDX001", "index has no manifests array", digest))
        if media_type in MANIFEST_MEDIA_TYPES:
            if not isinstance(document.get("config"), dict):
                findings.append(_finding("IDX001", "manifest config is not an object", digest))
            if not isinstance(document.get("layers"), list):
                findings.append(_finding("IDX001", "manifest layers are not an array", digest))
    for owner, field, position, descriptor in _descriptors(context.bundle):
        if "platform" in descriptor:
            raw = descriptor["platform"]
            if not isinstance(raw, dict):
                findings.append(
                    _finding(
                        "IDX001",
                        "descriptor platform is not an object",
                        _location(owner, field, position, descriptor),
                    )
                )
            else:
                for key in ("os", "architecture", "variant"):
                    if key in raw and not isinstance(raw[key], str):
                        findings.append(
                            _finding(
                                "IDX001",
                                f"descriptor platform.{key} is not a string",
                                _location(owner, field, position, descriptor),
                            )
                        )
    return findings


def _all_digests(context: Context) -> list[tuple[str, str]]:
    digests: list[tuple[str, str]] = []
    for owner, field, position, descriptor in _descriptors(context.bundle):
        value = descriptor.get("digest")
        if isinstance(value, str):
            digests.append((value, _location(owner, field, position, descriptor)))
    for name, value in sorted(context.bundle.tags.items()):
        digests.append((value, f"tag:{name}"))
    return digests


def _rule_digest_syntax(context: Context) -> list[Finding]:
    findings: list[Finding] = []
    for digest, location in _all_digests(context):
        algorithm = digest_algorithm(digest)
        if algorithm == "malformed":
            findings.append(_finding("IDX003", f"malformed digest: {digest}", location))
        elif algorithm not in _ALLOWED_ALGORITHMS:
            findings.append(
                _finding("IDX002", f"unsupported digest algorithm: {algorithm}", location)
            )
        elif not digest_is_canonical(digest):
            findings.append(_finding("IDX003", f"digest length is invalid: {digest}", location))
    return findings


def _rule_digest_integrity(context: Context) -> list[Finding]:
    mismatches: list[Finding] = []
    sizes: list[Finding] = []
    dangling: list[Finding] = []
    for owner, field, position, descriptor in _descriptors(context.bundle):
        location = _location(owner, field, position, descriptor)
        digest = descriptor.get("digest")
        if field == "layers":
            continue
        if not isinstance(digest, str):
            dangling.append(_finding("IDX006", f"{field} descriptor has no digest", location))
            continue
        embedded = context.bundle.document(digest)
        if embedded is None:
            dangling.append(
                _finding("IDX006", f"referenced document is absent: {digest}", location)
            )
            continue
        actual = document_digest(embedded)
        if actual != digest:
            mismatches.append(
                _finding("IDX004", f"expected {actual} but descriptor says {digest}", location)
            )
        declared_size = descriptor.get("size")
        if not isinstance(declared_size, int) or isinstance(declared_size, bool):
            sizes.append(_finding("IDX005", "descriptor size is missing or invalid", location))
        elif declared_size != len(canonical_bytes(embedded)):
            sizes.append(
                _finding(
                    "IDX005",
                    f"descriptor size {declared_size} does not match blob bytes",
                    location,
                )
            )
    for name, digest in sorted(context.bundle.tags.items()):
        embedded = context.bundle.document(digest)
        if embedded is None:
            dangling.append(
                _finding("IDX006", f"tag {name} points to a missing document", f"tag:{name}")
            )
            continue
        actual = document_digest(embedded)
        if actual != digest:
            mismatches.append(
                _finding("IDX004", f"tag {name} digest mismatch: expected {actual}", f"tag:{name}")
            )
    return mismatches + sizes + dangling


def _rule_platform_ambiguity(context: Context) -> list[Finding]:
    grouped: dict[str, set[str]] = defaultdict(set)
    for _owner, field, _position, descriptor in _descriptors(context.bundle):
        if field != "manifests" or is_attestation(descriptor):
            continue
        platform = descriptor_platform(descriptor)
        digest = descriptor.get("digest")
        if platform is None or not isinstance(digest, str):
            continue
        grouped[str(platform)].add(digest)
    findings: list[Finding] = []
    for platform, digests in sorted(grouped.items()):
        if len(digests) > 1:
            findings.append(
                _finding(
                    "IDX007",
                    f"platform {platform} has {len(digests)} conflicting digests",
                    platform,
                )
            )
    return findings


def _index_child_digests(bundle: Bundle) -> set[str]:
    result: set[str] = set()
    for _owner, field, _position, descriptor in _descriptors(bundle):
        if field != "manifests":
            continue
        digest = descriptor.get("digest")
        if isinstance(digest, str):
            result.add(digest)
    return result


def _rule_attestations(context: Context) -> list[Finding]:
    findings: list[Finding] = []
    all_child_digests = _index_child_digests(context.bundle)
    runtime_digests: set[str] = set()
    for _owner, field, _position, descriptor in _descriptors(context.bundle):
        if field == "manifests" and not is_attestation(descriptor):
            digest = descriptor.get("digest")
            if isinstance(digest, str):
                runtime_digests.add(digest)
    manifest_count = len(runtime_digests)
    for _owner, field, _position, descriptor in _descriptors(context.bundle):
        if field != "manifests":
            continue
        if not is_attestation(descriptor):
            manifest_count += 1
            continue
        location = _location("index", field, _position, descriptor)
        annotations = descriptor.get("annotations")
        if not isinstance(annotations, dict):
            annotations = {}
        kind = annotations.get(ATTESTATION_KIND_KEY)
        if kind != "attestation-manifest":
            findings.append(
                _finding("IDX008", "attestation lacks its kind annotation", location)
            )
        subject = annotations.get(ATTESTATION_SUBJECT_KEY)
        if not isinstance(subject, str):
            findings.append(
                _finding("IDX008", "attestation lacks a subject annotation", location)
            )
        elif subject not in runtime_digests:
            findings.append(
                _finding("IDX009", f"attestation subject is absent: {subject}", location)
            )
        platform = descriptor_platform(descriptor)
        protected = {str(context.resolution.requested)}
        protected.update(str(item) for item in context.policy.required_platforms)
        if platform is not None and str(platform) in protected:
            findings.append(
                _finding(
                    "IDX008",
                    f"attestation claims deployable platform {platform}",
                    location,
                )
            )
    if manifest_count == 0 and all_child_digests:
        findings.append(
            _finding(
                "IDX008",
                "index contains attestations but no runtime image",
                context.bundle.root,
            )
        )
    return findings


def _rule_required_platforms(context: Context) -> list[Finding]:
    findings: list[Finding] = []
    for platform in context.policy.required_platforms:
        result = resolve_platform(context.bundle, platform, context.policy)
        if not result.candidates:
            findings.append(
                _finding("IDX010", f"required platform is unavailable: {platform}", str(platform))
            )
    return findings


def _rule_requested_platform(context: Context) -> list[Finding]:
    candidates = context.resolution.candidates
    if len(candidates) == 0:
        return [
            _finding(
                "IDX011",
                f"requested platform has no image: {context.resolution.requested}",
                context.bundle.root,
            )
        ]
    if len(candidates) > 1:
        return [
            _finding(
                "IDX011",
                f"requested platform has {len(candidates)} candidates: {', '.join(candidates)}",
                context.bundle.root,
            )
        ]
    return []


def _rule_pin_and_drift(context: Context) -> list[Finding]:
    findings: list[Finding] = []
    if context.policy.require_digest_pin and context.tag is not None:
        findings.append(
            _finding(
                "IDX012",
                f"mutable tag used for deployment: {context.tag}",
                f"tag:{context.tag}",
            )
        )
    if context.baseline is not None and context.tag is not None:
        approved = context.baseline.tags.get(context.tag)
        current = context.bundle.tags.get(context.tag)
        if approved is not None and current is not None and approved != current:
            findings.append(
                _finding(
                    "IDX013",
                    f"tag {context.tag} drifted from {approved} to {current}",
                    f"tag:{context.tag}",
                )
            )
    return findings


def _rule_layers_and_config(context: Context) -> list[Finding]:
    findings: list[Finding] = []
    for owner, field, position, descriptor in _descriptors(context.bundle):
        location = _location(owner, field, position, descriptor)
        media_type = descriptor.get("mediaType")
        if field == "layers" and media_type in FOREIGN_LAYER_MEDIA_TYPES:
            urls = descriptor.get("urls")
            if not isinstance(urls, list) or not urls:
                findings.append(
                    _finding("IDX014", "foreign layer has no urls array", location)
                )
        if field == "config" and media_type not in CONFIG_MEDIA_TYPES:
            findings.append(
                _finding("IDX015", f"unrecognized config mediaType: {media_type!r}", location)
            )
        if media_type is not None and media_type not in context.policy.allow_media_types:
            findings.append(
                _finding("IDX017", f"unknown descriptor mediaType: {media_type!r}", location)
            )
    return findings


def _rule_config_platform(context: Context) -> list[Finding]:
    findings: list[Finding] = []
    for _owner, field, _position, descriptor in _descriptors(context.bundle):
        if field != "manifests" or is_attestation(descriptor):
            continue
        declared = descriptor_platform(descriptor)
        digest = descriptor.get("digest")
        if declared is None or not isinstance(digest, str):
            continue
        manifest = context.bundle.document(digest)
        if manifest is None:
            continue
        config = manifest.get("config")
        if not isinstance(config, dict):
            continue
        config_digest = config.get("digest")
        if not isinstance(config_digest, str):
            continue
        config_document = context.bundle.document(config_digest)
        if config_document is None:
            continue
        os_name = config_document.get("os")
        arch = config_document.get("architecture")
        if not isinstance(os_name, str) or not isinstance(arch, str):
            continue
        variant = config_document.get("variant", "")
        if not isinstance(variant, str):
            variant = ""
        actual = Platform(os=os_name, arch=arch, variant=variant)
        if not declared.matches(actual):
            findings.append(
                _finding(
                    "IDX016",
                    f"descriptor says {declared} but config says {actual}",
                    digest,
                )
            )
    return findings


def _rule_index_depth(context: Context) -> list[Finding]:
    findings: list[Finding] = []
    visited: set[str] = set()

    def walk(digest: str, depth: int) -> None:
        if digest in visited:
            return
        visited.add(digest)
        if depth > context.policy.max_index_depth:
            findings.append(
                _finding("IDX018", f"index depth {depth} exceeds budget", digest)
            )
            return
        document = context.bundle.document(digest)
        if document is None:
            return
        if document_media_type(document) not in INDEX_MEDIA_TYPES:
            return
        entries = document.get("manifests")
        if not isinstance(entries, list):
            return
        for descriptor in entries:
            if not isinstance(descriptor, dict):
                continue
            if descriptor.get("mediaType") not in INDEX_MEDIA_TYPES:
                continue
            child = descriptor.get("digest")
            if isinstance(child, str):
                walk(child, depth + 1)

    walk(context.bundle.root, 0)
    return findings


_RULE_FUNCTIONS = (
    ("IDX001", _rule_structure),
    ("IDX002", _rule_digest_syntax),
    ("IDX003", _rule_digest_syntax),
    ("IDX004", _rule_digest_integrity),
    ("IDX005", _rule_digest_integrity),
    ("IDX006", _rule_digest_integrity),
    ("IDX007", _rule_platform_ambiguity),
    ("IDX008", _rule_attestations),
    ("IDX009", _rule_attestations),
    ("IDX010", _rule_required_platforms),
    ("IDX011", _rule_requested_platform),
    ("IDX012", _rule_pin_and_drift),
    ("IDX013", _rule_pin_and_drift),
    ("IDX014", _rule_layers_and_config),
    ("IDX015", _rule_layers_and_config),
    ("IDX016", _rule_config_platform),
    ("IDX017", _rule_layers_and_config),
    ("IDX018", _rule_index_depth),
)


def analyze(
    bundle: Bundle,
    policy: Policy,
    requested: Platform,
    tag: str | None = None,
    baseline: Bundle | None = None,
) -> Analysis:
    """Run every rule and return a stable, sorted finding set."""

    resolution = resolve_platform(bundle, requested, policy)
    context = Context(
        bundle=bundle,
        policy=policy,
        resolution=resolution,
        baseline=baseline,
        tag=tag,
    )
    findings: list[Finding] = []
    for rule_id, function in _RULE_FUNCTIONS:
        findings.extend(
            item for item in function(context) if item.rule_id == rule_id
        )
    ordered = tuple(sorted(findings, key=lambda item: (item.rule_id, item.location, item.message)))
    summary = (
        f"platforms={len(policy.required_platforms)},"
        f"depth={policy.max_index_depth},pin={policy.require_digest_pin}"
    )
    return Analysis(
        findings=ordered,
        resolution=resolution,
        bundle_source=bundle.source,
        policy_summary=summary,
    )

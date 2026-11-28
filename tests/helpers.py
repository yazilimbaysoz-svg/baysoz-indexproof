# Baysöz Labs <baysozlabs@proton.me>
"""Deterministic fixture builders — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import hashlib
from typing import Any

from baysoz_indexproof.model import (
    Bundle,
    canonical_bytes,
    document_digest,
    document_media_type,
    write_bundle,
)
from pathlib import Path

INDEX_MEDIA_TYPE = "application/vnd.oci.image.index.v1+json"
MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
CONFIG_MEDIA_TYPE = "application/vnd.oci.image.config.v1+json"
LAYER_MEDIA_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"
ARTIFACT_MEDIA_TYPE = "application/vnd.oci.artifact.manifest.v1+json"
ATTESTATION_SUBJECT_KEY = "vnd.docker.reference.digest"
ATTESTATION_KIND_KEY = "vnd.docker.reference.type"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def config_document(os_name: str, arch: str, variant: str = "") -> dict[str, Any]:
    return {
        "schemaVersion": 2,
        "mediaType": CONFIG_MEDIA_TYPE,
        "os": os_name,
        "architecture": arch,
        "variant": variant,
        "rootfs": {"type": "layers", "diff_ids": []},
        "history": [],
    }


def layer_descriptor(seed: str) -> dict[str, Any]:
    digest = "sha256:" + hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return {"mediaType": LAYER_MEDIA_TYPE, "digest": digest, "size": 64}


def image_parts(
    arch: str = "amd64", os_name: str = "linux", variant: str = ""
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    config = config_document(os_name, arch, variant)
    config_digest = document_digest(config)
    manifest = {
        "schemaVersion": 2,
        "mediaType": MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": CONFIG_MEDIA_TYPE,
            "digest": config_digest,
            "size": len(canonical_bytes(config)),
        },
        "layers": [layer_descriptor(f"{os_name}/{arch}/{variant}")],
    }
    return manifest, {config_digest: config}


def descriptor_for(
    document: dict[str, Any],
    platform: dict[str, str] | None = None,
    annotations: dict[str, str] | None = None,
    artifact_type: str | None = None,
) -> dict[str, Any]:
    descriptor: dict[str, Any] = {
        "mediaType": document_media_type(document),
        "digest": document_digest(document),
        "size": len(canonical_bytes(document)),
    }
    if platform is not None:
        descriptor["platform"] = platform
    if annotations is not None:
        descriptor["annotations"] = annotations
    if artifact_type is not None:
        descriptor["artifactType"] = artifact_type
    return descriptor


def attestation_parts(subject: str) -> dict[str, Any]:
    return {
        "schemaVersion": 2,
        "mediaType": ARTIFACT_MEDIA_TYPE,
        "artifactType": "application/vnd.in-toto+json",
        "blobs": [layer_descriptor("attestation-blob")],
        "subject": {"mediaType": MANIFEST_MEDIA_TYPE, "digest": subject, "size": 1},
        "annotations": {
            ATTESTATION_KIND_KEY: "attestation-manifest",
            ATTESTATION_SUBJECT_KEY: subject,
        },
    }


def clean_bundle() -> Bundle:
    amd_manifest, amd_extras = image_parts("amd64")
    arm_manifest, arm_extras = image_parts("arm64")
    amd_digest = document_digest(amd_manifest)
    arm_digest = document_digest(arm_manifest)
    attestation = attestation_parts(amd_digest)
    attestation_descriptor = descriptor_for(
        attestation,
        platform={"os": "unknown", "architecture": "unknown"},
        annotations=attestation["annotations"],
        artifact_type="application/vnd.in-toto+json",
    )
    index = {
        "schemaVersion": 2,
        "mediaType": INDEX_MEDIA_TYPE,
        "manifests": [
            descriptor_for(
                amd_manifest, platform={"os": "linux", "architecture": "amd64"}
            ),
            descriptor_for(
                arm_manifest, platform={"os": "linux", "architecture": "arm64"}
            ),
            attestation_descriptor,
        ],
    }
    documents: dict[str, dict[str, Any]] = {
        document_digest(index): index,
        amd_digest: amd_manifest,
        arm_digest: arm_manifest,
        document_digest(attestation): attestation,
    }
    documents.update(amd_extras)
    documents.update(arm_extras)
    return Bundle.build(
        documents,
        tags={"app:1.0.0": amd_digest},
        root=document_digest(index),
        source="tests/fixtures/clean-bundle.json",
    )


def nested_bundle(levels: int = 1) -> Bundle:
    manifest, extras = image_parts("amd64")
    child = descriptor_for(manifest, platform={"os": "linux", "architecture": "amd64"})
    documents: dict[str, dict[str, Any]] = {
        document_digest(manifest): manifest,
        **extras,
    }
    for _ in range(levels):
        index = {"schemaVersion": 2, "mediaType": INDEX_MEDIA_TYPE, "manifests": [child]}
        documents[document_digest(index)] = index
        child = descriptor_for(index)
    root = {
        "schemaVersion": 2,
        "mediaType": INDEX_MEDIA_TYPE,
        "manifests": [child],
    }
    documents[document_digest(root)] = root
    return Bundle.build(
        documents,
        root=document_digest(root),
        source="tests/fixtures/nested-bundle.json",
    )


def write_bundle_file(bundle: Bundle, path: Path) -> Path:
    write_bundle(bundle, path)
    return path


def mutated_bundle(change: Any) -> Bundle:
    bundle = clean_bundle()
    payload = bundle.to_payload()
    change(payload)
    return Bundle.build(
        payload["documents"],
        payload["tags"],
        payload["root"],
        "tests/fixtures/adversarial-bundle.json",
    )

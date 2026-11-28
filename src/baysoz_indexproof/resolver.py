# Baysöz Labs <baysozlabs@proton.me>
"""Deterministic platform resolution across OCI image indexes.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import (
    INDEX_MEDIA_TYPES,
    MANIFEST_MEDIA_TYPES,
    Bundle,
    Platform,
    descriptor_platform,
    document_media_type,
    is_attestation,
)
from .policy import Policy


@dataclass(frozen=True)
class Resolution:
    """The auditable outcome of one platform resolution request."""

    requested: Platform
    selected: str | None
    candidates: tuple[str, ...]
    trace: tuple[str, ...]


def _manifest_platform(bundle: Bundle, document: dict) -> Platform | None:
    config = document.get("config")
    if not isinstance(config, dict):
        return None
    digest = config.get("digest")
    if not isinstance(digest, str):
        return None
    config_document = bundle.document(digest)
    if config_document is None:
        return None
    os_name = config_document.get("os")
    arch = config_document.get("architecture")
    if not isinstance(os_name, str) or not isinstance(arch, str):
        return None
    variant = config_document.get("variant", "")
    if not isinstance(variant, str):
        variant = ""
    return Platform(os=os_name, arch=arch, variant=variant)


def resolve_platform(bundle: Bundle, requested: Platform, policy: Policy) -> Resolution:
    """Resolve a platform without network access and with bounded traversal."""

    candidates: set[str] = set()
    trace: list[str] = [f"root={bundle.root}", f"requested={requested}"]
    visited: set[str] = set()

    def walk(digest: str, depth: int) -> None:
        if digest in visited:
            trace.append(f"skip:cycle:{digest}")
            return
        if depth > policy.max_index_depth:
            trace.append(f"skip:depth:{digest}")
            return
        visited.add(digest)
        document = bundle.document(digest)
        if document is None:
            trace.append(f"skip:missing:{digest}")
            return
        media_type = document_media_type(document)
        if media_type in INDEX_MEDIA_TYPES:
            descriptors = document.get("manifests")
            if not isinstance(descriptors, list):
                trace.append(f"skip:no-manifests:{digest}")
                return
            for descriptor in descriptors:
                if not isinstance(descriptor, dict):
                    trace.append(f"skip:malformed-descriptor:{digest}")
                    continue
                if is_attestation(descriptor):
                    trace.append("skip:attestation")
                    continue
                child = descriptor.get("digest")
                if not isinstance(child, str):
                    trace.append(f"skip:malformed-digest:{digest}")
                    continue
                child_media_type = descriptor.get("mediaType")
                if child_media_type in INDEX_MEDIA_TYPES:
                    trace.append(f"descend:{child}")
                    walk(child, depth + 1)
                    continue
                platform = descriptor_platform(descriptor)
                if platform is None or not requested.matches(platform):
                    continue
                candidates.add(child)
                trace.append(f"candidate:{child}")
        elif media_type in MANIFEST_MEDIA_TYPES:
            manifest_platform = _manifest_platform(bundle, document)
            if manifest_platform is not None and requested.matches(manifest_platform):
                candidates.add(digest)
                trace.append(f"candidate:standalone:{digest}")
        else:
            trace.append(f"skip:media-type:{media_type or 'unknown'}")

    walk(bundle.root, 0)
    ordered = tuple(sorted(candidates))
    selected = ordered[0] if len(ordered) == 1 else None
    trace.append(f"selected={selected or 'none'}")
    return Resolution(
        requested=requested,
        selected=selected,
        candidates=ordered,
        trace=tuple(trace),
    )

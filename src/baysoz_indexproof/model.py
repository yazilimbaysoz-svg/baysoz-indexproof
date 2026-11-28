# Baysöz Labs <baysozlabs@proton.me>
"""Offline bundle model for OCI image-index conformance analysis.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping

ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"
BUNDLE_FORMAT = "baysoz-indexproof/bundle-v1"

INDEX_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    }
)
MANIFEST_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    }
)
ARTIFACT_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.artifact.manifest.v1+json",
        "application/vnd.cncf.notary.signature",
    }
)
CONFIG_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.config.v1+json",
        "application/vnd.docker.container.image.v1+json",
    }
)
LAYER_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.layer.v1.tar",
        "application/vnd.oci.image.layer.v1.tar+gzip",
        "application/vnd.oci.image.layer.v1.tar+zstd",
        "application/vnd.docker.image.rootfs.diff.tar.gzip",
        "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
        "application/vnd.oci.image.layer.nondistributable.v1.tar",
        "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
        "application/vnd.oci.empty.v1+json",
    }
)
FOREIGN_LAYER_MEDIA_TYPES = frozenset(
    {
        "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
        "application/vnd.oci.image.layer.nondistributable.v1.tar",
        "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
    }
)
KNOWN_MEDIA_TYPES = (
    INDEX_MEDIA_TYPES
    | MANIFEST_MEDIA_TYPES
    | ARTIFACT_MEDIA_TYPES
    | CONFIG_MEDIA_TYPES
    | LAYER_MEDIA_TYPES
)

ATTESTATION_KIND_KEY = "vnd.docker.reference.type"
ATTESTATION_SUBJECT_KEY = "vnd.docker.reference.digest"

_DIGEST_RE = re.compile(r"^(?P<algorithm>[a-z0-9]+):(?P<encoded>[0-9a-f]+)$")
_PLATFORM_RE = re.compile(
    r"^(?P<os>[a-z0-9._-]{1,63})/(?P<arch>[a-z0-9._-]{1,63})"
    r"(?:/(?P<variant>[a-z0-9._-]{1,63}))?$"
)


class InputError(ValueError):
    """Raised when caller-supplied input cannot be analyzed safely."""


@dataclass(frozen=True)
class Platform:
    """An OCI platform tuple with optional variant."""

    os: str
    arch: str
    variant: str = ""

    @classmethod
    def parse(cls, text: str) -> Platform:
        match = _PLATFORM_RE.fullmatch(text)
        if match is None:
            raise InputError(f"invalid platform selector: {text!r}")
        return cls(
            os=match.group("os"),
            arch=match.group("arch"),
            variant=match.group("variant") or "",
        )

    def matches(self, other: Platform) -> bool:
        return (
            self.os == other.os
            and self.arch == other.arch
            and self.variant == other.variant
        )

    def __str__(self) -> str:
        suffix = f"/{self.variant}" if self.variant else ""
        return f"{self.os}/{self.arch}{suffix}"


def canonical_bytes(document: Mapping[str, Any]) -> bytes:
    """Return deterministic bytes used for offline digest verification."""

    try:
        text = json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise InputError("document is not canonicalizable JSON") from exc
    return text.encode("utf-8")


def document_digest(document: Mapping[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(document)).hexdigest()


def digest_algorithm(digest: str) -> str:
    match = _DIGEST_RE.fullmatch(digest)
    if match is None:
        return "malformed"
    return match.group("algorithm")


def digest_is_canonical(digest: str) -> bool:
    match = _DIGEST_RE.fullmatch(digest)
    if match is None:
        return False
    expected_length = {"sha256": 64, "sha512": 128}.get(match.group("algorithm"))
    return expected_length is not None and len(match.group("encoded")) == expected_length


def document_media_type(document: Mapping[str, Any]) -> str:
    declared = document.get("mediaType")
    if isinstance(declared, str) and declared:
        return declared
    if "manifests" in document:
        return "application/vnd.oci.image.index.v1+json"
    if "layers" in document:
        return "application/vnd.oci.image.manifest.v1+json"
    return ""


def descriptor_platform(descriptor: Mapping[str, Any]) -> Platform | None:
    raw = descriptor.get("platform")
    if not isinstance(raw, dict):
        return None
    os_name = raw.get("os")
    arch = raw.get("architecture")
    if not isinstance(os_name, str) or not isinstance(arch, str):
        return None
    variant = raw.get("variant", "")
    if not isinstance(variant, str):
        return None
    return Platform(os=os_name, arch=arch, variant=variant)


def is_attestation(descriptor: Mapping[str, Any]) -> bool:
    annotations = descriptor.get("annotations")
    if not isinstance(annotations, dict):
        annotations = {}
    if annotations.get(ATTESTATION_KIND_KEY) == "attestation-manifest":
        return True
    if descriptor.get("mediaType") in ARTIFACT_MEDIA_TYPES and not descriptor.get(
        "platform"
    ):
        return True
    if isinstance(descriptor.get("artifactType"), str) and not descriptor.get("platform"):
        return True
    platform = descriptor_platform(descriptor)
    if platform is not None and platform.os == "unknown" and platform.arch == "unknown":
        return True
    return False


def _reject_constant(value: str) -> None:
    raise InputError(f"non-finite JSON constant is not permitted: {value}")


def parse_json_document(text: str, source: str = "input") -> dict[str, Any]:
    """Parse one JSON object with strict, non-finite-value rejection."""

    try:
        payload = json.loads(text, parse_constant=_reject_constant)
    except (json.JSONDecodeError, InputError) as exc:
        raise InputError(f"invalid JSON in {source}: {exc}") from exc
    if not isinstance(payload, dict):
        raise InputError(f"{source} must contain a JSON object")
    return payload


@dataclass(frozen=True)
class Bundle:
    """A deterministic, offline collection of OCI documents and tags."""

    documents: Mapping[str, dict[str, Any]]
    tags: Mapping[str, str]
    root: str
    source: str

    @classmethod
    def build(
        cls,
        documents: Mapping[str, Mapping[str, Any]],
        tags: Mapping[str, str] | None = None,
        root: str | None = None,
        source: str = "inline",
    ) -> Bundle:
        sealed = {str(key): dict(value) for key, value in documents.items()}
        if not sealed:
            raise InputError("bundle must contain at least one document")
        tag_map = {str(key): str(value) for key, value in (tags or {}).items()}
        if root is None:
            indexes = sorted(
                key
                for key, value in sealed.items()
                if document_media_type(value) in INDEX_MEDIA_TYPES
            )
            root = indexes[0] if indexes else sorted(sealed)[0]
        if root not in sealed:
            raise InputError("root digest is not present in the bundle")
        return cls(
            documents=sealed,
            tags=tag_map,
            root=root,
            source=source,
        )

    @classmethod
    def load(
        cls,
        path: Path,
        max_documents: int = 512,
        max_bundle_bytes: int = 8 * 1024 * 1024,
    ) -> Bundle:
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise InputError(f"cannot stat bundle: {exc}") from exc
        if size > max_bundle_bytes:
            raise InputError("bundle exceeds the configured byte budget")
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise InputError(f"cannot read bundle: {exc}") from exc
        payload = parse_json_document(text, str(path))
        if payload.get("format") != BUNDLE_FORMAT:
            raise InputError(f"unsupported bundle format: {payload.get('format')!r}")
        raw_documents = payload.get("documents")
        if not isinstance(raw_documents, dict) or not raw_documents:
            raise InputError("bundle 'documents' must be a non-empty object")
        if len(raw_documents) > max_documents:
            raise InputError("bundle exceeds the configured document budget")
        documents: dict[str, dict[str, Any]] = {}
        for digest, document in raw_documents.items():
            if not isinstance(digest, str) or not isinstance(document, dict):
                raise InputError("each document must be keyed by a digest string")
            documents[digest] = document
        raw_tags = payload.get("tags", {})
        if not isinstance(raw_tags, dict):
            raise InputError("bundle 'tags' must be an object")
        tags: dict[str, str] = {}
        for name, digest in raw_tags.items():
            if not isinstance(name, str) or not isinstance(digest, str):
                raise InputError("each tag must map to a digest string")
            tags[name] = digest
        declared_root = payload.get("root")
        if declared_root is not None and not isinstance(declared_root, str):
            raise InputError("bundle 'root' must be a digest string")
        return cls.build(documents, tags, declared_root, str(path))

    def document(self, digest: str) -> dict[str, Any] | None:
        return self.documents.get(digest)

    def to_payload(self) -> dict[str, Any]:
        return {
            "_attribution": ATTRIBUTION,
            "format": BUNDLE_FORMAT,
            "root": self.root,
            "documents": dict(sorted(self.documents.items())),
            "tags": dict(sorted(self.tags.items())),
        }


def write_bundle(bundle: Bundle, path: Path) -> None:
    """Serialize a bundle deterministically for CI fixtures and seal output."""

    text = json.dumps(
        bundle.to_payload(),
        indent=2,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
    )
    try:
        path.write_text(text + "\n", encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot write bundle: {exc}") from exc

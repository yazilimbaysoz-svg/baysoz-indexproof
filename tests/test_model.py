# Baysöz Labs <baysozlabs@proton.me>
"""Model, digest and bundle validation tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from baysoz_indexproof.model import (
    ATTRIBUTION,
    BUNDLE_FORMAT,
    Bundle,
    InputError,
    Platform,
    canonical_bytes,
    digest_algorithm,
    digest_is_canonical,
    document_digest,
    parse_json_document,
    write_bundle,
)
from helpers import require


def test_canonical_bytes_are_stable_and_compact() -> None:
    first = {"b": 1, "a": [2, 3]}
    second = {"a": [2, 3], "b": 1}
    require(canonical_bytes(first) == b'{"a":[2,3],"b":1}', "canonical encoding differs")
    require(canonical_bytes(first) == canonical_bytes(second), "order changed bytes")


def test_document_digest_matches_sha256_of_canonical_bytes() -> None:
    document = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json"}
    expected = "sha256:" + hashlib.sha256(canonical_bytes(document)).hexdigest()
    require(document_digest(document) == expected, "digest mismatch")


def test_platform_parsing_and_matching() -> None:
    requested = Platform.parse("linux/arm64/v8")
    require(str(requested) == "linux/arm64/v8", "platform serialization differs")
    require(requested.matches(Platform("linux", "arm64", "v8")), "matching failed")
    require(not requested.matches(Platform("linux", "arm64")), "variant escaped match")
    with pytest.raises(InputError):
        Platform.parse("linux/../../arm64")
    with pytest.raises(InputError):
        Platform.parse("linux")


def test_digest_helpers_classify_algorithms() -> None:
    require(digest_algorithm("sha256:" + "a" * 64) == "sha256", "sha256 not recognized")
    require(digest_algorithm("md5:" + "a" * 32) == "md5", "md5 not classified")
    require(digest_algorithm("broken") == "malformed", "malformed not classified")
    require(digest_is_canonical("sha256:" + "a" * 64), "valid digest rejected")
    require(not digest_is_canonical("sha256:abc"), "short digest accepted")
    require(not digest_is_canonical("sha1:" + "a" * 40), "sha1 accepted")


def test_parse_json_document_rejects_non_objects_and_nan() -> None:
    with pytest.raises(InputError):
        parse_json_document("[]", "array.json")
    with pytest.raises(InputError):
        parse_json_document('{"value": NaN}', "nan.json")
    require(parse_json_document('{"a": 1}', "ok.json") == {"a": 1}, "parse failed")


def test_bundle_round_trip(tmp_path: Path) -> None:
    bundle = Bundle.build({"sha256:" + "a" * 64: {"schemaVersion": 2}})
    target = tmp_path / "bundle.json"
    write_bundle(bundle, target)
    loaded = Bundle.load(target)
    payload = json.loads(target.read_text(encoding="utf-8"))
    require(payload["_attribution"] == ATTRIBUTION, "attribution missing")
    require(payload["format"] == BUNDLE_FORMAT, "format missing")
    require(loaded.root == bundle.root, "root changed")
    require(dict(loaded.tags) == dict(bundle.tags), "tags changed")


def test_bundle_rejects_unknown_format_and_bad_tags(tmp_path: Path) -> None:
    target = tmp_path / "bad.json"
    target.write_text(json.dumps({"format": "unknown", "documents": {"a": {}}}), encoding="utf-8")
    with pytest.raises(InputError):
        Bundle.load(target)
    target.write_text(
        json.dumps({"format": BUNDLE_FORMAT, "documents": {"a": {}}, "tags": {"x": 3}}),
        encoding="utf-8",
    )
    with pytest.raises(InputError):
        Bundle.load(target)


def test_bundle_enforces_budgets(tmp_path: Path) -> None:
    target = tmp_path / "large.json"
    target.write_text("{}" * 32, encoding="utf-8")
    with pytest.raises(InputError):
        Bundle.load(target, max_bundle_bytes=8)
    with pytest.raises(InputError):
        Bundle.build({})

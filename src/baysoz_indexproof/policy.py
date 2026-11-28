# Baysöz Labs <baysozlabs@proton.me>
# Baysöz Labs <baysozlabs@proton.me>
"""Policy loading and validation for deterministic CI enforcement."""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import yaml

from .model import ATTRIBUTION, KNOWN_MEDIA_TYPES, InputError, Platform

_POLICY_KEYS = frozenset(
    {
        "attribution",
        "required_platforms",
        "require_digest_pin",
        "max_index_depth",
        "max_documents",
        "max_bundle_bytes",
        "allow_media_types",
    }
)
_MAX_POLICY_BYTES = 1024 * 1024


@dataclass(frozen=True)
class Policy:
    """A strict, auditable policy profile for one CI decision."""

    required_platforms: tuple[Platform, ...] = ()
    require_digest_pin: bool = False
    max_index_depth: int = 4
    max_documents: int = 512
    max_bundle_bytes: int = 8 * 1024 * 1024
    allow_media_types: frozenset[str] = KNOWN_MEDIA_TYPES

    def with_platforms(self, values: tuple[Platform, ...]) -> Policy:
        return replace(self, required_platforms=values)


DEFAULT_POLICY = Policy()


def _bounded_int(payload: dict[str, Any], key: str, low: int, high: int) -> int:
    value = payload.get(key, getattr(DEFAULT_POLICY, key))
    if isinstance(value, bool) or not isinstance(value, int):
        raise InputError(f"policy '{key}' must be an integer")
    if not low <= value <= high:
        raise InputError(f"policy '{key}' must be between {low} and {high}")
    return value


def load_policy(path: Path) -> Policy:
    """Load a YAML policy using safe parsing only."""

    try:
        size = path.stat().st_size
    except OSError as exc:
        raise InputError(f"cannot stat policy: {exc}") from exc
    if size > _MAX_POLICY_BYTES:
        raise InputError("policy exceeds the configured byte budget")
    try:
        text = path.read_text(encoding="utf-8")
        payload = yaml.safe_load(text)
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise InputError(f"cannot parse policy: {exc}") from exc
    if payload is None:
        return DEFAULT_POLICY
    if not isinstance(payload, dict):
        raise InputError("policy root must be a YAML mapping")
    unknown = sorted(set(payload) - _POLICY_KEYS)
    if unknown:
        raise InputError(f"unknown policy keys: {', '.join(unknown)}")
    attribution = payload.get("attribution")
    if attribution is not None and attribution != ATTRIBUTION:
        raise InputError(f"policy attribution must be {ATTRIBUTION!r}")

    raw_platforms = payload.get("required_platforms", [])
    if not isinstance(raw_platforms, list):
        raise InputError("policy 'required_platforms' must be a list")
    platforms: list[Platform] = []
    for entry in raw_platforms:
        if not isinstance(entry, str):
            raise InputError("each required platform must be a string")
        platforms.append(Platform.parse(entry))

    pin = payload.get("require_digest_pin", False)
    if not isinstance(pin, bool):
        raise InputError("policy 'require_digest_pin' must be a boolean")

    raw_media = payload.get("allow_media_types")
    if raw_media is None:
        media = KNOWN_MEDIA_TYPES
    else:
        if not isinstance(raw_media, list) or not raw_media:
            raise InputError("policy 'allow_media_types' must be a non-empty list")
        if not all(isinstance(item, str) for item in raw_media):
            raise InputError("policy 'allow_media_types' entries must be strings")
        media = frozenset(raw_media)

    return Policy(
        required_platforms=tuple(platforms),
        require_digest_pin=pin,
        max_index_depth=_bounded_int(payload, "max_index_depth", 1, 16),
        max_documents=_bounded_int(payload, "max_documents", 1, 100_000),
        max_bundle_bytes=_bounded_int(payload, "max_bundle_bytes", 1024, 128 * 1024 * 1024),
        allow_media_types=media,
    )

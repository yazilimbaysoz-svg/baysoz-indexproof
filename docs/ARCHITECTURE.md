<!-- Baysöz Labs <baysozlabs@proton.me> -->
# Architecture — Baysöz Labs <baysozlabs@proton.me>

## 1. Purpose

`baysoz-indexproof` turns a sealed, offline bundle of OCI JSON documents into a single
deterministic CI decision about whether a requested image platform is deployable. It never
contacts a registry and never executes registry content.

## 2. Components

| Module | Responsibility |
|---|---|
| `src/baysoz_indexproof/model.py` | `Bundle`, `Platform`, canonical JSON bytes, digest helpers, safe JSON parsing, deterministic sealing |
| `src/baysoz_indexproof/policy.py` | Strict YAML policy profile with byte, document and depth budgets |
| `src/baysoz_indexproof/resolver.py` | Bounded traversal of image indexes and nested indexes; attestation-aware platform resolution |
| `src/baysoz_indexproof/rules.py` | 18 named rules and the deterministic analysis engine |
| `src/baysoz_indexproof/report.py` | SARIF 2.1.0, JSON and text renderers |
| `src/baysoz_indexproof/cli.py` | `check`, `explain`, `rules` and `seal` commands |

## 3. Data flow

```text
saved OCI JSON blobs
        |
        | baysoz-indexproof seal (canonical bytes -> sha256 keys)
        v
bundle JSON { format, root, documents, tags, _attribution }
        |
        | Bundle.load (size/document budgets, safe JSON)
        v
policy YAML -> Policy (strict keys, bounded integers)
        |
        v
resolve_platform(bundle, requested, policy)
        |
        +--> rules.analyze -> Findings (sorted by rule/location/message)
        |
        +--> report.sarif_report / json_report / text_report
        |
        v
exit 0 (PASS) or 1 (FAIL); 2 for invalid input
```

## 4. Bundle format

The bundle is an offline snapshot, not a registry protocol. Documents are stored under
their canonical digest keys so descriptor integrity can be recomputed locally:

```json
{
  "_attribution": "Baysöz Labs <baysozlabs@proton.me>",
  "format": "baysoz-indexproof/bundle-v1",
  "root": "sha256:...",
  "documents": { "sha256:...": { "schemaVersion": 2, "mediaType": "..." } },
  "tags": { "app:1.0.0": "sha256:..." }
}
```

Canonical bytes are `json.dumps(document, sort_keys=True, separators=(",", ":"),
ensure_ascii=False, allow_nan=False)` encoded as UTF-8. This makes digest verification
reproducible across machines and CI runners.

## 5. Rule families

- **Structure and syntax (IDX001–IDX003):** schema version, media types, platform field
  types, digest algorithms and canonical digest length.
- **Integrity (IDX004–IDX006):** blob digest/size agreement and dangling references.
- **Resolution (IDX007–IDX011):** duplicate platform tuples, attestation shadowing,
  orphan subjects, required platforms and ambiguous resolution.
- **Release policy (IDX012–IDX013):** digest pinning and approved-baseline tag drift.
- **Artifact semantics (IDX014–IDX018):** foreign layer URLs, config media type, embedded
  config platform, descriptor media type allowlist and nested index depth.

## 6. Determinism guarantees

- Documents and descriptors are visited in sorted digest order.
- Findings are sorted by `(rule_id, location, message)` and deduplicated by construction.
- Reports contain no timestamps, random identifiers or absolute machine paths in SARIF.
- Policy and bundle parsing reject unknown keys and non-finite JSON constants.
- Resolution never depends on network state or wall-clock time.

## 7. Security boundaries

- `yaml.safe_load` only; no `yaml.load`, `eval`, `exec`, `pickle` or shell execution.
- Bundle byte budget (default 8 MiB) and document budget (default 512) are enforced before
  parsing; policy byte budget is 1 MiB.
- Nested index traversal is bounded by `max_index_depth` and a visited-digest set.
- No network sockets, no subprocesses, no credential reads and no local LLM dependencies.

## 8. Exit codes

| Code | Meaning |
|---:|---|
| 0 | No blocking findings; gate passed |
| 1 | At least one finding at or above `--fail-on` |
| 2 | Invalid input, unreadable file or budget violation |

Baysöz Labs <baysozlabs@proton.me>

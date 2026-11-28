<!-- Baysöz Labs <baysozlabs@proton.me> -->
# Security Policy — Baysöz Labs <baysozlabs@proton.me>

## Scope

`baysoz-indexproof` is an offline analysis tool. It reads local JSON and YAML files and
writes local reports. It does not contact registries, clusters or package indexes at
runtime.

## Threat model and mitigations

| Threat | Mitigation |
|---|---|
| Malicious oversized bundle | Byte and document budgets enforced before parsing |
| Resource exhaustion via nested indexes | `max_index_depth` plus a visited-digest set |
| Unsafe YAML deserialization | `yaml.safe_load` only; unknown policy keys rejected |
| Non-finite JSON constants | `parse_constant` rejection during parsing |
| Code execution through artifact content | No `eval`, `exec`, `pickle`, `subprocess` or dynamic imports |
| Mutable tag deploys | IDX012 digest-pinning rule and IDX013 baseline-drift rule |
| Attestation masquerading as runtime image | IDX008 platform/kind checks and resolver-level skipping |
| Secret exposure in reports | Reports contain digests, media types and rule messages only |

## Supply-chain posture

Runtime dependency surface is limited to PyYAML. Build and quality tooling is installed
through `uv`. CI runs with `contents: read` permissions and executes pytest, Ruff and
Semgrep on every push and pull request.

## Reporting vulnerabilities

Please report security issues privately to **baysozlabs@proton.me**. Include reproduction
steps, the bundle or policy that triggers the issue, and the expected versus observed
behaviour. Please do not open public issues for unpatched vulnerabilities.

Baysöz Labs <baysozlabs@proton.me>

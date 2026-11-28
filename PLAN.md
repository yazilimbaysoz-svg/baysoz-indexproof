<!-- Baysöz Labs <baysozlabs@proton.me> -->
# Plan — Baysöz Labs <baysozlabs@proton.me>

## Phase 1 — Evidence and selection (complete)

- Inspected `existing-repos.json` and ruled out redundant categories.
- Mined live `gh search repos` and `gh search issues` results for DevOps and OCI trends.
- Selected OCI image-index resolution: grounded in buildx attestation and multi-platform
  failures observed in active issue trackers.

## Phase 2 — Specification (complete)

- Defined the offline bundle format and canonical digest computation.
- Defined 18 rules covering structure, integrity, resolution, release policy and artifact
  semantics.
- Defined strict YAML policy, bounded traversal and exit-code semantics.

## Phase 3 — Implementation (complete)

- Implemented `model`, `policy`, `resolver`, `rules`, `report` and `cli` modules.
- Implemented `check`, `explain`, `rules` and `seal` commands with attributed output.
- Built adversarial unit and end-to-end tests.

## Phase 4 — Quality gates (complete)

- `uv venv && uv pip install -e . && uv pip install pytest` — installed cleanly.
- `uv run pytest -q` — 41 tests passed.
- `ruff check --select E,F,W,S,B .` — all checks passed.
- `semgrep --config p/default --error .` — 0 findings across 27 files.
- Mutable GitHub Actions tags were pinned to full commit SHAs after a Semgrep finding.

## Phase 5 — Supreme Grand Jury Tribunal (complete)

- Executed the built CLI against 19 live cases: one clean bundle and 18 adversarial cases.
- Every implemented rule (IDX001–IDX018) fired against real mutated OCI bundles.
- Verified CLI/library finding parity, SARIF result integrity, attribution in all outputs,
  version/help/rules output and auditable resolution traces.
- Verdict: **UNANIMOUS PASS** from the Specification, Adversarial and Output-Integrity Jurors.

## Phase 6 — Release (in progress)

- Create the public repository under `yazilimbaysoz-svg`.
- Apply a crisp description and ecosystem topics.
- Write the machine-readable factory result.

Baysöz Labs <baysozlabs@proton.me>

<!-- Baysöz Labs <baysozlabs@proton.me> -->
# baysoz-indexproof

[![CI — Baysöz Labs](https://github.com/yazilimbaysoz-svg/baysoz-indexproof/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-indexproof/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Baysöz Labs](https://img.shields.io/badge/maintained%20by-Bays%C3%B6z%20Labs-7d3c98.svg)](mailto:baysozlabs@proton.me)

**Offline OCI image-index resolution and deployment-readiness conformance gate.**
By Baysöz Labs <baysozlabs@proton.me>.

Modern multi-arch builds publish an image index with platform manifests and buildx
attestation descriptors. Validators confuse attestations with images, platforms resolve
ambiguously, and mutable tags hide digest drift. `baysoz-indexproof` answers four questions
before a release touches a registry or cluster:

1. Does the requested platform resolve to exactly one runtime image?
2. Are descriptor digests, sizes and embedded blob bytes consistent?
3. Can an attestation descriptor be mistaken for a deployable image?
4. Has an approved tag drifted from its baseline digest?

## Install

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run baysoz-indexproof --version
```

Python 3.13+ is required. The only runtime dependency is PyYAML. There are no services,
daemons, network calls or local models.

## Architecture

```text
saved OCI JSON blobs
      | seal (canonical bytes -> sha256 keys)
      v
bundle JSON { _attribution, format, root, documents, tags }
      | Bundle.load (byte/document budgets)
      v
policy YAML -> strict Policy
      |                     \
      v                      v
resolve_platform      18 deterministic rules
      |                      |
      +--------> sorted findings
                       |
              SARIF / JSON / text
                       |
                  exit 0 / 1 / 2
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for module responsibilities and
[`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) for the live GitHub evidence behind
the project selection.

## Usage

```bash
# Seal saved registry blobs into a deterministic offline bundle
uv run baysoz-indexproof seal \
  --input-dir ./blobs \
  --output ./bundle.json \
  --tag 'app:1.0.0=sha256:...'

# Run the gate for a requested platform
uv run baysoz-indexproof check \
  --bundle ./bundle.json \
  --platform linux/amd64 \
  --tag app:1.0.0 \
  --policy ./policy.yaml \
  --format sarif \
  --output ./indexproof.sarif

# Explain a resolution decision
uv run baysoz-indexproof explain --bundle ./bundle.json --platform linux/arm64

# List implemented rules
uv run baysoz-indexproof rules
```

Example policy:

```yaml
attribution: "Baysöz Labs <baysozlabs@proton.me>"
required_platforms:
  - linux/amd64
  - linux/arm64
require_digest_pin: true
max_index_depth: 4
```

## Real CLI output

<!-- REAL_CLI_OUTPUT -->
Captured from the built CLI during the zero-defect verification run:

```console
$ baysoz-indexproof --version
baysoz-indexproof 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
```

```console
$ baysoz-indexproof check --bundle bundle.json --platform linux/amd64
baysoz-indexproof 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
bundle: bundle.json
requested platform: linux/amd64
resolved digest: sha256:d697ea2ad34c6bfbaace6cf41b602f368c474535a43e38bf8d7cd41a6fecd6c9
policy: platforms=0,depth=4,pin=False
findings: 0 (error=0, warning=0, info=0)
STATUS: PASS
Attribution: Baysöz Labs <baysozlabs@proton.me>
```

```console
$ baysoz-indexproof check --bundle bad-bundle.json --platform linux/amd64
baysoz-indexproof 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
bundle: bad-bundle.json
requested platform: linux/amd64
resolved digest: sha256:d697ea2ad34c6bfbaace6cf41b602f368c474535a43e38bf8d7cd41a6fecd6c9
policy: platforms=0,depth=4,pin=False
findings: 1 (error=1, warning=0, info=0)
[ERROR  ] IDX008 sha256:b2a25bb0885c81521480cb7288ea1c16c2080a36b8fa1073f235ae1bfdd98273: attestation claims deployable platform linux/amd64
STATUS: FAIL
Attribution: Baysöz Labs <baysozlabs@proton.me>
```

```console
$ baysoz-indexproof explain --bundle bundle.json --platform linux/arm64
baysoz-indexproof explain — Baysöz Labs <baysozlabs@proton.me>
root=sha256:5f0e1c763553d8cc526c3adcec1e079045e567d347809bfffbc35a1d3563be8f
requested=linux/arm64
candidate:sha256:296003d4b77c7e3e96f512d67d8a64ce99f70362a53537faca7f750cc77d8ee7
skip:attestation
selected=sha256:296003d4b77c7e3e96f512d67d8a64ce99f70362a53537faca7f750cc77d8ee7
Attribution: Baysöz Labs <baysozlabs@proton.me>
```
<!-- /REAL_CLI_OUTPUT -->

## Rules

`IDX001`–`IDX018` cover document structure, digest algorithms, canonical digest syntax,
blob digest/size agreement, dangling references, duplicate platform tuples, attestation
shadowing, orphan attestation subjects, required platforms, deterministic resolution,
digest pinning, baseline drift, foreign layer URLs, config media type, embedded config
platform, descriptor media type allowlisting and nested index depth.

## Quality gates

```bash
uv venv && uv pip install -e . && uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

## Attribution

Baysöz Labs <baysozlabs@proton.me> — designed, implemented and maintained by Baysöz Labs.
Released under the MIT License. No legal entity suffix is used or implied.

Baysöz Labs <baysozlabs@proton.me>

<!-- Baysöz Labs <baysozlabs@proton.me> -->
# Market Research — Baysöz Labs <baysozlabs@proton.me>

## 1. Method and evidence

Research was performed live on 2026-11-28 with the GitHub CLI against the authenticated
`yazilimbaysoz-svg` account. The exact queries and observed results are recorded here so
the selection can be audited rather than treated as intuition.

### 1.1 Repository trends (`gh search repos`)

`gh search repos 'devops stars:>1000 pushed:>2026-01-01' --sort stars --limit 15`
returned actively maintained, high-star systems:

| Repository | Stars | Relevance |
|---|---:|---|
| netdata/netdata | 81,668 | Large-scale observability; platform diversity across nodes |
| nektos/act | 72,815 | Local CI execution; workflow portability |
| Kong/kong | 44,428 | Gateway; multi-platform release artifacts |
| helm/helm | 30,505 | Kubernetes packaging; release gating |
| goharbor/harbor | 29,817 | OCI registry, replication and artifact policy |
| argoproj/argo-cd | 24,707 | GitOps reconciliation of rendered images |
| fluxcd/flux2 | 8,557 | GitOps delivery of OCI artifacts |

`gh search repos 'helm kubernetes stars:>1000 pushed:>2026-01-01' --sort stars`
confirmed Harbor (29,817), Argo CD (24,707) and Flux (8,557) as live deployment surfaces
where an incorrect image-index resolution becomes an immediate production incident.

### 1.2 Open ecosystem pain (`gh search issues`)

`gh search issues 'buildx attestation'` surfaced recurring, concrete failures:

- `artifact-keeper/artifact-keeper-site#188` — lifecycle semantics for rolling tags, digest
  references and buildx attestations.
- `jikig-ai/soleur#7378` — `crane validate` false-positives on buildx attestation manifests.
- `yc-software/qm#577` — attestation images misreported as "image not found".
- `oras-project/oras#2381` — filtered multi-platform index backup support.
- `notaryproject/ratify#1693` — generation of SBOM/provenance referrer artifacts.

`gh search issues 'github actions permissions'` returned repeated hardening requests
(`kjanat/actionlint#33`, `BabaDee-code/secure-cicd-pipeline-scanner#3` and several
organization-specific "harden permissions" issues). This was evaluated and **rejected**:
workflow pinning is already covered in the portfolio by `baysoz-actionlock`, and the
trust-boundary niche is occupied by mature tools.

## 2. Portfolio gap analysis

`/home/runner/work/_temp/existing-repos.json` contains roughly fifty prior Baysöz Labs
projects. Relevant neighbours were checked for redundancy:

- `baysoz-provenancegate` verifies DSSE signatures, artifact digests and builder policy —
  it does **not** decide which manifest an index resolves to for a platform.
- `baysoz-skillbound`, `baysoz-contractlattice`, `baysoz-admissioncel`,
  `baysoz-netpol-oracle` and `baysoz-routegate` gate contracts and Kubernetes policy, not
  OCI artifact structure.
- `baysoz-slopsquatgate` and `baysoz-reachoracle` cover dependency origin and source
  reachability, not image-index descriptor integrity.
- `baysoz-archivebound` confines extraction, not registry artifact selection.

No existing project parses OCI image indexes, enforces platform resolution, detects
attestation shadowing, verifies descriptor digest/size consistency, or compares a tag
against an approved baseline digest. That gap is the target of `baysoz-indexproof`.

## 3. Why this is a production problem, not a toy

Modern builders emit a multi-platform image index plus provenance/SBOM attestation
descriptors. Consumers disagree about those descriptors: validators report false
positives, runtimes report missing images, and mutable tags hide digest drift. The cost is
a failed rollout or, worse, a validated-looking artifact that is not the image that gets
deployed. A gate must answer four questions offline, before a registry or cluster is
touched:

1. Does the requested platform resolve to exactly one runtime image?
2. Are descriptor digests, sizes and embedded blob bytes mutually consistent?
3. Can an attestation descriptor be mistaken for a deployable image?
4. Has the approved tag digest drifted since the last release?

## 4. Selection

`baysoz-indexproof` — an offline, deterministic OCI image-index resolution and
deployment-readiness conformance gate. It implements 18 named rules, bounded nested-index
resolution, strict YAML policy, SARIF 2.1.0 output and a digest-pinning/baseline-drift
check. It is Python 3.13+, installed with `uv`, and depends only on PyYAML. There are no
services, no daemons, no network calls and no local models.

Baysöz Labs <baysozlabs@proton.me>

# Container supply-chain assurance

This document records the candidate assessment and the evidence required before a
new base image or vulnerability disposition can be accepted. It is not a
production certification or release approval.

## Current OpenSSL release (8 December 2026)

The production Dockerfile now installs the exact stable Alpine
`v3.24/main/x86_64` OpenSSL pair `libcrypto3=3.5.10-r0` and
`libssl3=3.5.10-r0`, plus the fixed BusyBox runtime package family
`busybox`, `busybox-binsh` and `ssl_client` at `1.37.0-r32`.
The repository directory index currently lists both packages and the OpenSSL
source package at the same 1 December 2026 build timestamp. The production
build installs them through Alpine `apk` from the official v3.24 repository;
the base image's trusted Alpine keys validate the signed repository index,
and `apk` checks the downloaded package payloads against that signed index.
A successful exact-head image build is the required cryptographic verification
gate; a directory listing alone is not signature evidence.

OpenSSL's official 3.5 release notes state that 3.5.10, released 1 December
2026, fixes these 13 CVEs:

- CVE-2026-35190
- CVE-2026-84785
- CVE-2026-84786
- CVE-2026-88822
- CVE-2026-88823
- CVE-2026-95691
- CVE-2026-95692
- CVE-2026-107493
- CVE-2026-107494
- CVE-2026-107496
- CVE-2026-120666
- CVE-2026-121482
- CVE-2026-124709

The machine-readable scope is pinned in
`security/openssl-3.5.10-r0-fixed.json`. The previous
`security/openssl-3.5.9-r1-dispositions.json` remains as historical evidence
only; its product-specific `not_affected` classifications are not carried
forward to the fixed release. The release evaluator now records these CVEs as
`fixed` only when both exact Alpine packages, the runtime OpenSSL library
version, the scanner package identity and the OCI image identity agree.
The additional Alpine BusyBox advisory `CVE-2026-140044` is separately scoped
to the exact `1.37.0-r32` BusyBox package family and its runtime package evidence.
The production candidate initially failed because its base image retained
`1.37.0-r31`; the Dockerfile now upgrades the installed package family from
the signed stable v3.24 repository. Alpine's v3.24 x86_64 package index also
publishes the fixed BusyBox family at `1.37.0-r32`. The current release
disposition is a proactive fixed-source-package statement scoped to that
exact package family and runtime package evidence. It must not be read as
evidence that a scanner reported `CVE-2026-140044` against this exact
candidate. The raw exact-head Grype and Trivy reports establish whether a
current candidate contains a match; the documentation does not claim one.
Scanner findings outside the exact CVE/package/version/type scopes remain
unresolved and fail the release gate.

The runtime probe independently records the system OpenSSL consumers,
application-source markers, protocol configuration and exact package/library
versions, including the exact BusyBox package family revision. These reachability observations are retained as supplemental
evidence, not as a substitute for the upstream fixes. Both Grype and Trivy
remain mandatory, and the generated release OpenVEX is validated against the
pinned official OpenVEX v0.2.0 schema.
## Comparative evaluation

The non-release **Base image evaluation** workflow collects isolated evidence
for the current Alpine recipe, Debian Bookworm and Trixie slim, Docker
Hardened Python 3.12 developer image and Chainguard Python 3.12 developer image.
It resolves public tags to a digest before building. All alternatives use the
same application files and hash-locked runtime dependencies. The candidate
recipe is not a hardened release recipe and developer images are not a
recommendation to deploy a development runtime.

The workflow records the requested and resolved base, exact source commit,
build log, build time, image ID and size, actual Python/SQLite/OpenSSL versions
and UID/GID, deployment and recovery smoke, raw Grype scan and existing gate
result, SPDX SBOM, and per-stage outcomes. Each runner has an independent
container environment. Failure or skipped status is not acceptance. The
evaluation workflow can succeed at collecting negative evidence even when no
candidate passes. It does not publish images, request registry secrets, sign
artifacts or replace the production gate.

Docker Hardened Images may require authenticated access to dhi.io. The free
Chainguard tier supplies current versions and may not include the 3.12 tag.
See the [DHI Python guide](https://hub.docker.com/hardened-images/catalog/dhi/python/guides)
and [Chainguard free-tier policy](https://support.chainguard.dev/hc/en-us/articles/40405733238299-Customer-Notice-Free-Image-Tier-Changes).
Record unavailable candidates as unavailable, not vulnerable or safe. Do not
substitute an unrelated Python minor version to obtain a green result.

A candidate must subsequently pass the existing production and reference
workflows using a reviewed, immutable, minimal runtime recipe. It must retain
SQLite >= 3.54.1 and absence of the affected CLI, non-root runtime, read-only
filesystem, parser isolation, recovery semantics, TLS policy and all retrieval
and authorization invariants. Record representative latency, peak RSS and
throughput separately; build and smoke duration are not serving benchmarks.
Verify vendor provenance/signatures, license/entitlement and support lifetime.
Only then change the production Dockerfile and repeat exact-tree CI.

## OCI identity, dual scanning and OpenVEX

The production workflow saves the exact Docker image archive immediately after
the build and records Buildx metadata. Before vulnerability evidence is
accepted, `scripts/image_identity.py` hashes the archive, selects the exact
expected tag, hashes the config bytes, rejects duplicate or unsafe tar members,
and validates the single-manifest OCI `index.json`. The validator hashes the
actual OCI manifest blob, checks its config descriptor, and verifies the
compressed SHA-256 of every layer and its decompressed `rootfs.diff_ids`
SHA-256. Buildx config and manifest digests are cross-checked whenever the
exporter supplies them. The identity receipt records
`buildx_metadata_status` as `verified`, `partial` or `unavailable`, and
lists any missing digest fields in `buildx_metadata_missing_fields`. A
`partial` or `unavailable` receipt means Buildx metadata corroboration is
incomplete; it does not invalidate the independently verified archive,
canonical OCI manifest, Grype config and embedded-manifest identity chain.
Do not claim that Buildx metadata itself was fully cross-checked unless the
receipt says `verified`.

Grype may reconstruct an image manifest with different bytes or layer digest
semantics. Its embedded manifest is independently hashed and recorded as
`scanner_manifest_digest`, not substituted for the deployable image identity.
The Grype image-config digest must match the archive config, tying its evidence
to the verified candidate filesystem. The canonical `manifest_digest` and
OpenVEX product ID/hash refer to the manifest actually present in the OCI
archive. The archive SHA-256, OCI manifest digest, scanner reconstruction and
config digest are preserved separately. Docker's implementation-specific
`.Id` is not treated as a portable manifest digest. A future registry
publication must attest its registry manifest digest and explicitly map it to
this verified candidate; this workflow does not publish an image.

Grype is the primary scanner. Trivy 0.76.2 is a digest-pinned secondary scanner
that scans a saved image archive without the Docker socket, source-tree mount,
credentials or network access during the scan. Both raw reports are retained.
`scripts/compare_image_scans.py` records discrepancies but cannot waive them.

Two OpenVEX v0.2.0 documents are produced. The investigation document keeps
blocking findings `under_investigation` and is deterministic over the
candidate manifest, raw scan hash and generator hash. The reviewed release VEX
is produced only when the exact source-controlled disposition scope and runtime
evidence match. Both documents are validated against the official OpenVEX v0.2.0 JSON Schema fetched from the immutable specification commit `50abcfe257f1fc36ded2a17cc78e25821958cca2`. Validation runs offline with a digest-pinned Sourcemeta JSON Schema engine and format assertions enabled. The latest released `vexctl` v0.4.4 predates its `validate` subcommand, so CI does not pretend that command exists or depend on an unreleased tool build.

The existing SQLite disposition remains exact: only
`CVE-2026-119586` on Alpine `sqlite-libs` 3.54.1-r0 can be classified
`not_affected`, and only while the final runtime proves SQLite >= 3.54.1 and
the affected `sqlite3` CLI is absent.

The reviewed release VEX intentionally contains fixed-package statements
only. It does not serialize the SQLite `not_affected` disposition. The
manifest-bound `rag-release-decisions.json` artifact is authoritative for
all evaluated scanner dispositions, including SQLite `not_affected` and
unresolved findings. Consumers must use the decisions artifact together with
the release VEX; absence of a SQLite statement in the VEX is not a separate
claim about that component.

Daily scheduled production assurance and manual dispatch are configured on the
default branch. The release bundle contains the raw scans, identity receipt,
reachability evidence, investigation and release VEX documents, SPDX and
CycloneDX inventories, checksums, and main-only build provenance. No registry
push or deployment is performed.

## Release acceptance checklist

- Exact-head Python and TLS regressions, static analysis and CodeQL.
- Confirm original code scanning finding disposition; a successful analysis
  job alone is not proof of alert closure.
- Comparative candidate evidence and explicit selection rationale.
- Independently reviewed CVE disposition or confirmed fixed packages;
  no unresolved blocking findings.
- Complete production image build, security gate, deployment and recovery,
  reference browser tests, retrieval benchmark and SBOM.
- Reviewed runtime performance and compatibility, provenance and licensing.
- Independent reviewer approval for the exact final commit and scope.
- After authorized merge, verify the existing main-only artifact attestation
  and the immutable release identity before any use.

Registry publication/signing, historical differential reports across scans,
Python dependency-lock update automation, repeated browser reliability runs
and deployment monitoring remain separate work requiring tested integration.
Cross-scanner differences are captured, not historical trends. Do not claim
these capabilities merely because the current workflow generates evidence.

The scanner image is pinned from the [official registry](https://github.com/aquasecurity/trivy/pkgs/container/trivy).
The [March 2026 incident advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
is a reminder that scanners are supply-chain dependencies too. Independently
verify the digest and provenance before accepting an update. This isolated
invocation is a risk reduction, not proof of scanner integrity.

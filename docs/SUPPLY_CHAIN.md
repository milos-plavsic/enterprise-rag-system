# Container supply-chain assurance

This document records the candidate assessment and the evidence required before
a new base image or vulnerability disposition can be accepted. It is not a
production certification or release approval.

## Current production runtime

The production Dockerfile is a pinned multi-stage build. Its builder is
`cgr.dev/chainguard/python:latest-dev`; only the application and a dependency
virtual environment are copied into the separately pinned
`cgr.dev/chainguard/python:latest` runtime. The exact digests are duplicated
in `security/chainguard-python-runtime.json` so the release evaluator can
reject a policy/Dockerfile mismatch. The builder image is not shipped.

The final runtime is Python 3.15.3, OpenSSL 4.0.4 and SQLite 3.55.0. Its SPDX
SBOM must bind these exact Wolfi packages and versions:

- `python-3.15-runtime=3.15.3_git20261211-r0`
- `openssl-4.0-libcrypto=4.0.4-r4`
- `openssl-4.0-libssl=4.0.4-r4`
- `sqlite-libs=3.55.0-r0`
- `ca-certificates-bundle=20261118-r0`

The SBOM also binds CPython to source commit
`3f91effd72e814adca4b4694cd35b8d670cec97d`. The runtime has no shell, BusyBox,
APK package manager, SQLite CLI, pip or setuptools. It runs as UID/GID 65532.
The build-stage virtual environment removes pip and setuptools before it is
copied into the runtime. The runtime probe checks the actual loaded OpenSSL
and SQLite shared libraries, CA trust, process identity and absence of those
build/shell utilities. These are runtime observations, not deductions from
the Dockerfile.

The active machine-readable release policy is
`security/chainguard-python-runtime.json`. The older
`security/openssl-3.5.10-r0-fixed.json` is explicitly marked superseded and
is not consumed by the current production workflow.

### Exact vulnerability dispositions

The release evaluator consumes the final SPDX SBOM, both raw scanner reports,
the OCI identity receipt and runtime evidence. The active policy is
`security/chainguard-python-runtime.json`; its accepted scopes are deliberately
exact:

- **Fixed:** CVE-2026-115559, CVE-2026-16052 and CVE-2026-147483 for the
  reviewed CPython 3.15.3 package. The first two are recorded in the official
  [Python 3.15.3 changelog](https://docs.python.org/3.15/whatsnew/changelog.html#python-3-15-3).
  CVE-2026-147483 uses the exact upstream CPython patch commit
  `04a2d78c194449a288525b58f071756d183ac625`; the build verifies the original
  stdlib blob, removes stale bytecode, installs the patched module and runs
  the duplicate-Content-Length regression tests.
- **Not affected:** CVE-2026-19552 for CPython 3.15.3 only when AST analysis
  finds no call to `ssl.get_server_certificate` in either application source
  or installed dependency Python source. The evidence hashes both inventories.
- **Not affected:** CVE-2026-119586 for `sqlite-libs=3.55.0-r0` only while
  the runtime proves the affected SQLite `.recover` CLI is absent.
- **Image-specific not affected, not package-fixed:** CVE-2026-146837
  (High) for glibc 2.44-r35. The GNU and Chainguard advisories still identify
  this package version as affected/pending an upstream fix. The release policy
  does not claim that the package is fixed. It records a product-level
  `vulnerable_code_not_in_execute_path` disposition for this exact image
  only: the immutable runtime rootfs scan examines all 167 ELF files and
  finds no undefined `catopen` imports, no non-libc `catopen` dynamic-string
  references and no ELF omitted from dynamic-section scanning. The image and
  production Compose configuration pin `LANG` and `LC_ALL` to `C.UTF-8`,
  and network-facing requests cannot change the process environment. This
  remains a high-severity residual disposition requiring independent review;
  re-evaluate it whenever the image, runtime binaries, application/dependency
  code or locale configuration changes, and replace it with the vendor-fixed
  package once available.
- **Image-specific not affected:** CVE-2026-145112 for glibc 2.44-r35.
  Its regex callers are limited to ncurses `libform` libraries that the
  application does not map or load; the runtime scan and process-map evidence
  are required for this exact disposition.

No broad CVE suppression is permitted. Any finding outside these exact
package/version/type scopes remains unresolved and blocks the release gate.
The evaluator verifies exact package aliases, package versions, SBOM source
identity, runtime invariants and OCI scanner identity. Its decision artifact
hashes both scanner reports, the runtime evidence, policy, image identity,
SBOM and decision generator. The release OpenVEX contains the exact
fixed and not-affected statements above; the manifest-bound
`rag-release-decisions.json` remains authoritative for every scanner row.

## Comparative evaluation

The non-release **Base image evaluation** workflow collects isolated
evidence for five public candidates: Alpine current, Python Alpine 3.25,
Debian Bookworm, Debian Trixie and Chainguard Python `latest-dev`. The
Chainguard development candidate is not the same artifact as the production
`latest` minimal runtime. Aligning the matrix with the production multi-stage
Chainguard runtime is a remaining evaluation task; a passing development-image
candidate must not be presented as production-runtime acceptance.

The workflow resolves public tags to digests before building. It records the
requested and resolved bases, exact source commit, build log and time, image
ID and size, actual Python/SQLite/OpenSSL versions, UID/GID, deployment and
recovery smoke, raw Grype scan, SPDX SBOM and per-stage outcomes. Failure or
skipped status is not acceptance. The evaluation workflow can succeed at
collecting negative evidence even when no candidate passes. It does not publish
images, request registry secrets, sign artifacts or replace the production
gate.

Docker Hardened Images are evaluated by the separate
**DHI base image evaluation (protected main)** workflow. Its jobs require
`refs/heads/main`, receive the narrowly scoped GitHub OIDC permission, and
are deliberately skipped on pull requests. A skipped PR job is not DHI
evidence and must not be treated as a successful pre-merge DHI build. The
canonical required-check policy therefore requires the five public candidates
that actually execute on PRs and does not list either private DHI job.
The DHI workflow is a **post-merge release gate**: do not approve a production
release or promote the candidate until both DHI jobs have completed
successfully on protected `main` and their build, runtime, deployment smoke,
scan, image-identity and SBOM evidence has been inspected. On main, the
workflow exchanges GitHub's OIDC identity for a five-minute Docker token and
pulls both DHI stages before building from the resolved digests. No PAT or
OAT is stored in GitHub. The one-time Docker organization connection and
repository variables are documented in [DHI OIDC setup](DHI_OIDC.md).
A failed authentication remains a failed evaluation, never a pass or an
assumption that an unavailable image is safe. See the
[DHI Python guide](https://hub.docker.com/hardened-images/catalog/dhi/python/guides)
and [Chainguard image catalog](https://images.chainguard.dev/directory/image/python).
Do not substitute an unrelated Python minor version to obtain a green result.

A candidate must pass the production and reference workflows using a reviewed,
immutable, minimal runtime recipe. It must retain the non-root runtime,
read-only filesystem, parser isolation, recovery semantics, TLS policy and
retrieval and authorization invariants. Record representative latency, peak
RSS and throughput separately; build and smoke duration are not serving
benchmarks. Verify vendor provenance, licensing, entitlement and support
lifetime.

## OCI identity, dual scanning and OpenVEX

The production workflow saves the exact Docker image archive immediately after
the build and records Buildx metadata. Before vulnerability evidence is
accepted, `scripts/image_identity.py` hashes the archive, selects the exact
expected tag, hashes the config bytes, rejects duplicate or unsafe tar members,
and validates the canonical OCI manifest. The validator verifies the
compressed SHA-256 of every archive layer and its decompressed
`rootfs.diff_ids` SHA-256 values.

A scanner may reconstruct the same uncompressed layer using a different
compression encoding. Its ordered layer digest is therefore bound to the
corresponding archived `rootfs.diff_id`, not incorrectly compared with the
archive's compressed blob digest. The archive's compressed digest and bytes
are independently verified. Scanner layer sizes and supported media types are
validated. Buildx config and manifest digests are cross-checked whenever the
exporter supplies them. The identity receipt records
`buildx_metadata_status` as `verified`, `partial` or `unavailable`, and
lists any missing digest fields. A partial or unavailable Buildx corroboration
does not invalidate the independently verified archive, canonical OCI
manifest, Grype config and embedded-manifest identity chain. Do not claim that
Buildx metadata itself was fully cross-checked unless the receipt says
`verified`.

Grype's embedded manifest is independently hashed and recorded as
`scanner_manifest_digest`, not substituted for the deployable image identity.
The Grype image-config digest must match the archive config. The canonical
`manifest_digest` and OpenVEX product ID/hash refer to the manifest actually
present in the OCI archive. The archive SHA-256, OCI manifest digest, scanner
reconstruction and config digest are preserved separately. Docker's
implementation-specific `.Id` is not treated as a portable manifest digest.
A future registry publication must attest its registry manifest digest and
explicitly map it to this verified candidate; this workflow does not publish.

Grype is the primary scanner. Trivy 0.76.2 is a digest-pinned secondary scanner
that scans a saved image archive without the Docker socket, source-tree mount,
credentials or network access during the scan. Both raw reports are retained.
`scripts/compare_image_scans.py` records discrepancies but cannot waive them.

An investigation OpenVEX v0.2.0 document is emitted when findings exist. It
keeps every scanner finding, across severities, `under_investigation`; a clean
scan emits no empty VEX document. The reviewed release VEX is produced only
when the exact source-controlled disposition scope, SBOM and runtime evidence
match. Both documents are validated against
the official OpenVEX v0.2.0 JSON Schema fetched from immutable specification
commit `50abcfe257f1fc36ded2a17cc78e25821958cca2`. Validation runs offline
with a digest-pinned Sourcemeta JSON Schema engine and format assertions
enabled. CI does not rely on an unreleased `vexctl` validation subcommand.

The release bundle retains raw scans, OCI identity receipt, runtime evidence,
investigation and release VEX documents when applicable, SPDX and CycloneDX
inventories, checksums and main-only build provenance. No registry push or
deployment is performed.

## Release acceptance checklist

- Exact-head Python 3.11–3.15 tests, TLS regressions, static analysis and CodeQL.
- Confirm the original code-scanning finding's disposition; a successful
  analysis job alone is not proof of alert closure.
- Complete comparative candidate evidence and explicit selection rationale,
  including evaluation of the production minimal runtime rather than only its
  development builder.
- Independently reviewed CVE dispositions or confirmed fixed packages; no
  unresolved scanner findings.
- Complete production image build, dual-scanner security gate, deployment and
  recovery, reference browser tests, retrieval benchmark and SBOM.
- Reviewed runtime performance, compatibility, provenance and licensing.
- Independent reviewer approval for the exact final commit and scope.
- After authorized merge, verify the existing main-only artifact attestation
  and immutable release identity before any use.

Registry publication/signing, historical differential reports across scans,
Python dependency-lock update automation, repeated browser reliability runs
and deployment monitoring remain separate work requiring tested integration.
Cross-scanner differences are captured, not historical trends. Do not claim
these capabilities merely because the current workflow generates evidence.

The scanner image is pinned from the
[official registry](https://github.com/aquasecurity/trivy/pkgs/container/trivy).
The [March 2026 incident advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
is a reminder that scanners are supply-chain dependencies too. Independently
verify the digest and provenance before accepting an update. This isolated
invocation is a risk reduction, not proof of scanner integrity.

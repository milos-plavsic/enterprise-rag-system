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
the OCI identity receipt and runtime evidence. It accepts only the following
exact package/version scopes:

- **Fixed:** CVE-2026-115559 and CVE-2026-16052 for the reviewed CPython
  3.15.3 package. The official [Python 3.15.3 changelog](https://docs.python.org/3.15/whatsnew/changelog.html#python-3-15-3)
  records both fixes. The SBOM binds the runtime package to the source commit
  above.
- **Not affected:** CVE-2026-19552 for CPython 3.15.3 only when AST analysis
  finds no call to `ssl.get_server_certificate` in either application source
  or installed dependency Python source. The evidence hashes both inventories.
  The vulnerability is specifically about that API failing to verify
  certificate identity; see the [Python security announcement](https://mail.python.org/archives/list/security-announce@python.org/message/SXBD6BGHDBTGM4KSUMQEWYIQ5RO4BQ76/).
- **Not affected:** CVE-2026-119586 for `sqlite-libs=3.55.0-r0` only while
  the runtime proves the affected SQLite `.recover` CLI is absent. The
  runtime evidence checks that no `sqlite3` executable is present.

No broad CVE suppression is permitted. Every other Grype or Trivy finding,
including low and medium findings, remains unresolved and blocks the release
gate. The evaluator verifies exact package aliases, package versions, SBOM
source identity, runtime invariants and OCI scanner identity. Its decision
artifact hashes both scanner reports, the runtime evidence, policy, image
identity, SBOM and decision generator. The release OpenVEX contains the exact
fixed and not-affected statements above; the manifest-bound
`rag-release-decisions.json` remains authoritative for every scanner row.

## Comparative evaluation

The non-release **Base image evaluation** workflow currently collects isolated
evidence for six candidates: Alpine current, Debian Bookworm, Debian Trixie,
Docker Hardened Python 3.12 Debian development/runtime, Docker Hardened Python
3.12 Alpine development/runtime, and Chainguard Python `latest-dev`. The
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

Docker Hardened Images are evaluated only from protected-main push or
workflow-dispatch runs. Pull-request matrix jobs are skipped, retaining their
required check names without exposing registry credentials to PR-controlled
code. On main, the workflow exchanges GitHub's OIDC identity for a five-minute
Docker token and pulls both DHI stages before building from the resolved
digests. No PAT or OAT is stored in GitHub. The one-time Docker organization
connection and repository variables are documented in [DHI OIDC setup](DHI_OIDC.md).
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

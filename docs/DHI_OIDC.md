# Docker Hardened Images OIDC setup

The comparative evaluation pulls two authenticated Docker Hardened Images
(DHI) from `dhi.io`. It deliberately does not use a PAT, OAT, Docker password,
or GitHub Actions secret.

## One-time Docker organization configuration

An owner or editor of the Docker organization must create an OIDC connection
in Docker Home:

1. Open **Identity & auth → OIDC connections → Create OIDC connection**.
2. Select GitHub as the trusted identity provider.
3. Create one ruleset whose subject claim is exactly:

   `repo:milos-plavsic/enterprise-rag-system:ref:refs/heads/main`

   Do not use a wildcard, repository-wide rule, pull-request subject, or
   feature-branch rule. This repository predates GitHub's July 15, 2026
   immutable-subject rollout and uses the legacy subject format unless
   immutable claims were explicitly enabled. When immutable claims are enabled,
   configure the exact immutable subject shown by GitHub for this repository,
   still restricted to `refs/heads/main`.

4. Do not grant image-push, Docker Build Cloud, or unrelated repository access.
   The workflow only needs to read the DHI subscription's `dhi.io` images.
   Docker's DHI-specific OIDC compatibility behavior permits DHI reads without
   broad Docker Hub namespace permissions; the DHI subscription still controls
   which variants the organization may pull.
5. Create the connection and copy its connection ID.

Docker's documented OIDC connection availability is for Team,
Business, and Docker-Sponsored Open Source organizations. An owner or
administrator must create the connection. The organization's DHI subscription
still determines access to paid image variants.
See [Docker's OIDC connection guide](https://docs.docker.com/security/authentication/oidc-connections/create-manage/)
and [DHI OIDC instructions](https://docs.docker.com/dhi/how-to/use/).

## GitHub repository variables

Set these two **Actions variables** in
**Settings → Secrets and variables → Actions → Variables**:

| Variable | Value |
|---|---|
| `DOCKER_ORG` | The Docker organization namespace (not a personal username) |
| `DOCKER_OIDC_CONNECTION_ID` | The OIDC connection ID copied from Docker Home |

Neither value is a credential. Do not create a PAT/OAT secret as a workaround.

## Workflow trust model

- Public PR evaluations run in `.github/workflows/base-evaluation.yml` with
  `contents: read` only. That job builds and executes PR-controlled material
  and does not receive `id-token: write`.
- Private DHI candidates run in the separate
  `.github/workflows/dhi-evaluation.yml`. Each candidate has its own stable
  job name. Both jobs have a job-level condition requiring
  `github.ref == 'refs/heads/main'`; their PR jobs are skipped while public
  candidate checks run. Skipped PR jobs are not DHI evidence and are
  intentionally **not** included in the canonical pre-merge branch-protection
  check list. DHI evaluation is a post-merge release gate, not a pre-merge
  acceptance claim.
- DHI entries execute only on a push to protected `main`, or a manually
  dispatched workflow whose selected ref is `main`.
- Docker's ruleset matches only the exact main-branch OIDC subject above.
  A pull-request token has a different subject and cannot obtain a Docker token.
- The helper requests the GitHub ID token with audience
  `https://identity.docker.com`, exchanges it for a Docker-issued token, sends
  that token only on Docker CLI stdin, and masks it in Actions logs.
- The short-lived token is used only to pull both base images promptly. The
  helper's temporary Docker config is logged out and deleted immediately after
  both pulls, before the local candidate build. That build uses the resolved
  SHA-256 digests with remote pulling disabled.

After creating the connection and variables, run
**DHI base image evaluation (protected main)** with the selected ref set to
`main` (or rely on the protected-main push run after an approved merge).
Inspect both completed candidate reports before treating DHI as accepted.
The public base-image evaluation runs separately on each pull request.
A DHI authentication failure is a hard failure; it is not converted into a
successful skipped or unavailable result. Do not interpret the skipped PR
jobs as an evaluation pass.

# Security Policy

> **Pre-release.** This repository is private and has no released version. The
> reporting channel below is live; the disclosure and supported-version
> sections take effect at first public release and are expanded in the release
> commit.

The NeuronEdge Enclave control plane holds the authoritative attestation
verification and key-release path for sealed snapshots. A defect here is a
defect in the security boundary customers are buying, so we take vulnerability
reports seriously.

## Reporting a vulnerability

**Do not open a public issue** for a suspected vulnerability.

Report it privately by email to **security@neuronedge.ai**.

Please include:

1. A description of the issue and its security impact.
2. The affected version(s) or commit, and how you reproduced it.
3. Any proof-of-concept, logs, or relevant output.
4. Whether you have already disclosed it elsewhere.

We aim to acknowledge receipt within **2 business days** and to send an
initial assessment within **7 days**.

## Coordinated disclosure

- We will work with you to understand and reproduce the issue, and to agree on
  a remediation timeline proportional to severity.
- We credit reporters in the advisory unless you prefer to remain anonymous.
- Default target is **90 days** from acknowledgment to public advisory,
  flexible for actively-exploited issues.

## Scope

In scope now:

- The mTLS control plane API, attestation checks, and key-release path.
- The durable runner registry, capacity reports, pull-based job dispatcher,
  leases, retries, and terminal lifecycle.
- The tenant-scoped local job CLI, API-neutral job service, management database
  routines, permanent job identity, and ready-job cancellation.
- Tenant isolation in the implemented authorization, key-release, fleet, and
  job-management paths.
- The reference integration and load-validation artifacts.

Future scope, when implemented:

- Operator identity, RBAC, a management API, and a UI.
- Signed audit ingestion, signature validation, and Merkle chain continuity.
- Policy authoring and lifecycle.
- Evidence and WORM export.
- High availability, backup and restore, and production deployment artifacts.

The local job CLI uses a protected administrative PostgreSQL credential. Its
`db:<session_user>` submission and cancellation fields are operational
attribution, not signed audit evidence. The `cp_job_management` role removes
direct table access from the normal CLI path, but the current administrative
credential can also assume the control-plane owner role. This is not the
least-privilege login boundary required for a future management API.

Out of scope (but welcome as standard issues):

- The NeuronEdge Enclave runtime — report against
  [`Mindpool-Labs/ne-enclave`](https://github.com/Mindpool-Labs/ne-enclave).
- Vulnerabilities in upstream dependencies — report upstream; we track and
  bump pins as fixes are released.
- Theoretical issues without a plausible attack path.
- Social engineering, phishing, or physical attacks against Mindpool
  infrastructure.

## Trust model note

The control plane is the verifier in a remote attestation relationship. Its
security guarantees are strongest when it is operated independently of the
hosts it attests. In a self-hosted deployment the customer operates both, so
the model defends against a compromised runner host, a malicious cloud
provider, and the agent workload itself — **not** against a privileged
administrator of the customer's own control plane. Reports should be evaluated
against that boundary. The full threat model is published at
[`ne-enclave/docs/THREAT-MODEL.md`](https://github.com/Mindpool-Labs/ne-enclave/blob/main/docs/THREAT-MODEL.md).

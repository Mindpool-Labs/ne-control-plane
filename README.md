# NeuronEdge Enclave Key-Release & Fleet Dispatch Server (`ne-control-plane`)

**Status: `v0.1.0` — Apache-2.0 Open Source**

`ne-control-plane` is a self-hosted, open-source Rust/Axum + PostgreSQL
infrastructure server for fleets of
[Mindpool-Labs/ne-enclave](https://github.com/Mindpool-Labs/ne-enclave) hosts.
It provides mTLS runner enrollment, attested DEK key release (`ne-seal`),
pull-based fleet dispatch, and tenant-scoped durable job intake with zero
`unsafe` Rust (`#![forbid(unsafe_code)]`).

> **Where this fits in the Mindpool Open Stack**
> - **[`ne-enclave`](https://github.com/Mindpool-Labs/ne-enclave) (Apache-2.0):** MicroVM isolation, SEV-SNP attestation, egress/DNS filtering, and `ne-seal` runtime.
> - **`ne-control-plane` (this repo, Apache-2.0):** Self-hosted infrastructure server for `ne-enclave` fleets — attested DEK key release (`/v2/seal/*`) and pull-based runner job dispatch (`/v1/fleet/poll`).
> - **[`task-runtime`](https://github.com/Mindpool-Labs/task-runtime) (Apache-2.0):** Local-first governed agent task execution, authority enforcement, credential-less action brokering, and verifiable evidence bundles.
>
> `ne-control-plane` is intentionally **low-level enclave infrastructure
> plumbing**—not a governance console, operator UI, or policy/approval plane.

---

## Core Capabilities (`v0.1.0`)

- **Attested DEK Key Release (`ne-seal` v2):** Wraps and releases sealed-snapshot data encryption keys (`POST /v2/seal/wrap-dek`, `POST /v2/seal/release-dek`) over mTLS using `ne-attestation` policy verification, immutable snapshot bindings, restore grants, PostgreSQL nonce replay protection, and Transit-compatible KMS (OpenBao Transit tested end-to-end).
- **Pull-Based Fleet Dispatch:** Leases ready, profile-compatible jobs to enrolled runners via `POST /v1/fleet/poll` using certificate-derived tenant identity, active runner session state, and available host capacity.
- **Zero-Payload Durable Job Intake:** Local administrative `job` commands submit, inspect, and cancel durable jobs while retaining scheduling metadata and a SHA-256 payload digest only—the server never stores, transports, or executes job payload bytes.
- **Least-Privilege Split-Role PostgreSQL Model:** Separates unprivileged runtime serving (`cp_server_runtime`), schema ownership (`cp_control_plane_owner`), and job administration (`cp_job_management`). The serving process exposes **no management HTTP API** and never runs migrations.
- **Production-Hardened OCI Packaging & Observability:** Distroless/non-root (`65532:65532`) Docker build, loopback-only liveness/readiness probes (`/healthz`, `/readyz`, `/readyz/fleet`), and Prometheus `/metrics` with isolated fleet vs. key-release readiness.

---

## Workspace Architecture

Six crates built with `#![forbid(unsafe_code)]` and `clippy::pedantic` + `clippy::nursery` gates:

| Crate | Responsibility |
| --- | --- |
| `cp-attestation` | Links `ne-attestation` (`verify_against_policy`) and `ne-seal` directly for hardware/software attestation verification. |
| `cp-kms` | Async `KmsBackend` abstraction with OpenBao/Vault Transit HTTPS backend and software test backend. |
| `cp-runner-svc` | Runner enrollment, certificate-to-tenant mapping, durable job intake types, and fleet lease scheduling. |
| `cp-postgres` | PostgreSQL schema, migrations, least-privilege routine execution, snapshot bindings, restore grants, and nonce replay store. |
| `cp-api` | mTLS Axum HTTP router (`/v1/fleet/poll`, `/v2/seal/wrap-dek`, `/v2/seal/release-dek`), body/concurrency limits, and fail-closed error handling. |
| `cp-server` | Serving binary (`serve`), migration runner (`migrate`), and local administration CLI (`tenant`, `runner`, `certificate`, `binding`, `grant`, `job`). |

---

## API & Probe Surface

### mTLS API Listener (default `0.0.0.0:8443` in production)

| Method & Path | Purpose |
| --- | --- |
| `POST /v1/fleet/poll` | Pull-based fleet polling; leases ready, compatible v1 jobs for the mTLS-authenticated tenant/runner. |
| `POST /v2/seal/wrap-dek` | Wraps a snapshot DEK under the configured Transit KEK with AAD binding. |
| `POST /v2/seal/release-dek` | Verifies runner mTLS identity, attestation policy, binding, restore grant, and single-use nonce before releasing a DEK. |

No management HTTP routes (`/v1/fleet/jobs`, v1 seal routes, or admin endpoints) are exposed.

### Probe Listener (default `127.0.0.1:8081`, plaintext, loopback-only)

Handlers read cached process state and make no per-request dependency calls:

| Path | Meaning |
| --- | --- |
| `/healthz`, `/livez` | Process liveness (`200 alive`). |
| `/readyz`, `/readyz/key-release` | Key-release readiness: PostgreSQL, attestation composition, and Transit KMS ready. |
| `/readyz/fleet` | Fleet readiness: PostgreSQL, listener TLS, and fleet schema ready (Transit not required). |
| `/metrics` | Process-local fleet metrics in Prometheus text format. |

---

## Quick Start & Build

Requires the pinned Rust toolchain in [rust-toolchain.toml](rust-toolchain.toml):

```sh
rustup toolchain install 1.95.0 --profile minimal --component rustfmt,clippy
cargo +1.95.0 build --locked --release --package cp-server
```

Or build the pinned non-root OCI image (`65532:65532`):

```sh
docker build -t cp-server:local .
```

---

## Database Setup, KMS & Serving

### 1. Least-Privilege PostgreSQL Roles & Schema

Provision the application database, two login principals, and a dedicated schema
before running `migrate`. Attach authentication out of band (SCRAM, client
certificate, or provider IAM).

| Role | Capability |
| --- | --- |
| `cp_server_runtime` | Executes serving routines; no migration or job-management capability. |
| `cp_control_plane_owner` | Owns constrained database functions and fleet tables. |
| `cp_job_management` | Executes tenant-scoped job submit, query, attempt-query, and ready-job cancellation routines; no direct job-table rights. |

```sql
CREATE ROLE serving_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS;
CREATE ROLE migration_login LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS;

CREATE ROLE cp_server_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE cp_control_plane_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE cp_job_management NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOINHERIT NOREPLICATION NOBYPASSRLS;

CREATE SCHEMA app_schema AUTHORIZATION migration_login;
REVOKE CREATE ON SCHEMA app_schema FROM PUBLIC;

GRANT cp_control_plane_owner TO migration_login;
GRANT cp_job_management TO migration_login;
GRANT cp_server_runtime TO serving_login;
```

Store each database URL and Transit token in a read-only secret file (never pass
credentials on the command line):

```text
postgresql://migration_login@db.example.invalid/control_plane?options%5Bsearch_path%5D=app_schema
postgresql://serving_login@db.example.invalid/control_plane?options%5Bsearch_path%5D=app_schema
```

### 2. Transit KMS Policy (OpenBao / Vault)

Grant the service Transit token `update` only on the exact encrypt/decrypt paths
for `--transit-key`:

```hcl
path "transit/encrypt/<transit-key>" {
  capabilities = ["update"]
}

path "transit/decrypt/<transit-key>" {
  capabilities = ["update"]
}
```

### 3. Migrate & Serve

```sh
cp-server migrate --admin-database-url-file /path/to/admin-url-file

cp-server serve \
  --database-url-file /path/to/runtime-url-file \
  --transit-token-file /path/to/transit-token-file \
  --transit-url https://kms.example.invalid \
  --transit-mount transit \
  --transit-key control-plane-kek \
  --tls-cert-file /path/to/server-cert-file \
  --tls-key-file /path/to/server-key-file \
  --runner-ca-file /path/to/runner-ca-file \
  --confirm-no-v1-control-plane-seals
```

Production requires an HTTPS Transit KMS endpoint and serves v2 seal routes only
(restore and reseal any legacy v1 snapshots before passing
`--confirm-no-v1-control-plane-seals`).

### Production Fleet Settings

Fleet timing and retention overrides are read from the environment only when all
four variables are set (lease duration must be at least 3× poll interval):

| Setting | Default | Allowed range |
| --- | ---: | --- |
| `NE_CP_FLEET_POLL_INTERVAL_MS` | `10000` ms | `5000`–`60000` ms |
| `NE_CP_FLEET_LEASE_DURATION_MS` | `30000` ms | `15000`–`300000` ms |
| `NE_CP_FLEET_RECEIPT_RETENTION_SECONDS` | `900` s | `900`–`3600` s |
| `NE_CP_FLEET_ATTEMPT_RETENTION_SECONDS` | `604800` s | `86400`–`2592000` s |

---

## Local Lifecycle Administration

Administrative commands do not open a network listener and operate strictly
within the selected schema via `--admin-database-url-file`:

```sh
# Drain an active runner (stops new leases while current work finishes)
cp-server runner drain \
  --admin-database-url-file /path/to/admin-url-file \
  --tenant-id tenant-a \
  --runner-id runner-a

# Submit, inspect, and cancel durable jobs
cp-server job submit --admin-database-url-file /path/to/admin-url-file \
  --tenant-id tenant-a --input-file job.json
cp-server job show --admin-database-url-file /path/to/admin-url-file \
  --tenant-id tenant-a --job-id job-2026-0001
cp-server job cancel --admin-database-url-file /path/to/admin-url-file \
  --tenant-id tenant-a --job-id job-2026-0001 --reason "operator request"
```

Minimal valid `job.json` (see [docs/job-intake-lifecycle.md](docs/job-intake-lifecycle.md) for the full contract):

```json
{
  "intake_version": 1,
  "job_id": "job-2026-0001",
  "contract": { "id": "agent-run", "version": "1" },
  "payload_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "required_profile": "standard",
  "required_operation": "execute",
  "priority": 0,
  "not_before": null,
  "max_attempts": 3
}
```

Explore all subcommands (`migrate`, `serve`, `tenant`, `runner`, `certificate`,
`binding`, `grant`, `job`) with `cp-server <subcommand> --help`.

---

## Validation & Security

```sh
sh scripts/check-public-boundary.sh
sh scripts/test-public-boundary.sh
cargo-deny check
sh scripts/test-integration.sh
RUN_FLEET_LOAD=1 FLEET_LOAD_PROFILE=smoke sh scripts/test-fleet-load.sh
```

- **Security scope:** Controls intentionally outside this server's scope include operator identity/RBAC, management APIs or UI, policy authoring, governance approvals, and compliance evidence exports. See [SECURITY.md](SECURITY.md) for responsible disclosure.
- **License:** Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). All commits require a DCO `Signed-off-by` trailer (`git commit -s`).

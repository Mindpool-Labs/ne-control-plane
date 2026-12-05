# NeuronEdge Enclave Key-Release & Fleet Dispatch Server (`ne-control-plane`)

**Status: `v0.1.0` (Apache-2.0 Open Source)**

`ne-control-plane` is a self-hosted, open-source Rust/Axum + PostgreSQL
infrastructure companion for [Mindpool-Labs/ne-enclave](https://github.com/Mindpool-Labs/ne-enclave).
It implements mTLS runner enrollment, attested DEK key release (`ne-seal`),
pull-based fleet dispatch, and tenant-scoped durable job intake.

> **Architectural role:** `ne-control-plane` is **low-level enclave
> infrastructure plumbing** for operators self-hosting a fleet of `ne-enclave`
> hosts. It is **not** a governance console, operator UI, or task-authority
> runtime. For local governed agent task execution and verifiable evidence
> bundles, see [Mindpool-Labs/task-runtime](https://github.com/Mindpool-Labs/task-runtime).

It exposes no management HTTP API. Local administrative commands use a separate
administrative database URL; the serving process does not run migrations.

## Scope and boundaries

- Runner enrollment maps a runner certificate to an active tenant and runner
  record. Fleet polling uses the enrolled identity, current session,
  compatibility data, and available capacity.
- Key release uses mTLS, durable authorization records, immutable snapshot
  bindings, restore grants, and PostgreSQL nonce replay protection.
- Fleet dispatch is pull-based through `POST /v1/fleet/poll`. It leases ready,
  compatible version-one jobs for the certificate-derived tenant.
- Local `job` commands submit, query, and cancel durable jobs. Job intake
  retains scheduling metadata and a payload digest only; it does not store,
  transport, or execute payload bytes.

The API exposes `POST /v1/fleet/poll`, `POST /v2/seal/wrap-dek`, and
`POST /v2/seal/release-dek`. It does not expose `/v1/fleet/jobs`, a management
job route, or a v1 key-release route.

## Security scope

Controls intentionally outside this server's scope include operator identity
and RBAC, a management API or UI, signed audit ingestion, policy authoring,
governance approvals, and compliance evidence exports. See
[SECURITY.md](SECURITY.md) for the security policy and reporting guidance.

## Licensing & Contributing

Licensed under the **Apache License, Version 2.0**. The companion enclave
runtime is also Apache-2.0 at
[Mindpool-Labs/ne-enclave](https://github.com/Mindpool-Labs/ne-enclave). See
[LICENSE](LICENSE), [NOTICE](NOTICE), [CONTRIBUTING.md](CONTRIBUTING.md), and
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). All commits require a DCO
`Signed-off-by` trailer (`git commit -s`).

## Build

The repository pins Rust in [rust-toolchain.toml](rust-toolchain.toml). Build
with that toolchain:

```sh
rustup toolchain install 1.95.0 --profile minimal --component rustfmt,clippy
cargo +1.95.0 build --locked --release --package cp-server
```

The repository also provides a pinned Docker build:

```sh
docker build -t cp-server:local .
```

## Database setup and migrations

Provision the application database, login principals, and a dedicated schema
before running `migrate`. The migration and runtime URLs must select the same
database and schema. The runtime login has no migration capability. The fixed
capability-role names are cluster-global. Give each database/schema deployment
its own fixed role set in a collision-safe cluster boundary.

The following SQL uses example identifiers, not credentials. It creates
passwordless login principals and the fixed capability roles. Attach login
authentication out of band through SCRAM, a client certificate, or provider
IAM. The serving login is unprivileged and belongs only to
`cp_server_runtime`. The migration/admin login is a non-superuser application
administrator with only `cp_control_plane_owner` and `cp_job_management`
memberships; it owns the selected schema and can assume
`cp_control_plane_owner` for migration work. Use one application schema for
this fixed role set.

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

Treat the login attributes and membership set as deployment controls; migration
does not validate login attributes. `migration_login` uses `NOINHERIT`, so
owner-capable work uses its documented membership and an explicit `SET ROLE`
when needed. Do not grant either login unrelated roles.

The three capability roles have separate duties:

| Role | Capability |
| --- | --- |
| `cp_server_runtime` | Executes serving routines; it has no job-management capability. |
| `cp_control_plane_owner` | Owns constrained database functions and fleet tables. |
| `cp_job_management` | Executes tenant-scoped job submit, query, attempt-query, and ready-job cancellation routines; it has no direct job-table rights. |

Store each URL and Transit token in a read-only file with the least readable
permissions. A secret manager or a mounted secret file is suitable. These
samples contain placeholders only; replace the identifiers for the deployment
without placing credentials in the command line:

```text
postgresql://migration_login@db.example.invalid/control_plane?options%5Bsearch_path%5D=app_schema
postgresql://serving_login@db.example.invalid/control_plane?options%5Bsearch_path%5D=app_schema
```

Run migrations with the administrative URL file, then start the service with
the runtime URL file:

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

Production requires an HTTPS Transit-compatible KMS endpoint. OpenBao Transit
is the tested reference implementation. Development mode is loopback-only for
both API and probe listeners; production defaults are an mTLS API listener on
`0.0.0.0:8443` and a plaintext probe listener on `127.0.0.1:8081`.

Grant the service Transit token only `update` on the exact encrypt and decrypt
paths for the configured key. This policy shape matches the tested policy;
`<transit-key>` must match `--transit-key`:

```hcl
path "transit/encrypt/<transit-key>" {
  capabilities = ["update"]
}

path "transit/decrypt/<transit-key>" {
  capabilities = ["update"]
}
```

Before a production v1 cutover, restore required v1 snapshots, reseal them
into v2, and verify recovery. Only then pass
`--confirm-no-v1-control-plane-seals`. Production serves the v2 seal routes
only.

## Probe listener

The probe listener is plaintext and unauthenticated. Keep it loopback-only
unless a separate network control protects it. Its handlers use cached process
state and do not make dependency calls per request.

| Path | Meaning |
| --- | --- |
| `/healthz` | Process liveness; returns `200` with `alive`. |
| `/livez` | Alias of `/healthz`. |
| `/readyz` | Key-release readiness: PostgreSQL, attestation composition, and Transit must be ready. |
| `/readyz/fleet` | Fleet readiness: PostgreSQL, listener TLS, and fleet schema must be ready; Transit is not required. |
| `/readyz/key-release` | Alias of `/readyz`. |
| `/metrics` | Process-local fleet metrics in Prometheus text format. |

## Production fleet settings

Production fleet timing and retention settings are read from the environment
only when all four values are set. When none are set, the defaults apply. The
lease duration must be at least three poll intervals. Use `cp-server serve
--help` for other server limits.

| Setting | Default | Allowed range |
| --- | ---: | --- |
| `NE_CP_FLEET_POLL_INTERVAL_MS` | `10000` ms | `5000`–`60000` ms |
| `NE_CP_FLEET_LEASE_DURATION_MS` | `30000` ms | `15000`–`300000` ms |
| `NE_CP_FLEET_RECEIPT_RETENTION_SECONDS` | `900` s | `900`–`3600` s |
| `NE_CP_FLEET_ATTEMPT_RETENTION_SECONDS` | `604800` s | `86400`–`2592000` s |

## Local lifecycle administration

Administrative commands do not open a listener. They require
`--admin-database-url-file` and operate within the selected application schema.

```sh
cp-server runner drain \
  --admin-database-url-file /path/to/admin-url-file \
  --tenant-id tenant-a \
  --runner-id runner-a
```

`runner drain` stops new fleet work for an active runner while allowing its
current work to drain.

Job commands are also local:

```sh
cp-server job submit --admin-database-url-file /path/to/admin-url-file \
  --tenant-id tenant-a --input-file job.json
cp-server job show --admin-database-url-file /path/to/admin-url-file \
  --tenant-id tenant-a --job-id job-2026-0001
cp-server job cancel --admin-database-url-file /path/to/admin-url-file \
  --tenant-id tenant-a --job-id job-2026-0001 --reason "operator request"
```

A minimal valid `job.json` is:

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

The job document is versioned, tenant and job scoped, and idempotent. Only a
ready job can be cancelled; leased work remains leased. Job and retained
attempt state remain queryable. See [Job intake lifecycle](docs/job-intake-lifecycle.md)
for the intake contract, lifecycle rules, and dispatch constraints.

Discover the complete command surface with the built-in help:

```sh
cp-server --help
cp-server migrate --help
cp-server serve --help
cp-server tenant --help
cp-server runner --help
cp-server certificate --help
cp-server binding --help
cp-server grant --help
cp-server job --help
```

## Local validation

The integration script requires Docker Compose, OpenSSL, curl, Perl, and the
pinned Rust toolchain. Run the repository checks from a clean checkout:

```sh
sh scripts/check-public-boundary.sh
sh scripts/test-integration.sh
RUN_FLEET_LOAD=1 FLEET_LOAD_PROFILE=smoke sh scripts/test-fleet-load.sh
```

The smoke profile exercises local fleet plumbing. It is optional and separate
from the standard integration script.

# NeuronEdge Enclave Control Plane

This private BSL-1.1 repository contains the verified pre-GA runner-enrollment,
key-release, and fleet-dispatch slices. It is not a full control-plane GA
product or a public distribution.

## Implemented slice

The current key-release service has these production-shaped controls:

- Native runner mTLS and verified enrollment. The API accepts a runner only
  when its client certificate chains to the configured runner CA and its exact
  leaf fingerprint maps to an active enrolled identity and policy binding.
- PostgreSQL replay protection. An attestation nonce is claimed atomically and
  remains spent until its expiry.
- Immutable snapshot bindings and same-runner restore grants. Wrap and release
  require the tenant, runner, workspace, snapshot, and policy records to match.
- Ordered lifecycle revocation. Tenant, runner, certificate, policy binding,
  and grant changes take effect before a subsequent key release can proceed.
- An external KMS reference proof. The service uses HTTPS OpenBao Transit to
  wrap and unwrap data-encryption keys with the authenticated snapshot binding.
  OpenBao is the verified reference, not a required product dependency.
- A durable fleet registry and pull-based dispatcher. Active mTLS runners report
  versioned capacity, contracts, profiles, and operations through
  `POST /v1/fleet/poll`. PostgreSQL assigns only compatible, ready work within
  the runner's free one-slot capacity and preserves one current lease per job.
- Tenant-scoped local job management. An approved database operator can submit
  strict version-one scheduling envelopes, show the job and ordered attempt
  history, and cancel ready work without direct SQL.

The service has no management HTTP API or UI, operator identity system or RBAC,
signed audit ingestion, policy authoring, evidence export, or high availability.
These functions are explicitly absent from this pre-GA slice. Job intake stores
and dispatches a scheduling envelope and payload digest; it does not store,
deliver, or execute the payload.

The mTLS certificate maps to an enrolled verified identity. It does not prove
that the TLS private key is physically inside a TEE, prevent a deliberate relay
by that enrolled identity, or attest the complete guest-code image.

## Licensing

| | Runtime | Control plane (this repo) |
|---|---|---|
| License | Apache-2.0 | Business Source License 1.1 |
| Change License | — | Apache-2.0 |
| Change Date | — | `2030-08-11`, or four years after first public distribution of a version, whichever comes first for that version |
| Repository | `Mindpool-Labs/ne-enclave` (public) | this repo |

BSL-1.1 permits production use, including commercial use, by anyone. The
Additional Use Grant restricts offering the Licensed Work, or a derivative, to
third parties as a hosted or managed service when that service gives them the
substantial functionality of the Licensed Work. Competition is not a condition.
The grant permits operating it as the control plane for infrastructure you own
or operate, including on behalf of your customers and as a component of your
own product, when the Licensed Work is not itself the offered product. See
`LICENSE` for the governing terms.

**Change Date stamping.** The `Change Date` and change-license parameters in
`LICENSE` govern each distributed version. Cargo manifests use `BUSL-1.1`, the
SPDX identifier for Business Source License 1.1.

**License boundary.** Dependencies flow Apache → BSL only, never the reverse.
See `NOTICE`.

## Run the service

Use `migrate` before `serve`. The migration command applies the embedded
PostgreSQL migrations and verifies the schema. The serving command never runs
migrations; it refuses to start when the schema is not current.

The service reads secret material from files. A deployment can mount files at
these paths:

| Purpose | Example path |
| --- | --- |
| Serving PostgreSQL URL | `/run/secrets/database-url` |
| Migration and lifecycle PostgreSQL URL | `/run/secrets/admin-database-url` |
| Transit token | `/run/secrets/transit-token` |
| Transit CA bundle | `/run/secrets/transit-ca.pem` |
| API server certificate | `/run/secrets/server-cert.pem` |
| API server private key | `/run/secrets/server-key.pem` |
| Runner CA bundle | `/run/secrets/runner-ca.pem` |

Bootstrap three capability roles once: `cp_server_runtime` is a NOLOGIN,
non-superuser serving role; `cp_control_plane_owner` is a separate NOLOGIN
function owner; and `cp_job_management` is a NOLOGIN job-management role. The
migrator is a member of the owner and job-management roles. Create a separate
LOGIN role that is a member of `cp_server_runtime` for `serve`. Do not use the
serving login for migrations or lifecycle administration. Mount URL and token
files read-only, with mode `0400` or stricter, and rotate each login/token by
atomically replacing its mounted file.
The migration login must control the application schema and be a member of
`cp_control_plane_owner`; it does not need `CREATEROLE` after the two
capability roles are pre-provisioned.

Use these exact capability-role attributes. The migration rejects a
pre-existing capability role with a privileged parent, target-database direct
privilege, or target-schema object ownership instead of changing it.

```sql
CREATE ROLE cp_server_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE cp_control_plane_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE cp_job_management NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT cp_control_plane_owner TO migration_login;
GRANT cp_job_management TO migration_login;
GRANT cp_server_runtime TO serving_login;
REVOKE CREATE ON SCHEMA app_schema FROM PUBLIC;
```

`cp_job_management` can execute only the security-definer routines for job
submit, query, attempt query, and ready-job cancellation. It has no direct table
rights, and `cp_server_runtime` does not receive this capability. This role
limits the normal CLI path. It does not make the existing administrative
credential least-privileged because that credential can also assume
`cp_control_plane_owner`. A future management API needs a separate restricted
login that cannot assume the owner role.

Before migration, verify that `PUBLIC` has no `CREATE` privilege on the
application schema. The migration rejects that state rather than changing it:

```sql
SELECT NOT EXISTS (
  SELECT 1
  FROM pg_namespace AS n
  CROSS JOIN LATERAL aclexplode(n.nspacl) AS acl
  WHERE n.nspname = 'app_schema'
    AND acl.grantee = 0
    AND acl.privilege_type = 'CREATE'
);
```

Capability-role grants are cluster-global and accumulate for each application
schema that uses these fixed role names. Deploy one production application
schema per database/role pair until deployment-specific capability-role names
are available. Each constrained snapshot-recording function remains static and
schema-qualified to its own creation schema.

Run migrations with the administrative URL file:

```sh
cp-server migrate --admin-database-url-file /run/secrets/admin-database-url
```

Start the mTLS API and the separate probe listener with the same mounted files:

```sh
cp-server serve \
  --database-url-file /run/secrets/database-url \
  --transit-token-file /run/secrets/transit-token \
  --transit-ca-cert-file /run/secrets/transit-ca.pem \
  --transit-url https://openbao.example.internal \
  --transit-mount transit \
  --transit-key ne-snapshot-kek \
  --tls-cert-file /run/secrets/server-cert.pem \
  --tls-key-file /run/secrets/server-key.pem \
  --runner-ca-file /run/secrets/runner-ca.pem \
  --confirm-no-v1-control-plane-seals
```

The mTLS API listener defaults to `0.0.0.0:8443`. The plaintext probe listener
is separate and defaults to `127.0.0.1:8081`. `GET /healthz` checks only that
the process is alive. `GET /readyz` reports the cached aggregate PostgreSQL and
Transit readiness state; a probe request does not call either dependency.

Use a least-privilege Transit token policy. It needs only `update` permission
on `transit/encrypt/ne-snapshot-kek` and `transit/decrypt/ne-snapshot-kek`. Do
not grant key administration, listing, or broad Transit access.

### Upgrade from v1 control-plane seals

Production serves only v2 key-release endpoints. The required
`--confirm-no-v1-control-plane-seals` flag records that the operator has
completed the v1 cutover. Before the upgrade, use the old build with each
snapshot's original policy and runtime context to restore every v1
control-plane seal. Reseal the recovered snapshot with v2 and verify recovery
through the v2 client. Start the new build with the confirmation flag only
after every required v1 snapshot has completed this procedure. The service
does not automatically unwrap or migrate a v1 seal.

## API and lifecycle administration

Production exposes `POST /v1/fleet/poll`, `POST /v2/seal/wrap-dek`, and
`POST /v2/seal/release-dek`. It exposes no management job endpoint and no v1
key-release route. In particular, `/v1/fleet/jobs` is absent. The explicit
development migration mode uses an ephemeral development authorizer and a
loopback-only listener; it is not a production fallback.

The local, non-listening administrative commands manage the durable
authorization records:

- `tenant create` and `tenant disable`
- `runner enroll`, `runner suspend`, `runner activate`, and `runner revoke`
- `runner attestation bind` for a freshly verified replacement identity
- `certificate rotate` and `certificate revoke`
- `binding revoke`
- `grant create` and `grant revoke`
- `job submit`, `job show`, and `job cancel`

Enrollment validates the configured runner CA chain, stores an exact leaf
certificate fingerprint, parses strict policy and evidence inputs, checks an
exact nonce, and verifies the runner identity before one atomic database write.
It does not persist the PEM input, evidence, nonce, bearer token, or a private
key. Lifecycle commands report a stable affected identifier and final state;
they do not print secret material or a complete certificate fingerprint.
Use `--admin-database-url-file /run/secrets/admin-database-url` for every
lifecycle command. The serving command accepts only `--database-url-file`.

The job commands are local and non-listening:

```sh
cp-server job submit \
  --admin-database-url-file /run/secrets/admin-database-url \
  --tenant-id tenant-a \
  --input-file job.json

cp-server job show \
  --admin-database-url-file /run/secrets/admin-database-url \
  --tenant-id tenant-a \
  --job-id job-2026-0001

cp-server job cancel \
  --admin-database-url-file /run/secrets/admin-database-url \
  --tenant-id tenant-a \
  --job-id job-2026-0001 \
  --reason "operator request"
```

`job submit` accepts strict JSON with no duplicate or unknown keys:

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

The tenant and job ID form the durable key. An exact repeat is a replay and
does not create new work. A changed repeat is a conflict. The ID stays reserved
after retained job history is removed and cannot be reused. Submission requires
an active tenant. Query and cancellation remain tenant-scoped. Only a `ready`
job can be cancelled; a leased job cannot be cancelled in this slice. `job
show` returns the current state and the retained attempts in generation order.
Lifecycle state covers `ready`, `leased`, `succeeded`, `failed_terminal`,
`dead_letter`, and `cancelled`, with reasons for release, lease expiry,
retryable failure, terminal failure, and attempt exhaustion.

Submission and cancellation record the authenticated database session as
`db:<session_user>`. This is operational attribution. It is not a user identity,
a signed audit event, or tamper-evident evidence. Shared database logins produce
shared attribution.

Release verifies the mTLS principal, evidence, durable authorization, immutable
snapshot binding, and restore grant before it claims the nonce or calls the
KMS. An authentication, evidence, authorization, binding, grant, or replay
denial at that stage does not spend a nonce and does not unwrap a key. After a
successful claim, the nonce is spent before KMS unwrap. An unwrap error or
KMS-side authentication failure also leaves that nonce spent, so a retry needs
fresh evidence and a fresh nonce.

## Image and checks

The production image contains `cp-server`, CA certificates, and its required
runtime libraries. It runs as numeric user `65532:65532`. It contains no
OpenBao, Vault, PostgreSQL, source tree, service configuration, or secret
files.

Run the live local proof with:

```sh
sh scripts/test-integration.sh
```

The fleet load wrapper is separate and opt-in. It never runs from the normal
integration command:

```sh
RUN_FLEET_LOAD=1 FLEET_LOAD_PROFILE=smoke sh scripts/test-fleet-load.sh
```

The `smoke` profile proves the two-process mTLS and PostgreSQL plumbing only.
Its output is explicitly not release load evidence. The release profile is
reserved for a separately authorized 75-minute measured run:

```sh
RUN_FLEET_LOAD=1 FLEET_LOAD_PROFILE=release sh scripts/test-fleet-load.sh
```

Each opt-in run writes a bounded, redacted JSON report only in its protected
temporary test directory. The wrapper verifies it and cleanup removes it with
the temporary credentials, containers, network, volumes, and image.

The script creates short-lived PostgreSQL 17 and OpenBao credentials, masks them
in GitHub Actions, and removes its scoped containers and temporary files when
it exits. It proves the v2 mTLS path, restart durability, denied release after
revocation on a retained TLS connection, KMS and PostgreSQL outage atomicity,
one immutable binding winner under a controlled race, and a real fleet mTLS
and PostgreSQL lifecycle test. The fleet proof submits through the local CLI,
uses two mTLS runners, verifies tenant isolation and safe replay, exercises
release and reassignment after restart, completes work, cancels separate ready
work, and checks the durable single-current-lease invariant. This is local,
production-shaped evidence, not a full control-plane GA or a production
deployment validation.

## Related repositories

| Repository | Contents | Visibility |
|---|---|---|
| `Mindpool-Labs/ne-enclave` | Apache-2.0 runtime — sole source of truth for runtime code | public |
| `neuronedge.ai` | Product website and private company documentation | private |
| this repo | BSL-1.1 control plane | private (pre-release) |

Never edit runtime code here. Never re-vendor a copy of it.

# Job Intake Lifecycle

## Scope

The control plane provides durable, tenant-scoped job intake through local
administrative CLI commands. The service layer is API-neutral. PostgreSQL is
the durable store and owns job state transitions, idempotency, and leasing.

The local command surface is:

```text
job submit --tenant-id TENANT --input-file FILE
job show   --tenant-id TENANT --job-id JOB
job cancel --tenant-id TENANT --job-id JOB --reason TEXT
```

The CLI uses the protected administrative database credential. It derives
operation attribution from the authenticated database session. It does not
accept an operator identity from command input.

## Intake and idempotency

Version 1 intake documents contain a job ID, contract identity, payload digest,
profile and operation requirements, priority, optional readiness time, and a
maximum attempt count. The service validates these values before persistence.
It stores a versioned canonical fingerprint with a tenant-scoped intake key.

For one tenant and job ID, an equivalent submission returns the retained job
state. A changed submission returns a conflict. A retained intake key prevents
reuse after the main job record has been removed.

## Tenant and lifecycle rules

Every job read and write uses both the tenant ID and job ID. Submission requires
an active tenant. Query and cancellation remain available for disabled tenants
so retained state can be inspected.

Cancellation applies only to a ready job. It records the first cancellation
actor and reason. A leased job is not cancelled. Attempts are retained with
their lease, release, expiry, success, and failure outcomes until configured
database retention removes them.

Legacy terminal jobs remain queryable. Migration markers identify those rows as
version 0 and use the `legacy_migration` lifecycle reason.

## Fleet dispatch

The existing `/v1/fleet/poll` request and response contract remains unchanged.
The poll routine leases only ready version 1 jobs for the certificate-derived
tenant when the runner identity, session, contract, profile, operation, and
available capacity are eligible. A poll response contains at most the available
capacity, capped at sixteen new leases.

The control plane has no management HTTP route. It does not store, transport,
or execute payload bytes. The payload digest is intake metadata only.

## Operational boundary

The serving runtime role has no job-management right. The local management role
has execute access only to tenant-scoped database routines and has no direct job
table access. Routine errors preserve stable operator-facing outcomes such as
not found, conflict, not cancellable, unavailable, and internal failure without
exposing credentials or database details.

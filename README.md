# NeuronEdge Enclave Control Plane

This private BSL-1.1 repository contains the pre-GA control plane for
attestation-gated sealed-key release. It is not a GA product or a public
distribution.

## Implemented slice

The current key-release service has these production-shaped controls:

- Native runner mTLS. The API accepts a runner only when its client
  certificate chains to the configured runner CA.
- PostgreSQL replay protection. An attestation nonce is claimed atomically and
  remains spent until its expiry.
- An OpenBao-verified Transit backend. The service uses Transit to wrap and
  unwrap data-encryption keys with the authenticated snapshot binding.

The service has no fleet control, audit aggregation, policy authoring, evidence
export, operator authentication or UI, or high availability. These functions
are explicitly absent from this pre-GA slice.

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
| PostgreSQL URL | `/run/secrets/database-url` |
| Transit token | `/run/secrets/transit-token` |
| Transit CA bundle | `/run/secrets/transit-ca.pem` |
| API server certificate | `/run/secrets/server-cert.pem` |
| API server private key | `/run/secrets/server-key.pem` |
| Runner CA bundle | `/run/secrets/runner-ca.pem` |

Run migrations with the database URL file:

```sh
cp-server migrate --database-url-file /run/secrets/database-url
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

## Image and checks

The production image contains `cp-server`, CA certificates, and its required
runtime libraries. It runs as numeric user `65532:65532`. It contains no
OpenBao, Vault, PostgreSQL, source tree, service configuration, or secret
files.

Run the live local proof with:

```sh
sh scripts/test-integration.sh
```

The script creates short-lived PostgreSQL and OpenBao credentials, masks them
in GitHub Actions, and removes its scoped containers and temporary files when
it exits.

## Related repositories

| Repository | Contents | Visibility |
|---|---|---|
| `Mindpool-Labs/ne-enclave` | Apache-2.0 runtime — sole source of truth for runtime code | public |
| `neuronedge.ai` | Product website and private company documentation | private |
| this repo | BSL-1.1 control plane | private (pre-release) |

Never edit runtime code here. Never re-vendor a copy of it.

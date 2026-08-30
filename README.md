# NeuronEdge Enclave Control Plane

The BSL-1.1 control plane for [NeuronEdge Enclave](https://github.com/Mindpool-Labs/ne-enclave)
— the commercial layer above the Apache-2.0 runtime.

> **Status: incubation.** The attestation-gated sealed-key-release vertical
> slice is implemented and synthetic-tested. This repository is private and
> pre-release. No claim in this README describes a released product.
>
> What is real: `cp-attestation` delegates evidence verification to the
> Apache-2.0 runtime; `cp-kms` provides an in-process software key backend;
> and `cp-api` exposes authenticated wrap and attestation-gated release
> endpoints with replay protection. Tests cover the full synthetic round trip,
> denial cases, binding failures, authentication, and replay. Fleet control,
> persistent replay storage, production KMS backends, mTLS, gRPC, the operator
> API, and the dashboard are not implemented.

## What this is

The runtime is customer-owned execution: Firecracker microVMs, attestation,
sealed snapshots, the privacy router. It runs on the customer's hosts and is
free forever under Apache-2.0.

The control plane is what makes a fleet of those hosts operable and auditable:
runner registry and job dispatch, audit aggregation, policy authoring,
attestation policy evaluation, key management for sealed snapshots, RBAC/SSO,
compliance evidence export, and the web dashboard.

The current implemented scope is limited to the sealed-key-release path named
above. The wider fleet and operator surface remains future work.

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

## Deployment model

Self-hosted first. The control plane is designed to be deployed by the
customer, in their own VPC or air-gapped environment, as a portable artifact.
A hosted offering runs the same artifact on Mindpool-operated infrastructure.

```
        ┌──────────────────────────────────┐
        │  ne-control-plane  (BSL-1.1)     │
        │  one codebase, one artifact      │
        └───────────┬──────────────────────┘
                    │
        ┌───────────┴────────────┐
        ▼                        ▼
  customer VPC / air-gap    Mindpool-hosted
  (primary motion)          (additive channel)
```

This constraint is load-bearing: BSL only does work if customers receive and
run the code. It also rules out platform-locked primitives that cannot be
shipped to a customer.

## Release status

No public distribution is available yet. A release requires a separate
security, license, dependency-attribution, and information-boundary review.

## Related repositories

| Repository | Contents | Visibility |
|---|---|---|
| `Mindpool-Labs/ne-enclave` | Apache-2.0 runtime — sole source of truth for runtime code | public |
| `neuronedge.ai` | Product website and private company documentation | private |
| this repo | BSL-1.1 control plane | private (pre-release) |

Never edit runtime code here. Never re-vendor a copy of it.

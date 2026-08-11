# NeuronEdge Enclave Control Plane

The BSL-1.1 control plane for [NeuronEdge Enclave](https://github.com/Mindpool-Labs/ne-enclave)
— the commercial layer above the Apache-2.0 runtime.

> **Status: incubation. No product functionality is implemented.**
> This repository contains the license layer, the Rust workspace, and a
> verified seam onto the runtime's attestation verifier. It is private and
> pre-release. No claim in this README describes shipped functionality.
>
> What is real: `cp-attestation` links `ne-attestation` from the Apache-2.0
> runtime and delegates verification to it, covered by round-trip,
> untrusted-signer, and staleness tests. Everything else is a skeleton.

## What this is

The runtime is customer-owned execution: Firecracker microVMs, attestation,
sealed snapshots, the privacy router. It runs on the customer's hosts and is
free forever under Apache-2.0.

The control plane is what makes a fleet of those hosts operable and auditable:
runner registry and job dispatch, audit aggregation, policy authoring,
attestation policy evaluation, key management for sealed snapshots, RBAC/SSO,
compliance evidence export, and the web dashboard.

Scope is defined in `neuronedge.ai/docs/ARCHITECTURE.md` §18 and
`docs/PRD.md` §4.2. Those documents are private and stay in the
`neuronedge.ai` repository.

## Licensing

| | Runtime | Control plane (this repo) |
|---|---|---|
| License | Apache-2.0 | BSL-1.1 |
| Change License | — | Apache-2.0 |
| Change Date | — | Four years after each release |
| Repository | `Mindpool-Labs/ne-enclave` (public) | this repo |

BSL-1.1 permits production use, including commercial use, by anyone. The one
carve-out is offering this control plane itself to third parties as a
competing hosted service. Running it as the control plane for infrastructure
you own or operate — including on behalf of your own customers — is expressly
permitted by the Additional Use Grant in `LICENSE`.

**Change Date stamping.** The `Change Date` parameter in `LICENSE` is set to
four years from the repository's founding. Each tagged release stamps its own
Change Date at four years from that release, per PRD §9.2. The BSL text also
applies a rolling four-year conversion from first public distribution of each
version, whichever comes first.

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

## Incubation → release

This repository follows the path `ne-enclave` took:

1. **Incubate privately.** Standalone repo, real history, private remote.
   Not a subdirectory of `neuronedge.ai` — an in-tree copy becomes a mirror,
   and mirrors drift.
2. **Release by squashing.** At Phase 2 launch, an orphan commit becomes the
   founding commit of a fresh public repository:

   ```bash
   git checkout --orphan release
   git commit -m "feat: NeuronEdge Enclave control plane — ..."
   git push public release:main
   ```

   The squash is a structural guarantee that incubation history — including
   anything accidentally committed — never becomes public.
3. **Lay down the community layer immediately after**: CLA, code of conduct,
   contributing guide, trademark policy, security policy, CI.

The private incubation repo is retained afterward as the archaeology record.

## Related repositories

| Repository | Contents | Visibility |
|---|---|---|
| `Mindpool-Labs/ne-enclave` | Apache-2.0 runtime — sole source of truth for runtime code | public |
| `neuronedge.ai` | Marketing site, PRD, architecture, strategy docs | private |
| this repo | BSL-1.1 control plane | private (pre-release) |

Never edit runtime code here. Never re-vendor a copy of it.

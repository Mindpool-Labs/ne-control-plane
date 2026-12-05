# Contributing

Thank you for your interest in contributing to `ne-control-plane`.

## Developer Certificate of Origin (DCO)

Every commit must include a `Signed-off-by` trailer certifying that you have the
right to submit your contribution under the Apache License, Version 2.0:

```sh
git commit -s -m "feat(api): describe your change"
```

## Local Quality Gates

Before opening a pull request, verify:

```sh
sh scripts/check-public-boundary.sh
sh scripts/test-public-boundary.sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo-deny check
```

## Security

Do not open public issues for security vulnerabilities. See [SECURITY.md](./SECURITY.md).

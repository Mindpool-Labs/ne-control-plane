# syntax=docker/dockerfile:1
# `rust:1.95.0-slim-bookworm` and `debian:bookworm-slim`, resolved with
# `docker buildx imagetools inspect` on 2026-08-30.
FROM rust:1.95.0-slim-bookworm@sha256:d7482085ff5b415f84dba5647ae71606650bdef00db7aeb69f4b3d170c3e4082 AS builder

WORKDIR /build

# The runtime receives this trust bundle, but no package metadata or source.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

RUN cargo build --locked --release --package cp-server

# Copy the executable, trust bundle, dynamic loader, and only the dynamic
# libraries reported for this architecture. This keeps source and Cargo state
# out of the final image without hard-coding an architecture-specific path.
RUN set -eu; \
    install -d /runtime/etc/ssl/certs /runtime/usr/local/lib/cp-server; \
    install -m 0644 /etc/ssl/certs/ca-certificates.crt /runtime/etc/ssl/certs/ca-certificates.crt; \
    install -D -m 0755 target/release/cp-server /runtime/usr/local/bin/cp-server; \
    dependency_output=$(ldd target/release/cp-server); \
    printf '%s\n' "$dependency_output" \
      | awk '/=> \// { print $3 } /^\// { print $1 }' > /runtime/dependencies; \
    sort -u /runtime/dependencies -o /runtime/dependencies; \
    test -s /runtime/dependencies; \
    xargs -r -I '{}' cp -L '{}' /runtime/usr/local/lib/cp-server/ < /runtime/dependencies; \
    rm /runtime/dependencies

FROM debian:bookworm-slim@sha256:88200866dfff7ea7f5cbcb6ec7c8a701889efe6fe859fe64d6990e4b07ea4171

COPY --from=builder /runtime/ /

ENV LD_LIBRARY_PATH=/usr/local/lib/cp-server

USER 65532:65532

ENTRYPOINT ["/usr/local/bin/cp-server"]

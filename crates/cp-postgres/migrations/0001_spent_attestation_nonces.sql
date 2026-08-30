CREATE TABLE spent_attestation_nonces (
    nonce_sha256 BYTEA PRIMARY KEY,
    expires_at   BIGINT NOT NULL,
    claimed_at   BIGINT NOT NULL,
    CHECK (octet_length(nonce_sha256) = 32),
    CHECK (expires_at >= claimed_at)
);

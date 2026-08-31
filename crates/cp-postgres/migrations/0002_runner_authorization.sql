CREATE TABLE tenants (
    tenant_id TEXT PRIMARY KEY CHECK (tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'),
    state TEXT NOT NULL CHECK (state IN ('active', 'disabled')),
    created_at BIGINT NOT NULL,
    disabled_at BIGINT,
    CHECK ((state = 'disabled') = (disabled_at IS NOT NULL))
);

CREATE TABLE runners (
    runner_id TEXT PRIMARY KEY CHECK (runner_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'),
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
    state TEXT NOT NULL CHECK (state IN ('active', 'suspended', 'revoked')),
    created_at BIGINT NOT NULL,
    revoked_at BIGINT,
    UNIQUE (runner_id, tenant_id),
    CHECK ((state = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE TABLE runner_certificates (
    certificate_sha256 BYTEA PRIMARY KEY CHECK (octet_length(certificate_sha256) = 32),
    runner_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
    created_at BIGINT NOT NULL,
    revoked_at BIGINT,
    FOREIGN KEY (runner_id, tenant_id) REFERENCES runners(runner_id, tenant_id),
    CHECK ((state = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE TABLE runner_attestation_bindings (
    runner_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    provider_type TEXT NOT NULL CHECK (provider_type IN ('software', 'sev_snp')),
    identity_kind TEXT NOT NULL CHECK (identity_kind IN ('software_signer', 'sev_snp_guest', 'azure_vtpm_ak')),
    identity_sha256 BYTEA NOT NULL CHECK (octet_length(identity_sha256) = 32),
    policy_sha256 BYTEA NOT NULL CHECK (octet_length(policy_sha256) = 32),
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
    created_at BIGINT NOT NULL,
    revoked_at BIGINT,
    PRIMARY KEY (runner_id, policy_sha256, provider_type, identity_sha256),
    FOREIGN KEY (runner_id, tenant_id) REFERENCES runners(runner_id, tenant_id),
    CHECK (
        (provider_type = 'software' AND identity_kind = 'software_signer')
        OR (provider_type = 'sev_snp' AND identity_kind IN ('sev_snp_guest', 'azure_vtpm_ak'))
    ),
    CHECK ((state = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE TABLE snapshot_bindings (
    snapshot_id TEXT PRIMARY KEY CHECK (snapshot_id ~ '^[A-Za-z0-9-]{1,64}$'),
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
    runner_id TEXT NOT NULL,
    source_workspace_id TEXT NOT NULL CHECK (source_workspace_id ~ '^[A-Za-z0-9-]{1,64}$'),
    manifest_sha256 BYTEA NOT NULL CHECK (octet_length(manifest_sha256) = 32),
    policy_sha256 BYTEA NOT NULL CHECK (octet_length(policy_sha256) = 32),
    created_at BIGINT NOT NULL,
    FOREIGN KEY (runner_id, tenant_id) REFERENCES runners(runner_id, tenant_id),
    UNIQUE (snapshot_id, tenant_id)
);

CREATE TABLE restore_grants (
    grant_id TEXT PRIMARY KEY CHECK (grant_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'),
    tenant_id TEXT NOT NULL,
    runner_id TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    destination_workspace_id TEXT NOT NULL CHECK (destination_workspace_id ~ '^[A-Za-z0-9-]{1,64}$'),
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
    not_before BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    revoked_at BIGINT,
    FOREIGN KEY (runner_id, tenant_id) REFERENCES runners(runner_id, tenant_id),
    FOREIGN KEY (snapshot_id, tenant_id) REFERENCES snapshot_bindings(snapshot_id, tenant_id),
    CHECK (expires_at > not_before),
    CHECK (expires_at - not_before <= 3600),
    CHECK ((state = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE INDEX runner_certificates_active_lookup ON runner_certificates (certificate_sha256) WHERE state = 'active';
CREATE INDEX runner_attestation_bindings_active_lookup ON runner_attestation_bindings (runner_id, tenant_id, policy_sha256, provider_type, identity_kind, identity_sha256) WHERE state = 'active';
CREATE INDEX restore_grants_live_lookup ON restore_grants (snapshot_id, tenant_id, runner_id, destination_workspace_id, not_before, expires_at) WHERE state = 'active';

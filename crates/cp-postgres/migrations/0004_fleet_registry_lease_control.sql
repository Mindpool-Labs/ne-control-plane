-- Fleet registry and lease authority. PostgreSQL is the sole durable source
-- of runner identity, sessions, receipts, capacity, jobs, and leases.
DO $fleet_setup$
DECLARE
    v_schema NAME := pg_catalog.current_schema();
    v_schema_oid OID;
    v_relation RECORD;
    v_migration_role_oid OID;
    v_runtime_role_oid OID;
    v_owner_role_oid OID;
    v_recorder_oid OID;
BEGIN
    IF v_schema IS NULL
       OR v_schema IN ('pg_catalog', 'information_schema')
       OR pg_catalog.to_regnamespace(v_schema::TEXT) IS NULL THEN
        RAISE EXCEPTION 'fleet migration requires a valid application schema in search_path';
    END IF;
    v_schema_oid := pg_catalog.to_regnamespace(v_schema::TEXT);
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'cp_server_runtime')
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'cp_control_plane_owner') THEN
        RAISE EXCEPTION 'fleet migration requires the 0003 capability roles';
    END IF;

    -- Serialize the migration decision itself. A concurrent retry either sees
    -- this complete schema or fails before it changes any existing object.
    PERFORM pg_catalog.pg_advisory_xact_lock(1313165891);
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_class relation_row
        WHERE relation_row.relnamespace = v_schema_oid
          AND relation_row.relname IN ('runner_process_instances', 'runner_sessions',
              'runner_capacity_current', 'runner_poll_receipts', 'jobs', 'job_attempts')
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc function_row
        WHERE function_row.pronamespace = v_schema_oid
        AND function_row.proname IN ('cp_fleet_poll', 'cp_fleet_maintain',
              'cp_guard_job_attempt_generation', 'cp_guard_process_generation_range',
              'cp_guard_runner_session_generation', 'cp_takeover_eligible')
    ) THEN
        RAISE EXCEPTION 'fleet migration target already contains fleet objects';
    END IF;

    SELECT oid INTO v_runtime_role_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'cp_server_runtime';
    SELECT oid INTO v_owner_role_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'cp_control_plane_owner';
    SELECT oid INTO v_migration_role_oid
    FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles role_row
        WHERE role_row.oid IN (v_runtime_role_oid, v_owner_role_oid)
          AND (role_row.rolcanlogin OR role_row.rolsuper OR role_row.rolcreatedb
               OR role_row.rolcreaterole OR role_row.rolreplication
               OR role_row.rolbypassrls OR role_row.rolinherit)
    ) THEN
        RAISE EXCEPTION 'fleet migration requires exact 0003 capability baseline';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members membership
        -- A capability role must not inherit from any parent role. Child
        -- migration and serving logins inherit the capability roles and are
        -- the documented 0003 topology.
        WHERE membership.member IN (v_runtime_role_oid, v_owner_role_oid)
    ) THEN
        RAISE EXCEPTION 'fleet migration requires exact 0003 capability baseline';
    END IF;

    -- 0004 extends the exact 0003 capability footprint.  It never repairs
    -- drift: all role, membership, database, schema, ACL, ownership, and
    -- default-ACL checks happen before any 0004 DDL or grant transition.
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_database database_row
        LEFT JOIN LATERAL pg_catalog.aclexplode(database_row.datacl) privilege ON TRUE
        WHERE database_row.datname = pg_catalog.current_database()
          AND (database_row.datdba IN (v_runtime_role_oid, v_owner_role_oid)
               OR privilege.grantee IN (v_runtime_role_oid, v_owner_role_oid))
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace schema_row
        WHERE schema_row.oid = v_schema_oid
          AND schema_row.nspowner NOT IN (v_runtime_role_oid, v_owner_role_oid)
          AND pg_catalog.has_schema_privilege(v_runtime_role_oid, schema_row.oid, 'USAGE')
          AND NOT pg_catalog.has_schema_privilege(v_runtime_role_oid, schema_row.oid, 'CREATE')
          AND pg_catalog.has_schema_privilege(v_owner_role_oid, schema_row.oid, 'USAGE')
          AND NOT pg_catalog.has_schema_privilege(v_owner_role_oid, schema_row.oid, 'CREATE')
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace schema_row
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(schema_row.nspacl, pg_catalog.acldefault('n', schema_row.nspowner))
        ) privilege
        WHERE schema_row.oid = v_schema_oid
          AND privilege.grantee = v_runtime_role_oid
          AND privilege.privilege_type = 'USAGE'
          AND NOT privilege.is_grantable
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace schema_row
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(schema_row.nspacl, pg_catalog.acldefault('n', schema_row.nspowner))
        ) privilege
        WHERE schema_row.oid = v_schema_oid
          AND privilege.grantee = v_owner_role_oid
          AND privilege.privilege_type = 'USAGE'
          AND NOT privilege.is_grantable
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace schema_row
        CROSS JOIN LATERAL pg_catalog.aclexplode(schema_row.nspacl) privilege
        WHERE schema_row.oid = v_schema_oid
          AND NOT (
              (privilege.grantee = schema_row.nspowner
               AND privilege.privilege_type IN ('USAGE', 'CREATE')
               AND NOT privilege.is_grantable)
              OR (privilege.grantee = v_runtime_role_oid
               AND privilege.privilege_type = 'USAGE' AND NOT privilege.is_grantable)
              OR (privilege.grantee = v_owner_role_oid
                  AND privilege.privilege_type = 'USAGE' AND NOT privilege.is_grantable)
              OR (privilege.grantee = 0
                  AND privilege.privilege_type = 'USAGE' AND NOT privilege.is_grantable)
          )
    ) THEN
        RAISE EXCEPTION 'fleet migration requires exact 0003 capability baseline';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_default_acl default_acl
        LEFT JOIN LATERAL pg_catalog.aclexplode(default_acl.defaclacl) privilege ON TRUE
        WHERE default_acl.defaclnamespace IN (0, v_schema_oid)
          AND (
              default_acl.defaclrole IN (v_runtime_role_oid, v_owner_role_oid)
              OR privilege.grantee IN (v_runtime_role_oid, v_owner_role_oid)
              OR (default_acl.defaclrole = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER)
                  AND default_acl.defaclobjtype IN ('r', 'S', 'f'))
          )
    ) THEN
        RAISE EXCEPTION 'fleet migration requires exact 0003 capability baseline';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_class relation_row
        WHERE relation_row.relnamespace = v_schema_oid
          AND relation_row.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
          AND (relation_row.relkind <> 'r'
               OR relation_row.relname NOT IN ('_sqlx_migrations', 'tenants', 'runners',
                   'runner_certificates', 'runner_attestation_bindings', 'snapshot_bindings',
                   'restore_grants', 'spent_attestation_nonces'))
    ) OR (
        SELECT count(*) FROM pg_catalog.pg_class relation_row
        WHERE relation_row.relnamespace = v_schema_oid AND relation_row.relkind = 'r'
    ) <> 8
    OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class relation_row
        WHERE relation_row.relnamespace = v_schema_oid
          AND relation_row.relkind = 'r'
          AND relation_row.relowner <> v_migration_role_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class relation_row
        CROSS JOIN LATERAL pg_catalog.aclexplode(relation_row.relacl) privilege
        WHERE relation_row.relnamespace = v_schema_oid AND relation_row.relkind = 'r'
          AND NOT (
              (privilege.grantee = relation_row.relowner AND NOT privilege.is_grantable
               AND privilege.privilege_type IN (
                   'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'))
              OR (privilege.grantee = v_runtime_role_oid AND NOT privilege.is_grantable AND (
                  (privilege.privilege_type = 'SELECT' AND relation_row.relname IN (
                      '_sqlx_migrations', 'tenants', 'runners', 'runner_certificates',
                      'runner_attestation_bindings', 'snapshot_bindings', 'restore_grants',
                      'spent_attestation_nonces'))
                  OR (privilege.privilege_type IN ('INSERT', 'UPDATE', 'DELETE')
                      AND relation_row.relname = 'spent_attestation_nonces')
              ))
              OR (privilege.grantee = v_owner_role_oid AND NOT privilege.is_grantable AND (
                  (privilege.privilege_type IN ('SELECT', 'UPDATE') AND relation_row.relname IN (
                      'tenants', 'runners', 'runner_certificates', 'runner_attestation_bindings',
                      'snapshot_bindings'))
                  OR (privilege.privilege_type = 'INSERT' AND relation_row.relname = 'snapshot_bindings')
              ))
          )
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_class relation_row
        WHERE relation_row.relnamespace = v_schema_oid AND relation_row.relkind = 'r'
          AND (
              pg_catalog.has_table_privilege(v_runtime_role_oid, relation_row.oid, 'SELECT')
                  <> (relation_row.relname IN ('_sqlx_migrations', 'tenants', 'runners',
                      'runner_certificates', 'runner_attestation_bindings', 'snapshot_bindings',
                      'restore_grants', 'spent_attestation_nonces'))
              OR pg_catalog.has_table_privilege(v_runtime_role_oid, relation_row.oid, 'INSERT')
                  <> (relation_row.relname = 'spent_attestation_nonces')
              OR pg_catalog.has_table_privilege(v_runtime_role_oid, relation_row.oid, 'UPDATE')
                  <> (relation_row.relname = 'spent_attestation_nonces')
              OR pg_catalog.has_table_privilege(v_runtime_role_oid, relation_row.oid, 'DELETE')
                  <> (relation_row.relname = 'spent_attestation_nonces')
              OR pg_catalog.has_table_privilege(v_runtime_role_oid, relation_row.oid, 'TRUNCATE')
              OR pg_catalog.has_table_privilege(v_runtime_role_oid, relation_row.oid, 'REFERENCES')
              OR pg_catalog.has_table_privilege(v_runtime_role_oid, relation_row.oid, 'TRIGGER')
              OR pg_catalog.has_table_privilege(v_owner_role_oid, relation_row.oid, 'SELECT')
                  <> (relation_row.relname IN ('tenants', 'runners', 'runner_certificates',
                      'runner_attestation_bindings', 'snapshot_bindings'))
              OR pg_catalog.has_table_privilege(v_owner_role_oid, relation_row.oid, 'UPDATE')
                  <> (relation_row.relname IN ('tenants', 'runners', 'runner_certificates',
                      'runner_attestation_bindings', 'snapshot_bindings'))
              OR pg_catalog.has_table_privilege(v_owner_role_oid, relation_row.oid, 'INSERT')
                  <> (relation_row.relname = 'snapshot_bindings')
              OR pg_catalog.has_table_privilege(v_owner_role_oid, relation_row.oid, 'DELETE')
              OR pg_catalog.has_table_privilege(v_owner_role_oid, relation_row.oid, 'TRUNCATE')
              OR pg_catalog.has_table_privilege(v_owner_role_oid, relation_row.oid, 'REFERENCES')
              OR pg_catalog.has_table_privilege(v_owner_role_oid, relation_row.oid, 'TRIGGER')
          )
    ) THEN
        RAISE EXCEPTION 'fleet migration requires exact 0003 capability baseline';
    END IF;
    SELECT pg_catalog.to_regprocedure(
        pg_catalog.format(
            '%I.cp_record_snapshot_binding(text,text,text,bytea,text,bytea,bytea,bigint)',
            v_schema
        )
    ) INTO v_recorder_oid;
    IF v_recorder_oid IS NULL
       OR EXISTS (
           SELECT 1 FROM pg_catalog.pg_proc function_row
           WHERE function_row.pronamespace = v_schema_oid
             AND function_row.oid <> v_recorder_oid
       )
       OR NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_proc function_row
           WHERE function_row.oid = v_recorder_oid
             AND function_row.proowner = v_owner_role_oid
             AND function_row.prosecdef
             AND pg_catalog.has_function_privilege(v_runtime_role_oid, function_row.oid, 'EXECUTE')
             AND pg_catalog.has_function_privilege(v_owner_role_oid, function_row.oid, 'EXECUTE')
       )
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_proc function_row
           CROSS JOIN LATERAL pg_catalog.aclexplode(
               COALESCE(function_row.proacl, pg_catalog.acldefault('f', function_row.proowner))
           ) privilege
           WHERE function_row.oid = v_recorder_oid
             AND (
                 privilege.grantee = 0
                 OR privilege.grantee NOT IN (v_runtime_role_oid, v_owner_role_oid)
                 OR privilege.privilege_type <> 'EXECUTE'
                 OR (privilege.grantee = v_runtime_role_oid AND privilege.is_grantable)
             )
       ) THEN
        RAISE EXCEPTION 'fleet migration requires exact 0003 capability baseline';
    END IF;
    -- This is the only temporary schema CREATE grant. It is required for the
    -- ownership transfer below and is revoked before this transaction commits.
    EXECUTE pg_catalog.format('GRANT USAGE, CREATE ON SCHEMA %I TO cp_control_plane_owner', v_schema);

    EXECUTE pg_catalog.format(
        'ALTER TABLE %1$I.runners DROP CONSTRAINT runners_state_check;
         ALTER TABLE %1$I.runners ADD CONSTRAINT runners_state_check
         CHECK (state IN (''active'', ''draining'', ''suspended'', ''revoked''))',
        v_schema
    );

    EXECUTE pg_catalog.format($fleet_tables$
CREATE TABLE %1$I.runner_process_instances (
    tenant_id TEXT NOT NULL,
    runner_id TEXT NOT NULL,
    process_instance_id UUID NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL,
    first_session_generation BIGINT NOT NULL CHECK (first_session_generation > 0),
    last_session_generation BIGINT NOT NULL CHECK (last_session_generation >= first_session_generation),
    closed_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, runner_id, process_instance_id),
    FOREIGN KEY (runner_id, tenant_id) REFERENCES %1$I.runners(runner_id, tenant_id) ON DELETE RESTRICT
);

CREATE TABLE %1$I.runner_sessions (
    tenant_id TEXT NOT NULL,
    runner_id TEXT NOT NULL,
    process_instance_id UUID NOT NULL,
    session_id UUID NOT NULL,
    session_generation BIGINT NOT NULL CHECK (session_generation > 0),
    last_sequence BIGINT NOT NULL CHECK (last_sequence > 0),
    opened_at TIMESTAMPTZ NOT NULL,
    closed_at TIMESTAMPTZ,
    close_reason TEXT,
    PRIMARY KEY (tenant_id, runner_id, session_id),
    UNIQUE (tenant_id, runner_id, session_generation),
    UNIQUE (tenant_id, runner_id, session_id, session_generation),
    FOREIGN KEY (tenant_id, runner_id, process_instance_id)
        REFERENCES %1$I.runner_process_instances(tenant_id, runner_id, process_instance_id) ON DELETE RESTRICT,
    CHECK ((closed_at IS NULL) = (close_reason IS NULL)),
    CHECK (closed_at IS NULL OR closed_at >= opened_at)
);
CREATE UNIQUE INDEX runner_sessions_one_open_per_runner
    ON %1$I.runner_sessions (tenant_id, runner_id) WHERE closed_at IS NULL;
CREATE INDEX runner_sessions_current_lookup
    ON %1$I.runner_sessions (tenant_id, runner_id, session_generation DESC) WHERE closed_at IS NULL;
CREATE INDEX runner_sessions_cleanup_lookup
    ON %1$I.runner_sessions (closed_at) WHERE closed_at IS NOT NULL;

CREATE TABLE %1$I.runner_capacity_current (
    tenant_id TEXT NOT NULL,
    runner_id TEXT NOT NULL,
    session_id UUID NOT NULL,
    session_generation BIGINT NOT NULL CHECK (session_generation > 0),
    accepted_at TIMESTAMPTZ NOT NULL,
    revision BIGINT NOT NULL CHECK (revision >= 0),
    configured_workspace_ceiling INTEGER NOT NULL CHECK (configured_workspace_ceiling BETWEEN 0 AND 1000000),
    registered_workspaces INTEGER NOT NULL CHECK (registered_workspaces BETWEEN 0 AND 1000000),
    resident_workspaces INTEGER NOT NULL CHECK (resident_workspaces BETWEEN 0 AND 1000000),
    runnable_workspaces INTEGER NOT NULL CHECK (runnable_workspaces BETWEEN 0 AND 1000000),
    allocated_cpu_millicores BIGINT NOT NULL CHECK (allocated_cpu_millicores BETWEEN 0 AND 1000000000),
    allocated_memory_bytes BIGINT NOT NULL CHECK (allocated_memory_bytes BETWEEN 0 AND 1125899906842624),
    warm_pool_reserved_slots INTEGER NOT NULL CHECK (warm_pool_reserved_slots BETWEEN 0 AND 1000000),
    profiles JSONB NOT NULL CHECK (jsonb_typeof(profiles) = 'array'),
    operations JSONB NOT NULL CHECK (jsonb_typeof(operations) = 'array'),
    PRIMARY KEY (tenant_id, runner_id),
    FOREIGN KEY (tenant_id, runner_id, session_id, session_generation)
        REFERENCES %1$I.runner_sessions(tenant_id, runner_id, session_id, session_generation) ON DELETE RESTRICT,
    CHECK (runnable_workspaces <= registered_workspaces),
    CHECK (registered_workspaces <= resident_workspaces),
    CHECK (registered_workspaces + warm_pool_reserved_slots <= configured_workspace_ceiling)
);
CREATE INDEX runner_capacity_current_accepted_lookup
    ON %1$I.runner_capacity_current (accepted_at);

CREATE TABLE %1$I.runner_poll_receipts (
    tenant_id TEXT NOT NULL,
    runner_id TEXT NOT NULL,
    process_instance_id UUID NOT NULL,
    request_id UUID NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence > 0),
    request_sha256 BYTEA NOT NULL CHECK (octet_length(request_sha256) = 32),
    result_core JSONB NOT NULL,
    accepted_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, runner_id, process_instance_id, request_id),
    FOREIGN KEY (tenant_id, runner_id, process_instance_id)
        REFERENCES %1$I.runner_process_instances(tenant_id, runner_id, process_instance_id) ON DELETE RESTRICT,
    CHECK (expires_at > accepted_at)
);
CREATE INDEX runner_poll_receipts_expiry_lookup ON %1$I.runner_poll_receipts (expires_at);

CREATE TABLE %1$I.jobs (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL CHECK (job_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'),
    contract_id TEXT NOT NULL CHECK (contract_id ~ '^[a-z][a-z0-9._-]{0,63}$'),
    contract_version TEXT NOT NULL CHECK (length(contract_version) BETWEEN 1 AND 32),
    payload_sha256 BYTEA NOT NULL CHECK (octet_length(payload_sha256) = 32),
    required_slots INTEGER NOT NULL CHECK (required_slots = 1),
    priority INTEGER NOT NULL,
    ready_at TIMESTAMPTZ NOT NULL,
    max_attempts INTEGER NOT NULL CHECK (max_attempts BETWEEN 1 AND 16),
    state TEXT NOT NULL CHECK (state IN ('ready', 'leased', 'succeeded', 'failed_terminal', 'dead_letter', 'cancelled')),
    closed_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, job_id),
    FOREIGN KEY (tenant_id) REFERENCES %1$I.tenants(tenant_id) ON DELETE RESTRICT,
    CHECK ((state IN ('ready', 'leased')) = (closed_at IS NULL))
);
CREATE INDEX jobs_ready_lookup ON %1$I.jobs (tenant_id, priority DESC, ready_at, job_id)
    WHERE state = 'ready';
CREATE INDEX jobs_cleanup_lookup ON %1$I.jobs (closed_at) WHERE closed_at IS NOT NULL;

CREATE TABLE %1$I.job_attempts (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    session_id UUID NOT NULL,
    runner_id TEXT NOT NULL,
    lease_id UUID NOT NULL,
    attempt_generation INTEGER NOT NULL CHECK (attempt_generation > 0),
    leased_at TIMESTAMPTZ NOT NULL,
    lease_expires_at TIMESTAMPTZ NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('leased', 'released', 'succeeded', 'failed_retryable', 'failed_terminal', 'expired')),
    closed_at TIMESTAMPTZ,
    terminal_result_code TEXT,
    cpu_milliseconds BIGINT,
    output_bytes BIGINT,
    PRIMARY KEY (tenant_id, job_id, attempt_generation),
    UNIQUE (lease_id),
    FOREIGN KEY (tenant_id, job_id) REFERENCES %1$I.jobs(tenant_id, job_id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, runner_id, session_id) REFERENCES %1$I.runner_sessions(tenant_id, runner_id, session_id) ON DELETE RESTRICT,
    CHECK (lease_expires_at > leased_at),
    CHECK ((state = 'leased') = (closed_at IS NULL)),
    CHECK ((state IN ('succeeded', 'failed_retryable', 'failed_terminal')) = (terminal_result_code IS NOT NULL)),
    CHECK ((terminal_result_code IS NULL) OR terminal_result_code ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    CHECK (cpu_milliseconds IS NULL OR cpu_milliseconds >= 0),
    CHECK (output_bytes IS NULL OR output_bytes >= 0)
);
CREATE UNIQUE INDEX job_attempts_one_leased_per_job
    ON %1$I.job_attempts (tenant_id, job_id) WHERE state = 'leased';
CREATE INDEX job_attempts_live_lookup
    ON %1$I.job_attempts (lease_expires_at, tenant_id, job_id) WHERE state = 'leased';
CREATE INDEX job_attempts_cleanup_lookup
    ON %1$I.job_attempts (closed_at) WHERE closed_at IS NOT NULL;
$fleet_tables$, v_schema);

    EXECUTE pg_catalog.format($fleet_guards$
CREATE FUNCTION %1$I.cp_guard_job_attempt_generation()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $guard$
DECLARE
    v_expected_generation INTEGER;
BEGIN
    SELECT COALESCE(MAX(a.attempt_generation), 0) + 1
    INTO v_expected_generation
    FROM %1$I.job_attempts a
    WHERE a.tenant_id = NEW.tenant_id AND a.job_id = NEW.job_id;
    IF NEW.attempt_generation <> v_expected_generation THEN
        RAISE EXCEPTION 'attempt generation must be contiguous';
    END IF;
    RETURN NEW;
END
$guard$;

CREATE TRIGGER job_attempts_generation_contiguous
BEFORE INSERT ON %1$I.job_attempts
FOR EACH ROW EXECUTE FUNCTION %1$I.cp_guard_job_attempt_generation();

CREATE FUNCTION %1$I.cp_guard_process_generation_range()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $guard$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.closed_at IS NOT NULL THEN
            RAISE EXCEPTION 'closed process tombstone cannot be deleted';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.closed_at IS NOT NULL
       AND (NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
            OR NEW.runner_id IS DISTINCT FROM OLD.runner_id
            OR NEW.process_instance_id IS DISTINCT FROM OLD.process_instance_id
            OR NEW.first_seen_at IS DISTINCT FROM OLD.first_seen_at
            OR NEW.first_session_generation IS DISTINCT FROM OLD.first_session_generation
            OR NEW.last_session_generation IS DISTINCT FROM OLD.last_session_generation
            OR NEW.closed_at IS DISTINCT FROM OLD.closed_at) THEN
        RAISE EXCEPTION 'closed process tombstone cannot be reopened or rewritten';
    END IF;
    IF NEW.first_session_generation <> OLD.first_session_generation
       OR NEW.last_session_generation < OLD.last_session_generation THEN
        RAISE EXCEPTION 'process generation range cannot decrease';
    END IF;
    RETURN NEW;
END
$guard$;

CREATE TRIGGER runner_process_instances_generation_monotonic
BEFORE UPDATE OR DELETE ON %1$I.runner_process_instances
FOR EACH ROW EXECUTE FUNCTION %1$I.cp_guard_process_generation_range();

CREATE FUNCTION %1$I.cp_guard_runner_session_generation()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $guard$
DECLARE
    v_first_generation BIGINT;
    v_last_generation BIGINT;
BEGIN
    SELECT process.first_session_generation, process.last_session_generation
    INTO v_first_generation, v_last_generation
    FROM %1$I.runner_process_instances process
    WHERE process.tenant_id = NEW.tenant_id
      AND process.runner_id = NEW.runner_id
      AND process.process_instance_id = NEW.process_instance_id;
    IF NOT FOUND
       OR NEW.session_generation < v_first_generation
       OR NEW.session_generation > v_last_generation THEN
        RAISE EXCEPTION 'session generation is outside process tombstone range';
    END IF;
    RETURN NEW;
END
$guard$;

CREATE TRIGGER runner_sessions_generation_in_process_range
BEFORE INSERT OR UPDATE ON %1$I.runner_sessions
FOR EACH ROW EXECUTE FUNCTION %1$I.cp_guard_runner_session_generation();
$fleet_guards$, v_schema);

    EXECUTE pg_catalog.format($takeover_eligibility$
CREATE FUNCTION %1$I.cp_takeover_eligible(
    p_opened_at TIMESTAMPTZ,
    p_authoritative_now TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE SQL
SECURITY DEFINER
SET search_path = pg_catalog
AS $body$
    SELECT $2 >= $1 + pg_catalog.make_interval(secs => 5)
$body$
$takeover_eligibility$, v_schema);

    EXECUTE pg_catalog.format($fleet_poll$
CREATE FUNCTION %1$I.cp_fleet_poll(
    p_certificate_sha256 BYTEA,
    p_request_sha256 BYTEA,
    p_request JSONB,
    p_poll_delay_ms INTEGER,
    p_lease_duration_ms INTEGER,
    p_receipt_retention_seconds BIGINT
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $body$
DECLARE
    v_tenant_id TEXT;
    v_runner_id TEXT;
    v_tenant_state TEXT;
    v_runner_state TEXT;
    v_certificate_state TEXT;
    v_runner_suspended BOOLEAN := false;
    v_process_id UUID;
    v_request_id UUID;
    v_sequence BIGINT;
    v_session_id UUID;
    v_session_generation BIGINT;
    v_last_sequence BIGINT;
    v_requested_session_id UUID;
    v_requested_session_generation BIGINT;
    v_process_last_generation BIGINT;
    v_process_closed_at TIMESTAMPTZ;
    v_current_process_id UUID;
    v_current_session_opened_at TIMESTAMPTZ;
    v_process_exists BOOLEAN := false;
    v_receipt_exists BOOLEAN := false;
    v_existing_digest BYTEA;
    v_existing_result JSONB;
    v_replay_lease RECORD;
    v_replay_obsolete BOOLEAN := false;
    v_now TIMESTAMPTZ;
    v_result JSONB;
    v_candidate RECORD;
    v_candidate_job_ids TEXT[] := ARRAY[]::TEXT[];
    v_recovery_lease_ids UUID[] := ARRAY[]::UUID[];
    v_recovery_leader BOOLEAN := false;
    v_report RECORD;
    v_attempt RECORD;
    v_report_job_id TEXT;
    v_report_lease_id UUID;
    v_report_generation INTEGER;
    v_operation RECORD;
    v_operation_job_id TEXT;
    v_operation_lease_id UUID;
    v_operation_generation INTEGER;
    v_expired RECORD;
    v_expired_leases INTEGER := 0;
    v_expired_rows INTEGER;
    v_assigned_leases INTEGER := 0;
    v_renewed_leases INTEGER := 0;
    v_released_leases INTEGER := 0;
    v_completed_leases INTEGER := 0;
    v_effect_rows INTEGER;
    v_lease_id UUID;
    v_attempt_generation INTEGER;
    v_lease_interval INTERVAL;
    v_leases JSONB := '[]'::JSONB;
BEGIN
    PERFORM pg_catalog.set_config('lock_timeout', '250ms', true);
    PERFORM pg_catalog.set_config('statement_timeout', '2s', true);
    IF p_certificate_sha256 IS NULL
       OR p_request_sha256 IS NULL
       OR p_request IS NULL
       OR p_poll_delay_ms IS NULL
       OR p_lease_duration_ms IS NULL
       OR p_receipt_retention_seconds IS NULL
       OR pg_catalog.octet_length(p_certificate_sha256) <> 32
       OR pg_catalog.octet_length(p_request_sha256) <> 32
       OR p_poll_delay_ms NOT BETWEEN 5000 AND 60000
       OR p_lease_duration_ms < 3::BIGINT * p_poll_delay_ms
       OR p_lease_duration_ms > 86400000
       OR p_receipt_retention_seconds NOT BETWEEN 600 AND 31536000
       OR pg_catalog.jsonb_typeof(p_request) <> 'object' THEN
        RETURN pg_catalog.jsonb_build_object('status', 'invalid_input');
    END IF;
    v_lease_interval := p_lease_duration_ms * INTERVAL '1 millisecond';

    -- The unlocked fingerprint lookup identifies the lock targets only. It is
    -- never an authorization decision and request JSON cannot choose identity.
    SELECT tenant_id, runner_id INTO v_tenant_id, v_runner_id
    FROM %1$I.runner_certificates
    WHERE certificate_sha256 = p_certificate_sha256;
    IF NOT FOUND THEN
        RETURN pg_catalog.jsonb_build_object('status', 'lifecycle_denied');
    END IF;

    -- Fixed authorization lock prefix: tenant share, runner update,
    -- certificate share. Re-read lifecycle state from every locked row.
    SELECT state INTO v_tenant_state FROM %1$I.tenants
    WHERE tenant_id = v_tenant_id FOR SHARE;
    SELECT state INTO v_runner_state FROM %1$I.runners
    WHERE tenant_id = v_tenant_id AND runner_id = v_runner_id FOR UPDATE;
    SELECT state INTO v_certificate_state FROM %1$I.runner_certificates
    WHERE certificate_sha256 = p_certificate_sha256
      AND tenant_id = v_tenant_id AND runner_id = v_runner_id FOR SHARE;
    IF v_tenant_state = 'active'
       AND v_certificate_state = 'active'
       AND v_runner_state = 'suspended' THEN
        v_runner_suspended := true;
    ELSIF v_tenant_state IS DISTINCT FROM 'active'
       OR v_certificate_state IS DISTINCT FROM 'active'
       OR v_runner_state IS DISTINCT FROM 'active' THEN
        RETURN pg_catalog.jsonb_build_object('status', 'lifecycle_denied');
    END IF;

    BEGIN
        v_process_id := (p_request ->> 'process_instance_id')::UUID;
        v_request_id := (p_request ->> 'request_id')::UUID;
        v_sequence := (p_request ->> 'sequence')::BIGINT;
        IF p_request -> 'session' IS NOT NULL AND p_request -> 'session' <> 'null'::JSONB THEN
            v_requested_session_id := (p_request -> 'session' ->> 'session_id')::UUID;
            v_requested_session_generation := (p_request -> 'session' ->> 'generation')::BIGINT;
        END IF;
    EXCEPTION WHEN invalid_text_representation THEN
        RETURN pg_catalog.jsonb_build_object('status', 'invalid_input');
    END;
    IF v_process_id IS NULL OR v_request_id IS NULL OR v_sequence <= 0
       OR pg_catalog.jsonb_typeof(p_request -> 'capacity') <> 'object'
       OR pg_catalog.jsonb_typeof(p_request -> 'supported_contracts') <> 'array'
       OR pg_catalog.jsonb_typeof(p_request -> 'renewals') <> 'array'
       OR pg_catalog.jsonb_typeof(p_request -> 'releases') <> 'array'
       OR pg_catalog.jsonb_typeof(p_request -> 'terminal_reports') <> 'array'
       OR pg_catalog.jsonb_array_length(p_request -> 'supported_contracts') > 32
       OR pg_catalog.jsonb_array_length(p_request -> 'renewals')
          + pg_catalog.jsonb_array_length(p_request -> 'releases')
          + pg_catalog.jsonb_array_length(p_request -> 'terminal_reports') > 64 THEN
        RETURN pg_catalog.jsonb_build_object('status', 'invalid_input');
    END IF;
    IF EXISTS (
        SELECT 1
        FROM (
            SELECT value ->> 'job_id' AS job_id,
                   (value ->> 'attempt_generation')::INTEGER AS attempt_generation
            FROM pg_catalog.jsonb_array_elements(p_request -> 'renewals')
            UNION ALL
            SELECT value ->> 'job_id', (value ->> 'attempt_generation')::INTEGER
            FROM pg_catalog.jsonb_array_elements(p_request -> 'releases')
            UNION ALL
            SELECT value ->> 'job_id', (value ->> 'attempt_generation')::INTEGER
            FROM pg_catalog.jsonb_array_elements(p_request -> 'terminal_reports')
        ) operation
        GROUP BY job_id, attempt_generation
        HAVING pg_catalog.count(*) > 1
    ) THEN
        RAISE EXCEPTION 'duplicate lease operation';
    END IF;
    IF p_request -> 'session' IS NOT NULL AND p_request -> 'session' <> 'null'::JSONB
       AND (pg_catalog.jsonb_typeof(p_request -> 'session') <> 'object'
            OR v_requested_session_id IS NULL OR v_requested_session_generation IS NULL
            OR v_requested_session_generation <= 0) THEN
        RETURN pg_catalog.jsonb_build_object('status', 'invalid_input');
    END IF;

    -- Later decision locks are deterministic: process, current session, then
    -- receipt. One PostgreSQL clock value is captured only after these locks.
    SELECT last_session_generation, closed_at
    INTO v_process_last_generation, v_process_closed_at
    FROM %1$I.runner_process_instances
    WHERE tenant_id = v_tenant_id AND runner_id = v_runner_id
      AND process_instance_id = v_process_id FOR UPDATE;
    v_process_exists := FOUND;
    SELECT session_id, session_generation, last_sequence, process_instance_id, opened_at
    INTO v_session_id, v_session_generation, v_last_sequence, v_current_process_id, v_current_session_opened_at
    FROM %1$I.runner_sessions
    WHERE tenant_id = v_tenant_id AND runner_id = v_runner_id AND closed_at IS NULL
    ORDER BY session_generation DESC FOR UPDATE;
    SELECT request_sha256, result_core INTO v_existing_digest, v_existing_result
    FROM %1$I.runner_poll_receipts
    WHERE tenant_id = v_tenant_id AND runner_id = v_runner_id
      AND process_instance_id = v_process_id AND request_id = v_request_id FOR UPDATE;
    v_receipt_exists := FOUND;
    IF v_runner_suspended THEN
        IF NOT v_receipt_exists THEN
            RETURN pg_catalog.jsonb_build_object('status', 'lifecycle_denied');
        END IF;
        IF v_existing_digest <> p_request_sha256 THEN
            RETURN pg_catalog.jsonb_build_object('status', 'request_conflict');
        END IF;
        v_now := pg_catalog.clock_timestamp();
        RETURN v_existing_result || pg_catalog.jsonb_build_object(
            'server_time_unix_ms', pg_catalog.floor(pg_catalog.date_part('epoch', v_now) * 1000)::BIGINT,
            'replay_status', 'suspended_ack', 'leases', '[]'::JSONB
        );
    END IF;
    IF v_process_exists AND v_process_closed_at IS NOT NULL THEN
        RETURN pg_catalog.jsonb_build_object('status', 'session_fenced');
    END IF;
    IF v_receipt_exists THEN
        IF v_existing_digest <> p_request_sha256 THEN
            RETURN pg_catalog.jsonb_build_object('status', 'request_conflict');
        END IF;
        FOR v_replay_lease IN
            SELECT value
            FROM pg_catalog.jsonb_array_elements(v_existing_result -> 'leases') value
            ORDER BY value ->> 'lease_id'
        LOOP
            BEGIN
                v_operation_lease_id := (v_replay_lease.value ->> 'lease_id')::UUID;
            EXCEPTION WHEN invalid_text_representation THEN
                v_replay_obsolete := true;
                CONTINUE;
            END;
            SELECT a.state, a.lease_expires_at INTO v_attempt
            FROM %1$I.job_attempts a
            WHERE a.lease_id = v_operation_lease_id
            FOR UPDATE;
            IF NOT FOUND THEN
                v_replay_obsolete := true;
            END IF;
        END LOOP;
        v_now := pg_catalog.clock_timestamp();
        FOR v_replay_lease IN
            SELECT value
            FROM pg_catalog.jsonb_array_elements(v_existing_result -> 'leases') value
            ORDER BY value ->> 'lease_id'
        LOOP
            BEGIN
                v_operation_lease_id := (v_replay_lease.value ->> 'lease_id')::UUID;
            EXCEPTION WHEN invalid_text_representation THEN
                v_replay_obsolete := true;
                CONTINUE;
            END;
            SELECT a.state, a.lease_expires_at INTO v_attempt
            FROM %1$I.job_attempts a
            WHERE a.lease_id = v_operation_lease_id;
            IF NOT FOUND OR v_attempt.state <> 'leased' OR v_attempt.lease_expires_at <= v_now THEN
                v_replay_obsolete := true;
            END IF;
        END LOOP;
        IF v_replay_obsolete THEN
            RETURN v_existing_result || pg_catalog.jsonb_build_object(
                'server_time_unix_ms', pg_catalog.floor(pg_catalog.date_part('epoch', v_now) * 1000)::BIGINT,
                'replay_status', 'receipt_obsolete', 'leases', '[]'::JSONB
            );
        END IF;
        RETURN v_existing_result || pg_catalog.jsonb_build_object(
            'server_time_unix_ms', pg_catalog.floor(pg_catalog.date_part('epoch', v_now) * 1000)::BIGINT,
            'replay_status', 'replayed'
        );
    END IF;

    -- Validate and lock every requested lease mutation before the one call
    -- timestamp. The UNION provides one stable tenant/job/attempt lock order
    -- across renewals, releases, and terminal reports.
    FOR v_operation IN
        SELECT operation_kind, value
        FROM (
            SELECT 'renewal'::TEXT AS operation_kind, value
            FROM pg_catalog.jsonb_array_elements(p_request -> 'renewals') value
            UNION ALL
            SELECT 'release'::TEXT, value
            FROM pg_catalog.jsonb_array_elements(p_request -> 'releases') value
            UNION ALL
            SELECT 'terminal_report'::TEXT, value
            FROM pg_catalog.jsonb_array_elements(p_request -> 'terminal_reports') value
        ) operation
        ORDER BY value ->> 'job_id', (value ->> 'attempt_generation')::INTEGER, operation_kind
    LOOP
        BEGIN
            v_operation_job_id := v_operation.value ->> 'job_id';
            v_operation_lease_id := (v_operation.value ->> 'lease_id')::UUID;
            v_operation_generation := (v_operation.value ->> 'attempt_generation')::INTEGER;
        EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
            RAISE EXCEPTION 'invalid lease operation';
        END;
        IF v_operation_job_id IS NULL OR v_operation_lease_id IS NULL OR v_operation_generation <= 0 THEN
            RAISE EXCEPTION 'invalid lease operation';
        END IF;
        IF v_operation.operation_kind = 'terminal_report' THEN
            BEGIN
                IF v_operation.value ->> 'outcome' NOT IN ('succeeded', 'failed_retryable', 'failed_terminal')
                   OR v_operation.value ->> 'result_code' !~ '^[A-Z][A-Z0-9_]{0,63}$'
                   OR (v_operation.value ->> 'cpu_milliseconds')::BIGINT < 0
                   OR (v_operation.value ->> 'output_bytes')::BIGINT < 0 THEN
                    RAISE EXCEPTION 'invalid terminal report';
                END IF;
            EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
                RAISE EXCEPTION 'invalid terminal report';
            END;
        END IF;
        SELECT a.tenant_id, a.job_id, a.attempt_generation, a.state, a.lease_expires_at, j.max_attempts
        INTO v_attempt
        FROM %1$I.job_attempts a JOIN %1$I.jobs j ON j.tenant_id = a.tenant_id AND j.job_id = a.job_id
        WHERE a.tenant_id = v_tenant_id AND a.job_id = v_operation_job_id
          AND a.runner_id = v_runner_id AND a.session_id = v_session_id
          AND a.lease_id = v_operation_lease_id AND a.attempt_generation = v_operation_generation
        FOR UPDATE OF a, j;
        IF NOT FOUND OR (v_attempt.state <> 'leased' AND v_operation.operation_kind <> 'terminal_report') THEN
            IF v_operation.operation_kind = 'terminal_report' THEN
                RAISE EXCEPTION 'terminal report does not match a live attempt';
            END IF;
            RAISE EXCEPTION 'lease operation does not match a live attempt';
        END IF;
    END LOOP;
    -- Recovery and assignment can cross an expiry or ready-time boundary while
    -- waiting. Retain the compatible candidate set while it is locked, then use
    -- only those identities after the one authoritative timestamp below.
    -- SKIP LOCKED is confined to this candidate selection.
    FOR v_candidate IN
        SELECT j.tenant_id, j.job_id
        FROM %1$I.jobs j
        WHERE j.tenant_id = v_tenant_id AND j.state = 'ready'
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.jsonb_array_elements(p_request -> 'terminal_reports') report
              WHERE report ->> 'job_id' = j.job_id
          )
          AND EXISTS (
              SELECT 1 FROM pg_catalog.jsonb_array_elements(p_request -> 'supported_contracts') contract
              WHERE contract ->> 'id' = j.contract_id AND contract ->> 'version' = j.contract_version
          )
        ORDER BY j.priority DESC, j.ready_at, j.job_id
        FOR UPDATE SKIP LOCKED
    LOOP
        v_candidate_job_ids := pg_catalog.array_append(v_candidate_job_ids, v_candidate.job_id);
    END LOOP;
    -- One tenant-scoped recovery scanner retains a bounded earliest-expiry
    -- identity set without taking an incompatible row-lock order. The retained
    -- rows are locked below in the global job/generation order before time is
    -- sampled. Concurrent pollers keep progressing through the independent
    -- candidate path instead of waiting behind recovery locks.
    v_recovery_leader := pg_catalog.pg_try_advisory_xact_lock(
        pg_catalog.hashtextextended(v_tenant_id, 1313165891)
    );
    IF v_recovery_leader THEN
        FOR v_expired IN
            SELECT a.tenant_id, a.job_id, a.lease_id, a.attempt_generation, j.max_attempts
            FROM %1$I.job_attempts a JOIN %1$I.jobs j ON j.tenant_id = a.tenant_id AND j.job_id = a.job_id
            WHERE a.tenant_id = v_tenant_id AND a.state = 'leased'
            ORDER BY a.lease_expires_at, a.tenant_id, a.job_id, a.attempt_generation
            LIMIT 32
        LOOP
            v_recovery_lease_ids := pg_catalog.array_append(v_recovery_lease_ids, v_expired.lease_id);
        END LOOP;
        -- The selected identities are now locked in the same job/generation
        -- order as lease operations. Only after every retained row is locked
        -- may the authoritative timestamp decide which ones have expired.
        FOR v_expired IN
            SELECT a.tenant_id, a.job_id, a.attempt_generation, j.max_attempts
            FROM %1$I.job_attempts a JOIN %1$I.jobs j ON j.tenant_id = a.tenant_id AND j.job_id = a.job_id
            WHERE a.tenant_id = v_tenant_id AND a.lease_id = ANY(v_recovery_lease_ids)
              AND a.state = 'leased'
            ORDER BY a.tenant_id, a.job_id, a.attempt_generation
            FOR UPDATE OF a, j
        LOOP
            NULL;
        END LOOP;
    END IF;
    v_now := pg_catalog.clock_timestamp();

    IF v_process_exists THEN
        IF v_session_id IS NULL OR v_current_process_id IS DISTINCT FROM v_process_id
           OR v_requested_session_id IS DISTINCT FROM v_session_id
           OR v_requested_session_generation IS DISTINCT FROM v_session_generation THEN
            RETURN pg_catalog.jsonb_build_object('status', 'session_fenced');
        END IF;
        IF v_sequence <= v_last_sequence THEN
            RETURN pg_catalog.jsonb_build_object('status', 'sequence_gap', 'expected_sequence', v_last_sequence + 1);
        END IF;
        IF v_sequence > v_last_sequence + 1 THEN
            RETURN pg_catalog.jsonb_build_object('status', 'sequence_gap', 'expected_sequence', v_last_sequence + 1);
        END IF;
        UPDATE %1$I.runner_sessions SET last_sequence = v_sequence
        WHERE tenant_id = v_tenant_id AND runner_id = v_runner_id AND session_id = v_session_id;
        UPDATE %1$I.runner_process_instances
        SET last_session_generation = GREATEST(last_session_generation, v_session_generation)
        WHERE tenant_id = v_tenant_id AND runner_id = v_runner_id AND process_instance_id = v_process_id;
    ELSE
        IF v_requested_session_id IS NOT NULL OR v_sequence <> 1 THEN
            RETURN pg_catalog.jsonb_build_object('status', 'sequence_gap', 'expected_sequence', 1);
        END IF;
        IF v_session_id IS NOT NULL THEN
            IF NOT %1$I.cp_takeover_eligible(v_current_session_opened_at, v_now) THEN
                RETURN pg_catalog.jsonb_build_object('status', 'takeover_rate_limited');
            END IF;
            UPDATE %1$I.runner_sessions
            SET closed_at = v_now, close_reason = 'process_takeover'
            WHERE tenant_id = v_tenant_id AND runner_id = v_runner_id AND session_id = v_session_id;
            UPDATE %1$I.runner_process_instances
            SET closed_at = v_now,
                last_session_generation = GREATEST(last_session_generation, v_session_generation)
            WHERE tenant_id = v_tenant_id AND runner_id = v_runner_id
              AND process_instance_id = v_current_process_id AND closed_at IS NULL;
        END IF;
        SELECT COALESCE(MAX(last_session_generation), 0) + 1
        INTO v_session_generation
        FROM %1$I.runner_process_instances
        WHERE tenant_id = v_tenant_id AND runner_id = v_runner_id;
        v_session_id := (pg_catalog.substr(pg_catalog.md5(v_now::TEXT || p_certificate_sha256::TEXT || p_request_sha256::TEXT), 1, 8)
            || '-' || pg_catalog.substr(pg_catalog.md5(v_now::TEXT || p_certificate_sha256::TEXT || p_request_sha256::TEXT), 9, 4)
            || '-4' || pg_catalog.substr(pg_catalog.md5(v_now::TEXT || p_certificate_sha256::TEXT || p_request_sha256::TEXT), 14, 3)
            || '-8' || pg_catalog.substr(pg_catalog.md5(v_now::TEXT || p_certificate_sha256::TEXT || p_request_sha256::TEXT), 18, 3)
            || '-' || pg_catalog.substr(pg_catalog.md5(v_now::TEXT || p_certificate_sha256::TEXT || p_request_sha256::TEXT), 21, 12))::UUID;
        INSERT INTO %1$I.runner_process_instances (tenant_id, runner_id, process_instance_id, first_seen_at, first_session_generation, last_session_generation, closed_at)
        VALUES (v_tenant_id, v_runner_id, v_process_id, v_now, v_session_generation, v_session_generation, NULL);
        INSERT INTO %1$I.runner_sessions (tenant_id, runner_id, process_instance_id, session_id, session_generation, last_sequence, opened_at, closed_at, close_reason)
        VALUES (v_tenant_id, v_runner_id, v_process_id, v_session_id, v_session_generation, v_sequence, v_now, NULL, NULL);
    END IF;

    INSERT INTO %1$I.runner_capacity_current (
        tenant_id, runner_id, session_id, session_generation, accepted_at, revision,
        configured_workspace_ceiling, registered_workspaces, resident_workspaces,
        runnable_workspaces, allocated_cpu_millicores, allocated_memory_bytes,
        warm_pool_reserved_slots, profiles, operations
    ) VALUES (
        v_tenant_id, v_runner_id, v_session_id, v_session_generation, v_now,
        (p_request -> 'capacity' ->> 'revision')::BIGINT,
        (p_request -> 'capacity' ->> 'configured_workspace_ceiling')::INTEGER,
        (p_request -> 'capacity' ->> 'registered_workspaces')::INTEGER,
        (p_request -> 'capacity' ->> 'resident_workspaces')::INTEGER,
        (p_request -> 'capacity' ->> 'runnable_workspaces')::INTEGER,
        (p_request -> 'capacity' ->> 'allocated_cpu_millicores')::BIGINT,
        (p_request -> 'capacity' ->> 'allocated_memory_bytes')::BIGINT,
        (p_request -> 'capacity' ->> 'warm_pool_reserved_slots')::INTEGER,
        p_request -> 'capacity' -> 'profiles', p_request -> 'capacity' -> 'operations'
    ) ON CONFLICT (tenant_id, runner_id) DO UPDATE SET
        session_id = EXCLUDED.session_id, session_generation = EXCLUDED.session_generation,
        accepted_at = EXCLUDED.accepted_at, revision = EXCLUDED.revision,
        configured_workspace_ceiling = EXCLUDED.configured_workspace_ceiling,
        registered_workspaces = EXCLUDED.registered_workspaces,
        resident_workspaces = EXCLUDED.resident_workspaces,
        runnable_workspaces = EXCLUDED.runnable_workspaces,
        allocated_cpu_millicores = EXCLUDED.allocated_cpu_millicores,
        allocated_memory_bytes = EXCLUDED.allocated_memory_bytes,
        warm_pool_reserved_slots = EXCLUDED.warm_pool_reserved_slots,
        profiles = EXCLUDED.profiles, operations = EXCLUDED.operations;

    FOR v_operation IN
        SELECT operation_kind, value
        FROM (
            SELECT 'renewal'::TEXT AS operation_kind, value
            FROM pg_catalog.jsonb_array_elements(p_request -> 'renewals') value
            UNION ALL
            SELECT 'release'::TEXT, value
            FROM pg_catalog.jsonb_array_elements(p_request -> 'releases') value
        ) operation
        ORDER BY value ->> 'job_id', (value ->> 'attempt_generation')::INTEGER, operation_kind
    LOOP
        v_operation_job_id := v_operation.value ->> 'job_id';
        v_operation_lease_id := (v_operation.value ->> 'lease_id')::UUID;
        v_operation_generation := (v_operation.value ->> 'attempt_generation')::INTEGER;
        SELECT a.tenant_id, a.job_id, a.attempt_generation, a.state, a.lease_expires_at, j.max_attempts
        INTO v_attempt
        FROM %1$I.job_attempts a JOIN %1$I.jobs j ON j.tenant_id = a.tenant_id AND j.job_id = a.job_id
        WHERE a.tenant_id = v_tenant_id AND a.job_id = v_operation_job_id
          AND a.runner_id = v_runner_id AND a.session_id = v_session_id
          AND a.lease_id = v_operation_lease_id AND a.attempt_generation = v_operation_generation;
        IF NOT FOUND OR v_attempt.state <> 'leased' OR v_attempt.lease_expires_at <= v_now THEN
            RAISE EXCEPTION 'lease operation does not match a live attempt';
        END IF;
        IF v_operation.operation_kind = 'renewal' THEN
            UPDATE %1$I.job_attempts
            SET lease_expires_at = v_now + v_lease_interval
            WHERE tenant_id = v_tenant_id AND job_id = v_operation_job_id
              AND attempt_generation = v_operation_generation AND state = 'leased';
            GET DIAGNOSTICS v_effect_rows = ROW_COUNT;
            v_renewed_leases := v_renewed_leases + v_effect_rows;
        ELSE
            UPDATE %1$I.job_attempts
            SET state = 'released', closed_at = v_now
            WHERE tenant_id = v_tenant_id AND job_id = v_operation_job_id
              AND attempt_generation = v_operation_generation AND state = 'leased';
            GET DIAGNOSTICS v_effect_rows = ROW_COUNT;
            v_released_leases := v_released_leases + v_effect_rows;
            UPDATE %1$I.jobs SET
                state = CASE WHEN v_operation_generation >= v_attempt.max_attempts THEN 'dead_letter' ELSE 'ready' END,
                closed_at = CASE WHEN v_operation_generation >= v_attempt.max_attempts THEN v_now ELSE NULL END
            WHERE tenant_id = v_tenant_id AND job_id = v_operation_job_id;
        END IF;
    END LOOP;

    -- Reports are locked in stable job/attempt order after the authorization,
    -- process, session, and receipt locks. Any invalid report raises, so the
    -- caller receives no partial state transition.
    FOR v_report IN
        SELECT value FROM pg_catalog.jsonb_array_elements(p_request -> 'terminal_reports') value
        ORDER BY value ->> 'job_id', (value ->> 'attempt_generation')::INTEGER
    LOOP
        BEGIN
            v_report_job_id := v_report.value ->> 'job_id';
            v_report_lease_id := (v_report.value ->> 'lease_id')::UUID;
            v_report_generation := (v_report.value ->> 'attempt_generation')::INTEGER;
        EXCEPTION WHEN invalid_text_representation THEN
            RAISE EXCEPTION 'invalid terminal report';
        END;
        IF v_report_job_id IS NULL OR v_report_lease_id IS NULL OR v_report_generation <= 0
           OR v_report.value ->> 'outcome' NOT IN ('succeeded', 'failed_retryable', 'failed_terminal')
           OR v_report.value ->> 'result_code' !~ '^[A-Z][A-Z0-9_]{0,63}$'
           OR (v_report.value ->> 'cpu_milliseconds')::BIGINT < 0
           OR (v_report.value ->> 'output_bytes')::BIGINT < 0 THEN
            RAISE EXCEPTION 'invalid terminal report';
        END IF;
        SELECT a.tenant_id, a.job_id, a.attempt_generation, a.state, a.lease_expires_at,
               a.terminal_result_code, a.cpu_milliseconds, a.output_bytes, j.max_attempts
        INTO v_attempt
        FROM %1$I.job_attempts a JOIN %1$I.jobs j ON j.tenant_id = a.tenant_id AND j.job_id = a.job_id
        WHERE a.tenant_id = v_tenant_id AND a.job_id = v_report_job_id
          AND a.runner_id = v_runner_id AND a.session_id = v_session_id
          AND a.lease_id = v_report_lease_id AND a.attempt_generation = v_report_generation
        FOR UPDATE OF a, j;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'terminal report does not match a live attempt';
        END IF;
        IF v_attempt.state = 'leased' THEN
            IF v_attempt.lease_expires_at <= v_now THEN
                RAISE EXCEPTION 'terminal report does not match a live attempt';
            END IF;
            UPDATE %1$I.job_attempts SET
                state = v_report.value ->> 'outcome', closed_at = v_now,
                terminal_result_code = v_report.value ->> 'result_code',
                cpu_milliseconds = (v_report.value ->> 'cpu_milliseconds')::BIGINT,
                output_bytes = (v_report.value ->> 'output_bytes')::BIGINT
            WHERE tenant_id = v_tenant_id AND job_id = v_report_job_id
              AND attempt_generation = v_report_generation AND state = 'leased';
            GET DIAGNOSTICS v_effect_rows = ROW_COUNT;
            v_completed_leases := v_completed_leases + v_effect_rows;
            UPDATE %1$I.jobs SET
                state = CASE
                    WHEN v_report.value ->> 'outcome' = 'succeeded' THEN 'succeeded'
                    WHEN v_report.value ->> 'outcome' = 'failed_terminal' THEN 'failed_terminal'
                    WHEN v_report_generation >= v_attempt.max_attempts THEN 'dead_letter'
                    ELSE 'ready'
                END,
                closed_at = CASE
                    WHEN v_report.value ->> 'outcome' = 'failed_retryable' AND v_report_generation < v_attempt.max_attempts THEN NULL
                    ELSE v_now
                END
            WHERE tenant_id = v_tenant_id AND job_id = v_report_job_id;
        ELSIF v_attempt.state = v_report.value ->> 'outcome'
           AND v_attempt.terminal_result_code = v_report.value ->> 'result_code'
           AND v_attempt.cpu_milliseconds = (v_report.value ->> 'cpu_milliseconds')::BIGINT
           AND v_attempt.output_bytes = (v_report.value ->> 'output_bytes')::BIGINT THEN
            NULL;
        ELSE
            RAISE EXCEPTION 'terminal report does not match a live attempt';
        END IF;
    END LOOP;

    -- Recover at most 32 expired leases for this authenticated tenant. The
    -- order is stable and locks each attempt/job pair before changing either.
    FOR v_expired IN
        SELECT a.tenant_id, a.job_id, a.attempt_generation, j.max_attempts
        FROM %1$I.job_attempts a JOIN %1$I.jobs j ON j.tenant_id = a.tenant_id AND j.job_id = a.job_id
        WHERE a.tenant_id = v_tenant_id AND a.lease_id = ANY(v_recovery_lease_ids)
          AND a.state = 'leased'
          AND a.lease_expires_at <= v_now
        ORDER BY a.tenant_id, a.job_id, a.attempt_generation
        FOR UPDATE OF a, j
    LOOP
        UPDATE %1$I.job_attempts SET state = 'expired', closed_at = v_now
        WHERE tenant_id = v_expired.tenant_id AND job_id = v_expired.job_id
          AND attempt_generation = v_expired.attempt_generation
          AND state = 'leased';
        GET DIAGNOSTICS v_expired_rows = ROW_COUNT;
        v_expired_leases := v_expired_leases + v_expired_rows;
        IF v_expired_rows = 1 THEN
            UPDATE %1$I.jobs SET
                state = CASE WHEN v_expired.attempt_generation >= v_expired.max_attempts THEN 'dead_letter' ELSE 'ready' END,
                closed_at = CASE WHEN v_expired.attempt_generation >= v_expired.max_attempts THEN v_now ELSE NULL END
            WHERE tenant_id = v_expired.tenant_id AND job_id = v_expired.job_id AND state = 'leased';
        END IF;
    END LOOP;

    -- Only pre-time retained candidate identities are eligible for assignment.
    -- Their stable priority/ready/job order avoids assignment-order drift.
    FOR v_candidate IN
        SELECT j.tenant_id, j.job_id, j.contract_id, j.contract_version, j.payload_sha256, j.max_attempts
        FROM %1$I.jobs j
        WHERE j.tenant_id = v_tenant_id AND j.job_id = ANY(v_candidate_job_ids)
          AND j.state = 'ready' AND j.ready_at <= v_now
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.jsonb_array_elements(p_request -> 'terminal_reports') report
              WHERE report ->> 'job_id' = j.job_id
          )
          AND EXISTS (
              SELECT 1 FROM pg_catalog.jsonb_array_elements(p_request -> 'supported_contracts') contract
              WHERE contract ->> 'id' = j.contract_id AND contract ->> 'version' = j.contract_version
          )
        ORDER BY j.priority DESC, j.ready_at, j.job_id
        LIMIT 16
    LOOP
        SELECT COALESCE(pg_catalog.max(attempt_generation), 0) + 1
        INTO v_attempt_generation FROM %1$I.job_attempts
        WHERE tenant_id = v_candidate.tenant_id AND job_id = v_candidate.job_id;
        IF v_attempt_generation > v_candidate.max_attempts THEN
            UPDATE %1$I.jobs SET state = 'dead_letter', closed_at = v_now
            WHERE tenant_id = v_candidate.tenant_id AND job_id = v_candidate.job_id;
            CONTINUE;
        END IF;
        v_lease_id := (pg_catalog.substr(pg_catalog.md5(v_now::TEXT || v_candidate.job_id || p_request_sha256::TEXT), 1, 8)
            || '-' || pg_catalog.substr(pg_catalog.md5(v_now::TEXT || v_candidate.job_id || p_request_sha256::TEXT), 9, 4)
            || '-4' || pg_catalog.substr(pg_catalog.md5(v_now::TEXT || v_candidate.job_id || p_request_sha256::TEXT), 14, 3)
            || '-8' || pg_catalog.substr(pg_catalog.md5(v_now::TEXT || v_candidate.job_id || p_request_sha256::TEXT), 18, 3)
            || '-' || pg_catalog.substr(pg_catalog.md5(v_now::TEXT || v_candidate.job_id || p_request_sha256::TEXT), 21, 12))::UUID;
        INSERT INTO %1$I.job_attempts (
            tenant_id, job_id, session_id, runner_id, lease_id, attempt_generation,
            leased_at, lease_expires_at, state, closed_at, terminal_result_code,
            cpu_milliseconds, output_bytes
        ) VALUES (
            v_candidate.tenant_id, v_candidate.job_id, v_session_id, v_runner_id,
            v_lease_id, v_attempt_generation, v_now,
            v_now + v_lease_interval,
            'leased', NULL, NULL, NULL, NULL
        );
        GET DIAGNOSTICS v_effect_rows = ROW_COUNT;
        v_assigned_leases := v_assigned_leases + v_effect_rows;
        UPDATE %1$I.jobs SET state = 'leased' WHERE tenant_id = v_candidate.tenant_id AND job_id = v_candidate.job_id;
        v_leases := v_leases || pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object(
            'job_id', v_candidate.job_id, 'lease_id', v_lease_id,
            'attempt_generation', v_attempt_generation,
            'lease_expires_at_unix_ms', pg_catalog.floor(pg_catalog.date_part('epoch', v_now + v_lease_interval) * 1000)::BIGINT,
            'contract', pg_catalog.jsonb_build_object('id', v_candidate.contract_id, 'version', v_candidate.contract_version),
            'payload_digest', (
                SELECT pg_catalog.jsonb_agg(pg_catalog.get_byte(v_candidate.payload_sha256, byte_offset) ORDER BY byte_offset)
                FROM pg_catalog.generate_series(0, pg_catalog.octet_length(v_candidate.payload_sha256) - 1) AS byte_offset
            )
        ));
    END LOOP;

    v_result := pg_catalog.jsonb_build_object(
        'status', 'accepted', 'protocol_version', 1,
        'session', pg_catalog.jsonb_build_object('session_id', v_session_id, 'generation', v_session_generation),
        'request_id', v_request_id,
        'accepted_sequence', v_sequence, 'server_time_unix_ms',
        pg_catalog.floor(pg_catalog.date_part('epoch', v_now) * 1000)::BIGINT,
        'poll_after_ms', p_poll_delay_ms, 'replay_status', 'fresh', 'leases', v_leases
    );
    INSERT INTO %1$I.runner_poll_receipts (
        tenant_id, runner_id, process_instance_id, request_id, sequence,
        request_sha256, result_core, accepted_at, expires_at
    ) VALUES (
        v_tenant_id, v_runner_id, v_process_id, v_request_id, v_sequence,
        p_request_sha256, v_result, v_now, v_now + pg_catalog.make_interval(secs => p_receipt_retention_seconds)
    );
    RETURN v_result || pg_catalog.jsonb_build_object(
        '_assigned_leases', v_assigned_leases,
        '_renewed_leases', v_renewed_leases,
        '_released_leases', v_released_leases,
        '_completed_leases', v_completed_leases,
        '_expired_leases', v_expired_leases
    );
END
$body$
$fleet_poll$, v_schema);

    EXECUTE pg_catalog.format($fleet_maintain$
CREATE FUNCTION %1$I.cp_fleet_maintain(
    p_receipt_row_limit INTEGER,
    p_other_row_limit INTEGER,
    p_attempt_retention_seconds BIGINT,
    p_stale_capacity_threshold_seconds INTEGER
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $body$
DECLARE
    v_now TIMESTAMPTZ;
    v_session_retention_seconds BIGINT;
    v_receipts_deleted BIGINT := 0;
    v_attempts_deleted BIGINT := 0;
    v_jobs_deleted BIGINT := 0;
    v_sessions_deleted BIGINT := 0;
    v_remaining_other INTEGER;
BEGIN
    PERFORM pg_catalog.set_config('lock_timeout', '250ms', true);
    PERFORM pg_catalog.set_config('statement_timeout', '5s', true);
    IF p_receipt_row_limit IS NULL
       OR p_other_row_limit IS NULL
       OR p_attempt_retention_seconds IS NULL
       OR p_stale_capacity_threshold_seconds IS NULL
       OR p_receipt_row_limit NOT BETWEEN 1 AND 10000
       OR p_other_row_limit NOT BETWEEN 1 AND 10000
       OR p_attempt_retention_seconds NOT BETWEEN 600 AND 31536000
       OR p_stale_capacity_threshold_seconds NOT BETWEEN 1 AND 31536000 THEN
        RETURN pg_catalog.jsonb_build_object('status', 'invalid_input');
    END IF;
    v_remaining_other := p_other_row_limit;
    v_session_retention_seconds := p_attempt_retention_seconds + 86400;
    IF v_session_retention_seconds < p_attempt_retention_seconds THEN
        RETURN pg_catalog.jsonb_build_object('status', 'invalid_input');
    END IF;
    v_now := pg_catalog.clock_timestamp();
    WITH victims AS (
        SELECT ctid FROM %1$I.runner_poll_receipts
        WHERE expires_at <= v_now ORDER BY expires_at FOR UPDATE SKIP LOCKED LIMIT p_receipt_row_limit
    ), deleted AS (
        DELETE FROM %1$I.runner_poll_receipts r USING victims v WHERE r.ctid = v.ctid RETURNING 1
    ) SELECT count(*) INTO v_receipts_deleted FROM deleted;
    WITH victims AS (
        SELECT ctid FROM %1$I.job_attempts
        WHERE closed_at IS NOT NULL AND closed_at <= v_now - pg_catalog.make_interval(secs => p_attempt_retention_seconds)
          AND NOT EXISTS (
              SELECT 1 FROM %1$I.jobs job
              WHERE job.tenant_id = job_attempts.tenant_id
                AND job.job_id = job_attempts.job_id
                AND job.state IN ('ready', 'leased')
          )
        ORDER BY closed_at FOR UPDATE SKIP LOCKED LIMIT v_remaining_other
    ), deleted AS (
        DELETE FROM %1$I.job_attempts a USING victims v WHERE a.ctid = v.ctid RETURNING 1
    ) SELECT count(*) INTO v_attempts_deleted FROM deleted;
    v_remaining_other := v_remaining_other - v_attempts_deleted;
    WITH victims AS (
        SELECT ctid FROM %1$I.jobs j
        WHERE closed_at IS NOT NULL AND closed_at <= v_now - pg_catalog.make_interval(secs => p_attempt_retention_seconds)
          AND NOT EXISTS (SELECT 1 FROM %1$I.job_attempts a WHERE a.tenant_id = j.tenant_id AND a.job_id = j.job_id)
        ORDER BY closed_at FOR UPDATE SKIP LOCKED LIMIT v_remaining_other
    ), deleted AS (
        DELETE FROM %1$I.jobs j USING victims v WHERE j.ctid = v.ctid RETURNING 1
    ) SELECT count(*) INTO v_jobs_deleted FROM deleted;
    v_remaining_other := v_remaining_other - v_jobs_deleted;
    WITH victims AS (
        SELECT ctid FROM %1$I.runner_sessions
        WHERE closed_at IS NOT NULL AND closed_at <= v_now - pg_catalog.make_interval(secs => v_session_retention_seconds)
          AND NOT EXISTS (SELECT 1 FROM %1$I.job_attempts a WHERE a.tenant_id = runner_sessions.tenant_id AND a.runner_id = runner_sessions.runner_id AND a.session_id = runner_sessions.session_id)
        ORDER BY closed_at FOR UPDATE SKIP LOCKED LIMIT v_remaining_other
    ), deleted AS (
        DELETE FROM %1$I.runner_sessions s USING victims v WHERE s.ctid = v.ctid RETURNING 1
    ) SELECT count(*) INTO v_sessions_deleted FROM deleted;
    RETURN pg_catalog.jsonb_build_object(
        'receipts_deleted', v_receipts_deleted, 'attempts_deleted', v_attempts_deleted,
        'jobs_deleted', v_jobs_deleted, 'sessions_deleted', v_sessions_deleted,
        'active_sessions', (SELECT count(*) FROM %1$I.runner_sessions WHERE closed_at IS NULL),
        'stale_capacity_rows', (SELECT count(*) FROM %1$I.runner_capacity_current WHERE accepted_at <= v_now - pg_catalog.make_interval(secs => p_stale_capacity_threshold_seconds)),
        'current_leases', (SELECT count(*) FROM %1$I.job_attempts WHERE state = 'leased' AND lease_expires_at > v_now),
        'dead_letter_jobs', (SELECT count(*) FROM %1$I.jobs WHERE state = 'dead_letter')
    );
END
$body$
$fleet_maintain$, v_schema);

    EXECUTE pg_catalog.format(
        'ALTER FUNCTION %1$I.cp_fleet_poll(BYTEA, BYTEA, JSONB, INTEGER, INTEGER, BIGINT) OWNER TO cp_control_plane_owner;
         ALTER FUNCTION %1$I.cp_fleet_maintain(INTEGER, INTEGER, BIGINT, INTEGER) OWNER TO cp_control_plane_owner;
         ALTER FUNCTION %1$I.cp_guard_job_attempt_generation() OWNER TO cp_control_plane_owner;
         ALTER FUNCTION %1$I.cp_guard_process_generation_range() OWNER TO cp_control_plane_owner;
         ALTER FUNCTION %1$I.cp_guard_runner_session_generation() OWNER TO cp_control_plane_owner;
         ALTER FUNCTION %1$I.cp_takeover_eligible(TIMESTAMPTZ, TIMESTAMPTZ) OWNER TO cp_control_plane_owner',
        v_schema
    );
    FOR v_relation IN
        SELECT relation_row.relname, relation_row.relkind
        FROM pg_catalog.pg_class relation_row
        WHERE relation_row.relnamespace = v_schema_oid
          AND relation_row.relname IN ('runner_process_instances', 'runner_sessions', 'runner_capacity_current', 'runner_poll_receipts', 'jobs', 'job_attempts')
          AND relation_row.relkind IN ('r', 'S')
    LOOP
        EXECUTE pg_catalog.format('ALTER %s %I.%I OWNER TO cp_control_plane_owner',
            CASE WHEN v_relation.relkind = 'S' THEN 'SEQUENCE' ELSE 'TABLE' END, v_schema, v_relation.relname);
    END LOOP;
    EXECUTE 'SET LOCAL ROLE cp_control_plane_owner';
    EXECUTE pg_catalog.format(
        'REVOKE ALL ON TABLE %1$I.runner_process_instances, %1$I.runner_sessions,
         %1$I.runner_capacity_current, %1$I.runner_poll_receipts, %1$I.jobs, %1$I.job_attempts FROM PUBLIC',
        v_schema
    );
    EXECUTE pg_catalog.format(
        'REVOKE ALL ON TABLE %1$I.runner_process_instances, %1$I.runner_sessions,
         %1$I.runner_capacity_current, %1$I.runner_poll_receipts, %1$I.jobs, %1$I.job_attempts FROM cp_server_runtime',
        v_schema
    );
    EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %1$I.cp_fleet_poll(BYTEA, BYTEA, JSONB, INTEGER, INTEGER, BIGINT) FROM PUBLIC', v_schema);
    EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %1$I.cp_fleet_maintain(INTEGER, INTEGER, BIGINT, INTEGER) FROM PUBLIC', v_schema);
    EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %1$I.cp_guard_job_attempt_generation() FROM PUBLIC, cp_server_runtime', v_schema);
    EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %1$I.cp_guard_process_generation_range() FROM PUBLIC, cp_server_runtime', v_schema);
    EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %1$I.cp_guard_runner_session_generation() FROM PUBLIC, cp_server_runtime', v_schema);
    EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %1$I.cp_takeover_eligible(TIMESTAMPTZ, TIMESTAMPTZ) FROM PUBLIC, cp_server_runtime', v_schema);
    EXECUTE pg_catalog.format('GRANT EXECUTE ON FUNCTION %1$I.cp_fleet_poll(BYTEA, BYTEA, JSONB, INTEGER, INTEGER, BIGINT) TO cp_server_runtime', v_schema);
    EXECUTE pg_catalog.format('GRANT EXECUTE ON FUNCTION %1$I.cp_fleet_maintain(INTEGER, INTEGER, BIGINT, INTEGER) TO cp_server_runtime', v_schema);
    EXECUTE 'RESET ROLE';
    EXECUTE pg_catalog.format('REVOKE CREATE ON SCHEMA %I FROM cp_control_plane_owner', v_schema);
END
$fleet_setup$;

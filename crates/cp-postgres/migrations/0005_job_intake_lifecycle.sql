-- Durable tenant-scoped job intake and operator lifecycle control.
--
-- cp_job_management confines the normal CLI path to approved routines. The
-- migration credential remains a member of cp_control_plane_owner and can
-- still assume that owner role; this capability role does not reduce the
-- migration credential's authority.
DO $job_intake_setup$
DECLARE
    v_schema NAME := pg_catalog.current_schema();
    v_schema_oid OID;
    v_migration_role_oid OID;
    v_runtime_role_oid OID;
    v_owner_role_oid OID;
    v_management_role_oid OID;
    v_management_unsafe BOOLEAN;
    v_open_jobs BOOLEAN;
BEGIN
    IF v_schema IS NULL
       OR v_schema IN ('pg_catalog', 'information_schema')
       OR pg_catalog.to_regnamespace(v_schema::TEXT) IS NULL THEN
        RAISE EXCEPTION 'job intake migration requires a valid application schema in search_path';
    END IF;
    v_schema_oid := pg_catalog.to_regnamespace(v_schema::TEXT);

    PERFORM pg_catalog.pg_advisory_xact_lock(1313165892);

    SELECT oid INTO v_runtime_role_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'cp_server_runtime';
    SELECT oid INTO v_owner_role_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'cp_control_plane_owner';
    SELECT oid INTO v_migration_role_oid
    FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER;
    IF v_runtime_role_oid IS NULL OR v_owner_role_oid IS NULL THEN
        RAISE EXCEPTION 'job intake migration requires the 0004 capability roles';
    END IF;
    IF NOT pg_catalog.pg_has_role(CURRENT_USER, 'cp_control_plane_owner', 'MEMBER')
       AND NOT (SELECT rolsuper FROM pg_catalog.pg_roles WHERE oid = v_migration_role_oid) THEN
        RAISE EXCEPTION 'migration role must be a member of cp_control_plane_owner or a superuser';
    END IF;
    IF pg_catalog.to_regclass(pg_catalog.format('%I.jobs', v_schema)) IS NULL
       OR pg_catalog.to_regclass(pg_catalog.format('%I.job_attempts', v_schema)) IS NULL THEN
        RAISE EXCEPTION 'job intake migration requires the 0004 fleet schema';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_class relation_row
        WHERE relation_row.relnamespace = v_schema_oid
          AND relation_row.relname = 'job_intake_keys'
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc function_row
        WHERE function_row.pronamespace = v_schema_oid
          AND function_row.proname = 'cp_mark_job_intake_retired'
    ) THEN
        RAISE EXCEPTION 'job intake migration target already contains 0005 objects';
    END IF;

    SELECT rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
           OR rolreplication OR rolbypassrls OR rolinherit
    INTO v_management_unsafe
    FROM pg_catalog.pg_roles WHERE rolname = 'cp_job_management';
    IF v_management_unsafe THEN
        RAISE EXCEPTION 'existing role cp_job_management is not a safe NOLOGIN capability role';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'cp_job_management') THEN
        CREATE ROLE cp_job_management NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;
    SELECT oid INTO v_management_role_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'cp_job_management';
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members membership
        WHERE membership.member = v_management_role_oid
    ) THEN
        RAISE EXCEPTION 'cp_job_management must not inherit from another role';
    END IF;
    -- Inspect a pre-provisioned capability role before this migration grants
    -- it schema usage or incoming migrator membership. The check is limited to
    -- this database and application schema; unrelated cluster privileges do
    -- not change this slice's authority boundary.
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles role_row
        WHERE role_row.rolcanlogin
          AND NOT role_row.rolsuper
          AND pg_catalog.pg_has_role(role_row.oid, v_management_role_oid, 'MEMBER')
          AND pg_catalog.pg_has_role(role_row.oid, v_runtime_role_oid, 'MEMBER')
    ) THEN
        RAISE EXCEPTION 'cp_job_management overlaps cp_server_runtime for a login role';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_database database_row
        LEFT JOIN LATERAL pg_catalog.aclexplode(database_row.datacl) privilege ON TRUE
        WHERE database_row.datname = pg_catalog.current_database()
          AND (database_row.datdba = v_management_role_oid
               OR privilege.grantee = v_management_role_oid)
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace schema_row
        LEFT JOIN LATERAL pg_catalog.aclexplode(schema_row.nspacl) privilege ON TRUE
        WHERE schema_row.oid = v_schema_oid
          AND (schema_row.nspowner = v_management_role_oid
               OR privilege.grantee = v_management_role_oid)
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class relation_row
        LEFT JOIN LATERAL pg_catalog.aclexplode(relation_row.relacl) privilege ON TRUE
        WHERE relation_row.relnamespace = v_schema_oid
          AND relation_row.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
          AND (relation_row.relowner = v_management_role_oid
               OR privilege.grantee = v_management_role_oid)
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc function_row
        LEFT JOIN LATERAL pg_catalog.aclexplode(function_row.proacl) privilege ON TRUE
        WHERE function_row.pronamespace = v_schema_oid
          AND (function_row.proowner = v_management_role_oid
               OR privilege.grantee = v_management_role_oid)
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_default_acl default_acl
        LEFT JOIN LATERAL pg_catalog.aclexplode(default_acl.defaclacl) privilege ON TRUE
        WHERE default_acl.defaclnamespace IN (0, v_schema_oid)
          AND (default_acl.defaclrole = v_management_role_oid
               OR privilege.grantee = v_management_role_oid)
    ) THEN
        RAISE EXCEPTION 'cp_job_management has unsafe direct privilege or ownership';
    END IF;

    IF NOT pg_catalog.pg_has_role(SESSION_USER, 'cp_job_management', 'MEMBER') THEN
        EXECUTE pg_catalog.format('GRANT cp_job_management TO %I', SESSION_USER);
    END IF;
    EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO cp_job_management', v_schema);
    EXECUTE pg_catalog.format('GRANT CREATE ON SCHEMA %I TO cp_control_plane_owner', v_schema);
    EXECUTE pg_catalog.format(
        'GRANT REFERENCES ON TABLE %I.tenants TO cp_control_plane_owner',
        v_schema
    );
    EXECUTE 'SET LOCAL ROLE cp_control_plane_owner';

    EXECUTE pg_catalog.format('LOCK TABLE %I.jobs IN ACCESS EXCLUSIVE MODE', v_schema);
    EXECUTE pg_catalog.format(
        'SELECT EXISTS (SELECT 1 FROM %I.jobs WHERE state IN (''ready'', ''leased''))',
        v_schema
    ) INTO v_open_jobs;
    IF v_open_jobs THEN
        RAISE EXCEPTION 'open legacy jobs block job-intake migration';
    END IF;

    EXECUTE pg_catalog.format($job_schema$
ALTER TABLE %1$I.jobs
    ADD COLUMN intake_version SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN required_profile TEXT,
    ADD COLUMN required_operation TEXT,
    ADD COLUMN requested_not_before TIMESTAMPTZ,
    ADD COLUMN intake_fingerprint_sha256 BYTEA,
    ADD COLUMN submitted_at TIMESTAMPTZ,
    ADD COLUMN submitted_by TEXT,
    ADD COLUMN state_changed_at TIMESTAMPTZ,
    ADD COLUMN state_reason TEXT,
    ADD COLUMN cancelled_by TEXT,
    ADD COLUMN cancellation_reason TEXT;

UPDATE %1$I.jobs
SET state_changed_at = closed_at,
    state_reason = 'legacy_migration';

ALTER TABLE %1$I.jobs
    ALTER COLUMN intake_version DROP DEFAULT,
    ALTER COLUMN state_changed_at SET NOT NULL,
    ALTER COLUMN state_reason SET NOT NULL,
    ADD CONSTRAINT jobs_intake_version_check CHECK (intake_version IN (0, 1)),
    ADD CONSTRAINT jobs_required_profile_check CHECK (
        required_profile IS NULL OR required_profile IN ('standard', 'confidential-azure')
    ),
    ADD CONSTRAINT jobs_required_operation_check CHECK (
        required_operation IS NULL OR required_operation IN (
            'create', 'destroy', 'execute', 'write_file', 'read_file', 'pause', 'resume',
            'snapshot', 'restore', 'fork', 'warm_pool', 'ingress', 'attest'
        )
    ),
    ADD CONSTRAINT jobs_profile_operation_check CHECK (
        required_profile IS NULL OR required_operation IS NULL
        OR required_profile = 'standard'
        OR required_operation IN ('create', 'destroy', 'execute', 'write_file', 'read_file', 'attest')
    ),
    ADD CONSTRAINT jobs_state_reason_check CHECK (state_reason IN (
        'submitted', 'assigned', 'released', 'lease_expired', 'retryable_failure',
        'succeeded', 'terminal_failure', 'attempt_limit', 'operator_cancelled',
        'legacy_migration'
    )),
    ADD CONSTRAINT jobs_intake_shape_check CHECK (
        (
            intake_version = 0
            AND state IN ('succeeded', 'failed_terminal', 'dead_letter', 'cancelled')
            AND required_profile IS NULL
            AND required_operation IS NULL
            AND intake_fingerprint_sha256 IS NULL
            AND submitted_at IS NULL
            AND submitted_by IS NULL
            AND state_reason = 'legacy_migration'
        ) OR (
            intake_version = 1
            AND required_profile IS NOT NULL
            AND required_operation IS NOT NULL
            AND pg_catalog.octet_length(intake_fingerprint_sha256) = 32
            AND submitted_at IS NOT NULL
            AND submitted_by IS NOT NULL
            AND state_reason <> 'legacy_migration'
            AND state_changed_at >= submitted_at
        )
    ),
    ADD CONSTRAINT jobs_cancellation_shape_check CHECK (
        (
            intake_version = 1 AND state = 'cancelled'
            AND cancelled_by IS NOT NULL
            AND cancellation_reason IS NOT NULL
            AND pg_catalog.octet_length(cancellation_reason) BETWEEN 1 AND 256
            AND cancellation_reason = pg_catalog.btrim(cancellation_reason)
            AND cancellation_reason !~ '[[:cntrl:]]'
        ) OR (
            NOT (intake_version = 1 AND state = 'cancelled')
            AND cancelled_by IS NULL
            AND cancellation_reason IS NULL
        )
    );

CREATE TABLE %1$I.job_intake_keys (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL CHECK (job_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'),
    intake_version SMALLINT NOT NULL CHECK (intake_version IN (0, 1)),
    intake_fingerprint_sha256 BYTEA,
    first_submitted_at TIMESTAMPTZ NOT NULL,
    retired_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, job_id),
    UNIQUE (tenant_id, job_id, intake_version, intake_fingerprint_sha256),
    FOREIGN KEY (tenant_id) REFERENCES %1$I.tenants(tenant_id) ON DELETE RESTRICT,
    CHECK (
        (intake_version = 0 AND intake_fingerprint_sha256 IS NULL)
        OR (intake_version = 1 AND pg_catalog.octet_length(intake_fingerprint_sha256) = 32)
    ),
    CHECK (retired_at IS NULL OR retired_at >= first_submitted_at)
);

INSERT INTO %1$I.job_intake_keys (
    tenant_id, job_id, intake_version, intake_fingerprint_sha256,
    first_submitted_at, retired_at
)
SELECT tenant_id, job_id, 0, NULL, closed_at, NULL
FROM %1$I.jobs;

ALTER TABLE %1$I.jobs
    ADD CONSTRAINT jobs_intake_key_fkey
    FOREIGN KEY (tenant_id, job_id, intake_version, intake_fingerprint_sha256)
    REFERENCES %1$I.job_intake_keys (
        tenant_id, job_id, intake_version, intake_fingerprint_sha256
    ) ON DELETE RESTRICT;
$job_schema$, v_schema);

    EXECUTE pg_catalog.format($retirement_trigger$
CREATE FUNCTION %1$I.cp_mark_job_intake_retired()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $trigger$
BEGIN
    UPDATE %1$I.job_intake_keys
    SET retired_at = COALESCE(retired_at, pg_catalog.transaction_timestamp())
    WHERE tenant_id = OLD.tenant_id
      AND job_id = OLD.job_id;
    RETURN OLD;
END
$trigger$;

CREATE TRIGGER jobs_mark_intake_retired
BEFORE DELETE ON %1$I.jobs
FOR EACH ROW EXECUTE FUNCTION %1$I.cp_mark_job_intake_retired();
$retirement_trigger$, v_schema);

    EXECUTE pg_catalog.format($management_routines$
CREATE FUNCTION %1$I.cp_job_submit_v1(
    p_tenant_id TEXT,
    p_job_id TEXT,
    p_contract_id TEXT,
    p_contract_version TEXT,
    p_payload_sha256 BYTEA,
    p_required_profile TEXT,
    p_required_operation TEXT,
    p_priority INTEGER,
    p_requested_not_before_unix_us BIGINT,
    p_max_attempts INTEGER,
    p_intake_fingerprint_sha256 BYTEA
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $submit$
DECLARE
    v_tenant_state TEXT;
    v_inserted_rows INTEGER;
    v_key RECORD;
    v_job RECORD;
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    v_requested_not_before TIMESTAMPTZ;
    v_actor TEXT := 'db:' || session_user;
BEGIN
    SELECT tenant.state INTO v_tenant_state
    FROM %1$I.tenants tenant
    WHERE tenant.tenant_id = p_tenant_id
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN pg_catalog.jsonb_build_object('status', 'not_found');
    END IF;
    IF v_tenant_state <> 'active' THEN
        RETURN pg_catalog.jsonb_build_object('status', 'unauthorized');
    END IF;

    v_requested_not_before := CASE
        WHEN p_requested_not_before_unix_us IS NULL THEN NULL
        ELSE TIMESTAMPTZ 'epoch'
             + p_requested_not_before_unix_us * INTERVAL '1 microsecond'
    END;

    INSERT INTO %1$I.job_intake_keys (
        tenant_id, job_id, intake_version, intake_fingerprint_sha256,
        first_submitted_at, retired_at
    ) VALUES (
        p_tenant_id, p_job_id, 1, p_intake_fingerprint_sha256, v_now, NULL
    )
    ON CONFLICT (tenant_id, job_id) DO NOTHING;
    GET DIAGNOSTICS v_inserted_rows = ROW_COUNT;

    SELECT intake_version, intake_fingerprint_sha256, retired_at
    INTO v_key
    FROM %1$I.job_intake_keys
    WHERE tenant_id = p_tenant_id AND job_id = p_job_id
    FOR UPDATE;

    IF v_key.intake_version <> 1
       OR v_key.intake_fingerprint_sha256 IS DISTINCT FROM p_intake_fingerprint_sha256 THEN
        RETURN pg_catalog.jsonb_build_object('status', 'conflict');
    END IF;

    IF v_inserted_rows = 1 THEN
        INSERT INTO %1$I.jobs (
            tenant_id, job_id, contract_id, contract_version, payload_sha256,
            required_slots, priority, ready_at, max_attempts, state, closed_at,
            intake_version, required_profile, required_operation,
            requested_not_before, intake_fingerprint_sha256, submitted_at,
            submitted_by, state_changed_at, state_reason, cancelled_by,
            cancellation_reason
        ) VALUES (
            p_tenant_id, p_job_id, p_contract_id, p_contract_version,
            p_payload_sha256, 1, p_priority,
            COALESCE(v_requested_not_before, v_now), p_max_attempts, 'ready', NULL,
            1, p_required_profile, p_required_operation,
            v_requested_not_before, p_intake_fingerprint_sha256, v_now,
            v_actor, v_now, 'submitted', NULL, NULL
        );
        RETURN pg_catalog.jsonb_build_object('status', 'created');
    END IF;

    SELECT job.intake_version, job.contract_id, job.contract_version,
           job.payload_sha256, job.required_slots, job.priority,
           job.required_profile, job.required_operation,
           job.requested_not_before, job.max_attempts,
           job.intake_fingerprint_sha256
    INTO v_job
    FROM %1$I.jobs job
    WHERE job.tenant_id = p_tenant_id AND job.job_id = p_job_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN pg_catalog.jsonb_build_object('status', 'job_retired');
    END IF;

    IF v_job.intake_version = 1
       AND v_job.contract_id = p_contract_id
       AND v_job.contract_version = p_contract_version
       AND v_job.payload_sha256 = p_payload_sha256
       AND v_job.required_slots = 1
       AND v_job.priority = p_priority
       AND v_job.required_profile = p_required_profile
       AND v_job.required_operation = p_required_operation
       AND v_job.requested_not_before IS NOT DISTINCT FROM v_requested_not_before
       AND v_job.max_attempts = p_max_attempts
       AND v_job.intake_fingerprint_sha256 = p_intake_fingerprint_sha256 THEN
        RETURN pg_catalog.jsonb_build_object('status', 'replayed');
    END IF;
    RETURN pg_catalog.jsonb_build_object('status', 'conflict');
END
$submit$;

CREATE FUNCTION %1$I.cp_job_get_v1(p_tenant_id TEXT, p_job_id TEXT)
RETURNS JSONB
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $get$
    SELECT pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'tenant_id', job.tenant_id,
        'job_id', job.job_id,
        'intake_version', job.intake_version,
        'contract', pg_catalog.jsonb_build_object(
            'id', job.contract_id,
            'version', job.contract_version
        ),
        'payload_sha256', (
            SELECT pg_catalog.jsonb_agg(
                pg_catalog.get_byte(job.payload_sha256, byte_offset)
                ORDER BY byte_offset
            )
            FROM pg_catalog.generate_series(
                0, pg_catalog.octet_length(job.payload_sha256) - 1
            ) AS byte_offset
        ),
        'required_profile', job.required_profile,
        'required_operation', job.required_operation,
        'required_slots', job.required_slots,
        'priority', job.priority,
        'requested_not_before_unix_us', CASE
            WHEN job.requested_not_before IS NULL THEN NULL
            ELSE (pg_catalog.date_part('epoch', job.requested_not_before) * 1000000)::BIGINT
        END,
        'ready_at_unix_us',
            (pg_catalog.date_part('epoch', job.ready_at) * 1000000)::BIGINT,
        'max_attempts', job.max_attempts,
        'state', job.state,
        'state_reason', job.state_reason,
        'submitted_at_unix_us', CASE
            WHEN job.submitted_at IS NULL THEN NULL
            ELSE (pg_catalog.date_part('epoch', job.submitted_at) * 1000000)::BIGINT
        END,
        'submitted_by', job.submitted_by,
        'state_changed_at_unix_us',
            (pg_catalog.date_part('epoch', job.state_changed_at) * 1000000)::BIGINT,
        'closed_at_unix_us', CASE
            WHEN job.closed_at IS NULL THEN NULL
            ELSE (pg_catalog.date_part('epoch', job.closed_at) * 1000000)::BIGINT
        END,
        'cancelled_by', job.cancelled_by,
        'cancellation_reason', job.cancellation_reason
    )
    FROM %1$I.jobs job
    WHERE job.tenant_id = p_tenant_id AND job.job_id = p_job_id
$get$;

CREATE FUNCTION %1$I.cp_job_attempts_v1(p_tenant_id TEXT, p_job_id TEXT)
RETURNS JSONB
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $attempts$
    SELECT COALESCE(
        pg_catalog.jsonb_agg(
            pg_catalog.jsonb_build_object(
                'attempt_generation', attempt.attempt_generation,
                'runner_id', attempt.runner_id,
                'session_id', attempt.session_id::TEXT,
                'lease_id', attempt.lease_id::TEXT,
                'state', attempt.state,
                'leased_at_unix_us',
                    (pg_catalog.date_part('epoch', attempt.leased_at) * 1000000)::BIGINT,
                'lease_expires_at_unix_us',
                    (pg_catalog.date_part('epoch', attempt.lease_expires_at) * 1000000)::BIGINT,
                'closed_at_unix_us', CASE
                    WHEN attempt.closed_at IS NULL THEN NULL
                    ELSE (pg_catalog.date_part('epoch', attempt.closed_at) * 1000000)::BIGINT
                END,
                'terminal_result_code', attempt.terminal_result_code,
                'cpu_milliseconds', attempt.cpu_milliseconds,
                'output_bytes', attempt.output_bytes
            ) ORDER BY attempt.attempt_generation
        ),
        '[]'::JSONB
    )
    FROM %1$I.job_attempts attempt
    WHERE attempt.tenant_id = p_tenant_id AND attempt.job_id = p_job_id
$attempts$;

CREATE FUNCTION %1$I.cp_job_cancel_v1(
    p_tenant_id TEXT,
    p_job_id TEXT,
    p_reason TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $cancel$
DECLARE
    v_state TEXT;
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
BEGIN
    SELECT job.state INTO v_state
    FROM %1$I.jobs job
    WHERE job.tenant_id = p_tenant_id AND job.job_id = p_job_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN pg_catalog.jsonb_build_object('status', 'not_found');
    END IF;
    IF v_state = 'cancelled' THEN
        RETURN pg_catalog.jsonb_build_object('status', 'already_cancelled');
    END IF;
    IF v_state <> 'ready' THEN
        RETURN pg_catalog.jsonb_build_object(
            'status', 'not_cancellable', 'state', v_state
        );
    END IF;

    UPDATE %1$I.jobs
    SET state = 'cancelled',
        closed_at = v_now,
        state_changed_at = v_now,
        state_reason = 'operator_cancelled',
        cancelled_by = 'db:' || session_user,
        cancellation_reason = p_reason
    WHERE tenant_id = p_tenant_id AND job_id = p_job_id;
    RETURN pg_catalog.jsonb_build_object('status', 'cancelled');
END
$cancel$;
$management_routines$, v_schema);

    EXECUTE pg_catalog.format($fleet_poll$
CREATE OR REPLACE FUNCTION %1$I.cp_fleet_poll(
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
    v_requeued_job_ids TEXT[] := ARRAY[]::TEXT[];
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
    v_capacity RECORD;
    v_capacity_revision BIGINT;
    v_configured_workspace_ceiling INTEGER;
    v_registered_workspaces INTEGER;
    v_resident_workspaces INTEGER;
    v_runnable_workspaces INTEGER;
    v_allocated_cpu_millicores BIGINT;
    v_allocated_memory_bytes BIGINT;
    v_warm_pool_reserved_slots INTEGER;
    v_live_leases BIGINT;
    v_free_slots BIGINT;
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
       OR pg_catalog.jsonb_typeof(p_request -> 'capacity' -> 'profiles') <> 'array'
       OR pg_catalog.jsonb_typeof(p_request -> 'capacity' -> 'operations') <> 'array'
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
    BEGIN
        v_capacity_revision := (p_request -> 'capacity' ->> 'revision')::BIGINT;
        v_configured_workspace_ceiling :=
            (p_request -> 'capacity' ->> 'configured_workspace_ceiling')::INTEGER;
        v_registered_workspaces :=
            (p_request -> 'capacity' ->> 'registered_workspaces')::INTEGER;
        v_resident_workspaces :=
            (p_request -> 'capacity' ->> 'resident_workspaces')::INTEGER;
        v_runnable_workspaces :=
            (p_request -> 'capacity' ->> 'runnable_workspaces')::INTEGER;
        v_allocated_cpu_millicores :=
            (p_request -> 'capacity' ->> 'allocated_cpu_millicores')::BIGINT;
        v_allocated_memory_bytes :=
            (p_request -> 'capacity' ->> 'allocated_memory_bytes')::BIGINT;
        v_warm_pool_reserved_slots :=
            (p_request -> 'capacity' ->> 'warm_pool_reserved_slots')::INTEGER;
    EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
        RETURN pg_catalog.jsonb_build_object('status', 'invalid_input');
    END;
    IF v_capacity_revision IS NULL OR v_capacity_revision < 0
       OR v_configured_workspace_ceiling IS NULL
       OR v_registered_workspaces IS NULL
       OR v_resident_workspaces IS NULL
       OR v_runnable_workspaces IS NULL
       OR v_allocated_cpu_millicores IS NULL
       OR v_allocated_memory_bytes IS NULL
       OR v_warm_pool_reserved_slots IS NULL
       OR v_configured_workspace_ceiling NOT BETWEEN 0 AND 1000000
       OR v_registered_workspaces NOT BETWEEN 0 AND 1000000
       OR v_resident_workspaces NOT BETWEEN 0 AND 1000000
       OR v_runnable_workspaces NOT BETWEEN 0 AND 1000000
       OR v_allocated_cpu_millicores NOT BETWEEN 0 AND 1000000000
       OR v_allocated_memory_bytes NOT BETWEEN 0 AND 1125899906842624
       OR v_warm_pool_reserved_slots NOT BETWEEN 0 AND 1000000 THEN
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

    -- Capacity revisions are monotonic only within the current session. A
    -- replay with the same revision must contain the same capacity snapshot.
    IF v_process_exists
       AND v_process_closed_at IS NULL
       AND v_session_id IS NOT NULL
       AND v_current_process_id IS NOT DISTINCT FROM v_process_id
       AND v_requested_session_id IS NOT DISTINCT FROM v_session_id
       AND v_requested_session_generation IS NOT DISTINCT FROM v_session_generation
       AND v_sequence = v_last_sequence + 1 THEN
        SELECT revision, configured_workspace_ceiling, registered_workspaces,
               resident_workspaces, runnable_workspaces, allocated_cpu_millicores,
               allocated_memory_bytes, warm_pool_reserved_slots, profiles, operations
        INTO v_capacity
        FROM %1$I.runner_capacity_current
        WHERE tenant_id = v_tenant_id AND runner_id = v_runner_id
          AND session_id = v_session_id AND session_generation = v_session_generation
        FOR UPDATE;
        IF FOUND AND (
            v_capacity_revision < v_capacity.revision
            OR (
                v_capacity_revision = v_capacity.revision
                AND (
                    v_configured_workspace_ceiling IS DISTINCT FROM v_capacity.configured_workspace_ceiling
                    OR v_registered_workspaces IS DISTINCT FROM v_capacity.registered_workspaces
                    OR v_resident_workspaces IS DISTINCT FROM v_capacity.resident_workspaces
                    OR v_runnable_workspaces IS DISTINCT FROM v_capacity.runnable_workspaces
                    OR v_allocated_cpu_millicores IS DISTINCT FROM v_capacity.allocated_cpu_millicores
                    OR v_allocated_memory_bytes IS DISTINCT FROM v_capacity.allocated_memory_bytes
                    OR v_warm_pool_reserved_slots IS DISTINCT FROM v_capacity.warm_pool_reserved_slots
                    OR p_request -> 'capacity' -> 'profiles' IS DISTINCT FROM v_capacity.profiles
                    OR p_request -> 'capacity' -> 'operations' IS DISTINCT FROM v_capacity.operations
                )
            )
        ) THEN
            RETURN pg_catalog.jsonb_build_object('status', 'request_conflict');
        END IF;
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
        v_capacity_revision,
        v_configured_workspace_ceiling,
        v_registered_workspaces,
        v_resident_workspaces,
        v_runnable_workspaces,
        v_allocated_cpu_millicores,
        v_allocated_memory_bytes,
        v_warm_pool_reserved_slots,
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
                closed_at = CASE WHEN v_operation_generation >= v_attempt.max_attempts THEN v_now ELSE NULL END,
                state_changed_at = v_now,
                state_reason = CASE
                    WHEN v_operation_generation >= v_attempt.max_attempts THEN 'attempt_limit'
                    ELSE 'released'
                END
            WHERE tenant_id = v_tenant_id AND job_id = v_operation_job_id AND state = 'leased';
            GET DIAGNOSTICS v_effect_rows = ROW_COUNT;
            IF v_operation_generation < v_attempt.max_attempts AND v_effect_rows = 1 THEN
                v_requeued_job_ids := pg_catalog.array_append(v_requeued_job_ids, v_operation_job_id);
            END IF;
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
                END,
                state_changed_at = v_now,
                state_reason = CASE
                    WHEN v_report.value ->> 'outcome' = 'succeeded' THEN 'succeeded'
                    WHEN v_report.value ->> 'outcome' = 'failed_terminal' THEN 'terminal_failure'
                    WHEN v_report_generation >= v_attempt.max_attempts THEN 'attempt_limit'
                    ELSE 'retryable_failure'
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
                closed_at = CASE WHEN v_expired.attempt_generation >= v_expired.max_attempts THEN v_now ELSE NULL END,
                state_changed_at = v_now,
                state_reason = CASE
                    WHEN v_expired.attempt_generation >= v_expired.max_attempts THEN 'attempt_limit'
                    ELSE 'lease_expired'
                END
            WHERE tenant_id = v_expired.tenant_id AND job_id = v_expired.job_id AND state = 'leased';
            GET DIAGNOSTICS v_effect_rows = ROW_COUNT;
            IF v_expired.attempt_generation < v_expired.max_attempts AND v_effect_rows = 1 THEN
                v_requeued_job_ids := pg_catalog.array_append(v_requeued_job_ids, v_expired.job_id);
            END IF;
        END IF;
    END LOOP;

    -- Capacity uses every live lease for this runner, including leases from a
    -- prior session. Completed, released, and expired work no longer consumes
    -- a slot because those transitions occur before this count.
    SELECT pg_catalog.count(*)
    INTO v_live_leases
    FROM %1$I.job_attempts attempt
    WHERE attempt.tenant_id = v_tenant_id
      AND attempt.runner_id = v_runner_id
      AND attempt.state = 'leased'
      AND attempt.lease_expires_at > v_now;
    v_free_slots := GREATEST(
        v_configured_workspace_ceiling::BIGINT
            - v_registered_workspaces::BIGINT
            - v_warm_pool_reserved_slots::BIGINT
            - v_live_leases,
        0::BIGINT
    );

    -- Lock only the ready, compatible prefix that can be assigned in this
    -- poll. This preserves the stable fairness order while leaving later work
    -- available to other runners through SKIP LOCKED.
    FOR v_candidate IN
        SELECT j.tenant_id, j.job_id
        FROM %1$I.jobs j
        WHERE j.tenant_id = v_tenant_id
          AND j.intake_version = 1
          AND j.state = 'ready'
          AND j.ready_at <= v_now
          AND NOT (j.job_id = ANY(v_requeued_job_ids))
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.jsonb_array_elements(p_request -> 'terminal_reports') report
              WHERE report ->> 'job_id' = j.job_id
          )
          AND EXISTS (
              SELECT 1 FROM pg_catalog.jsonb_array_elements(p_request -> 'supported_contracts') contract
              WHERE contract ->> 'id' = j.contract_id AND contract ->> 'version' = j.contract_version
          )
          AND EXISTS (
              SELECT 1
              FROM pg_catalog.jsonb_array_elements_text(p_request -> 'capacity' -> 'profiles') profile(value)
              WHERE profile.value = j.required_profile
          )
          AND EXISTS (
              SELECT 1
              FROM pg_catalog.jsonb_array_elements_text(p_request -> 'capacity' -> 'operations') operation(value)
              WHERE operation.value = j.required_operation
          )
        ORDER BY j.priority DESC, j.ready_at, j.job_id
        LIMIT LEAST(v_free_slots, 16::BIGINT)
        FOR UPDATE SKIP LOCKED
    LOOP
        v_candidate_job_ids := pg_catalog.array_append(v_candidate_job_ids, v_candidate.job_id);
    END LOOP;

    -- Only pre-time retained candidate identities are eligible for assignment.
    -- Their stable priority/ready/job order avoids assignment-order drift.
    FOR v_candidate IN
        SELECT j.tenant_id, j.job_id, j.contract_id, j.contract_version, j.payload_sha256, j.max_attempts
        FROM %1$I.jobs j
        WHERE j.tenant_id = v_tenant_id AND j.job_id = ANY(v_candidate_job_ids)
          AND j.intake_version = 1 AND j.state = 'ready' AND j.ready_at <= v_now
          AND NOT (j.job_id = ANY(v_requeued_job_ids))
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.jsonb_array_elements(p_request -> 'terminal_reports') report
              WHERE report ->> 'job_id' = j.job_id
          )
          AND EXISTS (
              SELECT 1 FROM pg_catalog.jsonb_array_elements(p_request -> 'supported_contracts') contract
              WHERE contract ->> 'id' = j.contract_id AND contract ->> 'version' = j.contract_version
          )
          AND EXISTS (
              SELECT 1
              FROM pg_catalog.jsonb_array_elements_text(p_request -> 'capacity' -> 'profiles') profile(value)
              WHERE profile.value = j.required_profile
          )
          AND EXISTS (
              SELECT 1
              FROM pg_catalog.jsonb_array_elements_text(p_request -> 'capacity' -> 'operations') operation(value)
              WHERE operation.value = j.required_operation
          )
        ORDER BY j.priority DESC, j.ready_at, j.job_id
        LIMIT LEAST(v_free_slots, 16::BIGINT)
    LOOP
        SELECT COALESCE(pg_catalog.max(attempt_generation), 0) + 1
        INTO v_attempt_generation FROM %1$I.job_attempts
        WHERE tenant_id = v_candidate.tenant_id AND job_id = v_candidate.job_id;
        IF v_attempt_generation > v_candidate.max_attempts THEN
            UPDATE %1$I.jobs SET
                state = 'dead_letter', closed_at = v_now,
                state_changed_at = v_now, state_reason = 'attempt_limit'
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
        UPDATE %1$I.jobs SET
            state = 'leased', state_changed_at = v_now, state_reason = 'assigned'
        WHERE tenant_id = v_candidate.tenant_id AND job_id = v_candidate.job_id;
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

    EXECUTE pg_catalog.format(
        'ALTER FUNCTION %1$I.cp_mark_job_intake_retired() OWNER TO cp_control_plane_owner',
        v_schema
    );
    EXECUTE pg_catalog.format(
        'ALTER FUNCTION %1$I.cp_job_submit_v1(TEXT,TEXT,TEXT,TEXT,BYTEA,TEXT,TEXT,INTEGER,BIGINT,INTEGER,BYTEA) OWNER TO cp_control_plane_owner;
         ALTER FUNCTION %1$I.cp_job_get_v1(TEXT,TEXT) OWNER TO cp_control_plane_owner;
         ALTER FUNCTION %1$I.cp_job_attempts_v1(TEXT,TEXT) OWNER TO cp_control_plane_owner;
         ALTER FUNCTION %1$I.cp_job_cancel_v1(TEXT,TEXT,TEXT) OWNER TO cp_control_plane_owner',
        v_schema
    );
    EXECUTE pg_catalog.format(
        'REVOKE ALL ON TABLE %1$I.jobs, %1$I.job_intake_keys FROM PUBLIC, cp_server_runtime, cp_job_management',
        v_schema
    );
    EXECUTE pg_catalog.format(
        'REVOKE ALL ON FUNCTION %1$I.cp_mark_job_intake_retired() FROM PUBLIC, cp_server_runtime, cp_job_management',
        v_schema
    );
    EXECUTE pg_catalog.format(
        'REVOKE ALL ON FUNCTION
             %1$I.cp_job_submit_v1(TEXT,TEXT,TEXT,TEXT,BYTEA,TEXT,TEXT,INTEGER,BIGINT,INTEGER,BYTEA),
             %1$I.cp_job_get_v1(TEXT,TEXT),
             %1$I.cp_job_attempts_v1(TEXT,TEXT),
             %1$I.cp_job_cancel_v1(TEXT,TEXT,TEXT)
         FROM PUBLIC, cp_server_runtime, cp_job_management;
         GRANT EXECUTE ON FUNCTION
             %1$I.cp_job_submit_v1(TEXT,TEXT,TEXT,TEXT,BYTEA,TEXT,TEXT,INTEGER,BIGINT,INTEGER,BYTEA),
             %1$I.cp_job_get_v1(TEXT,TEXT),
             %1$I.cp_job_attempts_v1(TEXT,TEXT),
             %1$I.cp_job_cancel_v1(TEXT,TEXT,TEXT)
         TO cp_job_management',
        v_schema
    );
    EXECUTE 'RESET ROLE';
    EXECUTE pg_catalog.format(
        'REVOKE REFERENCES ON TABLE %I.tenants FROM cp_control_plane_owner',
        v_schema
    );
    EXECUTE pg_catalog.format('REVOKE CREATE ON SCHEMA %I FROM cp_control_plane_owner', v_schema);
EXCEPTION
    WHEN insufficient_privilege THEN
        RAISE EXCEPTION 'operator must create and administer cp_job_management before migration';
END
$job_intake_setup$;

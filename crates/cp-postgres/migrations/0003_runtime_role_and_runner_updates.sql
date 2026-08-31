-- This migration is deliberately additive: 0001 and 0002 remain immutable.
ALTER TABLE runners ADD COLUMN IF NOT EXISTS updated_at BIGINT;
UPDATE runners SET updated_at = created_at WHERE updated_at IS NULL;
ALTER TABLE runners ALTER COLUMN updated_at SET NOT NULL;

-- The capability roles are cluster-global, and their explicit grants
-- accumulate across application schemas. The constrained recorder generated
-- below is nevertheless static and schema-qualified to its creation schema.
-- Serialize only shared role bootstrap; deploy one production application
-- schema per fixed role pair until deployment-specific role names exist.
DO $bootstrap$
DECLARE
    v_runtime_unsafe BOOLEAN;
    v_owner_unsafe BOOLEAN;
BEGIN
    PERFORM pg_catalog.pg_advisory_xact_lock(1313165890);
    SELECT rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
           OR rolreplication OR rolbypassrls OR rolinherit
    INTO v_runtime_unsafe
    FROM pg_catalog.pg_roles WHERE rolname = 'cp_server_runtime';
    IF v_runtime_unsafe THEN
        RAISE EXCEPTION 'existing role cp_server_runtime is not a safe NOLOGIN capability role';
    END IF;
    SELECT rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
           OR rolreplication OR rolbypassrls OR rolinherit
    INTO v_owner_unsafe
    FROM pg_catalog.pg_roles WHERE rolname = 'cp_control_plane_owner';
    IF v_owner_unsafe THEN
        RAISE EXCEPTION 'existing role cp_control_plane_owner is not a safe NOLOGIN capability owner';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'cp_server_runtime') THEN
        CREATE ROLE cp_server_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'cp_control_plane_owner') THEN
        CREATE ROLE cp_control_plane_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;
EXCEPTION
    WHEN insufficient_privilege THEN
        RAISE EXCEPTION 'operator must create cp_server_runtime and administer cp_control_plane_owner before migration';
END
$bootstrap$;

-- The migrator must be a superuser or an existing member of this NOLOGIN
-- owner role; PostgreSQL otherwise refuses the ownership transfer below.
-- Deliberately do not grant that membership automatically from a migration.
DO $owner_check$
BEGIN
    IF NOT pg_catalog.pg_has_role(CURRENT_USER, 'cp_control_plane_owner', 'MEMBER')
       AND NOT (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER) THEN
        RAISE EXCEPTION 'migration role must be a member of cp_control_plane_owner or a superuser';
    END IF;
END
$owner_check$;

-- Resolve the connection's schema exactly once while applying the migration.
-- The generated recorder contains only schema-qualified static SQL and fixes
-- its execution search path to pg_catalog; it never uses runtime dynamic SQL.
DO $schema_setup$
DECLARE
    v_schema NAME := pg_catalog.current_schema();
    v_schema_oid OID;
    v_role_name TEXT;
    v_role_oid OID;
    v_recorder_oid OID;
    v_recorder_matches BIGINT;
    v_runtime_role_oid OID;
    v_owner_role_oid OID;
BEGIN
    IF v_schema IS NULL
       OR v_schema IN ('pg_catalog', 'information_schema')
       OR pg_catalog.to_regnamespace(v_schema::TEXT) IS NULL THEN
        RAISE EXCEPTION 'migration requires a valid application schema in search_path';
    END IF;
    v_schema_oid := pg_catalog.to_regnamespace(v_schema::TEXT);
    SELECT oid INTO v_runtime_role_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'cp_server_runtime';
    SELECT oid INTO v_owner_role_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'cp_control_plane_owner';
    IF v_runtime_role_oid IS NULL OR v_owner_role_oid IS NULL THEN
        RAISE EXCEPTION 'required capability roles are unavailable';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace schema_row
        CROSS JOIN LATERAL pg_catalog.aclexplode(schema_row.nspacl) privilege
        WHERE schema_row.oid = v_schema_oid
          AND privilege.grantee = 0
          AND privilege.privilege_type = 'CREATE'
    ) THEN
        RAISE EXCEPTION 'application schema permits unsafe PUBLIC CREATE';
    END IF;

    -- Roles are cluster-global, so safe attributes alone are insufficient:
    -- a pre-existing role could inherit a privileged parent or arrive with
    -- target-database rights. Inspect only direct ACL grantees and ownership;
    -- PUBLIC defaults such as CONNECT and TEMP are deliberately not effective
    -- privilege checks here. Incoming migrator membership of the NOLOGIN owner
    -- is permitted. No unknown privilege is silently revoked or rewritten.
    FOR v_role_name, v_role_oid IN
        SELECT rolname, oid
        FROM pg_catalog.pg_roles
        WHERE rolname IN ('cp_server_runtime', 'cp_control_plane_owner')
    LOOP
        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_auth_members membership
            WHERE membership.member = v_role_oid
        ) THEN
            RAISE EXCEPTION 'existing capability role has unsafe membership';
        END IF;

        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_database database_row
            LEFT JOIN LATERAL pg_catalog.aclexplode(database_row.datacl) privilege ON TRUE
            WHERE database_row.datname = pg_catalog.current_database()
              AND (database_row.datdba = v_role_oid OR privilege.grantee = v_role_oid)
        ) OR EXISTS (
            SELECT 1
            FROM pg_catalog.pg_namespace schema_row
            LEFT JOIN LATERAL pg_catalog.aclexplode(schema_row.nspacl) privilege ON TRUE
            WHERE schema_row.oid = v_schema_oid
              AND (schema_row.nspowner = v_role_oid OR privilege.grantee = v_role_oid)
        ) OR EXISTS (
            SELECT 1
            FROM pg_catalog.pg_class relation_row
            LEFT JOIN LATERAL pg_catalog.aclexplode(relation_row.relacl) privilege ON TRUE
            WHERE relation_row.relnamespace = v_schema_oid
              AND relation_row.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
              AND (relation_row.relowner = v_role_oid OR privilege.grantee = v_role_oid)
        ) OR EXISTS (
            SELECT 1
            FROM pg_catalog.pg_proc function_row
            LEFT JOIN LATERAL pg_catalog.aclexplode(function_row.proacl) privilege ON TRUE
            WHERE function_row.pronamespace = v_schema_oid
              AND (function_row.proowner = v_role_oid OR privilege.grantee = v_role_oid)
        ) OR EXISTS (
            SELECT 1
            FROM pg_catalog.pg_default_acl default_acl
            LEFT JOIN LATERAL pg_catalog.aclexplode(default_acl.defaclacl) privilege ON TRUE
            WHERE default_acl.defaclnamespace IN (0, v_schema_oid)
              AND (default_acl.defaclrole = v_role_oid OR privilege.grantee = v_role_oid)
        ) THEN
            RAISE EXCEPTION 'existing capability role has unsafe direct privilege or ownership';
        END IF;
    END LOOP;

    EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO cp_server_runtime', v_schema);
    EXECUTE pg_catalog.format(
        'GRANT SELECT ON TABLE %1$I._sqlx_migrations, %1$I.tenants, %1$I.runners,
         %1$I.runner_certificates, %1$I.runner_attestation_bindings, %1$I.snapshot_bindings,
         %1$I.restore_grants, %1$I.spent_attestation_nonces TO cp_server_runtime',
        v_schema
    );
    EXECUTE pg_catalog.format(
        'GRANT INSERT, UPDATE, DELETE ON TABLE %1$I.spent_attestation_nonces TO cp_server_runtime',
        v_schema
    );

    -- PostgreSQL requires the target function owner to have CREATE on this
    -- schema during ALTER FUNCTION ... OWNER. Keep that capability scoped to
    -- this migration transaction: grant it only for the transfer below and
    -- revoke it before the migration commits. The migrator must control the
    -- application schema and be a member of the NOLOGIN owner role.
    EXECUTE pg_catalog.format('GRANT USAGE, CREATE ON SCHEMA %I TO cp_control_plane_owner', v_schema);
    EXECUTE pg_catalog.format(
        'GRANT SELECT, UPDATE ON TABLE %1$I.tenants, %1$I.runners, %1$I.runner_certificates,
         %1$I.runner_attestation_bindings, %1$I.snapshot_bindings TO cp_control_plane_owner',
        v_schema
    );
    EXECUTE pg_catalog.format('GRANT INSERT ON TABLE %I.snapshot_bindings TO cp_control_plane_owner', v_schema);

    EXECUTE pg_catalog.format($recorder$
CREATE FUNCTION %1$I.cp_record_snapshot_binding(
    p_snapshot_id TEXT,
    p_tenant_id TEXT,
    p_runner_id TEXT,
    p_certificate_sha256 BYTEA,
    p_workspace_id TEXT,
    p_manifest_sha256 BYTEA,
    p_policy_sha256 BYTEA,
    p_created_at BIGINT
) RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $body$
DECLARE
    v_tenant_state TEXT;
    v_runner_state TEXT;
    v_certificate_state TEXT;
    v_policy_state TEXT;
    v_existing_tenant TEXT;
    v_existing_exact BOOLEAN;
    v_inserted BIGINT;
BEGIN
    IF p_snapshot_id !~ '^[A-Za-z0-9-]{1,64}$'
       OR p_tenant_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'
       OR p_runner_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'
       OR p_workspace_id !~ '^[A-Za-z0-9-]{1,64}$'
       OR pg_catalog.octet_length(p_certificate_sha256) <> 32
       OR pg_catalog.octet_length(p_manifest_sha256) <> 32
       OR pg_catalog.octet_length(p_policy_sha256) <> 32
       OR p_created_at < 0 THEN
        RETURN 'invalid_input';
    END IF;

    -- Canonical authorization lock order: tenant, runner, certificate,
    -- active policy binding. Lifecycle writers use the same prefixes.
    SELECT state INTO v_tenant_state
    FROM %1$I.tenants WHERE tenant_id = p_tenant_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'runner_not_authorized';
    END IF;
    IF v_tenant_state <> 'active' THEN
        RETURN 'tenant_not_authorized';
    END IF;

    SELECT state INTO v_runner_state
    FROM %1$I.runners
    WHERE tenant_id = p_tenant_id AND runner_id = p_runner_id FOR UPDATE;
    IF v_runner_state IS DISTINCT FROM 'active' THEN
        RETURN 'runner_not_authorized';
    END IF;

    SELECT state INTO v_certificate_state
    FROM %1$I.runner_certificates
    WHERE certificate_sha256 = p_certificate_sha256
      AND tenant_id = p_tenant_id AND runner_id = p_runner_id FOR UPDATE;
    IF v_certificate_state IS DISTINCT FROM 'active' THEN
        RETURN 'runner_not_authorized';
    END IF;

    SELECT state INTO v_policy_state
    FROM %1$I.runner_attestation_bindings
    WHERE tenant_id = p_tenant_id AND runner_id = p_runner_id
      AND policy_sha256 = p_policy_sha256 AND state = 'active' FOR UPDATE;
    IF v_policy_state IS DISTINCT FROM 'active' THEN
        RETURN 'policy_not_authorized';
    END IF;

    SELECT tenant_id,
           tenant_id = p_tenant_id AND runner_id = p_runner_id
             AND source_workspace_id = p_workspace_id
             AND manifest_sha256 = p_manifest_sha256
             AND policy_sha256 = p_policy_sha256
    INTO v_existing_tenant, v_existing_exact
    FROM %1$I.snapshot_bindings
    WHERE snapshot_id = p_snapshot_id FOR KEY SHARE;
    IF FOUND THEN
        IF v_existing_tenant <> p_tenant_id THEN
            RETURN 'snapshot_not_authorized';
        END IF;
        IF NOT v_existing_exact THEN
            RETURN 'snapshot_binding_conflict';
        END IF;
    END IF;

    INSERT INTO %1$I.snapshot_bindings (
        snapshot_id, tenant_id, runner_id, source_workspace_id,
        manifest_sha256, policy_sha256, created_at
    ) VALUES (
        p_snapshot_id, p_tenant_id, p_runner_id, p_workspace_id,
        p_manifest_sha256, p_policy_sha256, p_created_at
    ) ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS v_inserted = ROW_COUNT;
    IF v_inserted = 0 THEN
        SELECT tenant_id,
               tenant_id = p_tenant_id AND runner_id = p_runner_id
                 AND source_workspace_id = p_workspace_id
                 AND manifest_sha256 = p_manifest_sha256
                 AND policy_sha256 = p_policy_sha256
        INTO v_existing_tenant, v_existing_exact
        FROM %1$I.snapshot_bindings
        WHERE snapshot_id = p_snapshot_id;
        IF v_existing_tenant IS DISTINCT FROM p_tenant_id THEN
            RETURN 'snapshot_not_authorized';
        END IF;
        IF v_existing_exact IS DISTINCT FROM TRUE THEN
            RETURN 'snapshot_binding_conflict';
        END IF;
    END IF;
    RETURN 'ok';
END
$body$
$recorder$, v_schema);

    EXECUTE pg_catalog.format(
        'ALTER FUNCTION %1$I.cp_record_snapshot_binding(TEXT, TEXT, TEXT, BYTEA, TEXT, BYTEA, BYTEA, BIGINT)
         OWNER TO cp_control_plane_owner',
        v_schema
    );
    -- A NOINHERIT migrator may transfer ownership by membership but cannot
    -- otherwise act as the new owner. Assume only the fixed NOLOGIN owner for
    -- this ACL transition, then reset before revoking the temporary schema
    -- CREATE grant as the schema-controlling migrator.
    EXECUTE 'SET LOCAL ROLE cp_control_plane_owner';
    EXECUTE pg_catalog.format(
        'REVOKE ALL ON FUNCTION %1$I.cp_record_snapshot_binding(TEXT, TEXT, TEXT, BYTEA, TEXT, BYTEA, BYTEA, BIGINT)
         FROM PUBLIC',
        v_schema
    );
    EXECUTE pg_catalog.format(
        'GRANT EXECUTE ON FUNCTION %1$I.cp_record_snapshot_binding(TEXT, TEXT, TEXT, BYTEA, TEXT, BYTEA, BYTEA, BIGINT)
         TO cp_server_runtime',
        v_schema
    );
    SELECT COUNT(*), MIN(function_row.oid)
    INTO v_recorder_matches, v_recorder_oid
    FROM pg_catalog.pg_proc function_row
    WHERE function_row.oid = pg_catalog.to_regprocedure(
              pg_catalog.format(
                  '%I.cp_record_snapshot_binding(text,text,text,bytea,text,bytea,bytea,bigint)',
                  v_schema
              )
          )
      AND function_row.pronamespace = v_schema_oid
      AND function_row.proname = 'cp_record_snapshot_binding'
      AND function_row.proargtypes = '25 25 25 17 25 17 17 20'::oidvector;
    IF v_recorder_matches <> 1
       OR v_recorder_oid IS NULL
       OR NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_proc function_row
            WHERE function_row.oid = v_recorder_oid
              AND function_row.proowner = v_owner_role_oid
       )
       OR NOT pg_catalog.has_function_privilege('cp_control_plane_owner', v_recorder_oid, 'EXECUTE')
       OR NOT pg_catalog.has_function_privilege('cp_server_runtime', v_recorder_oid, 'EXECUTE')
       OR EXISTS (
            SELECT 1
            FROM pg_catalog.pg_proc function_row
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(function_row.proacl, pg_catalog.acldefault('f', function_row.proowner))
            ) privilege
            WHERE function_row.oid = v_recorder_oid
              AND (
                   privilege.grantee = 0
                   OR privilege.grantee NOT IN (
                       v_owner_role_oid,
                       v_runtime_role_oid
                   )
                   OR privilege.privilege_type <> 'EXECUTE'
                   OR (privilege.grantee = v_runtime_role_oid
                       AND privilege.is_grantable)
              )
       ) THEN
        RAISE EXCEPTION 'snapshot recorder has unsafe execute privilege';
    END IF;
    EXECUTE 'RESET ROLE';
    EXECUTE pg_catalog.format('REVOKE CREATE ON SCHEMA %I FROM cp_control_plane_owner', v_schema);
END
$schema_setup$;

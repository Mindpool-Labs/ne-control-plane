//! Live key-release contract tests driven through the public runtime client.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::{
    env,
    path::PathBuf,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::SigningKey;
use ne_attestation::{
    AttestationProvider, Evidence, EvidenceRequest, Measurement, Nonce, ProviderType,
    SoftwareProvider,
};
use ne_seal::{
    key_release::ControlPlaneKeyRelease,
    key_release_cp::{ControlPlaneKeyReleaseClient, ControlPlaneTlsFiles, CpWrapClient},
    types::{
        DekEnvelope, KekProvider, SEAL_VERSION, SealEnvelope, SealingPolicy, SealingTrustAnchor,
    },
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, date_time_ymd,
};
use tempfile::TempDir;
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    sync::Barrier,
    task::JoinSet,
    time::{Instant, sleep},
};
use zeroize::Zeroizing;

const MANIFEST_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const MANIFEST_HASH_BYTES: [u8; 32] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];
const SNAPSHOT_ID: &str = "01J0SNAPSHOTKEYRELEASE";
const DEK: [u8; 32] = [0x5a; 32];

/// This drives the full external contract. Deleting the nonce claim before
/// Transit decrypt, changing any AAD input, or accepting an unauthenticated
/// TLS client makes one of the assertions below fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision loopback PostgreSQL and OpenBao"]
async fn runtime_mtls_key_release_survives_live_dependency_transitions() -> Result<()> {
    let environment = IntegrationEnvironment::from_env()?;
    let certificates = Certificates::new()?;
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let race_signing_key = SigningKey::from_bytes(&[0x43; 32]);
    let race_policy = policy(&race_signing_key);
    let policy = policy(&signing_key);
    let enrollment_evidence = evidence(&signing_key, &policy, 0)?;
    let race_enrollment_evidence = evidence(&race_signing_key, &race_policy, 15)?;

    migrate(&environment).await?;
    environment
        .admin(
            &["tenant", "create", "--tenant-id", "integration-tenant"],
            "integration-tenant active",
        )
        .await?;
    enroll_runner(&environment, &certificates, &policy, &enrollment_evidence).await?;
    environment
        .admin(
            &["tenant", "create", "--tenant-id", "race-tenant"],
            "race-tenant active",
        )
        .await?;
    enroll_runner_as(
        &environment,
        &certificates,
        &race_policy,
        &race_enrollment_evidence,
        "race-tenant",
        "race-runner",
        "race-client.pem",
    )
    .await?;
    environment
        .assert_runtime_least_privilege_and_record_capability()
        .await?;
    let mut server = RunningServer::start(&environment, &certificates)
        .await
        .context("start initial cp-server")?;
    let runtime = runtime_client(&server, &certificates)?;

    let encrypts_before_wrap = environment.encrypt_count()?;
    let seal = match wrap_seal(&runtime, &policy).await {
        Ok(seal) => seal,
        Err(_) if environment.encrypt_count()? == encrypts_before_wrap => {
            bail!("initial wrap failed before Transit encryption")
        }
        Err(_) => bail!("initial wrap failed after Transit encryption"),
    };
    issue_grant(&environment).await?;
    let first_evidence = evidence(&signing_key, &policy, 1)?;
    let decrypts_before_first_release = environment.decrypt_count()?;
    assert_eq!(
        *runtime.release_dek(&seal, &first_evidence).await?,
        DEK,
        "the runtime client must recover the wrapped DEK"
    );
    if environment.decrypt_count()? != decrypts_before_first_release + 1 {
        bail!("the successful release did not make exactly one Transit decrypt request")
    }

    assert_conflicting_binding_single_winner(
        &server,
        &certificates,
        &policy,
        &race_policy,
        &environment,
    )
    .await?;

    assert_single_winner(
        &server,
        &certificates,
        &seal,
        evidence(&signing_key, &policy, 2)?,
    )
    .await?;

    server.stop().await?;
    environment.restart_postgres().await?;
    server = RunningServer::start(&environment, &certificates)
        .await
        .context("start restarted cp-server")?;
    let mut runtime = runtime_client(&server, &certificates)?;
    assert_eq!(
        *runtime
            .release_dek(&seal, &evidence(&signing_key, &policy, 9)?)
            .await?,
        DEK
    );
    environment
        .admin(
            &["grant", "revoke", "--grant-id", "grant-initial"],
            "grant-initial revoked",
        )
        .await?;
    server.stop().await?;
    server = RunningServer::start(&environment, &certificates)
        .await
        .context("restart cp-server after grant revocation")?;
    runtime = runtime_client(&server, &certificates)?;
    let revoked_grant_nonces_before = environment.nonce_count().await?;
    let revoked_grant_decrypts_before = environment.decrypt_count()?;
    assert_denied(
        runtime
            .release_dek(&seal, &evidence(&signing_key, &policy, 11)?)
            .await,
    )?;
    if environment.nonce_count().await? != revoked_grant_nonces_before
        || environment.decrypt_count()? != revoked_grant_decrypts_before
    {
        bail!("revoked grant denial mutated nonce or Transit decrypt state")
    }

    assert_binding_mutations_are_denied(&runtime, &seal, &signing_key, &policy).await?;

    environment.replace_transit_token(&environment.invalid_transit_token_file)?;
    assert_wrap_unavailable(
        runtime
            .wrap_dek(
                &DEK,
                "integration-workspace",
                "01J0TRANSITUNAVAILABLE",
                MANIFEST_HASH,
                &policy,
            )
            .await,
    )?;
    if environment
        .snapshot_binding_count("01J0TRANSITUNAVAILABLE")
        .await?
        != 0
    {
        bail!("Transit-denied wrap left a durable snapshot binding")
    }
    environment.replace_transit_token(&environment.next_transit_token_file)?;
    let rotated_seal =
        wrap_seal_for(&runtime, &policy, "01J0TRANSITUNAVAILABLE", MANIFEST_HASH).await?;
    issue_grant_for(&environment, "grant-transit", "01J0TRANSITUNAVAILABLE").await?;
    let rotated_evidence = evidence(&signing_key, &policy, 6)?;
    assert_eq!(
        *runtime
            .release_dek(&rotated_seal, &rotated_evidence)
            .await?,
        DEK
    );

    let unavailable_seal =
        wrap_seal_for(&runtime, &policy, "01J0TRANSITOUTAGE", MANIFEST_HASH).await?;
    issue_grant_for(&environment, "grant-outage", "01J0TRANSITOUTAGE").await?;
    environment.pause_openbao().await?;
    let unavailable_evidence = evidence(&signing_key, &policy, 7)?;
    assert_unavailable(
        runtime
            .release_dek(&unavailable_seal, &unavailable_evidence)
            .await,
    )?;
    environment
        .unpause_openbao()
        .await
        .context("resume Transit outage")?;
    assert_denied(
        runtime
            .release_dek(&unavailable_seal, &unavailable_evidence)
            .await,
    )?;
    let recovered_evidence = evidence(&signing_key, &policy, 8)?;
    assert_eq!(
        *runtime
            .release_dek(&unavailable_seal, &recovered_evidence)
            .await?,
        DEK
    );

    let database_seal =
        wrap_seal_for(&runtime, &policy, "01J0POSTGRESOUTAGE", MANIFEST_HASH).await?;
    issue_grant_for(&environment, "grant-postgres", "01J0POSTGRESOUTAGE").await?;
    let database_evidence = evidence(&signing_key, &policy, 12)?;
    let database_outage_nonces_before = environment.nonce_count().await?;
    let database_outage_decrypts_before = environment.decrypt_count()?;
    environment.stop_postgres().await?;
    assert_unavailable(
        runtime
            .release_dek(&database_seal, &database_evidence)
            .await,
    )?;
    environment.start_postgres().await?;
    if environment.nonce_count().await? != database_outage_nonces_before
        || environment.decrypt_count()? != database_outage_decrypts_before
    {
        bail!("PostgreSQL outage mutated nonce or Transit decrypt state")
    }
    server.stop().await?;
    server = RunningServer::start(&environment, &certificates)
        .await
        .context("restart cp-server after PostgreSQL recovery")?;
    runtime = runtime_client(&server, &certificates)?;
    assert_eq!(
        *runtime
            .release_dek(&database_seal, &database_evidence)
            .await?,
        DEK
    );

    let mut image_server = RunningServer::start_image(&environment, &certificates)
        .await
        .context("start release image")?;
    let image_runtime = runtime_client(&image_server, &certificates)?;
    assert_eq!(
        *image_runtime
            .release_dek(&database_seal, &evidence(&signing_key, &policy, 13)?)
            .await?,
        DEK,
        "the release image must serve the mTLS v2 path"
    );
    image_server.stop().await?;

    assert_invalid_clients_do_not_complete_http(&server, &certificates).await?;
    let retained_seal =
        wrap_seal_for(&runtime, &policy, "01J0RETAINEDCONNECTION", MANIFEST_HASH).await?;
    issue_grant_for(&environment, "grant-retained", "01J0RETAINEDCONNECTION").await?;
    let mut retained_tunnel = OneConnectionTunnel::start(server.api_port).await?;
    let retained_runtime = runtime_client_for_endpoint(&retained_tunnel.endpoint(), &certificates)?;
    assert_eq!(
        *retained_runtime
            .release_dek(&retained_seal, &evidence(&signing_key, &policy, 14)?)
            .await?,
        DEK
    );
    retained_tunnel.assert_one_accept()?;
    environment
        .admin(
            &["runner", "revoke", "--runner-id", "integration-runner"],
            "integration-runner revoked",
        )
        .await?;
    let revoked_evidence = evidence(&signing_key, &policy, 10)?;
    let nonce_count_before = environment.nonce_count().await?;
    let decrypt_count_before = environment.decrypt_count()?;
    assert_denied(
        retained_runtime
            .release_dek(&retained_seal, &revoked_evidence)
            .await,
    )?;
    retained_tunnel.assert_one_accept()?;
    retained_tunnel.stop().await?;
    if environment.nonce_count().await? != nonce_count_before
        || environment.decrypt_count()? != decrypt_count_before
    {
        bail!("runner revocation denial claimed a nonce or Transit decrypt")
    }
    server.stop().await
}

struct IntegrationEnvironment {
    database_url_file: PathBuf,
    admin_database_url_file: PathBuf,
    image_database_url_file: PathBuf,
    transit_token_file: PathBuf,
    next_transit_token_file: PathBuf,
    invalid_transit_token_file: PathBuf,
    transit_ca_cert_file: PathBuf,
    transit_audit_log_file: PathBuf,
    postgres_container_id: String,
    openbao_container_id: String,
    network_name: String,
    integration_label: String,
    image_tag: String,
}

impl IntegrationEnvironment {
    fn from_env() -> Result<Self> {
        Ok(Self {
            database_url_file: required_path("CP_TEST_DATABASE_URL_FILE")?,
            admin_database_url_file: required_path("CP_TEST_ADMIN_DATABASE_URL_FILE")?,
            image_database_url_file: required_path("CP_TEST_IMAGE_DATABASE_URL_FILE")?,
            transit_token_file: required_path("CP_TEST_TRANSIT_TOKEN_FILE")?,
            next_transit_token_file: required_path("CP_TEST_NEXT_TRANSIT_TOKEN_FILE")?,
            invalid_transit_token_file: required_path("CP_TEST_INVALID_TRANSIT_TOKEN_FILE")?,
            transit_ca_cert_file: required_path("CP_TEST_TRANSIT_CA_CERT_FILE")?,
            transit_audit_log_file: required_path("CP_TEST_TRANSIT_AUDIT_LOG_FILE")?,
            postgres_container_id: required_value("CP_TEST_POSTGRES_CONTAINER_ID")?,
            openbao_container_id: required_value("CP_TEST_OPENBAO_CONTAINER_ID")?,
            network_name: required_value("CP_TEST_NETWORK_NAME")?,
            integration_label: required_value("CP_TEST_INTEGRATION_LABEL")?,
            image_tag: required_value("CP_TEST_IMAGE_TAG")?,
        })
    }

    fn server_pid_file(&self) -> PathBuf {
        self.database_url_file.with_file_name("cp-server.pid")
    }

    fn write_server_pid(&self, pid: u32) -> Result<()> {
        std::fs::write(self.server_pid_file(), pid.to_string())
            .context("record cp-server process identifier")
    }

    fn remove_server_pid(&self) -> Result<()> {
        match std::fs::remove_file(self.server_pid_file()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => bail!("remove cp-server process identifier failed"),
        }
    }

    async fn docker(&self, args: &[&str], context: &'static str) -> Result<()> {
        let status = Command::new("docker")
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .context(context)?;
        if status.success() {
            Ok(())
        } else {
            bail!("{context} failed")
        }
    }

    async fn published_port(&self, container_id: &str, container_port: &str) -> Result<String> {
        let output = Command::new("docker")
            .args(["port", container_id, container_port])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .await
            .context("read integration container port")?;
        if !output.status.success() {
            bail!("read integration container port failed")
        }
        let address = std::str::from_utf8(&output.stdout)
            .map_err(|_| anyhow!("integration container port was invalid"))?
            .trim();
        if !address.starts_with("127.0.0.1:") || address.len() <= "127.0.0.1:".len() {
            bail!("integration container port was not loopback")
        }
        Ok(address.to_owned())
    }

    async fn transit_url(&self) -> Result<String> {
        let address = self
            .published_port(&self.openbao_container_id, "8200")
            .await?;
        let port = address
            .strip_prefix("127.0.0.1:")
            .ok_or_else(|| anyhow!("integration Transit port was invalid"))?;
        Ok(format!("https://localhost:{port}"))
    }

    fn image_transit_url() -> &'static str {
        "https://openbao:8200"
    }

    fn replace_transit_token(&self, source: &PathBuf) -> Result<()> {
        let replacement = self.transit_token_file.with_extension("next");
        std::fs::copy(source, &replacement).context("copy replacement Transit token")?;
        std::fs::rename(replacement, &self.transit_token_file)
            .context("atomically replace Transit token")?;
        Ok(())
    }

    async fn pause_openbao(&self) -> Result<()> {
        self.docker(&["pause", &self.openbao_container_id], "pause OpenBao")
            .await
    }

    async fn unpause_openbao(&self) -> Result<()> {
        self.docker(&["unpause", &self.openbao_container_id], "unpause OpenBao")
            .await?;
        wait_for_ready_with_ca(
            &format!("{}/v1/sys/health", self.transit_url().await?),
            &self.transit_ca_cert_file,
        )
        .await
    }

    async fn restart_postgres(&self) -> Result<()> {
        self.docker(
            &["restart", "--time", "5", &self.postgres_container_id],
            "restart PostgreSQL",
        )
        .await?;
        self.wait_for_healthy(&self.postgres_container_id).await?;
        self.replace_database_address(
            &self
                .published_port(&self.postgres_container_id, "5432")
                .await?,
        )
    }

    async fn stop_postgres(&self) -> Result<()> {
        self.docker(&["stop", &self.postgres_container_id], "stop PostgreSQL")
            .await
    }

    async fn start_postgres(&self) -> Result<()> {
        self.docker(&["start", &self.postgres_container_id], "start PostgreSQL")
            .await?;
        self.wait_for_healthy(&self.postgres_container_id).await?;
        self.replace_database_address(
            &self
                .published_port(&self.postgres_container_id, "5432")
                .await?,
        )
    }

    async fn snapshot_binding_count(&self, snapshot_id: &str) -> Result<i64> {
        let database_url = std::fs::read_to_string(&self.database_url_file)
            .map_err(|_| anyhow!("read integration database URL failed"))?;
        let pool = sqlx::PgPool::connect(database_url.trim())
            .await
            .map_err(|_| anyhow!("connect integration database failed"))?;
        sqlx::query_scalar("SELECT COUNT(*) FROM snapshot_bindings WHERE snapshot_id = $1")
            .bind(snapshot_id)
            .fetch_one(&pool)
            .await
            .map_err(|_| anyhow!("read integration snapshot binding failed"))
    }

    async fn nonce_count(&self) -> Result<i64> {
        let database_url = std::fs::read_to_string(&self.database_url_file)
            .map_err(|_| anyhow!("read integration database URL failed"))?;
        let pool = sqlx::PgPool::connect(database_url.trim())
            .await
            .map_err(|_| anyhow!("connect integration database failed"))?;
        sqlx::query_scalar("SELECT COUNT(*) FROM spent_attestation_nonces")
            .fetch_one(&pool)
            .await
            .map_err(|_| anyhow!("read integration nonce count failed"))
    }

    fn decrypt_count(&self) -> Result<usize> {
        let audit = std::fs::read(&self.transit_audit_log_file)
            .map_err(|_| anyhow!("read integration Transit audit log failed"))?;
        count_transit_requests(&audit, "transit/decrypt/ne-snapshot-kek")
    }

    fn encrypt_count(&self) -> Result<usize> {
        let audit = std::fs::read(&self.transit_audit_log_file)
            .map_err(|_| anyhow!("read integration Transit audit log failed"))?;
        count_transit_requests(&audit, "transit/encrypt/ne-snapshot-kek")
    }

    async fn wait_for_healthy(&self, container_id: &str) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let output = Command::new("docker")
                .args([
                    "inspect",
                    "--format",
                    "{{.State.Health.Status}}",
                    container_id,
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .output()
                .await
                .context("read integration container health")?;
            if output.status.success() && output.stdout.trim_ascii() == b"healthy" {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("timed out waiting for integration container health")
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    fn replace_database_address(&self, address: &str) -> Result<()> {
        for url_file in [&self.database_url_file, &self.admin_database_url_file] {
            let current = Zeroizing::new(
                std::fs::read(url_file).map_err(|_| anyhow!("read database URL failed"))?,
            );
            let at = current
                .iter()
                .position(|byte| *byte == b'@')
                .ok_or_else(|| anyhow!("database URL was invalid"))?;
            let path = current[at + 1..]
                .iter()
                .position(|byte| *byte == b'/')
                .map(|offset| at + 1 + offset)
                .ok_or_else(|| anyhow!("database URL was invalid"))?;
            let mut replacement = Zeroizing::new(Vec::with_capacity(current.len() + address.len()));
            replacement.extend_from_slice(&current[..=at]);
            replacement.extend_from_slice(address.as_bytes());
            replacement.extend_from_slice(&current[path..]);
            let temporary = url_file.with_extension("replacement");
            std::fs::write(&temporary, &*replacement)
                .map_err(|_| anyhow!("write replacement database URL failed"))?;
            std::fs::rename(temporary, url_file)
                .map_err(|_| anyhow!("replace database URL failed"))?;
        }
        Ok(())
    }

    fn database_url(&self) -> Result<String> {
        let value = Zeroizing::new(
            std::fs::read_to_string(&self.database_url_file)
                .map_err(|_| anyhow!("read integration database URL failed"))?,
        );
        let trimmed = value.trim();
        if trimmed.starts_with("postgresql://") {
            Ok(trimmed.to_owned())
        } else {
            bail!("integration database URL was invalid")
        }
    }

    fn admin_database_url(&self) -> Result<String> {
        let value = Zeroizing::new(
            std::fs::read_to_string(&self.admin_database_url_file)
                .map_err(|_| anyhow!("read integration admin database URL failed"))?,
        );
        let trimmed = value.trim();
        if trimmed.starts_with("postgresql://") {
            Ok(trimmed.to_owned())
        } else {
            bail!("integration admin database URL was invalid")
        }
    }

    async fn configure_runtime_login(&self) -> Result<()> {
        let runtime_url = self.database_url()?;
        let password = runtime_url
            .strip_prefix("postgresql://cp_server_runtime_login:")
            .and_then(|value| value.split_once('@').map(|(password, _)| password))
            .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .ok_or_else(|| anyhow!("integration runtime database URL was invalid"))?;
        let admin_url = self.admin_database_url()?;
        let admin = sqlx::PgPool::connect(&admin_url)
            .await
            .map_err(|_| anyhow!("connect integration admin database failed"))?;
        sqlx::query("DROP ROLE IF EXISTS cp_server_runtime_login")
            .execute(&admin)
            .await
            .map_err(|_| anyhow!("reset integration runtime login failed"))?;
        let statement = format!(
            "CREATE ROLE cp_server_runtime_login LOGIN IN ROLE cp_server_runtime PASSWORD '{password}'"
        );
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&admin)
            .await
            .map_err(|_| anyhow!("create integration runtime login failed"))?;
        Ok(())
    }

    /// The serving role must not lock or mutate lifecycle rows directly. Its
    /// one privileged write path is the constrained record function, which
    /// validates and locks every authorization predicate itself.
    async fn assert_runtime_least_privilege_and_record_capability(&self) -> Result<()> {
        let pool = sqlx::PgPool::connect(&self.database_url()?)
            .await
            .map_err(|_| anyhow!("connect runtime PostgreSQL role failed"))?;
        let fingerprint: Vec<u8> = sqlx::query_scalar(
            "SELECT certificate_sha256 FROM runner_certificates WHERE tenant_id = 'integration-tenant' \
             AND runner_id = 'integration-runner' AND state = 'active'",
        )
        .fetch_one(&pool)
        .await
        .map_err(|_| anyhow!("read runtime certificate selector failed"))?;
        let policy: Vec<u8> = sqlx::query_scalar(
            "SELECT policy_sha256 FROM runner_attestation_bindings WHERE tenant_id = 'integration-tenant' \
             AND runner_id = 'integration-runner' AND state = 'active'",
        )
        .fetch_one(&pool)
        .await
        .map_err(|_| anyhow!("read runtime policy selector failed"))?;
        for statement in [
            "SELECT state FROM tenants WHERE tenant_id = 'integration-tenant' FOR SHARE",
            "UPDATE runners SET state = 'revoked' WHERE runner_id = 'integration-runner'",
            "INSERT INTO snapshot_bindings (snapshot_id, tenant_id, runner_id, source_workspace_id, manifest_sha256, policy_sha256, created_at) VALUES ('runtime-direct-write', 'integration-tenant', 'integration-runner', 'integration-workspace', decode('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'hex'), decode('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'hex'), 1)",
            "SELECT pg_catalog.pg_read_file('postgresql.conf')",
        ] {
            if sqlx::query(statement).execute(&pool).await.is_ok() {
                bail!("runtime PostgreSQL role unexpectedly received a privileged capability")
            }
        }
        let mut transaction = pool
            .begin()
            .await
            .map_err(|_| anyhow!("begin runtime PostgreSQL transaction failed"))?;
        sqlx::query(
            "INSERT INTO spent_attestation_nonces (nonce_sha256, expires_at, claimed_at) \
             VALUES (decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'hex'), 2, 1) \
             ON CONFLICT (nonce_sha256) DO UPDATE SET expires_at = EXCLUDED.expires_at, \
             claimed_at = EXCLUDED.claimed_at WHERE spent_attestation_nonces.expires_at < EXCLUDED.claimed_at",
        )
        .execute(&mut *transaction)
        .await
        .map_err(|_| anyhow!("claim runtime nonce failed"))?;
        let call =
            |snapshot: &str, tenant: &str, runner: &str, certificate: &[u8], policy: &[u8]| {
                sqlx::query_scalar::<_, String>(
                    "SELECT public.cp_record_snapshot_binding($1, $2, $3, $4, $5, $6, $7, $8)",
                )
                .bind(snapshot.to_owned())
                .bind(tenant.to_owned())
                .bind(runner.to_owned())
                .bind(certificate.to_vec())
                .bind("integration-workspace".to_owned())
                .bind(MANIFEST_HASH_BYTES.to_vec())
                .bind(policy.to_vec())
                .bind(1_i64)
            };
        if call(
            "runtime-privilege-probe",
            "integration-tenant",
            "integration-runner",
            &fingerprint,
            &policy,
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| anyhow!("call constrained runtime record function failed"))?
            != "ok"
        {
            bail!("constrained runtime record function rejected exact authorization")
        }
        for (tenant, runner, certificate, candidate_policy, expected) in [
            (
                "race-tenant",
                "integration-runner",
                fingerprint.as_slice(),
                policy.as_slice(),
                "runner_not_authorized",
            ),
            (
                "integration-tenant",
                "race-runner",
                fingerprint.as_slice(),
                policy.as_slice(),
                "runner_not_authorized",
            ),
            (
                "integration-tenant",
                "integration-runner",
                &[0_u8; 32][..],
                policy.as_slice(),
                "runner_not_authorized",
            ),
            (
                "integration-tenant",
                "integration-runner",
                fingerprint.as_slice(),
                &[0_u8; 32][..],
                "policy_not_authorized",
            ),
        ] {
            let outcome = call(
                "runtime-privilege-reject",
                tenant,
                runner,
                certificate,
                candidate_policy,
            )
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| {
                anyhow!("call constrained runtime record function rejection case failed")
            })?;
            if outcome != expected {
                bail!("constrained runtime record function crossed an authorization predicate")
            }
        }
        transaction
            .rollback()
            .await
            .map_err(|_| anyhow!("roll back runtime PostgreSQL permission probe failed"))
    }

    async fn admin(&self, arguments: &[&str], expected: &str) -> Result<()> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cp-server"));
        command
            .arg("--admin-database-url-file")
            .arg(&self.admin_database_url_file)
            .args(arguments)
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        remove_integration_environment(&mut command);
        let output = command
            .output()
            .await
            .context("run cp-server administration")?;
        if !output.status.success() || output.stdout.trim_ascii() != expected.as_bytes() {
            bail!("cp-server administration action failed for expected stable state: {expected}")
        }
        Ok(())
    }
}

struct Certificates {
    directory: TempDir,
    server_ca: Certificate,
    wrong_ca_client: (Certificate, KeyPair),
    expired_client: (Certificate, KeyPair),
}

impl Certificates {
    fn new() -> Result<Self> {
        let (server_ca, server_ca_key) = certificate_authority("integration-server-ca")?;
        let (wrong_ca, wrong_ca_key) = certificate_authority("integration-wrong-ca")?;
        let (server, server_key) = signed_certificate(
            &server_ca,
            &server_ca_key,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
            false,
        )?;
        let valid_client = signed_certificate(
            &server_ca,
            &server_ca_key,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            false,
        )?;
        let race_client = signed_certificate(
            &server_ca,
            &server_ca_key,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            false,
        )?;
        let wrong_ca_client = signed_certificate(
            &wrong_ca,
            &wrong_ca_key,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            false,
        )?;
        let expired_client = signed_certificate(
            &server_ca,
            &server_ca_key,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            true,
        )?;
        let directory = TempDir::new()?;
        write_pem(directory.path().join("server.pem"), server.pem())?;
        write_pem(
            directory.path().join("server-key.pem"),
            server_key.serialize_pem(),
        )?;
        write_pem(directory.path().join("runner-ca.pem"), server_ca.pem())?;
        write_pem(directory.path().join("client.pem"), valid_client.0.pem())?;
        write_pem(
            directory.path().join("client-key.pem"),
            valid_client.1.serialize_pem(),
        )?;
        write_pem(
            directory.path().join("race-client.pem"),
            race_client.0.pem(),
        )?;
        write_pem(
            directory.path().join("race-client-key.pem"),
            race_client.1.serialize_pem(),
        )?;
        for file in [
            "server.pem",
            "server-key.pem",
            "runner-ca.pem",
            "client.pem",
            "client-key.pem",
            "race-client.pem",
            "race-client-key.pem",
        ] {
            make_image_readable(&directory.path().join(file))?;
        }
        Ok(Self {
            directory,
            server_ca,
            wrong_ca_client,
            expired_client,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }
}

struct RunningServer {
    process: ServerProcess,
    api_port: u16,
    pid_file: Option<PathBuf>,
}

enum ServerProcess {
    Local(Child),
    Image(String),
}

impl RunningServer {
    async fn start(
        environment: &IntegrationEnvironment,
        certificates: &Certificates,
    ) -> Result<Self> {
        let api_port = free_port()?;
        let probe_port = free_port()?;
        let binary = env!("CARGO_BIN_EXE_cp-server");
        let transit_url = environment.transit_url().await?;
        let mut command = Command::new(binary);
        command
            .kill_on_drop(true)
            .arg("serve")
            .arg("--confirm-no-v1-control-plane-seals")
            .arg("--database-url-file")
            .arg(&environment.database_url_file)
            .arg("--transit-token-file")
            .arg(&environment.transit_token_file)
            .arg("--transit-ca-cert-file")
            .arg(&environment.transit_ca_cert_file)
            .arg("--transit-url")
            .arg(transit_url)
            .args([
                "--transit-mount",
                "transit",
                "--transit-key",
                "ne-snapshot-kek",
            ])
            .arg("--tls-cert-file")
            .arg(certificates.path("server.pem"))
            .arg("--tls-key-file")
            .arg(certificates.path("server-key.pem"))
            .arg("--runner-ca-file")
            .arg(certificates.path("runner-ca.pem"))
            .args(["--api-bind", &format!("127.0.0.1:{api_port}")])
            .args(["--probe-bind", &format!("127.0.0.1:{probe_port}")])
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        remove_integration_environment(&mut command);
        let mut child = command.spawn().context("start cp-server")?;
        environment.write_server_pid(
            child
                .id()
                .ok_or_else(|| anyhow!("read cp-server process identifier failed"))?,
        )?;
        let readiness = format!("http://127.0.0.1:{probe_port}/readyz/fleet");
        if let Err(error) = wait_for_ready(&readiness).await {
            let exited = child.try_wait()?.is_some();
            if exited {
                let output = child.wait_with_output().await?;
                environment.remove_server_pid()?;
                let detail = String::from_utf8_lossy(&output.stderr);
                let class = if detail
                    .contains("PostgreSQL initial pool connection failed: configuration")
                {
                    "PostgreSQL pool configuration"
                } else if detail
                    .contains("PostgreSQL initial pool connection failed: invalid argument")
                {
                    "PostgreSQL pool invalid argument"
                } else if detail
                    .contains("PostgreSQL initial pool connection failed: database rejected")
                {
                    "PostgreSQL pool database rejected"
                } else if detail.contains("PostgreSQL initial pool connection failed: network I/O")
                {
                    "PostgreSQL pool network I/O"
                } else if detail.contains("PostgreSQL initial pool connection failed: TLS") {
                    "PostgreSQL pool TLS"
                } else if detail.contains("PostgreSQL initial pool connection failed: protocol") {
                    "PostgreSQL pool protocol"
                } else if detail.contains("PostgreSQL initial pool connection failed: pool timeout")
                {
                    "PostgreSQL pool timeout"
                } else if detail.contains("PostgreSQL initial pool connection failed: pool closed")
                {
                    "PostgreSQL pool closed"
                } else if detail.contains("PostgreSQL initial pool connection failed: worker") {
                    "PostgreSQL pool worker"
                } else if detail.contains("PostgreSQL initial pool connection failed: unavailable")
                {
                    "PostgreSQL pool unavailable"
                } else if detail.contains("Transit readiness check failed") {
                    "Transit readiness"
                } else if detail.contains("PostgreSQL schema was not current") {
                    "PostgreSQL schema validation"
                } else if detail.contains("PostgreSQL was unavailable") {
                    "PostgreSQL connection"
                } else if detail.contains("TLS configuration") {
                    "TLS configuration"
                } else {
                    "unclassified startup"
                };
                return Err(
                    error.context(format!("cp-server {class} failed before probe readiness"))
                );
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            environment.remove_server_pid()?;
            return Err(error.context("cp-server probe did not become ready"));
        }
        Ok(Self {
            process: ServerProcess::Local(child),
            api_port,
            pid_file: Some(environment.server_pid_file()),
        })
    }

    async fn start_image(
        environment: &IntegrationEnvironment,
        certificates: &Certificates,
    ) -> Result<Self> {
        let api_port = free_port()?;
        let probe_port = free_port()?;
        let container_name = format!("cp-server-image-{}", unique_suffix()?);
        let server_certificate = certificates.path("server.pem");
        let server_key = certificates.path("server-key.pem");
        let runner_ca = certificates.path("runner-ca.pem");
        let mut command = Command::new("docker");
        command
            .args(["run", "--detach", "--name", &container_name])
            .args(["--label", &environment.integration_label])
            .args(["--network", &environment.network_name])
            .args(["--publish", &format!("127.0.0.1:{api_port}:8443")])
            .args(["--publish", &format!("127.0.0.1:{probe_port}:8081")]);
        for (source, target) in [
            (
                &environment.image_database_url_file,
                "/run/secrets/database-url",
            ),
            (
                &environment.transit_token_file,
                "/run/secrets/transit-token",
            ),
            (
                &environment.transit_ca_cert_file,
                "/run/secrets/transit-ca.pem",
            ),
            (&server_certificate, "/run/secrets/server-cert.pem"),
            (&server_key, "/run/secrets/server-key.pem"),
            (&runner_ca, "/run/secrets/runner-ca.pem"),
        ] {
            let source = source
                .to_str()
                .ok_or_else(|| anyhow!("integration secret mount path was invalid"))?;
            command.args([
                "--mount",
                &format!("type=bind,source={source},target={target},readonly"),
            ]);
        }
        command
            .arg(&environment.image_tag)
            .args([
                "serve",
                "--confirm-no-v1-control-plane-seals",
                "--database-url-file",
                "/run/secrets/database-url",
                "--transit-token-file",
                "/run/secrets/transit-token",
                "--transit-ca-cert-file",
                "/run/secrets/transit-ca.pem",
                "--transit-url",
                IntegrationEnvironment::image_transit_url(),
                "--transit-mount",
                "transit",
                "--transit-key",
                "ne-snapshot-kek",
                "--tls-cert-file",
                "/run/secrets/server-cert.pem",
                "--tls-key-file",
                "/run/secrets/server-key.pem",
                "--runner-ca-file",
                "/run/secrets/runner-ca.pem",
                "--api-bind",
                "0.0.0.0:8443",
                "--probe-bind",
                "0.0.0.0:8081",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let status = command.status().await.context("start cp-server image")?;
        if !status.success() {
            bail!("start cp-server image failed")
        }
        let readiness = format!("http://127.0.0.1:{probe_port}/readyz/fleet");
        if let Err(error) = wait_for_ready(&readiness).await {
            let logs = Command::new("docker")
                .args(["logs", &container_name])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .await
                .map(|output| {
                    format!(
                        "{}{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    )
                })
                .unwrap_or_default();
            let class = if logs.contains("secret file was unavailable") {
                "mounted secret access"
            } else if logs.contains("Transit readiness check failed") {
                "Transit TLS or availability"
            } else if logs.contains("PostgreSQL initial pool connection failed") {
                "PostgreSQL connection"
            } else if logs.contains("TLS configuration") {
                "mTLS configuration"
            } else {
                "unclassified startup"
            };
            let _ = Command::new("docker")
                .args(["rm", "--force", &container_name])
                .status()
                .await;
            return Err(error.context(format!(
                "cp-server image {class} failed before probe readiness"
            )));
        }
        Ok(Self {
            process: ServerProcess::Image(container_name),
            api_port,
            pid_file: None,
        })
    }

    fn endpoint(&self) -> String {
        format!("https://localhost:{}/v1", self.api_port)
    }

    async fn stop(&mut self) -> Result<()> {
        match &mut self.process {
            ServerProcess::Local(child) => {
                child.kill().await.context("stop cp-server")?;
                child.wait().await.context("wait for cp-server")?;
            }
            ServerProcess::Image(container_name) => {
                let status = Command::new("docker")
                    .args(["rm", "--force", container_name])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await
                    .context("stop cp-server image")?;
                if !status.success() {
                    bail!("stop cp-server image failed")
                }
            }
        }
        if let Some(pid_file) = &self.pid_file {
            match std::fs::remove_file(pid_file) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(_) => bail!("remove cp-server process identifier failed"),
            }
        } else {
            Ok(())
        }
    }
}

async fn migrate(environment: &IntegrationEnvironment) -> Result<()> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cp-server"));
    command
        .arg("migrate")
        .arg("--admin-database-url-file")
        .arg(&environment.admin_database_url_file)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    remove_integration_environment(&mut command);
    let status = command.status().await.context("run cp-server migrations")?;
    if status.success() {
        environment.configure_runtime_login().await
    } else {
        bail!("cp-server migration failed")
    }
}

fn remove_integration_environment(command: &mut Command) {
    for name in [
        "CP_TEST_DATABASE_URL_FILE",
        "CP_TEST_ADMIN_DATABASE_URL_FILE",
        "CP_TEST_IMAGE_DATABASE_URL_FILE",
        "CP_TEST_TRANSIT_TOKEN_FILE",
        "CP_TEST_NEXT_TRANSIT_TOKEN_FILE",
        "CP_TEST_INVALID_TRANSIT_TOKEN_FILE",
        "CP_TEST_TRANSIT_CA_CERT_FILE",
        "CP_TEST_POSTGRES_CONTAINER_ID",
        "CP_TEST_OPENBAO_CONTAINER_ID",
    ] {
        command.env_remove(name);
    }
}

fn runtime_client(
    server: &RunningServer,
    certificates: &Certificates,
) -> Result<ControlPlaneKeyReleaseClient> {
    runtime_client_for_endpoint(&server.endpoint(), certificates)
}

fn runtime_client_for_endpoint(
    endpoint: &str,
    certificates: &Certificates,
) -> Result<ControlPlaneKeyReleaseClient> {
    runtime_client_for_files(endpoint, certificates, "client.pem", "client-key.pem")
}

fn runtime_client_for_files(
    endpoint: &str,
    certificates: &Certificates,
    client_certificate: &str,
    client_key: &str,
) -> Result<ControlPlaneKeyReleaseClient> {
    ControlPlaneKeyReleaseClient::new_mtls(
        endpoint.to_owned(),
        None,
        ControlPlaneTlsFiles {
            ca_cert: certificates.path("runner-ca.pem"),
            client_cert: certificates.path(client_certificate),
            client_key: certificates.path(client_key),
        },
        Arc::new(now),
    )
    .map_err(|_| anyhow!("construct runtime mTLS client failed"))
}

async fn raw_wrap_denial(
    server: &RunningServer,
    certificates: &Certificates,
    client_certificate: &str,
    client_key: &str,
    policy: &SealingPolicy,
    snapshot_id: &str,
    manifest_hash: &str,
) -> Result<(reqwest::StatusCode, String)> {
    let ca_pem = std::fs::read(certificates.path("runner-ca.pem"))
        .map_err(|_| anyhow!("read integration runner CA failed"))?;
    let mut identity_pem = Zeroizing::new(
        std::fs::read(certificates.path(client_certificate))
            .map_err(|_| anyhow!("read integration raw client certificate failed"))?,
    );
    let client_key = Zeroizing::new(
        std::fs::read(certificates.path(client_key))
            .map_err(|_| anyhow!("read integration raw client key failed"))?,
    );
    identity_pem.extend_from_slice(&client_key);
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(
            reqwest::Certificate::from_pem(&ca_pem)
                .map_err(|_| anyhow!("parse integration runner CA failed"))?,
        )
        .identity(
            reqwest::Identity::from_pem(&identity_pem)
                .map_err(|_| anyhow!("parse integration raw client identity failed"))?,
        )
        .build()
        .map_err(|_| anyhow!("construct integration raw mTLS client failed"))?;
    let response = client
        .post(format!(
            "https://localhost:{}/v2/seal/wrap-dek",
            server.api_port
        ))
        .json(&serde_json::json!({
            "dek_b64": B64.encode(DEK),
            "snapshot_id": snapshot_id,
            "workspace_id": "integration-workspace",
            "manifest_canonical_sha256": manifest_hash,
            "policy": policy,
        }))
        .send()
        .await
        .map_err(|_| anyhow!("send integration raw mTLS wrap failed"))?;
    let status = response.status();
    let body: serde_json::Value = response
        .json()
        .await
        .map_err(|_| anyhow!("parse integration raw mTLS denial failed"))?;
    let reason = body
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("integration raw mTLS denial omitted reason"))?;
    Ok((status, reason.to_owned()))
}

struct OneConnectionTunnel {
    port: u16,
    accepts: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<Result<()>>,
}

impl OneConnectionTunnel {
    async fn start(destination_port: u16) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .context("bind retained-connection tunnel")?;
        let port = listener
            .local_addr()
            .context("read retained-connection tunnel address")?
            .port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let task_accepts = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            let (mut client, _) = listener
                .accept()
                .await
                .context("accept retained tunnel connection")?;
            task_accepts.fetch_add(1, Ordering::SeqCst);
            drop(listener);
            let mut server = TcpStream::connect(("127.0.0.1", destination_port))
                .await
                .context("connect retained tunnel to cp-server")?;
            copy_bidirectional(&mut client, &mut server)
                .await
                .context("forward retained tunnel connection")?;
            Ok(())
        });
        Ok(Self {
            port,
            accepts,
            task,
        })
    }

    fn endpoint(&self) -> String {
        format!("https://localhost:{}/v1", self.port)
    }

    fn assert_one_accept(&self) -> Result<()> {
        if self.accepts.load(Ordering::SeqCst) == 1 {
            Ok(())
        } else {
            bail!("retained-connection tunnel accepted an unexpected connection count")
        }
    }

    async fn stop(&mut self) -> Result<()> {
        self.task.abort();
        match (&mut self.task).await {
            Err(error) if error.is_cancelled() => Ok(()),
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) | Err(_) => bail!("stop retained-connection tunnel failed"),
        }
    }
}

fn policy(signing_key: &SigningKey) -> SealingPolicy {
    SealingPolicy {
        accept_provider_types: vec![ProviderType::Software],
        freshness_seconds: 300,
        trust_anchor: SealingTrustAnchor::Software {
            expected_signer: signing_key.verifying_key().to_bytes(),
        },
        expected_measurement: Some(Measurement([0x11; 32])),
    }
}

fn evidence(signing_key: &SigningKey, policy: &SealingPolicy, nonce_byte: u8) -> Result<Evidence> {
    let provider = SoftwareProvider::new(signing_key.clone());
    provider
        .generate(
            &EvidenceRequest {
                workspace_id: "integration-workspace".to_owned(),
                measurement: policy
                    .expected_measurement
                    .context("measurement required")?,
                nonce: Nonce::new(vec![nonce_byte; 32]).context("construct nonce")?,
            },
            now(),
        )
        .context("generate software evidence")
}

async fn wrap_seal(
    runtime: &ControlPlaneKeyReleaseClient,
    policy: &SealingPolicy,
) -> Result<SealEnvelope> {
    wrap_seal_for(runtime, policy, SNAPSHOT_ID, MANIFEST_HASH).await
}

async fn wrap_seal_for(
    runtime: &ControlPlaneKeyReleaseClient,
    policy: &SealingPolicy,
    snapshot_id: &str,
    manifest_hash: &str,
) -> Result<SealEnvelope> {
    let (wrapped_dek, wrap_nonce) = runtime
        .wrap_dek(
            &DEK,
            "integration-workspace",
            snapshot_id,
            manifest_hash,
            policy,
        )
        .await
        .context("wrap DEK with runtime client")?;
    Ok(SealEnvelope {
        seal_version: SEAL_VERSION,
        snapshot_id: snapshot_id.to_owned(),
        attestation_policy_id: None,
        policy: policy.clone(),
        dek_envelope: DekEnvelope {
            kek_provider: KekProvider::ControlPlane,
            wrapped_dek,
            wrap_nonce,
        },
        manifest_canonical_sha256: manifest_hash.to_owned(),
        signer_pubkey_b64: String::new(),
        signature_b64: String::new(),
    })
}

async fn enroll_runner(
    environment: &IntegrationEnvironment,
    certificates: &Certificates,
    policy: &SealingPolicy,
    evidence: &Evidence,
) -> Result<()> {
    enroll_runner_as(
        environment,
        certificates,
        policy,
        evidence,
        "integration-tenant",
        "integration-runner",
        "client.pem",
    )
    .await
}

async fn enroll_runner_as(
    environment: &IntegrationEnvironment,
    certificates: &Certificates,
    policy: &SealingPolicy,
    evidence: &Evidence,
    tenant_id: &str,
    runner_id: &str,
    certificate_name: &str,
) -> Result<()> {
    let policy_file = certificates.path("policy.json");
    let evidence_file = certificates.path("enrollment-evidence.json");
    let nonce_file = certificates.path("enrollment-nonce");
    let certificate_file = certificates.path(certificate_name);
    let runner_ca_file = certificates.path("runner-ca.pem");
    std::fs::write(&policy_file, serde_json::to_vec(policy)?)?;
    std::fs::write(&evidence_file, serde_json::to_vec(evidence)?)?;
    std::fs::write(&nonce_file, &evidence.nonce)?;
    environment
        .admin(
            &[
                "runner",
                "enroll",
                "--tenant-id",
                tenant_id,
                "--runner-id",
                runner_id,
                "--certificate-file",
                certificate_file
                    .to_str()
                    .ok_or_else(|| anyhow!("integration certificate path was invalid"))?,
                "--runner-ca-file",
                runner_ca_file
                    .to_str()
                    .ok_or_else(|| anyhow!("integration CA path was invalid"))?,
                "--policy-file",
                policy_file
                    .to_str()
                    .ok_or_else(|| anyhow!("integration policy path was invalid"))?,
                "--evidence-file",
                evidence_file
                    .to_str()
                    .ok_or_else(|| anyhow!("integration evidence path was invalid"))?,
                "--nonce-file",
                nonce_file
                    .to_str()
                    .ok_or_else(|| anyhow!("integration nonce path was invalid"))?,
            ],
            &format!("{runner_id} active"),
        )
        .await
}

async fn issue_grant(environment: &IntegrationEnvironment) -> Result<()> {
    issue_grant_for(environment, "grant-initial", SNAPSHOT_ID).await
}

async fn issue_grant_for(
    environment: &IntegrationEnvironment,
    grant_id: &str,
    snapshot_id: &str,
) -> Result<()> {
    let now = now();
    let not_before = now.saturating_sub(1).to_string();
    let expires_at = now.saturating_add(300).to_string();
    environment
        .admin(
            &[
                "grant",
                "create",
                "--grant-id",
                grant_id,
                "--tenant-id",
                "integration-tenant",
                "--runner-id",
                "integration-runner",
                "--snapshot-id",
                snapshot_id,
                "--destination-workspace-id",
                "integration-workspace",
                "--not-before",
                &not_before,
                "--expires-at",
                &expires_at,
            ],
            &format!("{grant_id} active"),
        )
        .await
}

/// Same-tenant recorders serialize at the canonical authorization locks before
/// either can reach the insert trigger. This uses two separately authorized
/// tenants to prove the global snapshot-binding boundary; Task 5 handler and
/// store tests cover the same-tenant HTTP 409 conflict separately.
async fn assert_conflicting_binding_single_winner(
    server: &RunningServer,
    certificates: &Certificates,
    policy: &SealingPolicy,
    race_policy: &SealingPolicy,
    environment: &IntegrationEnvironment,
) -> Result<()> {
    const CONFLICTING_SNAPSHOT: &str = "01J0CONFLICTINGBINDING";
    const FIRST_GATE: i32 = 1_313_165_901;
    const SECOND_GATE: i32 = 1_313_165_902;
    let database_url = environment.admin_database_url()?;
    let gate_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&database_url)
        .await
        .map_err(|_| anyhow!("connect integration snapshot race gate failed"))?;
    let admin_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&database_url)
        .await
        .map_err(|_| anyhow!("connect integration snapshot race observer failed"))?;
    sqlx::query(
        "CREATE FUNCTION integration_snapshot_gate() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN IF NEW.snapshot_id = '01J0CONFLICTINGBINDING' THEN \
         IF NEW.manifest_sha256 = decode('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'hex') \
         THEN PERFORM pg_advisory_xact_lock(1313165901); \
         ELSE PERFORM pg_advisory_xact_lock(1313165902); END IF; END IF; RETURN NEW; END; $$",
    )
    .execute(&admin_pool)
    .await
    .map_err(|_| anyhow!("create integration snapshot race function failed"))?;
    sqlx::query(
        "CREATE TRIGGER integration_snapshot_gate BEFORE INSERT ON snapshot_bindings \
         FOR EACH ROW EXECUTE FUNCTION integration_snapshot_gate()",
    )
    .execute(&admin_pool)
    .await
    .map_err(|_| anyhow!("create integration snapshot race trigger failed"))?;
    let mut gate = gate_pool
        .acquire()
        .await
        .map_err(|_| anyhow!("acquire integration snapshot race gate failed"))?;
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(FIRST_GATE)
        .execute(&mut *gate)
        .await
        .map_err(|_| anyhow!("hold first integration snapshot gate failed"))?;
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .map_err(|_| anyhow!("read integration snapshot gate backend failed"))?;
    let first_lock = advisory_identity(&admin_pool, gate_pid, None).await?;
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(SECOND_GATE)
        .execute(&mut *gate)
        .await
        .map_err(|_| anyhow!("hold second integration snapshot gate failed"))?;
    let second_lock = advisory_identity(&admin_pool, gate_pid, Some(first_lock)).await?;

    let first_runtime = runtime_client(server, certificates)?;
    let first_policy = policy.clone();
    let first = tokio::spawn(async move {
        first_runtime
            .wrap_dek(
                &DEK,
                "integration-workspace",
                CONFLICTING_SNAPSHOT,
                MANIFEST_HASH,
                &first_policy,
            )
            .await
    });
    let first_waiter = match wait_for_exact_advisory_wait(&admin_pool, gate_pid, first_lock).await {
        Ok(waiter) => waiter,
        Err(error) => {
            let first_finished = first.is_finished();
            let inserted_bindings: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM snapshot_bindings WHERE snapshot_id = $1")
                    .bind(CONFLICTING_SNAPSHOT)
                    .fetch_one(&admin_pool)
                    .await
                    .map_err(|_| anyhow!("inspect blocked conflicting wrap failed"))?;
            return Err(error.context(format!(
                "first conflicting wrap finished={first_finished}, persisted_bindings={inserted_bindings}, gate_pid={gate_pid}, gate_identity={first_lock:?}"
            )));
        }
    };
    let second_runtime = runtime_client_for_files(
        &server.endpoint(),
        certificates,
        "race-client.pem",
        "race-client-key.pem",
    )?;
    let second_policy = race_policy.clone();
    let second = tokio::spawn(async move {
        second_runtime
            .wrap_dek(
                &DEK,
                "integration-workspace",
                CONFLICTING_SNAPSHOT,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                &second_policy,
            )
            .await
    });
    let second_waiter = match wait_for_exact_advisory_wait(&admin_pool, gate_pid, second_lock).await
    {
        Ok(waiter) => waiter,
        Err(error) => {
            let first_finished = first.is_finished();
            let second_finished = second.is_finished();
            let inserted_bindings: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM snapshot_bindings WHERE snapshot_id = $1")
                    .bind(CONFLICTING_SNAPSHOT)
                    .fetch_one(&admin_pool)
                    .await
                    .map_err(|_| anyhow!("inspect blocked conflicting wrap failed"))?;
            return Err(error.context(format!(
                "first_waiter={first_waiter}, first_finished={first_finished}, second_finished={second_finished}, persisted_bindings={inserted_bindings}, gate_pid={gate_pid}, gate_identity={second_lock:?}"
            )));
        }
    };
    if first_waiter == second_waiter {
        bail!("named conflicting requests did not use distinct PostgreSQL backends")
    }
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(FIRST_GATE)
        .execute(&mut *gate)
        .await
        .map_err(|_| anyhow!("release first integration snapshot gate failed"))?;
    let first_result = first.await.context("join first conflicting wrap")?;
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(SECOND_GATE)
        .execute(&mut *gate)
        .await
        .map_err(|_| anyhow!("release second integration snapshot gate failed"))?;
    let second_result = second.await.context("join second conflicting wrap")?;
    sqlx::query("DROP TRIGGER integration_snapshot_gate ON snapshot_bindings")
        .execute(&admin_pool)
        .await
        .map_err(|_| anyhow!("drop integration snapshot race trigger failed"))?;
    sqlx::query("DROP FUNCTION integration_snapshot_gate()")
        .execute(&admin_pool)
        .await
        .map_err(|_| anyhow!("drop integration snapshot race function failed"))?;
    if first_result.is_err() {
        bail!("controlled conflicting binding race did not select the released winner")
    }
    if let Err(error) = second_result {
        assert_denial_error(error)?;
    } else {
        bail!("controlled conflicting binding race did not deny the losing tenant")
    }
    let persisted: (String, String, String, Vec<u8>, Vec<u8>, String, String) = sqlx::query_as(
        "SELECT s.tenant_id, s.runner_id, s.source_workspace_id, s.manifest_sha256, s.policy_sha256, \
                t.state, r.state \
         FROM snapshot_bindings s \
         JOIN tenants t ON t.tenant_id = s.tenant_id \
         JOIN runners r ON r.tenant_id = s.tenant_id AND r.runner_id = s.runner_id \
         WHERE s.snapshot_id = $1",
    )
    .bind(CONFLICTING_SNAPSHOT)
    .fetch_one(&admin_pool)
    .await
    .map_err(|_| anyhow!("read controlled immutable snapshot winner failed"))?;
    let expected_policy: Vec<u8> =
        sqlx::query_scalar("SELECT policy_sha256 FROM snapshot_bindings WHERE snapshot_id = $1")
            .bind(SNAPSHOT_ID)
            .fetch_one(&admin_pool)
            .await
            .map_err(|_| anyhow!("read integration expected policy hash failed"))?;
    if persisted.0 != "integration-tenant"
        || persisted.1 != "integration-runner"
        || persisted.2 != "integration-workspace"
        || persisted.3 != MANIFEST_HASH_BYTES.to_vec()
        || persisted.4 != expected_policy
        || persisted.5 != "active"
        || persisted.6 != "active"
    {
        bail!("controlled immutable snapshot winner did not persist the successful request tuple")
    }
    let (status, reason) = raw_wrap_denial(
        server,
        certificates,
        "race-client.pem",
        "race-client-key.pem",
        race_policy,
        CONFLICTING_SNAPSHOT,
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    )
    .await?;
    if status != reqwest::StatusCode::FORBIDDEN || reason != "snapshot_not_authorized" {
        bail!("cross-tenant snapshot conflict did not return its exact public denial")
    }
    if environment
        .snapshot_binding_count(CONFLICTING_SNAPSHOT)
        .await?
        != 1
    {
        bail!("cross-tenant snapshot denial created a local binding")
    }
    Ok(())
}

type AdvisoryIdentity = (i32, i32, i32, i32);

async fn advisory_identity(
    observer: &sqlx::PgPool,
    gate_pid: i32,
    exclude: Option<AdvisoryIdentity>,
) -> Result<AdvisoryIdentity> {
    let locks: Vec<AdvisoryIdentity> = sqlx::query_as(
        "SELECT database::int4, classid::int4, objid::int4, objsubid::int4 FROM pg_locks \
         WHERE pid = $1 AND locktype = 'advisory' AND granted",
    )
    .bind(gate_pid)
    .fetch_all(observer)
    .await
    .map_err(|_| anyhow!("read integration advisory gate identity failed"))?;
    locks
        .into_iter()
        .find(|identity| Some(*identity) != exclude)
        .ok_or_else(|| anyhow!("resolve integration advisory gate identity failed"))
}

async fn wait_for_exact_advisory_wait(
    observer: &sqlx::PgPool,
    gate_pid: i32,
    lock: AdvisoryIdentity,
) -> Result<i32> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let waiting: Option<i32> = sqlx::query_scalar(
            "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND database = $1 \
             AND classid = $2 AND objid = $3 AND objsubid = $4 AND NOT granted \
             AND $5 = ANY(pg_blocking_pids(pid)) LIMIT 1",
        )
        .bind(lock.0)
        .bind(lock.1)
        .bind(lock.2)
        .bind(lock.3)
        .bind(gate_pid)
        .fetch_optional(observer)
        .await
        .map_err(|_| anyhow!("observe integration advisory gate failed"))?;
        if let Some(pid) = waiting {
            return Ok(pid);
        }
        if Instant::now() >= deadline {
            bail!("named request did not block on its exact PostgreSQL advisory gate")
        }
        sleep(Duration::from_millis(10)).await;
    }
}

async fn assert_single_winner(
    server: &RunningServer,
    certificates: &Certificates,
    seal: &SealEnvelope,
    evidence: Evidence,
) -> Result<()> {
    let runtime = Arc::new(runtime_client(server, certificates)?);
    let barrier = Arc::new(Barrier::new(65));
    let mut releases = JoinSet::new();
    for _ in 0..64 {
        let runtime = Arc::clone(&runtime);
        let seal = seal.clone();
        let evidence = evidence.clone();
        let barrier = Arc::clone(&barrier);
        releases.spawn(async move {
            barrier.wait().await;
            runtime.release_dek(&seal, &evidence).await
        });
    }
    barrier.wait().await;
    let mut successes = 0;
    let mut denials = 0;
    while let Some(result) = releases.join_next().await {
        match result.context("join concurrent release")? {
            Ok(dek) if *dek == DEK => successes += 1,
            Ok(_) => bail!("release returned the wrong DEK"),
            Err(error) => {
                assert_denial_error(error)?;
                denials += 1;
            }
        }
    }
    if successes == 1 && denials == 63 {
        Ok(())
    } else {
        bail!("expected one nonce winner and 63 replays, got {successes} and {denials}")
    }
}

async fn assert_binding_mutations_are_denied(
    runtime: &ControlPlaneKeyReleaseClient,
    seal: &SealEnvelope,
    signing_key: &SigningKey,
    policy: &SealingPolicy,
) -> Result<()> {
    let mut changed_snapshot = seal.clone();
    "01J0SNAPSHOTMUTATED".clone_into(&mut changed_snapshot.snapshot_id);
    assert_denied(
        runtime
            .release_dek(&changed_snapshot, &evidence(signing_key, policy, 3)?)
            .await,
    )?;

    let mut changed_manifest = seal.clone();
    changed_manifest.manifest_canonical_sha256 = "f".repeat(64);
    assert_denied(
        runtime
            .release_dek(&changed_manifest, &evidence(signing_key, policy, 4)?)
            .await,
    )?;

    let mut changed_policy = seal.clone();
    changed_policy.policy.freshness_seconds += 1;
    assert_denied(
        runtime
            .release_dek(&changed_policy, &evidence(signing_key, policy, 5)?)
            .await,
    )
}

fn assert_denied<T>(result: Result<T, ne_seal::SealError>) -> Result<()> {
    match result {
        Err(error) => assert_denial_error(error),
        Ok(_) => bail!("request unexpectedly succeeded"),
    }
}

fn assert_denial_error(error: ne_seal::SealError) -> Result<()> {
    match error {
        ne_seal::SealError::ControlPlaneRelease(
            ne_seal::key_release_cp::ControlPlaneError::Denied(_),
        ) => Ok(()),
        _ => Err(anyhow!("expected release denial")),
    }
}

fn assert_unavailable<T>(result: Result<T, ne_seal::SealError>) -> Result<()> {
    match result {
        Err(ne_seal::SealError::ControlPlaneRelease(
            ne_seal::key_release_cp::ControlPlaneError::Transport(message),
        )) if message.contains("503") => Ok(()),
        Ok(_) => bail!("request unexpectedly succeeded during Transit outage"),
        Err(_) => Err(anyhow!("expected 503 during Transit outage")),
    }
}

fn assert_wrap_unavailable<T>(result: Result<T, ne_seal::SealError>) -> Result<()> {
    match result {
        Err(ne_seal::SealError::ControlPlaneRelease(
            ne_seal::key_release_cp::ControlPlaneError::Transport(message),
        )) if message.contains("503") => Ok(()),
        Ok(_) => bail!("wrap unexpectedly succeeded with an invalid Transit token"),
        Err(_) => Err(anyhow!("expected 503 for invalid Transit token")),
    }
}

async fn assert_invalid_clients_do_not_complete_http(
    server: &RunningServer,
    certificates: &Certificates,
) -> Result<()> {
    for identity in [
        None,
        Some((
            &certificates.wrong_ca_client.0,
            &certificates.wrong_ca_client.1,
        )),
        Some((
            &certificates.expired_client.0,
            &certificates.expired_client.1,
        )),
    ] {
        let client = tls_client(certificates, identity)?;
        if client
            .get(format!("{}/seal/wrap-dek", server.endpoint()))
            .send()
            .await
            .is_ok()
        {
            bail!("an invalid client completed an HTTP request")
        }
    }
    Ok(())
}

fn tls_client(
    certificates: &Certificates,
    identity: Option<(&Certificate, &KeyPair)>,
) -> Result<reqwest::Client> {
    let ca = reqwest::Certificate::from_pem(certificates.server_ca.pem().as_bytes())?;
    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca);
    if let Some((certificate, key)) = identity {
        let pem = format!("{}{}", certificate.pem(), key.serialize_pem());
        builder = builder.identity(reqwest::Identity::from_pem(pem.as_bytes())?);
    }
    builder.build().context("build mTLS probe client")
}

async fn wait_for_ready(url: &str) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if client
            .get(url)
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("timed out waiting for integration health check")
        }
        sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_ready_with_ca(url: &str, ca_file: &std::path::Path) -> Result<()> {
    let ca = reqwest::Certificate::from_pem(&std::fs::read(ca_file)?)?;
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca)
        .timeout(Duration::from_secs(2))
        .build()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if client
            .get(url)
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("timed out waiting for TLS integration health check")
        }
        sleep(Duration::from_millis(100)).await;
    }
}

fn certificate_authority(common_name: &str) -> Result<(Certificate, KeyPair)> {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key = KeyPair::generate()?;
    Ok((params.self_signed(&key)?, key))
}

fn signed_certificate(
    ca: &Certificate,
    ca_key: &KeyPair,
    usages: Vec<ExtendedKeyUsagePurpose>,
    expired: bool,
) -> Result<(Certificate, KeyPair)> {
    let mut params = CertificateParams::new(vec!["localhost".to_owned()])?;
    params.extended_key_usages = usages;
    if expired {
        params.not_before = date_time_ymd(1975, 1, 1);
        params.not_after = date_time_ymd(1976, 1, 1);
    }
    let key = KeyPair::generate()?;
    Ok((params.signed_by(&key, ca, ca_key)?, key))
}

fn required_path(name: &str) -> Result<PathBuf> {
    let value = required_value(name)?;
    let path = PathBuf::from(value);
    if path.is_file() {
        Ok(path)
    } else {
        bail!("required integration path was unavailable")
    }
}

fn required_value(name: &str) -> Result<String> {
    env::var(name).map_err(|_| anyhow!("required integration setting was unavailable"))
}

fn write_pem(path: PathBuf, pem: String) -> Result<()> {
    std::fs::write(path, pem).context("write generated certificate")
}

#[cfg(unix)]
fn make_image_readable(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444))
        .context("set integration image secret permissions")
}

#[cfg(not(unix))]
fn make_image_readable(path: &std::path::Path) -> Result<()> {
    let _ = path;
    Ok(())
}

fn free_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    Ok(listener.local_addr()?.port())
}

fn unique_suffix() -> Result<String> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow!("read integration clock failed"))?;
    Ok(format!("{}-{}", std::process::id(), elapsed.as_nanos()))
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

fn count_transit_requests(audit: &[u8], expected_path: &str) -> Result<usize> {
    let text =
        std::str::from_utf8(audit).map_err(|_| anyhow!("Transit audit log was not UTF-8"))?;
    let mut count = 0;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let record: serde_json::Value = serde_json::from_str(line)
            .map_err(|_| anyhow!("Transit audit log contained a malformed record"))?;
        let is_expected_request = record.get("type").and_then(serde_json::Value::as_str)
            == Some("request")
            && record
                .get("request")
                .and_then(|request| request.get("path"))
                .and_then(serde_json::Value::as_str)
                == Some(expected_path)
            && record
                .get("request")
                .and_then(|request| request.get("operation"))
                .and_then(serde_json::Value::as_str)
                == Some("update");
        if is_expected_request {
            count += 1;
        }
    }
    Ok(count)
}

#[test]
fn transit_audit_counter_counts_only_exact_decrypt_requests() {
    let records = br#"{"type":"request","request":{"path":"transit/decrypt/ne-snapshot-kek","operation":"update"}}
{"type":"response","request":{"path":"transit/decrypt/ne-snapshot-kek","operation":"update"}}
{"type":"request","request":{"path":"transit/encrypt/ne-snapshot-kek","operation":"update"}}
{"type":"request","request":{"path":"transit/decrypt/ne-snapshot-kek","operation":"read"}}
"#;
    assert_eq!(
        count_transit_requests(records, "transit/decrypt/ne-snapshot-kek").unwrap(),
        1
    );
}

#[test]
fn transit_audit_counter_rejects_malformed_records() {
    assert!(count_transit_requests(b"{not-json}\n", "transit/decrypt/ne-snapshot-kek").is_err());
}

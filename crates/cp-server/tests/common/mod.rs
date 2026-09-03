//! Shared fixtures for live cp-server integration tests.

#![allow(
    clippy::expect_used,
    clippy::redundant_pub_crate,
    clippy::unwrap_used,
    dead_code
)]

use std::{
    env,
    path::PathBuf,
    process::Stdio,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, anyhow, bail};
use ed25519_dalek::SigningKey;
use ne_attestation::{
    AttestationProvider, Evidence, EvidenceRequest, Measurement, Nonce, ProviderType,
    SoftwareProvider,
};
use ne_seal::{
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
    process::{Child, Command},
    time::{Instant, sleep},
};
use zeroize::Zeroizing;

pub(crate) const MANIFEST_HASH: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub(crate) const MANIFEST_HASH_BYTES: [u8; 32] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];
pub(crate) const SNAPSHOT_ID: &str = "01J0SNAPSHOTKEYRELEASE";
pub(crate) const DEK: [u8; 32] = [0x5a; 32];
pub(crate) struct IntegrationEnvironment {
    pub(crate) database_url_file: PathBuf,
    pub(crate) admin_database_url_file: PathBuf,
    pub(crate) image_database_url_file: PathBuf,
    pub(crate) transit_token_file: PathBuf,
    pub(crate) next_transit_token_file: PathBuf,
    pub(crate) invalid_transit_token_file: PathBuf,
    pub(crate) transit_ca_cert_file: PathBuf,
    pub(crate) transit_audit_log_file: PathBuf,
    pub(crate) postgres_container_id: String,
    pub(crate) openbao_container_id: String,
    pub(crate) network_name: String,
    pub(crate) integration_label: String,
    pub(crate) image_tag: String,
}

impl IntegrationEnvironment {
    pub(crate) fn from_env() -> Result<Self> {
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

    pub(crate) fn server_pid_file(&self) -> PathBuf {
        self.database_url_file.with_file_name("cp-server.pid")
    }

    pub(crate) fn write_server_pid(&self, pid: u32) -> Result<()> {
        std::fs::write(self.server_pid_file(), pid.to_string())
            .context("record cp-server process identifier")
    }

    pub(crate) fn remove_server_pid(&self) -> Result<()> {
        match std::fs::remove_file(self.server_pid_file()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => bail!("remove cp-server process identifier failed"),
        }
    }

    pub(crate) async fn docker(&self, args: &[&str], context: &'static str) -> Result<()> {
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

    pub(crate) async fn published_port(
        &self,
        container_id: &str,
        container_port: &str,
    ) -> Result<String> {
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

    pub(crate) async fn transit_url(&self) -> Result<String> {
        let address = self
            .published_port(&self.openbao_container_id, "8200")
            .await?;
        let port = address
            .strip_prefix("127.0.0.1:")
            .ok_or_else(|| anyhow!("integration Transit port was invalid"))?;
        Ok(format!("https://localhost:{port}"))
    }

    pub(crate) fn image_transit_url() -> &'static str {
        "https://openbao:8200"
    }

    pub(crate) fn replace_transit_token(&self, source: &PathBuf) -> Result<()> {
        let replacement = self.transit_token_file.with_extension("next");
        std::fs::copy(source, &replacement).context("copy replacement Transit token")?;
        std::fs::rename(replacement, &self.transit_token_file)
            .context("atomically replace Transit token")?;
        Ok(())
    }

    pub(crate) async fn pause_openbao(&self) -> Result<()> {
        self.docker(&["pause", &self.openbao_container_id], "pause OpenBao")
            .await
    }

    pub(crate) async fn unpause_openbao(&self) -> Result<()> {
        self.docker(&["unpause", &self.openbao_container_id], "unpause OpenBao")
            .await?;
        wait_for_ready_with_ca(
            &format!("{}/v1/sys/health", self.transit_url().await?),
            &self.transit_ca_cert_file,
        )
        .await
    }

    pub(crate) async fn restart_postgres(&self) -> Result<()> {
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

    pub(crate) async fn stop_postgres(&self) -> Result<()> {
        self.docker(&["stop", &self.postgres_container_id], "stop PostgreSQL")
            .await
    }

    pub(crate) async fn start_postgres(&self) -> Result<()> {
        self.docker(&["start", &self.postgres_container_id], "start PostgreSQL")
            .await?;
        self.wait_for_healthy(&self.postgres_container_id).await?;
        self.replace_database_address(
            &self
                .published_port(&self.postgres_container_id, "5432")
                .await?,
        )
    }

    pub(crate) async fn snapshot_binding_count(&self, snapshot_id: &str) -> Result<i64> {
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

    pub(crate) async fn nonce_count(&self) -> Result<i64> {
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

    pub(crate) fn decrypt_count(&self) -> Result<usize> {
        let audit = std::fs::read(&self.transit_audit_log_file)
            .map_err(|_| anyhow!("read integration Transit audit log failed"))?;
        count_transit_requests(&audit, "transit/decrypt/ne-snapshot-kek")
    }

    pub(crate) fn encrypt_count(&self) -> Result<usize> {
        let audit = std::fs::read(&self.transit_audit_log_file)
            .map_err(|_| anyhow!("read integration Transit audit log failed"))?;
        count_transit_requests(&audit, "transit/encrypt/ne-snapshot-kek")
    }

    pub(crate) async fn wait_for_healthy(&self, container_id: &str) -> Result<()> {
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

    pub(crate) fn replace_database_address(&self, address: &str) -> Result<()> {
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

    pub(crate) fn database_url(&self) -> Result<String> {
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

    pub(crate) fn admin_database_url(&self) -> Result<String> {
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

    pub(crate) async fn configure_runtime_login(&self) -> Result<()> {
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
    pub(crate) async fn assert_runtime_least_privilege_and_record_capability(&self) -> Result<()> {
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

    pub(crate) async fn admin(&self, arguments: &[&str], expected: &str) -> Result<()> {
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

/// Keeps the scoped `OpenBao` container available again if a live test exits
/// before its explicit recovery assertion.
pub(crate) struct OpenBaoPauseGuard {
    container_id: Option<String>,
}

impl OpenBaoPauseGuard {
    pub(crate) async fn pause(environment: &IntegrationEnvironment) -> Result<Self> {
        environment.pause_openbao().await?;
        Ok(Self {
            container_id: Some(environment.openbao_container_id.clone()),
        })
    }

    pub(crate) async fn resume(mut self, environment: &IntegrationEnvironment) -> Result<()> {
        environment.unpause_openbao().await?;
        self.container_id = None;
        Ok(())
    }
}

impl Drop for OpenBaoPauseGuard {
    fn drop(&mut self) {
        let Some(container_id) = self.container_id.take() else {
            return;
        };
        let _ = std::process::Command::new("docker")
            .args(["unpause", &container_id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub(crate) struct Certificates {
    pub(crate) directory: TempDir,
    pub(crate) server_ca: Certificate,
    pub(crate) wrong_ca_client: (Certificate, KeyPair),
    pub(crate) expired_client: (Certificate, KeyPair),
}

impl Certificates {
    pub(crate) fn new() -> Result<Self> {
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

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    pub(crate) fn client(&self) -> Result<reqwest::Client> {
        let ca = reqwest::Certificate::from_pem(&std::fs::read(self.path("runner-ca.pem"))?)?;
        let mut identity = Zeroizing::new(std::fs::read(self.path("client.pem"))?);
        identity.extend_from_slice(&std::fs::read(self.path("client-key.pem"))?);
        reqwest::Client::builder()
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca)
            .identity(reqwest::Identity::from_pem(&identity)?)
            .build()
            .context("construct shared integration mTLS client")
    }
}

pub(crate) struct RunningServer {
    pub(crate) process: ServerProcess,
    pub(crate) api_port: u16,
    pub(crate) probe_port: u16,
    pub(crate) pid_file: Option<PathBuf>,
}

pub(crate) enum ServerProcess {
    Local(Child),
    Image(String),
}

impl RunningServer {
    pub(crate) async fn start(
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
            probe_port,
            pid_file: Some(environment.server_pid_file()),
        })
    }

    pub(crate) async fn start_image(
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
            probe_port,
            pid_file: None,
        })
    }

    pub(crate) fn endpoint(&self) -> String {
        format!("https://localhost:{}/v1", self.api_port)
    }

    pub(crate) fn probe_url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.probe_port)
    }

    pub(crate) fn process_id(&self) -> Result<u32> {
        match &self.process {
            ServerProcess::Local(child) => child
                .id()
                .ok_or_else(|| anyhow!("cp-server process identifier was unavailable")),
            ServerProcess::Image(_) => bail!("image server has no local process identifier"),
        }
    }

    pub(crate) async fn stop(&mut self) -> Result<()> {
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

pub(crate) async fn migrate(environment: &IntegrationEnvironment) -> Result<()> {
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

pub(crate) fn remove_integration_environment(command: &mut Command) {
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

pub(crate) fn runtime_client(
    server: &RunningServer,
    certificates: &Certificates,
) -> Result<ControlPlaneKeyReleaseClient> {
    runtime_client_for_endpoint(&server.endpoint(), certificates)
}

pub(crate) fn runtime_client_for_endpoint(
    endpoint: &str,
    certificates: &Certificates,
) -> Result<ControlPlaneKeyReleaseClient> {
    runtime_client_for_files(endpoint, certificates, "client.pem", "client-key.pem")
}

pub(crate) fn runtime_client_for_files(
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
pub(crate) fn policy(signing_key: &SigningKey) -> SealingPolicy {
    SealingPolicy {
        accept_provider_types: vec![ProviderType::Software],
        freshness_seconds: 300,
        trust_anchor: SealingTrustAnchor::Software {
            expected_signer: signing_key.verifying_key().to_bytes(),
        },
        expected_measurement: Some(Measurement([0x11; 32])),
    }
}

pub(crate) fn evidence(
    signing_key: &SigningKey,
    policy: &SealingPolicy,
    nonce_byte: u8,
) -> Result<Evidence> {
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

pub(crate) async fn wrap_seal(
    runtime: &ControlPlaneKeyReleaseClient,
    policy: &SealingPolicy,
) -> Result<SealEnvelope> {
    wrap_seal_for(runtime, policy, SNAPSHOT_ID, MANIFEST_HASH).await
}

pub(crate) async fn wrap_seal_for(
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

pub(crate) async fn enroll_runner(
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

pub(crate) async fn enroll_runner_as(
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

pub(crate) async fn issue_grant(environment: &IntegrationEnvironment) -> Result<()> {
    issue_grant_for(environment, "grant-initial", SNAPSHOT_ID).await
}

pub(crate) async fn issue_grant_for(
    environment: &IntegrationEnvironment,
    grant_id: &str,
    snapshot_id: &str,
) -> Result<()> {
    issue_grant_for_runner(
        environment,
        grant_id,
        snapshot_id,
        "integration-tenant",
        "integration-runner",
    )
    .await
}

pub(crate) async fn issue_grant_for_runner(
    environment: &IntegrationEnvironment,
    grant_id: &str,
    snapshot_id: &str,
    tenant_id: &str,
    runner_id: &str,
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
                tenant_id,
                "--runner-id",
                runner_id,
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
pub(crate) async fn wait_for_ready(url: &str) -> Result<()> {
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

pub(crate) async fn wait_for_ready_with_ca(url: &str, ca_file: &std::path::Path) -> Result<()> {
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

pub(crate) fn certificate_authority(common_name: &str) -> Result<(Certificate, KeyPair)> {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key = KeyPair::generate()?;
    Ok((params.self_signed(&key)?, key))
}

pub(crate) fn signed_certificate(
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

pub(crate) fn required_path(name: &str) -> Result<PathBuf> {
    let value = required_value(name)?;
    let path = PathBuf::from(value);
    if path.is_file() {
        Ok(path)
    } else {
        bail!("required integration path was unavailable")
    }
}

pub(crate) fn required_value(name: &str) -> Result<String> {
    env::var(name).map_err(|_| anyhow!("required integration setting was unavailable"))
}

pub(crate) fn write_pem(path: PathBuf, pem: String) -> Result<()> {
    std::fs::write(path, pem).context("write generated certificate")
}

#[cfg(unix)]
pub(crate) fn make_image_readable(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444))
        .context("set integration image secret permissions")
}

#[cfg(not(unix))]
pub(crate) fn make_image_readable(path: &std::path::Path) -> Result<()> {
    let _ = path;
    Ok(())
}

pub(crate) fn free_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    Ok(listener.local_addr()?.port())
}

pub(crate) fn unique_suffix() -> Result<String> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow!("read integration clock failed"))?;
    Ok(format!("{}-{}", std::process::id(), elapsed.as_nanos()))
}

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

pub(crate) fn count_transit_requests(audit: &[u8], expected_path: &str) -> Result<usize> {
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

//! Live key-release contract tests driven through the public runtime client.

#![allow(clippy::expect_used, clippy::unwrap_used)]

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
    process::{Child, Command},
    sync::Barrier,
    task::JoinSet,
    time::{Instant, sleep},
};
use zeroize::Zeroizing;

const MANIFEST_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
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
    migrate(&environment).await?;

    let mut server = RunningServer::start(&environment, &certificates)
        .await
        .context("start initial cp-server")?;
    let runtime = runtime_client(&server, &certificates)?;
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let policy = policy(&signing_key);

    let seal = wrap_seal(&runtime, &policy).await?;
    let first_evidence = evidence(&signing_key, &policy, 1)?;
    assert_eq!(
        *runtime.release_dek(&seal, &first_evidence).await?,
        DEK,
        "the runtime client must recover the wrapped DEK"
    );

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
    let runtime = runtime_client(&server, &certificates)?;
    assert_denied(runtime.release_dek(&seal, &first_evidence).await)?;

    assert_binding_mutations_are_denied(&runtime, &seal, &signing_key, &policy).await?;

    environment.replace_transit_token(&environment.invalid_transit_token_file)?;
    assert_wrap_unavailable(
        runtime
            .wrap_dek(
                &DEK,
                "integration-workspace",
                SNAPSHOT_ID,
                MANIFEST_HASH,
                &policy,
            )
            .await,
    )?;
    environment.replace_transit_token(&environment.next_transit_token_file)?;
    let rotated_seal = wrap_seal(&runtime, &policy).await?;
    let rotated_evidence = evidence(&signing_key, &policy, 6)?;
    assert_eq!(
        *runtime
            .release_dek(&rotated_seal, &rotated_evidence)
            .await?,
        DEK
    );

    let unavailable_seal = wrap_seal(&runtime, &policy).await?;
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

    assert_invalid_clients_do_not_complete_http(&server, &certificates).await?;
    server.stop().await
}

struct IntegrationEnvironment {
    database_url_file: PathBuf,
    transit_token_file: PathBuf,
    next_transit_token_file: PathBuf,
    invalid_transit_token_file: PathBuf,
    postgres_container_id: String,
    openbao_container_id: String,
}

impl IntegrationEnvironment {
    fn from_env() -> Result<Self> {
        Ok(Self {
            database_url_file: required_path("CP_TEST_DATABASE_URL_FILE")?,
            transit_token_file: required_path("CP_TEST_TRANSIT_TOKEN_FILE")?,
            next_transit_token_file: required_path("CP_TEST_NEXT_TRANSIT_TOKEN_FILE")?,
            invalid_transit_token_file: required_path("CP_TEST_INVALID_TRANSIT_TOKEN_FILE")?,
            postgres_container_id: required_value("CP_TEST_POSTGRES_CONTAINER_ID")?,
            openbao_container_id: required_value("CP_TEST_OPENBAO_CONTAINER_ID")?,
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
        Ok(format!(
            "http://{}",
            self.published_port(&self.openbao_container_id, "8200")
                .await?
        ))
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
        wait_for_ready(&format!("{}/v1/sys/health", self.transit_url().await?)).await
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
        let current = Zeroizing::new(
            std::fs::read(&self.database_url_file)
                .map_err(|_| anyhow!("read database URL failed"))?,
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
        let temporary = self.database_url_file.with_extension("replacement");
        std::fs::write(&temporary, &*replacement)
            .map_err(|_| anyhow!("write replacement database URL failed"))?;
        std::fs::rename(temporary, &self.database_url_file)
            .map_err(|_| anyhow!("replace database URL failed"))?;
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
    child: Child,
    api_port: u16,
    pid_file: PathBuf,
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
            .arg("--development")
            .arg("serve")
            .arg("--database-url-file")
            .arg(&environment.database_url_file)
            .arg("--transit-token-file")
            .arg(&environment.transit_token_file)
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
        let readiness = format!("http://127.0.0.1:{probe_port}/readyz");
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
            child,
            api_port,
            pid_file: environment.server_pid_file(),
        })
    }

    fn endpoint(&self) -> String {
        format!("https://localhost:{}/v1", self.api_port)
    }

    async fn stop(&mut self) -> Result<()> {
        self.child.kill().await.context("stop cp-server")?;
        self.child.wait().await.context("wait for cp-server")?;
        match std::fs::remove_file(&self.pid_file) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => bail!("remove cp-server process identifier failed"),
        }
    }
}

async fn migrate(environment: &IntegrationEnvironment) -> Result<()> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cp-server"));
    command
        .arg("migrate")
        .arg("--database-url-file")
        .arg(&environment.database_url_file)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    remove_integration_environment(&mut command);
    let status = command.status().await.context("run cp-server migrations")?;
    if status.success() {
        Ok(())
    } else {
        bail!("cp-server migration failed")
    }
}

fn remove_integration_environment(command: &mut Command) {
    for name in [
        "CP_TEST_DATABASE_URL_FILE",
        "CP_TEST_TRANSIT_TOKEN_FILE",
        "CP_TEST_NEXT_TRANSIT_TOKEN_FILE",
        "CP_TEST_INVALID_TRANSIT_TOKEN_FILE",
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
    ControlPlaneKeyReleaseClient::new_mtls(
        server.endpoint(),
        None,
        ControlPlaneTlsFiles {
            ca_cert: certificates.path("runner-ca.pem"),
            client_cert: certificates.path("client.pem"),
            client_key: certificates.path("client-key.pem"),
        },
        Arc::new(now),
    )
    .map_err(|_| anyhow!("construct runtime mTLS client failed"))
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
    let (wrapped_dek, wrap_nonce) = runtime
        .wrap_dek(
            &DEK,
            "integration-workspace",
            SNAPSHOT_ID,
            MANIFEST_HASH,
            policy,
        )
        .await
        .context("wrap DEK with runtime client")?;
    Ok(SealEnvelope {
        seal_version: SEAL_VERSION,
        snapshot_id: SNAPSHOT_ID.to_owned(),
        attestation_policy_id: None,
        policy: policy.clone(),
        dek_envelope: DekEnvelope {
            kek_provider: KekProvider::ControlPlane,
            wrapped_dek,
            wrap_nonce,
        },
        manifest_canonical_sha256: MANIFEST_HASH.to_owned(),
        signer_pubkey_b64: String::new(),
        signature_b64: String::new(),
    })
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

fn free_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    Ok(listener.local_addr()?.port())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

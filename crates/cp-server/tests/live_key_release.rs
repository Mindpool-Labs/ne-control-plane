//! Live key-release contract tests driven through the public runtime client.

#![allow(clippy::expect_used, clippy::unwrap_used)]

pub(crate) mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context as _, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::SigningKey;
use ne_attestation::Evidence;
use ne_seal::{
    key_release::ControlPlaneKeyRelease,
    key_release_cp::{ControlPlaneKeyReleaseClient, CpWrapClient},
    types::{SealEnvelope, SealingPolicy},
};
use rcgen::{Certificate, KeyPair};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    sync::Barrier,
    task::JoinSet,
    time::{Instant, sleep},
};
use zeroize::Zeroizing;

use common::*;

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

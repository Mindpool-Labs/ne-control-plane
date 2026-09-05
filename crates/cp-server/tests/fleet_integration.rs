//! Real mTLS and PostgreSQL fleet integration coverage.
#![allow(clippy::expect_used, clippy::unwrap_used)]

pub(crate) mod common;

use std::{
    env,
    ffi::OsString,
    net::TcpListener as StdTcpListener,
    path::PathBuf,
    process::{Output, Stdio},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, anyhow, bail};
use common::{
    Certificates as KeyReleaseCertificates, DEK, IntegrationEnvironment, MANIFEST_HASH,
    OpenBaoPauseGuard, RunningServer, enroll_runner_as, evidence, issue_grant_for_runner, migrate,
    policy, runtime_client, unique_suffix, wrap_seal_for,
};
use cp_postgres::PostgresJobStore;
use cp_runner_svc::job::{JobEnvelopeV1, JobService, OperatorContext, SubmitJobOutcome, TenantId};
use ed25519_dalek::SigningKey;
use ne_protocol::fleet::{
    FLEET_PROTOCOL_V1, FleetPollRequest, FleetPollResponse, FleetProtocolRange, FleetReplayStatus,
    FleetResultCode, FleetUuid, JobContract, LeaseRelease, LeaseRenewal, RunnerCapacity,
    TerminalOutcome, TerminalReport,
};
use ne_protocol::profile::{ExecutionProfile, WorkspaceOperation};
use ne_seal::key_release::ControlPlaneKeyRelease;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, date_time_ymd,
};
use reqwest::{Certificate as ReqwestCertificate, Client, Identity, StatusCode};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::WebPkiClientVerifier,
};
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

const CONTRACT_ID: &str = "ne.test.lease-header";
const CONTRACT_VERSION: &str = "v1";

/// A startup regression: adding a synchronous Transit readiness gate, coupling
/// fleet readiness to Transit, or making a failed release permissive breaks
/// this real mTLS/PostgreSQL flow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision PostgreSQL 17 and OpenBao"]
async fn fleet_survives_transit_unavailability_at_server_startup_then_recovers_in_place()
-> Result<()> {
    let environment = IntegrationEnvironment::from_env()?;
    let certificates = KeyReleaseCertificates::new()?;
    let signing_key = SigningKey::from_bytes(&[0x51; 32]);
    let release_policy = policy(&signing_key);
    let enrollment_evidence = evidence(&signing_key, &release_policy, 101)?;
    let suffix = unique_suffix()?;
    let tenant = format!("startup-transit-tenant-{suffix}");
    let runner = format!("startup-transit-runner-{suffix}");
    let job = format!("startup-transit-job-{suffix}");

    migrate(&environment).await?;
    environment
        .admin(
            &["tenant", "create", "--tenant-id", &tenant],
            &format!("{tenant} active"),
        )
        .await?;
    enroll_runner_as(
        &environment,
        &certificates,
        &release_policy,
        &enrollment_evidence,
        &tenant,
        &runner,
        "client.pem",
    )
    .await?;
    let mut preparation = RunningServer::start(&environment, &certificates).await?;
    let preparation_runtime = runtime_client(&preparation, &certificates)?;
    let seal = wrap_seal_for(
        &preparation_runtime,
        &release_policy,
        "01J0TRANSITSTARTUP",
        MANIFEST_HASH,
    )
    .await?;
    issue_grant_for_runner(
        &environment,
        "grant-transit-startup",
        "01J0TRANSITSTARTUP",
        &tenant,
        &runner,
    )
    .await?;
    if *preparation_runtime
        .release_dek(&seal, &evidence(&signing_key, &release_policy, 102)?)
        .await?
        != DEK
    {
        bail!("prepared enrolled-runner release did not recover the wrapped DEK")
    }
    preparation.stop().await?;

    let pause = OpenBaoPauseGuard::pause(&environment).await?;
    let mut server = RunningServer::start(&environment, &certificates).await?;
    let process_id = server.process_id()?;
    let probe = Client::builder().timeout(Duration::from_secs(2)).build()?;
    for (path, expected) in [
        ("/readyz/fleet", StatusCode::OK),
        ("/readyz", StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let response = probe.get(server.probe_url(path)).send().await?;
        if response.status() != expected {
            bail!("fleet or aggregate readiness did not report Transit startup isolation")
        }
    }
    let key_release = probe
        .get(server.probe_url("/readyz/key-release"))
        .send()
        .await?;
    if key_release.status() != StatusCode::SERVICE_UNAVAILABLE {
        bail!("key-release readiness was not fail-closed while Transit was paused")
    }

    let admin = PgPool::connect(&environment.admin_database_url()?).await?;
    seed_job(&admin, &tenant, &job).await?;
    let fleet_client = certificates.client()?;
    let fleet_request = poll(FleetUuid::new_v4(), None, 1, FleetUuid::new_v4());
    let fleet_response = fleet_client
        .post(format!(
            "https://localhost:{}/v1/fleet/poll",
            server.api_port
        ))
        .json(&fleet_request)
        .send()
        .await?;
    if !fleet_response.status().is_success() {
        bail!("fleet poll was unavailable while Transit was paused")
    }
    let assigned: FleetPollResponse = fleet_response.json().await?;
    if assigned.leases.len() != 1 {
        bail!("fleet poll did not persist an assignment while Transit was paused")
    }
    let persisted: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*)::BIGINT FROM runner_sessions WHERE tenant_id = $1 AND runner_id = $2), \
         (SELECT count(*)::BIGINT FROM runner_poll_receipts WHERE tenant_id = $1 AND runner_id = $2)",
    )
    .bind(&tenant)
    .bind(&runner)
    .fetch_one(&admin)
    .await?;
    if persisted != (1, 1) {
        bail!("fleet success did not persist its session and receipt")
    }
    let runtime = runtime_client(&server, &certificates)?;
    expect_key_release_unavailable(
        runtime
            .release_dek(&seal, &evidence(&signing_key, &release_policy, 103)?)
            .await,
    )?;

    pause.resume(&environment).await?;
    wait_for_status(
        &probe,
        &server.probe_url("/readyz/key-release"),
        StatusCode::OK,
    )
    .await?;
    wait_for_status(&probe, &server.probe_url("/readyz"), StatusCode::OK).await?;
    if server.process_id()? != process_id {
        bail!("Transit recovery replaced the cp-server process")
    }
    if *runtime
        .release_dek(&seal, &evidence(&signing_key, &release_policy, 104)?)
        .await?
        != DEK
    {
        bail!("key release did not recover through the same cp-server process")
    }
    let next = poll(
        fleet_request.process_instance_id,
        Some(assigned.session),
        2,
        FleetUuid::new_v4(),
    );
    let recovered_fleet = fleet_client
        .post(format!(
            "https://localhost:{}/v1/fleet/poll",
            server.api_port
        ))
        .json(&next)
        .send()
        .await?;
    if !recovered_fleet.status().is_success() {
        bail!("fleet was unavailable after Transit recovery")
    }
    server.stop().await
}

/// A route regression: replacing the PostgreSQL store, trusting body identity,
/// or caching lifecycle authorization across HTTP requests makes this test fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision PostgreSQL 17 and OpenBao"]
async fn fleet_mtls_postgres_enforces_live_certificate_and_lifecycle_state() -> Result<()> {
    let environment = Environment::from_env()?;
    let certificates = Certificates::new()?;
    let names = Names::new()?;
    let admin = environment.admin_pool().await?;
    seed_runner(
        &admin,
        &names.tenant,
        &names.runner,
        &certificates.client_fingerprint(),
    )
    .await?;
    seed_job(&admin, &names.tenant, &names.job).await?;

    let mut server = Server::start(&environment, &certificates).await?;
    let client = certificates.client("client.pem", "client-key.pem")?;
    let process = FleetUuid::new_v4();
    let first_request = poll(process, None, 1, FleetUuid::new_v4());
    let first = post(&client, &server, &first_request, true).await?;
    if first.accepted_sequence != 1 || first.leases.len() != 1 {
        bail!("first mTLS poll did not create one session and one lease header")
    }
    let lease = first
        .leases
        .first()
        .ok_or_else(|| anyhow!("fleet assignment omitted a lease header"))?;
    if lease.contract.id != CONTRACT_ID || lease.contract.version != CONTRACT_VERSION {
        bail!("fleet assignment did not preserve the header-only test contract")
    }

    let replay = post(&client, &server, &first_request, false).await?;
    let mut expected_replay = first.clone();
    expected_replay.replay_status = FleetReplayStatus::Replayed;
    // The public receipt core is exact; the response's observation timestamp is
    // intentionally sampled again for every retry.
    expected_replay.server_time_unix_ms = replay.server_time_unix_ms;
    if replay != expected_replay {
        bail!("lost-response retry did not preserve the exact persisted fleet receipt core")
    }

    let next_request = poll(process, Some(first.session.clone()), 2, FleetUuid::new_v4());
    set_runner_state(&admin, &names.runner, "revoked").await?;
    expect_lifecycle_denied(&client, &server, &next_request, "runner revocation").await?;
    set_runner_state(&admin, &names.runner, "active").await?;
    set_tenant_state(&admin, &names.tenant, "disabled").await?;
    expect_lifecycle_denied(&client, &server, &next_request, "tenant disablement").await?;
    set_tenant_state(&admin, &names.tenant, "active").await?;
    revoke_certificate(&admin, &certificates.client_fingerprint()).await?;
    expect_lifecycle_denied(&client, &server, &next_request, "certificate revocation").await?;

    let unknown = certificates
        .client("unknown.pem", "unknown-key.pem")?
        .post(server.poll_url())
        .json(&next_request)
        .send()
        .await?;
    if unknown.status() != StatusCode::FORBIDDEN {
        bail!("a valid but unknown client certificate was not lifecycle denied")
    }
    for identity in [
        certificates.client("wrong.pem", "wrong-key.pem")?,
        certificates.client("expired.pem", "expired-key.pem")?,
    ] {
        let result = identity
            .post(server.poll_url())
            .json(&next_request)
            .send()
            .await;
        if result.is_ok() {
            bail!("a wrong-CA or expired client completed a fleet HTTP request")
        }
    }

    server.stop().await?;
    Ok(())
}

/// Lease mutations are exercised on the public mTLS route; PostgreSQL supplies
/// the authoritative expiry boundary and durable attempt generation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision PostgreSQL 17 and OpenBao"]
async fn fleet_mtls_postgres_persists_lease_mutations_and_restart() -> Result<()> {
    let environment = Environment::from_env()?;
    let certificates = Certificates::new()?;
    let names = Names::new()?;
    let admin = environment.admin_pool().await?;
    seed_runner(
        &admin,
        &names.tenant,
        &names.runner,
        &certificates.client_fingerprint(),
    )
    .await?;
    seed_job(&admin, &names.tenant, &names.job).await?;
    let client = certificates.client("client.pem", "client-key.pem")?;
    let process = FleetUuid::new_v4();
    let mut server = Server::start(&environment, &certificates).await?;

    let first_request = poll(process, None, 1, FleetUuid::new_v4());
    let first = post(&client, &server, &first_request, false).await?;
    let lease = first
        .leases
        .first()
        .ok_or_else(|| anyhow!("missing initial lease"))?
        .clone();
    let mut renewal = poll(process, Some(first.session.clone()), 2, FleetUuid::new_v4());
    renewal.renewals = vec![LeaseRenewal {
        job_id: lease.job_id.clone(),
        lease_id: lease.lease_id,
        attempt_generation: lease.attempt_generation,
    }];
    let renewed = post(&client, &server, &renewal, false).await?;
    if renewed.accepted_sequence != 2 {
        bail!("renewal was not accepted")
    }

    let mut release = poll(process, Some(first.session.clone()), 3, FleetUuid::new_v4());
    release.releases = vec![LeaseRelease {
        job_id: lease.job_id.clone(),
        lease_id: lease.lease_id,
        attempt_generation: lease.attempt_generation,
    }];
    let released = post(&client, &server, &release, false).await?;
    if !released.leases.is_empty() {
        bail!("released work was reassigned in the release response")
    }

    server.stop().await?;
    let mut restarted = Server::start(&environment, &certificates).await?;
    let after_restart = post(
        &client,
        &restarted,
        &poll(process, Some(first.session.clone()), 4, FleetUuid::new_v4()),
        false,
    )
    .await?;
    let reassigned = after_restart
        .leases
        .first()
        .ok_or_else(|| anyhow!("release did not requeue durable work after restart"))?
        .clone();
    if reassigned.attempt_generation != lease.attempt_generation + 1 {
        bail!("reassignment did not use only the next attempt generation")
    }

    let report = TerminalReport {
        job_id: reassigned.job_id.clone(),
        lease_id: reassigned.lease_id,
        attempt_generation: reassigned.attempt_generation,
        outcome: TerminalOutcome::Succeeded,
        result_code: FleetResultCode::parse("OK")?,
        cpu_milliseconds: 1,
        output_bytes: 1,
    };
    let mut terminal = poll(
        process,
        Some(after_restart.session.clone()),
        5,
        FleetUuid::new_v4(),
    );
    terminal.terminal_reports = vec![report.clone()];
    post(&client, &restarted, &terminal, false).await?;
    let mut duplicate = poll(process, Some(after_restart.session), 6, FleetUuid::new_v4());
    duplicate.terminal_reports = vec![report];
    let duplicate_response = client
        .post(restarted.poll_url())
        .json(&duplicate)
        .send()
        .await?;
    if !duplicate_response.status().is_success() {
        bail!("duplicate terminal report was not idempotently acknowledged")
    }
    restarted.stop().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the integration environment"]
async fn local_job_intake_drives_two_runner_durable_lifecycle() -> Result<()> {
    let environment = Environment::from_env()?;
    let certificates = Certificates::new()?;
    let names = Names::new()?;
    let tenant_b = format!("{}-b", names.tenant);
    let cancelled_job = format!("{}-cancelled", names.job);
    let admin = environment.admin_pool().await?;
    expect_admin_success(
        tenant_create(&environment, &names.tenant).await?,
        &format!("{} active", names.tenant),
    )?;
    expect_admin_success(
        tenant_create(&environment, &tenant_b).await?,
        &format!("{tenant_b} active"),
    )?;
    seed_additional_runner(
        &admin,
        &names.tenant,
        &names.runner,
        &certificates.client_fingerprint(),
    )
    .await?;
    seed_additional_runner(
        &admin,
        &names.tenant,
        &names.secondary_runner,
        &certificates.secondary_client_fingerprint(),
    )
    .await?;

    let directory = TempDir::new()?;
    let input_file = directory.path().join("job.json");
    write_job_input(&input_file, &names.job, 0)?;
    expect_admin_success(
        job_submit(&environment, &names.tenant, &input_file).await?,
        &format!(
            "tenant={} job={} state=ready intake=created",
            names.tenant, names.job
        ),
    )?;
    expect_admin_success(
        job_submit(&environment, &tenant_b, &input_file).await?,
        &format!(
            "tenant={tenant_b} job={} state=ready intake=created",
            names.job
        ),
    )?;
    expect_admin_success(
        job_submit(&environment, &names.tenant, &input_file).await?,
        &format!(
            "tenant={} job={} state=ready intake=replayed",
            names.tenant, names.job
        ),
    )?;
    write_job_input(&input_file, &names.job, 1)?;
    expect_admin_failure(
        job_submit(&environment, &names.tenant, &input_file).await?,
        "Error: job identifier conflicts with existing intake",
    )?;
    write_job_input(&input_file, &names.job, 0)?;

    let client = certificates.client("client.pem", "client-key.pem")?;
    let secondary_client = certificates.client("secondary.pem", "secondary-key.pem")?;
    let process_a1 = FleetUuid::new_v4();
    let process_a2 = FleetUuid::new_v4();
    let mut server = Server::start(&environment, &certificates).await?;
    let zero = post(
        &client,
        &server,
        &dispatch_poll(
            process_a1,
            None,
            1,
            FleetUuid::new_v4(),
            0,
            vec![ExecutionProfile::Standard],
            vec![WorkspaceOperation::Execute],
        ),
        false,
    )
    .await?;
    if !zero.leases.is_empty() {
        bail!("zero runner capacity received work")
    }
    let mismatch = post(
        &client,
        &server,
        &dispatch_poll(
            process_a1,
            Some(zero.session.clone()),
            2,
            FleetUuid::new_v4(),
            1,
            vec![ExecutionProfile::ConfidentialAzure],
            vec![WorkspaceOperation::Execute],
        ),
        false,
    )
    .await?;
    if !mismatch.leases.is_empty() {
        bail!("capability-mismatched runner received work")
    }
    let first = post(
        &client,
        &server,
        &dispatch_poll(
            process_a1,
            Some(mismatch.session.clone()),
            3,
            FleetUuid::new_v4(),
            1,
            vec![ExecutionProfile::Standard],
            vec![WorkspaceOperation::Execute],
        ),
        false,
    )
    .await?;
    let first_lease = first
        .leases
        .first()
        .ok_or_else(|| anyhow!("runner A1 did not receive generation 1"))?
        .clone();
    if first_lease.attempt_generation != 1 {
        bail!("runner A1 received an unexpected attempt generation")
    }

    server.stop().await?;
    let mut restarted = Server::start(&environment, &certificates).await?;
    let mut release = dispatch_poll(
        process_a1,
        Some(first.session.clone()),
        4,
        FleetUuid::new_v4(),
        1,
        vec![ExecutionProfile::Standard],
        vec![WorkspaceOperation::Execute],
    );
    release.releases = vec![LeaseRelease {
        job_id: first_lease.job_id.clone(),
        lease_id: first_lease.lease_id,
        attempt_generation: first_lease.attempt_generation,
    }];
    let released = post(&client, &restarted, &release, false).await?;
    if !released.leases.is_empty() {
        bail!("runner A1 release was reassigned in the same response")
    }
    let second = post(
        &secondary_client,
        &restarted,
        &dispatch_poll(
            process_a2,
            None,
            1,
            FleetUuid::new_v4(),
            1,
            vec![ExecutionProfile::Standard],
            vec![WorkspaceOperation::Execute],
        ),
        false,
    )
    .await?;
    let second_lease = second
        .leases
        .first()
        .ok_or_else(|| anyhow!("runner A2 did not receive generation 2"))?
        .clone();
    if second_lease.attempt_generation != 2 {
        bail!("runner A2 did not receive generation 2")
    }
    let mut completed = dispatch_poll(
        process_a2,
        Some(second.session.clone()),
        2,
        FleetUuid::new_v4(),
        1,
        vec![ExecutionProfile::Standard],
        vec![WorkspaceOperation::Execute],
    );
    completed.terminal_reports = vec![terminal_report(
        &second_lease,
        TerminalOutcome::Succeeded,
        "OK",
    )?];
    post(&secondary_client, &restarted, &completed, false).await?;

    let tenant_a_view =
        expect_admin_json(job_show(&environment, &names.tenant, &names.job).await?)?;
    if tenant_a_view["job"]["state"] != "succeeded"
        || tenant_a_view["attempts"][0]["attempt_generation"] != 1
        || tenant_a_view["attempts"][0]["state"] != "released"
        || tenant_a_view["attempts"][1]["attempt_generation"] != 2
        || tenant_a_view["attempts"][1]["state"] != "succeeded"
    {
        bail!("tenant A query did not return ordered released and succeeded attempts")
    }
    let isolated_tenant_view =
        expect_admin_json(job_show(&environment, &tenant_b, &names.job).await?)?;
    if isolated_tenant_view["job"]["state"] != "ready"
        || isolated_tenant_view["attempts"] != serde_json::json!([])
    {
        bail!("tenant B same-name job did not remain independently ready")
    }

    write_job_input(&input_file, &cancelled_job, 0)?;
    expect_admin_success(
        job_submit(&environment, &names.tenant, &input_file).await?,
        &format!(
            "tenant={} job={cancelled_job} state=ready intake=created",
            names.tenant
        ),
    )?;
    expect_admin_success(
        job_cancel(
            &environment,
            &names.tenant,
            &cancelled_job,
            "integration operator request",
        )
        .await?,
        &format!(
            "tenant={} job={cancelled_job} state=cancelled cancellation=cancelled",
            names.tenant
        ),
    )?;
    for (runner_client, request) in [
        (
            &client,
            dispatch_poll(
                process_a1,
                Some(first.session),
                5,
                FleetUuid::new_v4(),
                1,
                vec![ExecutionProfile::Standard],
                vec![WorkspaceOperation::Execute],
            ),
        ),
        (
            &secondary_client,
            dispatch_poll(
                process_a2,
                Some(second.session),
                3,
                FleetUuid::new_v4(),
                1,
                vec![ExecutionProfile::Standard],
                vec![WorkspaceOperation::Execute],
            ),
        ),
    ] {
        if !post(runner_client, &restarted, &request, false)
            .await?
            .leases
            .is_empty()
        {
            bail!("cancelled work was assigned")
        }
    }
    let cancelled_view =
        expect_admin_json(job_show(&environment, &names.tenant, &cancelled_job).await?)?;
    if cancelled_view["job"]["state"] != "cancelled"
        || cancelled_view["job"]["state_reason"] != "operator_cancelled"
        || cancelled_view["job"]["cancellation_reason"] != "integration operator request"
        || cancelled_view["job"]["cancelled_by"].as_str().is_none()
        || cancelled_view["job"]["state_changed_at"].as_str().is_none()
        || cancelled_view["job"]["closed_at"].as_str().is_none()
    {
        bail!("cancelled job query omitted actor, reason, or timestamps")
    }
    let one_live_lease: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS ( \
             SELECT tenant_id, job_id FROM job_attempts WHERE state = 'leased' \
             GROUP BY tenant_id, job_id HAVING count(*) > 1 \
         )",
    )
    .fetch_one(&admin)
    .await?;
    if !one_live_lease {
        bail!("a tenant job has more than one live lease")
    }
    restarted.stop().await?;
    Ok(())
}

/// This catches replaying a stored lease header after that attempt has been
/// released. A retry must acknowledge the accepted sequence without exposing
/// obsolete work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision PostgreSQL 17 and OpenBao"]
async fn fleet_mtls_postgres_sanitizes_obsolete_receipts() -> Result<()> {
    let environment = Environment::from_env()?;
    let certificates = Certificates::new()?;
    let names = Names::new()?;
    let admin = environment.admin_pool().await?;
    seed_runner(
        &admin,
        &names.tenant,
        &names.runner,
        &certificates.client_fingerprint(),
    )
    .await?;
    seed_job(&admin, &names.tenant, &names.job).await?;
    let client = certificates.client("client.pem", "client-key.pem")?;
    let process = FleetUuid::new_v4();
    let mut server = Server::start(&environment, &certificates).await?;

    let first_request = poll(process, None, 1, FleetUuid::new_v4());
    let first = post(&client, &server, &first_request, false).await?;
    let lease = first
        .leases
        .first()
        .ok_or_else(|| anyhow!("missing initial lease for obsolete receipt case"))?
        .clone();
    assert_eq!(
        durable_fleet_state(&admin, &names).await?,
        (1, 1, "leased".to_owned(), "leased".to_owned(), 1),
        "the original receipt and current lease are durable"
    );

    let mut release = poll(process, Some(first.session.clone()), 2, FleetUuid::new_v4());
    release.releases = vec![LeaseRelease {
        job_id: lease.job_id,
        lease_id: lease.lease_id,
        attempt_generation: lease.attempt_generation,
    }];
    post(&client, &server, &release, false).await?;
    assert_eq!(
        durable_fleet_state(&admin, &names).await?,
        (2, 1, "released".to_owned(), "ready".to_owned(), 2),
        "the release closes the lease before the exact receipt retry"
    );

    sleep(Duration::from_millis(5)).await;
    let replay = post(&client, &server, &first_request, false).await?;
    assert_eq!(
        replay.replay_status,
        FleetReplayStatus::ReceiptObsolete,
        "a stale receipt returns its explicit no-work acknowledgement"
    );
    assert_eq!(replay.session, first.session);
    assert_eq!(replay.request_id, first.request_id);
    assert_eq!(replay.accepted_sequence, 1);
    assert!(
        replay.leases.is_empty(),
        "an obsolete receipt exposes no lease header"
    );
    assert!(
        replay.server_time_unix_ms > first.server_time_unix_ms,
        "an obsolete receipt samples a fresh PostgreSQL observation time"
    );
    assert_eq!(
        durable_fleet_state(&admin, &names).await?,
        (2, 1, "released".to_owned(), "ready".to_owned(), 2),
        "an exact receipt retry cannot mutate the released attempt"
    );

    server.stop().await?;
    Ok(())
}

/// This catches treating a reversible suspension as a permanent lifecycle
/// denial. Its exact receipt acknowledgement must preserve only the sequence
/// watermark, and reactivation must permit the next sequence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision PostgreSQL 17 and OpenBao"]
async fn fleet_mtls_postgres_acknowledges_suspension_then_reactivation() -> Result<()> {
    let environment = Environment::from_env()?;
    let certificates = Certificates::new()?;
    let names = Names::new()?;
    let admin = environment.admin_pool().await?;
    seed_runner(
        &admin,
        &names.tenant,
        &names.runner,
        &certificates.client_fingerprint(),
    )
    .await?;
    seed_job(&admin, &names.tenant, &names.job).await?;
    let client = certificates.client("client.pem", "client-key.pem")?;
    let process = FleetUuid::new_v4();
    let mut server = Server::start(&environment, &certificates).await?;

    let first_request = poll(process, None, 1, FleetUuid::new_v4());
    let first = post(&client, &server, &first_request, false).await?;
    assert_eq!(
        durable_fleet_state(&admin, &names).await?,
        (1, 1, "leased".to_owned(), "leased".to_owned(), 1),
        "the exact retry source is a durable accepted receipt"
    );

    set_runner_state(&admin, &names.runner, "suspended").await?;
    assert_eq!(durable_runner_state(&admin, &names).await?, "suspended");
    sleep(Duration::from_millis(5)).await;
    let acknowledgement = post(&client, &server, &first_request, false).await?;
    assert_eq!(
        acknowledgement.replay_status,
        FleetReplayStatus::SuspendedAcknowledgement,
        "a suspended runner receives its dedicated acknowledgement"
    );
    assert_eq!(acknowledgement.session, first.session);
    assert_eq!(acknowledgement.request_id, first.request_id);
    assert_eq!(acknowledgement.accepted_sequence, 1);
    assert!(
        acknowledgement.leases.is_empty(),
        "a suspended acknowledgement discloses no lease header"
    );
    assert!(
        acknowledgement.server_time_unix_ms > first.server_time_unix_ms,
        "a suspended acknowledgement samples a fresh PostgreSQL observation time"
    );
    assert_eq!(
        durable_fleet_state(&admin, &names).await?,
        (1, 1, "leased".to_owned(), "leased".to_owned(), 1),
        "a suspended acknowledgement cannot create a receipt or mutate a lease"
    );

    set_runner_state(&admin, &names.runner, "active").await?;
    assert_eq!(durable_runner_state(&admin, &names).await?, "active");
    let next = post(
        &client,
        &server,
        &poll(process, Some(first.session.clone()), 2, FleetUuid::new_v4()),
        false,
    )
    .await?;
    assert_eq!(next.replay_status, FleetReplayStatus::Fresh);
    assert_eq!(next.accepted_sequence, 2);
    assert!(
        next.leases.is_empty(),
        "reactivation accepts visibility without duplicating the current lease"
    );
    assert_eq!(
        durable_fleet_state(&admin, &names).await?,
        (2, 1, "leased".to_owned(), "leased".to_owned(), 2),
        "reactivation creates the next accepted receipt and advances its sequence"
    );

    server.stop().await?;
    Ok(())
}

/// This catches accepting a mutation when PostgreSQL time equals the stored
/// lease expiry. Exact expiry must reject both renewal and terminal result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision PostgreSQL 17 and OpenBao"]
async fn fleet_mtls_postgres_rejects_lease_mutations_at_exact_expiry() -> Result<()> {
    let environment = Environment::from_env()?;
    let certificates = Certificates::new()?;
    let names = Names::new()?;
    let admin = environment.admin_pool().await?;
    seed_runner(
        &admin,
        &names.tenant,
        &names.runner,
        &certificates.client_fingerprint(),
    )
    .await?;
    seed_job(&admin, &names.tenant, &names.job).await?;
    let client = certificates.client("client.pem", "client-key.pem")?;
    let process = FleetUuid::new_v4();
    let mut server = Server::start(&environment, &certificates).await?;

    let first = post(
        &client,
        &server,
        &poll(process, None, 1, FleetUuid::new_v4()),
        false,
    )
    .await?;
    let lease = first
        .leases
        .first()
        .ok_or_else(|| anyhow!("missing lease for exact-expiry route case"))?
        .clone();
    set_lease_expiry_now(&admin, lease.lease_id).await?;

    let mut renewal = poll(process, Some(first.session.clone()), 2, FleetUuid::new_v4());
    renewal.renewals = vec![LeaseRenewal {
        job_id: lease.job_id.clone(),
        lease_id: lease.lease_id,
        attempt_generation: lease.attempt_generation,
    }];
    let renewal_response = client.post(server.poll_url()).json(&renewal).send().await?;
    expect_internal_error(renewal_response, "renewal at the exact lease boundary").await?;

    let mut terminal = poll(process, Some(first.session), 2, FleetUuid::new_v4());
    terminal.terminal_reports = vec![terminal_report(
        &lease,
        TerminalOutcome::Succeeded,
        "EXPIRED",
    )?];
    let terminal_response = client
        .post(server.poll_url())
        .json(&terminal)
        .send()
        .await?;
    expect_internal_error(
        terminal_response,
        "terminal result at the exact lease boundary",
    )
    .await?;
    assert!(
        durable_lease_is_expired(&admin, lease.lease_id).await?,
        "the durable lease must still be expired after rejected route mutations"
    );
    assert_eq!(
        durable_fleet_state(&admin, &names).await?,
        (1, 1, "leased".to_owned(), "leased".to_owned(), 1),
        "the failed exact-expiry requests must not persist receipts or advance the sequence"
    );
    assert_eq!(
        durable_attempt_result(&admin, &names, 1).await?,
        ("leased".to_owned(), None, None, None),
        "an expired attempt must not gain a terminal result"
    );

    server.stop().await?;
    Ok(())
}

/// This catches overwriting a completed terminal result when a client retries
/// it with conflicting data. Identical reports are idempotent; conflicts roll
/// back without replacing the immutable result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision PostgreSQL 17 and OpenBao"]
async fn fleet_mtls_postgres_keeps_terminal_results_immutable() -> Result<()> {
    let environment = Environment::from_env()?;
    let certificates = Certificates::new()?;
    let names = Names::new()?;
    let admin = environment.admin_pool().await?;
    seed_runner(
        &admin,
        &names.tenant,
        &names.runner,
        &certificates.client_fingerprint(),
    )
    .await?;
    seed_job(&admin, &names.tenant, &names.job).await?;
    let client = certificates.client("client.pem", "client-key.pem")?;
    let process = FleetUuid::new_v4();
    let mut server = Server::start(&environment, &certificates).await?;

    let first = post(
        &client,
        &server,
        &poll(process, None, 1, FleetUuid::new_v4()),
        false,
    )
    .await?;
    let lease = first
        .leases
        .first()
        .ok_or_else(|| anyhow!("missing lease for terminal-result route case"))?
        .clone();
    let report = terminal_report(&lease, TerminalOutcome::Succeeded, "DONE")?;
    let mut completed = poll(process, Some(first.session.clone()), 2, FleetUuid::new_v4());
    completed.terminal_reports = vec![report.clone()];
    post(&client, &server, &completed, false).await?;

    let mut duplicate = poll(process, Some(first.session.clone()), 3, FleetUuid::new_v4());
    duplicate.terminal_reports = vec![report];
    post(&client, &server, &duplicate, false).await?;
    let mut conflicting = poll(process, Some(first.session), 4, FleetUuid::new_v4());
    conflicting.terminal_reports = vec![terminal_report(
        &lease,
        TerminalOutcome::FailedTerminal,
        "DIFFERENT",
    )?];
    assert_eq!(
        durable_attempt_result(&admin, &names, 1).await?,
        (
            "succeeded".to_owned(),
            Some("DONE".to_owned()),
            Some(7),
            Some(9)
        ),
        "an identical retry must retain the first immutable terminal outcome"
    );
    assert_eq!(
        durable_fleet_state(&admin, &names).await?,
        (3, 1, "succeeded".to_owned(), "succeeded".to_owned(), 3),
        "the identical terminal retry must be the third accepted route receipt"
    );
    let conflict_response = client
        .post(server.poll_url())
        .json(&conflicting)
        .send()
        .await?;
    expect_internal_error(conflict_response, "conflicting terminal result").await?;
    assert_eq!(
        durable_attempt_result(&admin, &names, 1).await?,
        (
            "succeeded".to_owned(),
            Some("DONE".to_owned()),
            Some(7),
            Some(9)
        ),
        "the rejected conflict must not replace the stored terminal outcome"
    );
    assert_eq!(
        durable_fleet_state(&admin, &names).await?,
        (3, 1, "succeeded".to_owned(), "succeeded".to_owned(), 3),
        "the rejected conflict must roll back its sequence and receipt"
    );

    server.stop().await?;
    Ok(())
}

/// This catches recovery that either leaves an expired attempt leased or gives
/// a second runner the same generation. Recovery must run once, then only the
/// next contiguous attempt can be assigned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision PostgreSQL 17 and OpenBao"]
async fn fleet_mtls_postgres_recovers_expired_work_for_the_next_runner_generation() -> Result<()> {
    let environment = Environment::from_env()?;
    let certificates = Certificates::new()?;
    let names = Names::new()?;
    let admin = environment.admin_pool().await?;
    seed_runner(
        &admin,
        &names.tenant,
        &names.runner,
        &certificates.client_fingerprint(),
    )
    .await?;
    seed_additional_runner(
        &admin,
        &names.tenant,
        &names.secondary_runner,
        &certificates.secondary_client_fingerprint(),
    )
    .await?;
    seed_job(&admin, &names.tenant, &names.job).await?;
    let client = certificates.client("client.pem", "client-key.pem")?;
    let secondary_client = certificates.client("secondary.pem", "secondary-key.pem")?;
    let process = FleetUuid::new_v4();
    let secondary_process = FleetUuid::new_v4();
    let mut server = Server::start(&environment, &certificates).await?;

    let first = post(
        &client,
        &server,
        &poll(process, None, 1, FleetUuid::new_v4()),
        false,
    )
    .await?;
    let first_lease = first
        .leases
        .first()
        .ok_or_else(|| anyhow!("missing first lease for recovery route case"))?
        .clone();
    set_lease_expiry_now(&admin, first_lease.lease_id).await?;

    let recovery_request = poll(secondary_process, None, 1, FleetUuid::new_v4());
    let recovery = post(&secondary_client, &server, &recovery_request, false).await?;
    assert!(
        recovery.leases.is_empty(),
        "recovery closes the expired lease before any later assignment"
    );
    assert_eq!(durable_job_state(&admin, &names).await?, "ready");
    assert_eq!(
        durable_attempt_generations(&admin, &names).await?,
        vec![(1, "expired".to_owned(), names.runner.clone(), None)],
        "one recovery poll must close exactly the old attempt"
    );
    let replay = post(&secondary_client, &server, &recovery_request, false).await?;
    assert_eq!(replay.replay_status, FleetReplayStatus::Replayed);
    assert_eq!(
        durable_attempt_generations(&admin, &names).await?,
        vec![(1, "expired".to_owned(), names.runner.clone(), None)],
        "an exact recovery replay must not recover the attempt twice"
    );

    let second = post(
        &secondary_client,
        &server,
        &poll(
            secondary_process,
            Some(recovery.session),
            2,
            FleetUuid::new_v4(),
        ),
        false,
    )
    .await?;
    let reassigned = second
        .leases
        .first()
        .ok_or_else(|| anyhow!("recovered job was not reassigned"))?;
    assert_eq!(
        reassigned.attempt_generation, 2,
        "recovery must assign only the contiguous next attempt generation"
    );
    assert_eq!(
        durable_attempt_generations(&admin, &names).await?,
        vec![
            (1, "expired".to_owned(), names.runner.clone(), None),
            (2, "leased".to_owned(), names.secondary_runner.clone(), None),
        ],
        "the second runner must own only generation two"
    );

    server.stop().await?;
    Ok(())
}

/// This catches a dead runner's late terminal report changing a replacement
/// attempt, and catches assignment after the configured retry limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision PostgreSQL 17 and OpenBao"]
async fn fleet_mtls_postgres_fences_late_results_and_dead_letters_expiry_limit() -> Result<()> {
    let environment = Environment::from_env()?;
    let certificates = Certificates::new()?;
    let names = Names::new()?;
    let admin = environment.admin_pool().await?;
    seed_runner(
        &admin,
        &names.tenant,
        &names.runner,
        &certificates.client_fingerprint(),
    )
    .await?;
    seed_additional_runner(
        &admin,
        &names.tenant,
        &names.secondary_runner,
        &certificates.secondary_client_fingerprint(),
    )
    .await?;
    seed_job(&admin, &names.tenant, &names.job).await?;
    let client = certificates.client("client.pem", "client-key.pem")?;
    let secondary_client = certificates.client("secondary.pem", "secondary-key.pem")?;
    let process = FleetUuid::new_v4();
    let secondary_process = FleetUuid::new_v4();
    let mut server = Server::start(&environment, &certificates).await?;

    let first = post(
        &client,
        &server,
        &poll(process, None, 1, FleetUuid::new_v4()),
        false,
    )
    .await?;
    let first_lease = first
        .leases
        .first()
        .ok_or_else(|| anyhow!("missing first lease for late-result route case"))?
        .clone();
    set_lease_expiry_now(&admin, first_lease.lease_id).await?;

    let recovery = post(
        &secondary_client,
        &server,
        &poll(secondary_process, None, 1, FleetUuid::new_v4()),
        false,
    )
    .await?;
    let replacement = post(
        &secondary_client,
        &server,
        &poll(
            secondary_process,
            Some(recovery.session.clone()),
            2,
            FleetUuid::new_v4(),
        ),
        false,
    )
    .await?;
    let replacement_lease = replacement
        .leases
        .first()
        .ok_or_else(|| anyhow!("recovered job was not assigned to the second runner"))?
        .clone();
    assert_eq!(replacement_lease.attempt_generation, 2);

    let mut late = poll(process, Some(first.session), 2, FleetUuid::new_v4());
    late.terminal_reports = vec![terminal_report(
        &first_lease,
        TerminalOutcome::Succeeded,
        "LATE",
    )?];
    let late_response = client.post(server.poll_url()).json(&late).send().await?;
    expect_internal_error(late_response, "late terminal result after reassignment").await?;
    assert_eq!(
        durable_attempt_generations(&admin, &names).await?,
        vec![
            (1, "expired".to_owned(), names.runner.clone(), None),
            (2, "leased".to_owned(), names.secondary_runner.clone(), None),
        ],
        "the old runner cannot change the fenced replacement attempt"
    );
    assert_eq!(durable_job_state(&admin, &names).await?, "leased");

    set_lease_expiry_now(&admin, replacement_lease.lease_id).await?;
    let dead_letter = post(
        &secondary_client,
        &server,
        &poll(
            secondary_process,
            Some(recovery.session.clone()),
            3,
            FleetUuid::new_v4(),
        ),
        false,
    )
    .await?;
    assert!(
        dead_letter.leases.is_empty(),
        "recovery at the configured attempt limit must not create another lease"
    );
    assert_eq!(durable_job_state(&admin, &names).await?, "dead_letter");
    assert_eq!(
        durable_attempt_generations(&admin, &names).await?,
        vec![
            (1, "expired".to_owned(), names.runner.clone(), None),
            (
                2,
                "expired".to_owned(),
                names.secondary_runner.clone(),
                None
            ),
        ],
        "the second expiry must consume the configured maximum attempt"
    );
    let after_limit = post(
        &secondary_client,
        &server,
        &poll(
            secondary_process,
            Some(recovery.session),
            4,
            FleetUuid::new_v4(),
        ),
        false,
    )
    .await?;
    assert!(
        after_limit.leases.is_empty(),
        "a dead-lettered job must never be assigned again"
    );
    assert_eq!(durable_job_state(&admin, &names).await?, "dead_letter");
    assert_eq!(
        durable_attempt_generations(&admin, &names).await?,
        vec![
            (1, "expired".to_owned(), names.runner.clone(), None),
            (
                2,
                "expired".to_owned(),
                names.secondary_runner.clone(),
                None
            ),
        ],
        "later polls must not create an attempt beyond the configured limit"
    );

    server.stop().await?;
    Ok(())
}

/// This catches an in-process session cache that lets an old server resume
/// ownership after a newer process has committed the durable takeover.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision PostgreSQL 17 and OpenBao"]
async fn fleet_mtls_postgres_fences_an_older_server_process_after_takeover() -> Result<()> {
    let environment = Environment::from_env()?;
    let certificates = Certificates::new()?;
    let names = Names::new()?;
    let admin = environment.admin_pool().await?;
    seed_runner(
        &admin,
        &names.tenant,
        &names.runner,
        &certificates.client_fingerprint(),
    )
    .await?;
    seed_job(&admin, &names.tenant, &names.job).await?;
    let client = certificates.client("client.pem", "client-key.pem")?;
    let old_process = FleetUuid::new_v4();
    let new_process = FleetUuid::new_v4();
    let mut old_server = Server::start(&environment, &certificates).await?;
    let mut new_server = Server::start(&environment, &certificates).await?;

    let first = post(
        &client,
        &old_server,
        &poll(old_process, None, 1, FleetUuid::new_v4()),
        false,
    )
    .await?;
    set_session_takeover_eligible(&admin, first.session.session_id).await?;
    let takeover = post(
        &client,
        &new_server,
        &poll(new_process, None, 1, FleetUuid::new_v4()),
        false,
    )
    .await?;
    assert_eq!(takeover.session.generation, 2);
    let before_fenced_retry = durable_poll_row_counts(&admin, &names).await?;

    let fenced = client
        .post(old_server.poll_url())
        .json(&poll(
            old_process,
            Some(first.session),
            2,
            FleetUuid::new_v4(),
        ))
        .send()
        .await?;
    expect_fleet_error(
        fenced,
        StatusCode::CONFLICT,
        "SESSION_FENCED",
        "old process takeover retry",
    )
    .await?;
    assert_eq!(
        durable_poll_row_counts(&admin, &names).await?,
        before_fenced_retry,
        "a fenced old-process request must not create a receipt, capacity row, or attempt"
    );
    assert_eq!(
        durable_session_processes(&admin, &names).await?,
        vec![
            (1, fleet_uuid_text(old_process)?, false),
            (2, fleet_uuid_text(new_process)?, true),
        ],
        "the newer process must remain the sole durable session owner"
    );

    new_server.stop().await?;
    old_server.stop().await?;
    Ok(())
}

/// A process death while PostgreSQL is blocked at the late receipt insert must
/// roll back every preceding poll mutation.  This deliberately kills the real
/// server process only after PostgreSQL proves that the poll is in the gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision PostgreSQL 17 and OpenBao"]
async fn fleet_mtls_postgres_rolls_back_a_poll_when_the_server_dies_before_commit() -> Result<()> {
    let environment = Environment::from_env()?;
    let certificates = Certificates::new()?;
    let names = Names::new()?;
    let admin = environment.admin_pool().await?;
    seed_runner(
        &admin,
        &names.tenant,
        &names.runner,
        &certificates.client_fingerprint(),
    )
    .await?;
    seed_job(&admin, &names.tenant, &names.job).await?;
    let client = certificates.client("client.pem", "client-key.pem")?;
    let request = poll(FleetUuid::new_v4(), None, 1, FleetUuid::new_v4());
    let retry_request = request.clone();
    let mut server = Server::start(&environment, &certificates).await?;

    install_receipt_blocking_trigger(&admin).await?;
    let request_client = client.clone();
    let request_url = server.poll_url();
    let pending =
        tokio::spawn(async move { request_client.post(request_url).json(&request).send().await });
    let gate_result = async {
        let blocked_backend = wait_for_receipt_insert_gate(&admin).await?;
        server.terminate_for_test().await?;
        terminate_blocked_backend(&admin, blocked_backend).await?;
        remove_receipt_blocking_trigger(&admin).await?;
        timeout(Duration::from_secs(5), pending)
            .await
            .context("wait for killed poll request")?
            .context("join killed poll request")
    }
    .await;
    // The gate is dropped on both the normal and error paths so that one failed
    // integration assertion cannot poison the serialized harness.
    remove_receipt_blocking_trigger(&admin).await?;
    let killed_request = gate_result?;

    if killed_request.is_ok() {
        bail!("a server terminated in the receipt-insert gate unexpectedly returned HTTP")
    }
    assert_eq!(
        durable_poll_row_counts(&admin, &names).await?,
        (0, 0, 0, 0),
        "a killed pre-commit poll must leave no session, receipt, capacity, or attempt mutation"
    );
    assert_eq!(durable_job_state(&admin, &names).await?, "ready");

    let mut restarted = Server::start(&environment, &certificates).await?;
    let fresh = post(&client, &restarted, &retry_request, false).await?;
    assert_eq!(fresh.replay_status, FleetReplayStatus::Fresh);
    assert_eq!(
        durable_poll_row_counts(&admin, &names).await?,
        (1, 1, 1, 1),
        "the same request must commit cleanly after server restart"
    );
    restarted.stop().await?;

    Ok(())
}

/// The relay terminates mTLS on both hops.  It reads the complete upstream
/// HTTP response before closing the runner-facing connection, so a retry is a
/// true post-commit lost-response replay rather than an interrupted TLS setup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision PostgreSQL 17 and OpenBao"]
async fn fleet_mtls_postgres_replays_after_a_committed_response_is_lost() -> Result<()> {
    let environment = Environment::from_env()?;
    let certificates = Certificates::new()?;
    let names = Names::new()?;
    let admin = environment.admin_pool().await?;
    seed_runner(
        &admin,
        &names.tenant,
        &names.runner,
        &certificates.client_fingerprint(),
    )
    .await?;
    seed_job(&admin, &names.tenant, &names.job).await?;
    let mut server = Server::start(&environment, &certificates).await?;
    let client = certificates.client("client.pem", "client-key.pem")?;
    let request = poll(FleetUuid::new_v4(), None, 1, FleetUuid::new_v4());
    let relay = ResponseLossRelay::start(&server, &certificates).await?;

    let lost = timeout(
        Duration::from_secs(5),
        client.post(relay.poll_url()).json(&request).send(),
    )
    .await
    .context("bound response-loss poll")?;
    relay.wait().await?;
    if lost.is_ok() {
        bail!("response-loss relay unexpectedly delivered a poll response")
    }

    assert_eq!(
        durable_poll_row_counts(&admin, &names).await?,
        (1, 1, 1, 1),
        "the upstream receipt, session, capacity, and attempt must commit before response loss"
    );
    let stored_core = durable_receipt_result_core(&admin, &names, request.request_id).await?;
    let replay_response = post(&client, &server, &request, false).await?;

    assert_eq!(replay_response.replay_status, FleetReplayStatus::Replayed);
    let mut expected_replay = stored_core;
    assert_eq!(expected_replay["status"], "accepted");
    expected_replay
        .as_object_mut()
        .ok_or_else(|| anyhow!("committed receipt core must be a JSON object"))?
        .remove("status");
    expected_replay["server_time_unix_ms"] = serde_json::json!(replay_response.server_time_unix_ms);
    expected_replay["replay_status"] = serde_json::to_value(FleetReplayStatus::Replayed)?;
    assert_eq!(
        serde_json::to_value(&replay_response)?,
        expected_replay,
        "only the observation timestamp and replay status may differ from the committed receipt core"
    );
    server.stop().await?;
    Ok(())
}

/// Pausing the scoped database container freezes the real dependency without
/// replacing its published endpoint.  The same server process must fail closed
/// during that pause and recover after the container resumes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires scripts/test-integration.sh to provision PostgreSQL 17 and OpenBao"]
async fn fleet_mtls_postgres_paused_dependency_fails_closed_then_recovers_in_place() -> Result<()> {
    let environment = Environment::from_env()?;
    let certificates = Certificates::new()?;
    let names = Names::new()?;
    let admin = environment.admin_pool().await?;
    seed_runner(
        &admin,
        &names.tenant,
        &names.runner,
        &certificates.client_fingerprint(),
    )
    .await?;
    seed_job(&admin, &names.tenant, &names.job).await?;
    let client = certificates.client("client.pem", "client-key.pem")?;
    let request = poll(FleetUuid::new_v4(), None, 1, FleetUuid::new_v4());
    let mut server = Server::start(&environment, &certificates).await?;
    let server_pid = server.process_id()?;
    let mut resume = environment.postgres_pause_guard();

    environment.pause_postgres().await?;
    let paused_result = timeout(
        Duration::from_secs(3),
        client.post(server.poll_url()).json(&request).send(),
    )
    .await;
    environment.resume_postgres().await?;
    resume.disarm();

    if paused_result.as_ref().is_ok_and(|result| {
        result
            .as_ref()
            .is_ok_and(|response| response.status().is_success())
    }) {
        bail!("paused PostgreSQL unexpectedly accepted a fleet poll")
    }
    if server.process_id()? != server_pid
        || server
            .child
            .try_wait()
            .context("inspect cp-server after PostgreSQL resume")?
            .is_some()
    {
        bail!("cp-server process changed or exited during paused PostgreSQL recovery")
    }
    let recovered_admin = wait_for_admin_pool(&environment).await?;
    sleep(Duration::from_millis(250)).await;
    assert_eq!(
        durable_poll_row_counts(&recovered_admin, &names).await?,
        (0, 0, 0, 0),
        "a paused-dependency poll must not later persist a session, receipt, capacity, or attempt"
    );

    let recovered = post(&client, &server, &request, false).await?;
    assert_eq!(recovered.replay_status, FleetReplayStatus::Fresh);
    assert_eq!(
        durable_poll_row_counts(&recovered_admin, &names).await?,
        (1, 1, 1, 1),
        "the same cp-server process must commit the retry after PostgreSQL resumes"
    );
    server.stop().await?;
    Ok(())
}

struct Environment {
    database_url_file: PathBuf,
    admin_database_url_file: PathBuf,
    transit_token_file: PathBuf,
    transit_ca_cert_file: PathBuf,
    transit_url: String,
    postgres_container_id: String,
}

impl Environment {
    fn from_env() -> Result<Self> {
        Ok(Self {
            database_url_file: required_path("CP_TEST_DATABASE_URL_FILE")?,
            admin_database_url_file: required_path("CP_TEST_ADMIN_DATABASE_URL_FILE")?,
            transit_token_file: required_path("CP_TEST_TRANSIT_TOKEN_FILE")?,
            transit_ca_cert_file: required_path("CP_TEST_TRANSIT_CA_CERT_FILE")?,
            transit_url: required_value("CP_TEST_TRANSIT_URL")?,
            postgres_container_id: scoped_container_id("CP_TEST_POSTGRES_CONTAINER_ID")?,
        })
    }

    async fn admin_pool(&self) -> Result<PgPool> {
        let url = read_database_url(&self.admin_database_url_file)?;
        PgPool::connect(&url)
            .await
            .context("connect integration administrator database")
    }

    fn postgres_pause_guard(&self) -> PostgresPauseGuard {
        PostgresPauseGuard {
            container_id: self.postgres_container_id.clone(),
            armed: true,
        }
    }

    async fn pause_postgres(&self) -> Result<()> {
        self.run_scoped_docker("pause").await
    }

    async fn resume_postgres(&self) -> Result<()> {
        self.run_scoped_docker("unpause").await
    }

    async fn run_scoped_docker(&self, operation: &str) -> Result<()> {
        let status = timeout(
            Duration::from_secs(5),
            Command::new("docker")
                .args([operation, self.postgres_container_id.as_str()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
        .await
        .context("bound scoped PostgreSQL container control")?
        .context("run scoped PostgreSQL container control")?;
        if status.success() {
            Ok(())
        } else {
            bail!("scoped PostgreSQL container control returned a non-zero status")
        }
    }
}

struct PostgresPauseGuard {
    container_id: String,
    armed: bool,
}

impl PostgresPauseGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PostgresPauseGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::process::Command::new("docker")
                .args(["unpause", self.container_id.as_str()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

async fn wait_for_admin_pool(environment: &Environment) -> Result<PgPool> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(pool) = environment.admin_pool().await {
            if sqlx::query_scalar::<_, i32>("SELECT 1")
                .fetch_one(&pool)
                .await
                .is_ok()
            {
                return Ok(pool);
            }
            pool.close().await;
        }
        if Instant::now() >= deadline {
            bail!("scoped PostgreSQL did not become query-ready after resume")
        }
        sleep(Duration::from_millis(100)).await;
    }
}

struct Names {
    tenant: String,
    runner: String,
    secondary_runner: String,
    job: String,
}

impl Names {
    fn new() -> Result<Self> {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| anyhow!("read integration clock"))?
            .as_nanos();
        Ok(Self {
            tenant: format!("fleet-live-tenant-{suffix}"),
            runner: format!("fleet-live-runner-{suffix}"),
            secondary_runner: format!("fleet-live-runner-secondary-{suffix}"),
            job: format!("fleet-live-job-{suffix}"),
        })
    }
}

struct Certificates {
    directory: TempDir,
    ca: Certificate,
    server: (Certificate, KeyPair),
    client: (Certificate, KeyPair),
    secondary_client: (Certificate, KeyPair),
}

impl Certificates {
    fn new() -> Result<Self> {
        let (ca, ca_key) = certificate_authority("fleet-live-ca")?;
        let (wrong_ca, wrong_ca_key) = certificate_authority("fleet-live-wrong-ca")?;
        let (server, server_key) = signed_certificate(
            &ca,
            &ca_key,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
            false,
        )?;
        let client = signed_certificate(
            &ca,
            &ca_key,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            false,
        )?;
        let unknown = signed_certificate(
            &ca,
            &ca_key,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            false,
        )?;
        let secondary_client = signed_certificate(
            &ca,
            &ca_key,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            false,
        )?;
        let wrong = signed_certificate(
            &wrong_ca,
            &wrong_ca_key,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            false,
        )?;
        let expired = signed_certificate(
            &ca,
            &ca_key,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            true,
        )?;
        let directory = TempDir::new()?;
        write_certificate(&directory, "runner-ca.pem", ca.pem())?;
        write_certificate(&directory, "server.pem", server.pem())?;
        write_certificate(&directory, "server-key.pem", server_key.serialize_pem())?;
        write_identity(&directory, "client", &client)?;
        write_identity(&directory, "secondary", &secondary_client)?;
        write_identity(&directory, "unknown", &unknown)?;
        write_identity(&directory, "wrong", &wrong)?;
        write_identity(&directory, "expired", &expired)?;
        Ok(Self {
            directory,
            ca,
            server: (server, server_key),
            client,
            secondary_client,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn client_fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.client.0.der()).into()
    }

    fn secondary_client_fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.secondary_client.0.der()).into()
    }

    fn client(&self, certificate: &str, key: &str) -> Result<Client> {
        let ca = ReqwestCertificate::from_pem(self.ca.pem().as_bytes())?;
        let mut identity = std::fs::read(self.path(certificate))?;
        identity.extend_from_slice(&std::fs::read(self.path(key))?);
        Client::builder()
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca)
            .identity(Identity::from_pem(&identity)?)
            .build()
            .context("build fleet mTLS client")
    }

    fn relay_server_config(&self) -> Result<ServerConfig> {
        let roots = self.root_store()?;
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .context("build relay client-certificate verifier")?;
        ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![certificate_der(&self.server.0)],
                private_key_der(&self.server.1),
            )
            .context("build response-loss relay TLS server")
    }

    fn relay_client_config(&self) -> Result<ClientConfig> {
        ClientConfig::builder()
            .with_root_certificates(self.root_store()?)
            .with_client_auth_cert(
                vec![certificate_der(&self.client.0)],
                private_key_der(&self.client.1),
            )
            .context("build response-loss relay mTLS client")
    }

    fn root_store(&self) -> Result<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots
            .add(certificate_der(&self.ca))
            .context("add fleet test CA to relay trust store")?;
        Ok(roots)
    }
}

fn certificate_der(certificate: &Certificate) -> CertificateDer<'static> {
    CertificateDer::from(certificate.der().to_vec())
}

fn private_key_der(key: &KeyPair) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))
}

struct Server {
    child: Child,
    api_port: u16,
}

struct ResponseLossRelay {
    port: u16,
    completion: JoinHandle<Result<()>>,
}

impl ResponseLossRelay {
    async fn start(server: &Server, certificates: &Certificates) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("bind response-loss TLS relay")?;
        let port = listener
            .local_addr()
            .context("read response-loss relay address")?
            .port();
        let acceptor = TlsAcceptor::from(Arc::new(certificates.relay_server_config()?));
        let connector = TlsConnector::from(Arc::new(certificates.relay_client_config()?));
        let upstream_port = server.api_port;
        let completion = tokio::spawn(async move {
            let (downstream_tcp, _) =
                timeout(Duration::from_secs(5), listener.accept())
                    .await
                    .context("wait for runner connection to response-loss relay")??;
            let mut downstream = acceptor
                .accept(downstream_tcp)
                .await
                .context("authenticate runner at response-loss relay")?;
            let upstream_tcp = TcpStream::connect(("127.0.0.1", upstream_port))
                .await
                .context("connect response-loss relay to cp-server")?;
            let mut upstream = connector
                .connect(
                    ServerName::try_from("localhost")
                        .context("construct cp-server TLS name")?
                        .to_owned(),
                    upstream_tcp,
                )
                .await
                .context("authenticate response-loss relay to cp-server")?;
            let request = read_http_message(&mut downstream).await?;
            upstream
                .write_all(&request)
                .await
                .context("forward complete poll request upstream")?;
            upstream
                .flush()
                .await
                .context("flush complete poll request upstream")?;
            let _response = read_http_message(&mut upstream).await?;
            // Deliberately do not forward the parsed HTTP response.  Closing
            // only now proves the route transaction reached a complete reply.
            downstream
                .shutdown()
                .await
                .context("close runner-side connection after committed response")?;
            Ok(())
        });
        Ok(Self { port, completion })
    }

    fn poll_url(&self) -> String {
        format!("https://localhost:{}/v1/fleet/poll", self.port)
    }

    async fn wait(self) -> Result<()> {
        timeout(Duration::from_secs(5), self.completion)
            .await
            .context("wait for response-loss relay completion")?
            .context("join response-loss relay")?
    }
}

async fn read_http_message<S>(stream: &mut S) -> Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    const MAX_HTTP_MESSAGE_BYTES: usize = 128 * 1024;
    let mut message = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        if let Some(header_end) = message.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            let header_end = header_end + 4;
            let headers = std::str::from_utf8(&message[..header_end])
                .context("parse relay HTTP headers as UTF-8")?;
            let content_length = headers
                .split("\r\n")
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .or_else(|| {
                    headers
                        .split("\r\n")
                        .find_map(|line| line.strip_prefix("content-length: "))
                })
                .ok_or_else(|| anyhow!("relay HTTP message omitted Content-Length"))?
                .parse::<usize>()
                .context("parse relay HTTP Content-Length")?;
            if message.len() >= header_end + content_length {
                return Ok(message);
            }
        }
        if message.len() >= MAX_HTTP_MESSAGE_BYTES {
            bail!("response-loss relay HTTP message exceeded bounded test size")
        }
        let read = stream
            .read(&mut chunk)
            .await
            .context("read response-loss relay HTTP bytes")?;
        if read == 0 {
            bail!("response-loss relay received EOF before a complete HTTP message")
        }
        message.extend_from_slice(&chunk[..read]);
    }
}

impl Server {
    async fn start(environment: &Environment, certificates: &Certificates) -> Result<Self> {
        let api_port = free_port()?;
        let probe_port = free_port()?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_cp-server"));
        command
            .arg("serve")
            .arg("--confirm-no-v1-control-plane-seals")
            .arg("--database-url-file")
            .arg(&environment.database_url_file)
            .arg("--transit-token-file")
            .arg(&environment.transit_token_file)
            .arg("--transit-ca-cert-file")
            .arg(&environment.transit_ca_cert_file)
            .arg("--transit-url")
            .arg(&environment.transit_url)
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
            .env("NE_CP_FLEET_POLL_INTERVAL_MS", "5000")
            .env("NE_CP_FLEET_LEASE_DURATION_MS", "15000")
            .env("NE_CP_FLEET_RECEIPT_RETENTION_SECONDS", "900")
            .env("NE_CP_FLEET_ATTEMPT_RETENTION_SECONDS", "86400")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let child = command
            .spawn()
            .context("start cp-server fleet integration process")?;
        wait_for_ready(&format!("http://127.0.0.1:{probe_port}/readyz/fleet")).await?;
        Ok(Self { child, api_port })
    }

    fn poll_url(&self) -> String {
        format!("https://localhost:{}/v1/fleet/poll", self.api_port)
    }

    fn process_id(&self) -> Result<u32> {
        self.child
            .id()
            .ok_or_else(|| anyhow!("cp-server process ID was unavailable"))
    }

    async fn stop(&mut self) -> Result<()> {
        self.child.kill().await.context("stop cp-server")?;
        self.child.wait().await.context("wait for cp-server")?;
        Ok(())
    }

    async fn terminate_for_test(&mut self) -> Result<()> {
        self.child
            .kill()
            .await
            .context("terminate cp-server inside pre-commit test gate")?;
        self.child
            .wait()
            .await
            .context("wait for terminated cp-server")?;
        Ok(())
    }
}

fn poll(
    process: FleetUuid,
    session: Option<ne_protocol::fleet::FleetSession>,
    sequence: u64,
    request_id: FleetUuid,
) -> FleetPollRequest {
    FleetPollRequest {
        protocol: FleetProtocolRange::new(FLEET_PROTOCOL_V1, FLEET_PROTOCOL_V1).expect("v1 range"),
        process_instance_id: process,
        session,
        request_id,
        sequence,
        capacity: RunnerCapacity {
            revision: sequence,
            configured_workspace_ceiling: 1,
            registered_workspaces: 0,
            resident_workspaces: 0,
            runnable_workspaces: 0,
            allocated_cpu_millicores: 0,
            allocated_memory_bytes: 0,
            warm_pool_reserved_slots: 0,
            profiles: vec![ExecutionProfile::Standard],
            operations: vec![WorkspaceOperation::Execute],
        },
        supported_contracts: vec![
            JobContract::new(CONTRACT_ID, CONTRACT_VERSION).expect("contract"),
        ],
        renewals: Vec::new(),
        releases: Vec::new(),
        terminal_reports: Vec::new(),
    }
}

fn dispatch_poll(
    process: FleetUuid,
    session: Option<ne_protocol::fleet::FleetSession>,
    sequence: u64,
    request_id: FleetUuid,
    configured_workspace_ceiling: u32,
    profiles: Vec<ExecutionProfile>,
    operations: Vec<WorkspaceOperation>,
) -> FleetPollRequest {
    let mut request = poll(process, session, sequence, request_id);
    request.capacity.configured_workspace_ceiling = configured_workspace_ceiling;
    request.capacity.profiles = profiles;
    request.capacity.operations = operations;
    request
}

async fn post(
    client: &Client,
    server: &Server,
    request: &FleetPollRequest,
    body_identity: bool,
) -> Result<FleetPollResponse> {
    let response = if body_identity {
        client.post(server.poll_url()).json(&serde_json::json!({
            "protocol": request.protocol, "process_instance_id": request.process_instance_id,
            "session": request.session, "request_id": request.request_id, "sequence": request.sequence,
            "capacity": request.capacity, "supported_contracts": request.supported_contracts,
            "renewals": request.renewals, "releases": request.releases,
            "terminal_reports": request.terminal_reports,
            "tenant_id": "body-must-not-select-tenant", "runner_id": "body-must-not-select-runner"
        })).send().await?
    } else {
        client.post(server.poll_url()).json(request).send().await?
    };
    if !response.status().is_success() {
        bail!("valid fleet request did not receive an accepted response")
    }
    response
        .json()
        .await
        .context("decode public fleet response")
}

async fn seed_runner(
    pool: &PgPool,
    tenant: &str,
    runner: &str,
    fingerprint: &[u8; 32],
) -> Result<()> {
    sqlx::query("INSERT INTO tenants (tenant_id, state, created_at, disabled_at) VALUES ($1, 'active', 1, NULL)")
        .bind(tenant).execute(pool).await?;
    sqlx::query("INSERT INTO runners (runner_id, tenant_id, state, created_at, revoked_at, updated_at) VALUES ($1, $2, 'active', 1, NULL, 1)")
        .bind(runner).bind(tenant).execute(pool).await?;
    sqlx::query("INSERT INTO runner_certificates (certificate_sha256, runner_id, tenant_id, state, created_at, revoked_at) VALUES ($1, $2, $3, 'active', 1, NULL)")
        .bind(fingerprint.as_slice()).bind(runner).bind(tenant).execute(pool).await?;
    Ok(())
}

async fn seed_additional_runner(
    pool: &PgPool,
    tenant: &str,
    runner: &str,
    fingerprint: &[u8; 32],
) -> Result<()> {
    sqlx::query("INSERT INTO runners (runner_id, tenant_id, state, created_at, revoked_at, updated_at) VALUES ($1, $2, 'active', 1, NULL, 1)")
        .bind(runner)
        .bind(tenant)
        .execute(pool)
        .await?;
    sqlx::query("INSERT INTO runner_certificates (certificate_sha256, runner_id, tenant_id, state, created_at, revoked_at) VALUES ($1, $2, $3, 'active', 1, NULL)")
        .bind(fingerprint.as_slice())
        .bind(runner)
        .bind(tenant)
        .execute(pool)
        .await?;
    Ok(())
}

async fn seed_job(pool: &PgPool, tenant: &str, job: &str) -> Result<()> {
    let context = OperatorContext::database_session(TenantId::try_from(tenant.to_owned())?);
    let service = JobService::new(Arc::new(PostgresJobStore::new(pool.clone())));
    let outcome = service
        .submit(
            &context,
            JobEnvelopeV1 {
                intake_version: 1,
                job_id: job.to_owned(),
                contract: JobContract::new(CONTRACT_ID, CONTRACT_VERSION)?,
                payload_sha256: "11".repeat(32),
                required_profile: ExecutionProfile::Standard,
                required_operation: WorkspaceOperation::Execute,
                priority: 0,
                not_before: None,
                max_attempts: 2,
            },
        )
        .await?;
    if !matches!(outcome, SubmitJobOutcome::Created(_)) {
        bail!("integration job fixture was not newly created")
    }
    Ok(())
}

async fn run_admin(environment: &Environment, arguments: Vec<OsString>) -> Result<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cp-server"));
    command
        .args(arguments)
        .arg("--admin-database-url-file")
        .arg(&environment.admin_database_url_file)
        .env_remove("DATABASE_URL")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
        .output()
        .await
        .context("run cp-server administration")
}

async fn tenant_create(environment: &Environment, tenant: &str) -> Result<Output> {
    run_admin(
        environment,
        ["tenant", "create", "--tenant-id", tenant]
            .into_iter()
            .map(OsString::from)
            .collect(),
    )
    .await
}

async fn job_submit(
    environment: &Environment,
    tenant: &str,
    input: &std::path::Path,
) -> Result<Output> {
    run_admin(
        environment,
        vec![
            "job".into(),
            "submit".into(),
            "--tenant-id".into(),
            tenant.into(),
            "--input-file".into(),
            input.as_os_str().to_owned(),
        ],
    )
    .await
}

async fn job_show(environment: &Environment, tenant: &str, job: &str) -> Result<Output> {
    run_admin(
        environment,
        ["job", "show", "--tenant-id", tenant, "--job-id", job]
            .into_iter()
            .map(OsString::from)
            .collect(),
    )
    .await
}

async fn job_cancel(
    environment: &Environment,
    tenant: &str,
    job: &str,
    reason: &str,
) -> Result<Output> {
    run_admin(
        environment,
        [
            "job",
            "cancel",
            "--tenant-id",
            tenant,
            "--job-id",
            job,
            "--reason",
            reason,
        ]
        .into_iter()
        .map(OsString::from)
        .collect(),
    )
    .await
}

fn write_job_input(path: &std::path::Path, job: &str, priority: i32) -> Result<()> {
    let input = serde_json::json!({
        "intake_version": 1,
        "job_id": job,
        "contract": {"id": CONTRACT_ID, "version": CONTRACT_VERSION},
        "payload_sha256": "11".repeat(32),
        "required_profile": "standard",
        "required_operation": "execute",
        "priority": priority,
        "max_attempts": 2
    });
    std::fs::write(path, serde_json::to_vec(&input)?).context("write job intake input")
}

fn admin_text(bytes: Vec<u8>, stream: &str) -> Result<String> {
    String::from_utf8(bytes)
        .with_context(|| format!("decode administration {stream}"))
        .map(|text| text.trim().to_owned())
}

fn expect_admin_success(output: Output, expected: &str) -> Result<()> {
    let stdout = admin_text(output.stdout, "stdout")?;
    if !output.status.success() || stdout != expected {
        bail!("cp-server administration did not return the expected stable output")
    }
    Ok(())
}

fn expect_admin_failure(output: Output, expected: &str) -> Result<()> {
    let stderr = admin_text(output.stderr, "stderr")?;
    if output.status.success() || stderr != expected {
        bail!("cp-server administration did not return the expected stable failure")
    }
    Ok(())
}

fn expect_admin_json(output: Output) -> Result<serde_json::Value> {
    if !output.status.success() {
        bail!("cp-server job query failed")
    }
    serde_json::from_str(&admin_text(output.stdout, "stdout")?)
        .context("decode cp-server job query")
}

fn terminal_report(
    lease: &ne_protocol::fleet::LeaseHeader,
    outcome: TerminalOutcome,
    result_code: &str,
) -> Result<TerminalReport> {
    Ok(TerminalReport {
        job_id: lease.job_id.clone(),
        lease_id: lease.lease_id,
        attempt_generation: lease.attempt_generation,
        outcome,
        result_code: FleetResultCode::parse(result_code)?,
        cpu_milliseconds: 7,
        output_bytes: 9,
    })
}

async fn set_lease_expiry_now(pool: &PgPool, lease_id: FleetUuid) -> Result<()> {
    let lease_id = fleet_uuid_text(lease_id)?;
    let expired: bool = sqlx::query_scalar(
        "UPDATE job_attempts SET lease_expires_at = clock_timestamp() \
         WHERE lease_id = $1::uuid \
         RETURNING lease_expires_at <= clock_timestamp()",
    )
    .bind(lease_id)
    .fetch_one(pool)
    .await
    .context("set deterministic exact lease expiry")?;
    if expired {
        Ok(())
    } else {
        bail!("test setup did not reach the exact lease-expiry boundary")
    }
}

async fn set_session_takeover_eligible(pool: &PgPool, session_id: FleetUuid) -> Result<()> {
    let updated: bool = sqlx::query_scalar(
        "UPDATE runner_sessions \
         SET opened_at = clock_timestamp() - interval '5 seconds' \
         WHERE session_id = $1::uuid \
         RETURNING opened_at <= clock_timestamp() - interval '5 seconds'",
    )
    .bind(fleet_uuid_text(session_id)?)
    .fetch_one(pool)
    .await
    .context("make session deterministically eligible for takeover")?;
    if updated {
        Ok(())
    } else {
        bail!("test setup did not make the session takeover eligible")
    }
}

async fn durable_lease_is_expired(pool: &PgPool, lease_id: FleetUuid) -> Result<bool> {
    sqlx::query_scalar(
        "SELECT lease_expires_at <= clock_timestamp() FROM job_attempts WHERE lease_id = $1::uuid",
    )
    .bind(fleet_uuid_text(lease_id)?)
    .fetch_one(pool)
    .await
    .context("read deterministic durable lease expiry")
}

fn fleet_uuid_text(value: FleetUuid) -> Result<String> {
    serde_json::to_value(value)?
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow!("serialize fleet UUID for test-only database setup"))
}

async fn durable_fleet_state(
    pool: &PgPool,
    names: &Names,
) -> Result<(i64, i64, String, String, i64)> {
    sqlx::query_as(
        "SELECT \
            (SELECT count(*)::BIGINT FROM runner_poll_receipts \
             WHERE tenant_id = $1 AND runner_id = $2), \
            (SELECT count(*)::BIGINT FROM job_attempts \
             WHERE tenant_id = $1 AND job_id = $3), \
            (SELECT state FROM job_attempts \
             WHERE tenant_id = $1 AND job_id = $3 \
             ORDER BY attempt_generation DESC LIMIT 1), \
            (SELECT state FROM jobs WHERE tenant_id = $1 AND job_id = $3), \
            (SELECT last_sequence FROM runner_sessions \
             WHERE tenant_id = $1 AND runner_id = $2 AND closed_at IS NULL)",
    )
    .bind(&names.tenant)
    .bind(&names.runner)
    .bind(&names.job)
    .fetch_one(pool)
    .await
    .context("read durable fleet integration state")
}

async fn durable_poll_row_counts(pool: &PgPool, names: &Names) -> Result<(i64, i64, i64, i64)> {
    sqlx::query_as(
        "SELECT \
            (SELECT count(*)::BIGINT FROM runner_sessions \
             WHERE tenant_id = $1 AND runner_id = $2), \
            (SELECT count(*)::BIGINT FROM runner_poll_receipts \
             WHERE tenant_id = $1 AND runner_id = $2), \
            (SELECT count(*)::BIGINT FROM runner_capacity_current \
             WHERE tenant_id = $1 AND runner_id = $2), \
            (SELECT count(*)::BIGINT FROM job_attempts \
             WHERE tenant_id = $1 AND job_id = $3)",
    )
    .bind(&names.tenant)
    .bind(&names.runner)
    .bind(&names.job)
    .fetch_one(pool)
    .await
    .context("read durable poll row counts")
}

async fn durable_receipt_result_core(
    pool: &PgPool,
    names: &Names,
    request_id: FleetUuid,
) -> Result<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT result_core FROM runner_poll_receipts \
         WHERE tenant_id = $1 AND runner_id = $2 AND request_id = $3::uuid",
    )
    .bind(&names.tenant)
    .bind(&names.runner)
    .bind(fleet_uuid_text(request_id)?)
    .fetch_one(pool)
    .await
    .context("read committed immutable fleet receipt core")
}

async fn install_receipt_blocking_trigger(pool: &PgPool) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "CREATE OR REPLACE FUNCTION fleet_integration_block_receipt() \
         RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN PERFORM pg_sleep(30); RETURN NEW; END $$; \
         DROP TRIGGER IF EXISTS fleet_integration_block_receipt ON runner_poll_receipts; \
         CREATE TRIGGER fleet_integration_block_receipt \
         BEFORE INSERT ON runner_poll_receipts FOR EACH ROW \
         EXECUTE FUNCTION fleet_integration_block_receipt();",
    ))
    .execute(pool)
    .await
    .context("install late receipt-insert blocking trigger")?;
    Ok(())
}

async fn remove_receipt_blocking_trigger(pool: &PgPool) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "DROP TRIGGER IF EXISTS fleet_integration_block_receipt ON runner_poll_receipts; \
         DROP FUNCTION IF EXISTS fleet_integration_block_receipt();",
    ))
    .execute(pool)
    .await
    .context("remove late receipt-insert blocking trigger")?;
    Ok(())
}

async fn wait_for_receipt_insert_gate(pool: &PgPool) -> Result<i32> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let active: Option<i32> = sqlx::query_scalar(
            "SELECT max(pid) FROM pg_stat_activity \
             WHERE pid <> pg_backend_pid() \
               AND state = 'active' \
               AND query LIKE '%cp_fleet_poll%'",
        )
        .fetch_one(pool)
        .await
        .context("observe blocked fleet poll in PostgreSQL")?;
        if let Some(pid) = active {
            return Ok(pid);
        }
        if Instant::now() >= deadline {
            bail!("timed out waiting for the receipt-insert gate to contain the poll transaction")
        }
        sleep(Duration::from_millis(25)).await;
    }
}

async fn terminate_blocked_backend(pool: &PgPool, pid: i32) -> Result<()> {
    let _terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
        .bind(pid)
        .fetch_one(pool)
        .await
        .context("terminate the already-blocked pre-commit poll backend")?;
    Ok(())
}

async fn durable_session_processes(
    pool: &PgPool,
    names: &Names,
) -> Result<Vec<(i64, String, bool)>> {
    sqlx::query_as(
        "SELECT session_generation::BIGINT, process_instance_id::TEXT, closed_at IS NULL \
         FROM runner_sessions \
         WHERE tenant_id = $1 AND runner_id = $2 \
         ORDER BY session_generation",
    )
    .bind(&names.tenant)
    .bind(&names.runner)
    .fetch_all(pool)
    .await
    .context("read durable session process ownership")
}

async fn durable_attempt_result(
    pool: &PgPool,
    names: &Names,
    attempt_generation: i32,
) -> Result<(String, Option<String>, Option<i64>, Option<i64>)> {
    sqlx::query_as(
        "SELECT state, terminal_result_code, cpu_milliseconds, output_bytes \
         FROM job_attempts \
         WHERE tenant_id = $1 AND job_id = $2 AND attempt_generation = $3",
    )
    .bind(&names.tenant)
    .bind(&names.job)
    .bind(attempt_generation)
    .fetch_one(pool)
    .await
    .context("read durable terminal attempt result")
}

async fn durable_attempt_generations(
    pool: &PgPool,
    names: &Names,
) -> Result<Vec<(i32, String, String, Option<String>)>> {
    sqlx::query_as(
        "SELECT attempt_generation, state, runner_id, terminal_result_code \
         FROM job_attempts \
         WHERE tenant_id = $1 AND job_id = $2 \
         ORDER BY attempt_generation",
    )
    .bind(&names.tenant)
    .bind(&names.job)
    .fetch_all(pool)
    .await
    .context("read durable attempt generations")
}

async fn durable_job_state(pool: &PgPool, names: &Names) -> Result<String> {
    sqlx::query_scalar("SELECT state FROM jobs WHERE tenant_id = $1 AND job_id = $2")
        .bind(&names.tenant)
        .bind(&names.job)
        .fetch_one(pool)
        .await
        .context("read durable job lifecycle state")
}

async fn durable_runner_state(pool: &PgPool, names: &Names) -> Result<String> {
    sqlx::query_scalar("SELECT state FROM runners WHERE tenant_id = $1 AND runner_id = $2")
        .bind(&names.tenant)
        .bind(&names.runner)
        .fetch_one(pool)
        .await
        .context("read durable runner lifecycle state")
}

async fn revoke_certificate(pool: &PgPool, fingerprint: &[u8; 32]) -> Result<()> {
    sqlx::query("UPDATE runner_certificates SET state = 'revoked', revoked_at = 2 WHERE certificate_sha256 = $1")
        .bind(fingerprint.as_slice()).execute(pool).await?;
    Ok(())
}

async fn set_runner_state(pool: &PgPool, runner: &str, state: &str) -> Result<()> {
    sqlx::query("UPDATE runners SET state = $2, revoked_at = CASE WHEN $2 = 'revoked' THEN 2 ELSE NULL END, updated_at = 2 WHERE runner_id = $1")
        .bind(runner)
        .bind(state)
        .execute(pool)
        .await?;
    Ok(())
}

async fn set_tenant_state(pool: &PgPool, tenant: &str, state: &str) -> Result<()> {
    sqlx::query("UPDATE tenants SET state = $2, disabled_at = CASE WHEN $2 = 'disabled' THEN 2 ELSE NULL END WHERE tenant_id = $1")
        .bind(tenant)
        .bind(state)
        .execute(pool)
        .await?;
    Ok(())
}

async fn expect_lifecycle_denied(
    client: &Client,
    server: &Server,
    request: &FleetPollRequest,
    change: &str,
) -> Result<()> {
    let response = client.post(server.poll_url()).json(request).send().await?;
    if response.status() != StatusCode::FORBIDDEN {
        bail!("the next request on the retained mTLS client ignored {change}")
    }
    Ok(())
}

async fn expect_internal_error(response: reqwest::Response, operation: &str) -> Result<()> {
    let status = response.status();
    let body: serde_json::Value = response
        .json()
        .await
        .context("decode rejected fleet route response")?;
    if status != StatusCode::INTERNAL_SERVER_ERROR
        || body.get("code").and_then(serde_json::Value::as_str) != Some("INTERNAL")
    {
        bail!("{operation} did not receive the contract-defined rejected response")
    }
    Ok(())
}

async fn expect_fleet_error(
    response: reqwest::Response,
    status: StatusCode,
    code: &str,
    operation: &str,
) -> Result<()> {
    let observed_status = response.status();
    let body: serde_json::Value = response
        .json()
        .await
        .context("decode rejected fleet route response")?;
    if observed_status != status
        || body.get("code").and_then(serde_json::Value::as_str) != Some(code)
    {
        bail!("{operation} did not receive its public rejected response")
    }
    Ok(())
}

fn expect_key_release_unavailable<T>(result: Result<T, ne_seal::SealError>) -> Result<()> {
    match result {
        Err(ne_seal::SealError::ControlPlaneRelease(
            ne_seal::key_release_cp::ControlPlaneError::Transport(message),
        )) if message.contains("503") => Ok(()),
        Ok(_) => bail!("key release unexpectedly succeeded while Transit was paused"),
        Err(_) => bail!("key release did not return its sanitized unavailable response"),
    }
}

async fn wait_for_status(client: &Client, url: &str, expected: StatusCode) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if client
            .get(url)
            .send()
            .await
            .is_ok_and(|response| response.status() == expected)
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("component readiness did not reach its expected bounded state")
        }
        sleep(Duration::from_millis(100)).await;
    }
}

fn certificate_authority(name: &str) -> Result<(Certificate, KeyPair)> {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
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

fn write_certificate(directory: &TempDir, name: &str, contents: String) -> Result<()> {
    std::fs::write(directory.path().join(name), contents).context("write test certificate")
}
fn write_identity(
    directory: &TempDir,
    name: &str,
    identity: &(Certificate, KeyPair),
) -> Result<()> {
    write_certificate(directory, &format!("{name}.pem"), identity.0.pem())?;
    write_certificate(
        directory,
        &format!("{name}-key.pem"),
        identity.1.serialize_pem(),
    )
}
fn free_port() -> Result<u16> {
    Ok(StdTcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port())
}
async fn wait_for_ready(url: &str) -> Result<()> {
    let client = Client::builder().timeout(Duration::from_secs(2)).build()?;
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
            bail!("fleet readiness did not become available")
        }
        sleep(Duration::from_millis(100)).await;
    }
}
fn required_path(name: &str) -> Result<PathBuf> {
    let path = PathBuf::from(required_value(name)?);
    if path.is_file() {
        Ok(path)
    } else {
        bail!("required integration file was unavailable")
    }
}
fn required_value(name: &str) -> Result<String> {
    env::var(name).map_err(|_| anyhow!("required integration setting was unavailable"))
}
fn scoped_container_id(name: &str) -> Result<String> {
    let value = required_value(name)?;
    if value.len() >= 12 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(value)
    } else {
        bail!("required scoped integration container identifier was invalid")
    }
}
fn read_database_url(path: &PathBuf) -> Result<String> {
    let value = Zeroizing::new(std::fs::read_to_string(path)?);
    let url = value.trim();
    if url.starts_with("postgresql://") {
        Ok(url.to_owned())
    } else {
        bail!("integration database URL was invalid")
    }
}

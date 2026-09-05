//! Deterministic release-only fleet load driver and pure load-harness oracles.
#![allow(clippy::expect_used, clippy::unwrap_used)]
#![allow(dead_code)] // Shared by the ignored release driver added after pure checks.
#![allow(
    clippy::assertions_on_constants,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::float_cmp,
    clippy::manual_is_multiple_of,
    clippy::too_many_arguments
)] // The fixed release profile bounds these test-only arithmetic conversions.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    env,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};

use anyhow::{Result, anyhow, bail};
use cp_postgres::PostgresJobStore;
use cp_runner_svc::job::{JobEnvelopeV1, JobService, OperatorContext, SubmitJobOutcome, TenantId};
use rcgen::ExtendedKeyUsagePurpose;
use reqwest::{Certificate as ReqwestCertificate, Client, Identity};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tempfile::TempDir;
use tokio::{
    process::{Child, Command as TokioCommand},
    sync::{Mutex, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, interval, sleep},
};
use zeroize::Zeroizing;

pub(crate) mod common;
use common::{
    IntegrationEnvironment, certificate_authority, free_port, migrate, signed_certificate,
    write_pem,
};
use ne_protocol::fleet::{
    FLEET_PROTOCOL_V1, FleetPollRequest, FleetPollResponse, FleetProtocolRange, FleetResultCode,
    FleetUuid, JobContract, LeaseHeader, LeaseRelease, RunnerCapacity, TerminalOutcome,
    TerminalReport,
};
use ne_protocol::profile::{ExecutionProfile, WorkspaceOperation};

const RELEASE_RUNNERS: usize = 1_000;
const RELEASE_INTERVAL_MS: u64 = 10_000;
const REPORT_MAX_BYTES: u64 = 128 * 1024;
const SUMMARY_MAX_BYTES: usize = 1_024;

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("repo root")
        .to_path_buf()
}

#[test]
fn load_wrapper_requires_the_exact_opt_in_value() {
    let status = Command::new("sh")
        .arg("scripts/test-fleet-load.sh")
        .current_dir(repository_root())
        .status()
        .expect("start wrapper");
    assert_eq!(status.code(), Some(64));
}

#[test]
fn load_wrapper_parses_only_allowlisted_final_summaries() {
    let script = std::fs::read_to_string(repository_root().join("scripts/test-fleet-load.sh"))
        .expect("read load wrapper");
    assert!(script.contains("^FLEET_LOAD_FAILED [-A-Za-z0-9_=,. ]+$"));
    assert!(!script.contains("cat \"$load_log\""));
}

#[test]
fn load_wrapper_preflights_release_descriptor_limits_before_integration() {
    let script = std::fs::read_to_string(repository_root().join("scripts/test-fleet-load.sh"))
        .expect("read load wrapper");
    let release_guard = script
        .find("if [ \"${FLEET_LOAD_PROFILE:-release}\" = \"release\" ]; then")
        .expect("release-only descriptor preflight");
    let integration = script
        .find("CP_TEST_FLEET_LOAD=1")
        .expect("integration invocation");
    assert!(
        release_guard < integration,
        "descriptor preflight must run before integration"
    );
    for required in [
        "ulimit -Hn",
        "unlimited",
        "ulimit -Sn 4096",
        "ulimit -Sn",
        "release fleet load requires a hard open-file limit of unlimited or at least 4096",
        "release fleet load requires a soft open-file limit of at least 4096 after raising it",
    ] {
        assert!(
            script.contains(required),
            "missing descriptor guard: {required}"
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProfileKind {
    Release,
    Smoke,
}

#[derive(Clone, Debug)]
struct Profile {
    kind: ProfileKind,
    runners: usize,
    interval_ms: u64,
    warmup_seconds: u64,
    measured_seconds: u64,
    soak_seconds: u64,
    jobs: usize,
}

impl Profile {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "release" => Ok(Self {
                kind: ProfileKind::Release,
                runners: RELEASE_RUNNERS,
                interval_ms: RELEASE_INTERVAL_MS,
                warmup_seconds: 300,
                measured_seconds: 900,
                soak_seconds: 3_600,
                jobs: 50_000,
            }),
            // Smoke is plumbing proof only. Its report says so and the wrapper
            // does not print a release PASS for this profile.
            "smoke" => Ok(Self {
                kind: ProfileKind::Smoke,
                runners: 8,
                interval_ms: 5_000,
                warmup_seconds: 5,
                measured_seconds: 10,
                soak_seconds: 10,
                jobs: 32,
            }),
            _ => bail!("fleet load profile is invalid"),
        }
    }
    fn total_cycles(&self) -> u64 {
        (self.warmup_seconds + self.measured_seconds + self.soak_seconds) * 1_000 / self.interval_ms
    }
}

fn fleet_settings(profile: &Profile) -> Result<[String; 4]> {
    let poll = profile.interval_ms.to_string();
    let lease = profile
        .interval_ms
        .checked_mul(3)
        .ok_or_else(|| anyhow!("lease interval overflow"))?
        .to_string();
    let receipt = "900".to_owned();
    let attempts = "86400".to_owned();
    cp_server::FleetSettings::from_values(
        Some(&poll),
        Some(&lease),
        Some(&receipt),
        Some(&attempts),
    )?;
    Ok([poll, lease, receipt, attempts])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Window {
    Warmup,
    Measured,
    Soak,
}
#[derive(Clone, Copy, Debug)]
struct ScheduledPoll {
    runner: usize,
    offset_ms: u64,
    server: usize,
    mutation: bool,
    window: Window,
}

fn jitter_ms(seed: u64, runner: usize, cycle: u64, interval_ms: u64) -> i64 {
    let mut value = seed
        ^ (runner as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ cycle.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^= value >> 31;
    let bound = (interval_ms / 5) as i64;
    (value % u64::try_from(bound * 2 + 1).expect("positive jitter span")) as i64 - bound
}

fn schedule(profile: &Profile) -> Vec<ScheduledPoll> {
    let mut result = Vec::with_capacity(
        profile.runners * usize::try_from(profile.total_cycles()).expect("schedule capacity"),
    );
    let warmup = profile.warmup_seconds * 1_000 / profile.interval_ms;
    let measured = profile.measured_seconds * 1_000 / profile.interval_ms;
    for cycle in 0..profile.total_cycles() {
        for runner in 0..profile.runners {
            // The phase is in [20%,80%]; adding the seeded ±20% jitter keeps
            // one deadline in each interval bin and avoids boundary loss.
            let phase = profile.interval_ms / 5
                + runner as u64 * (profile.interval_ms * 3 / 5) / profile.runners as u64;
            let base =
                i64::try_from(cycle * profile.interval_ms + phase).expect("bounded schedule base");
            let offset_ms = u64::try_from(
                base + jitter_ms(0x4e45_2d46_4c45_4554, runner, cycle, profile.interval_ms),
            )
            .expect("non-negative offset");
            let window = if cycle < warmup {
                Window::Warmup
            } else if cycle < warmup + measured {
                Window::Measured
            } else {
                Window::Soak
            };
            result.push(ScheduledPoll {
                runner,
                offset_ms,
                server: (runner + cycle as usize) % 2,
                mutation: runner % 10 == 0,
                window,
            });
        }
    }
    result.sort_by_key(|poll| (poll.offset_ms, poll.runner));
    result
}

fn percentile_ms(sorted: &[u64], percentile: u8) -> Result<u64> {
    if sorted.is_empty() || percentile == 0 || percentile > 100 {
        bail!("invalid percentile sample")
    }
    Ok(sorted[(usize::from(percentile) * sorted.len()).div_ceil(100) - 1])
}

fn least_squares_slope_per_minute(samples: &[(u64, i64)]) -> Result<f64> {
    if samples.len() < 2 {
        bail!("insufficient slope samples")
    }
    let count = samples.len() as f64;
    let mean_x = samples
        .iter()
        .map(|(seconds, _)| *seconds as f64 / 60.0)
        .sum::<f64>()
        / count;
    let mean_y = samples.iter().map(|(_, rows)| *rows as f64).sum::<f64>() / count;
    let (numerator, denominator) =
        samples
            .iter()
            .fold((0.0, 0.0), |(numerator, denominator), (seconds, rows)| {
                let x = *seconds as f64 / 60.0 - mean_x;
                (numerator + x * (*rows as f64 - mean_y), denominator + x * x)
            });
    if denominator == 0.0 {
        bail!("degenerate slope samples")
    }
    Ok(numerator / denominator)
}

fn cpu_percent(cpu_delta_ns: u64, elapsed_ns: u64, allocated_cpus: u64) -> Result<f64> {
    if elapsed_ns == 0 || allocated_cpus == 0 {
        bail!("invalid CPU sample")
    }
    Ok(cpu_delta_ns as f64 / elapsed_ns as f64 / allocated_cpus as f64 * 100.0)
}

/// CPU points are sampled at a fixed cadence.  The mean is trapezoid-time
/// weighted between adjacent monotonic timestamps; this neither overweights a
/// short final sample nor assumes that the host has the same CPU allocation as
/// the database container.
fn validate_cpu_window(samples: &[(u64, f64)], mean_limit: f64, high_limit: f64) -> Result<()> {
    if samples.len() < 2 {
        bail!("insufficient database CPU samples")
    }
    let mut weighted = 0.0;
    let mut elapsed = 0_u64;
    let mut high_run = 0_u64;
    for pair in samples.windows(2) {
        let (start, start_cpu) = pair[0];
        let (end, end_cpu) = pair[1];
        let duration = end
            .checked_sub(start)
            .ok_or_else(|| anyhow!("database CPU timestamps are not monotonic"))?;
        if !start_cpu.is_finite() || !end_cpu.is_finite() || duration == 0 {
            bail!("invalid database CPU sample")
        }
        weighted += (start_cpu + end_cpu) * duration as f64 / 2.0;
        elapsed += duration;
        if start_cpu > high_limit && end_cpu > high_limit {
            high_run += duration;
            if high_run >= 300 {
                bail!("database CPU exceeded the continuous five-minute limit")
            }
        } else {
            high_run = 0;
        }
    }
    if elapsed == 0 || weighted / elapsed as f64 > mean_limit {
        bail!("database CPU mean exceeded its limit")
    }
    Ok(())
}

fn validate_receipt_caps(
    receipts: i64,
    peak_60s_accepted_rate: u64,
    absolute_cap: i64,
) -> Result<()> {
    let rate_cap = i64::try_from(peak_60s_accepted_rate)?
        .checked_mul(960)
        .ok_or_else(|| anyhow!("receipt rate cap overflow"))?;
    if receipts > rate_cap || receipts > absolute_cap {
        bail!("receipt retention cap exceeded")
    }
    Ok(())
}

fn validate_connection_cap(peak_connections: i64) -> Result<()> {
    if peak_connections > 32 {
        bail!("application connection cap exceeded")
    }
    Ok(())
}

/// The denominator is every completed client request, including failures.
/// One organic failure in 999 requests is slightly above the 0.1% limit.
fn validate_error_rate(organic_errors: u64, completed: u64) -> Result<()> {
    if completed == 0 || organic_errors.saturating_mul(1_000) > completed {
        bail!("organic error-rate acceptance gate failed")
    }
    Ok(())
}

/// `job_exact` and `session_exact` count composite-key matches.  The latter
/// two counts come from independent same-identifier/different-tenant joins;
/// they make an ownership mismatch observable even when normal foreign keys
/// make an absent exact match unlikely.
fn cross_tenant_result(
    job_exact: i64,
    session_exact: i64,
    job_wrong_tenant: i64,
    session_wrong_tenant: i64,
) -> Result<()> {
    if job_exact != 0 || session_exact != 0 || job_wrong_tenant != 0 || session_wrong_tenant != 0 {
        bail!("cross-tenant or orphan attempt ownership detected")
    }
    Ok(())
}

fn cpu_summary(samples: &[(u64, f64)]) -> Result<(f64, f64, u64)> {
    if samples.len() < 2 {
        bail!("insufficient database CPU samples")
    }
    let mut weighted = 0.0;
    let mut elapsed = 0_u64;
    let mut high_run = 0_u64;
    let mut high_run_peak = 0_u64;
    let mut maximum: f64 = 0.0;
    for pair in samples.windows(2) {
        let (start, start_cpu) = pair[0];
        let (end, end_cpu) = pair[1];
        let duration = end
            .checked_sub(start)
            .ok_or_else(|| anyhow!("database CPU timestamps are not monotonic"))?;
        if !start_cpu.is_finite() || !end_cpu.is_finite() || duration == 0 {
            bail!("invalid database CPU sample")
        }
        maximum = maximum.max(start_cpu).max(end_cpu);
        weighted += (start_cpu + end_cpu) * duration as f64 / 2.0;
        elapsed += duration;
        if start_cpu > 90.0 && end_cpu > 90.0 {
            high_run += duration;
            high_run_peak = high_run_peak.max(high_run);
        } else {
            high_run = 0;
        }
    }
    if elapsed == 0 {
        bail!("invalid database CPU sample duration")
    }
    Ok((weighted / elapsed as f64, maximum, high_run_peak))
}

fn point_sum(point: &SamplingPoint, values: [u64; 2]) -> (u64, u64) {
    (
        point.monotonic_ms / 1_000,
        values[0].saturating_add(values[1]),
    )
}

fn peak_60s_accepted_rate(points: &[SamplingPoint]) -> Result<u64> {
    let mut peak = None;
    for (start_index, start) in points.iter().enumerate() {
        let Some(end) = points
            .iter()
            .skip(start_index + 1)
            .find(|point| point.monotonic_ms >= start.monotonic_ms.saturating_add(60_000))
        else {
            continue;
        };
        let elapsed = end.monotonic_ms - start.monotonic_ms;
        let start_total = start.accepted_polls[0].saturating_add(start.accepted_polls[1]);
        let end_total = end.accepted_polls[0].saturating_add(end.accepted_polls[1]);
        let rate = end_total.saturating_sub(start_total).saturating_mul(1_000) / elapsed;
        peak = Some(peak.unwrap_or(0_u64).max(rate));
    }
    peak.ok_or_else(|| anyhow!("insufficient samples for a 60-second accepted-rate peak"))
}

fn final_slope(
    points: &[SamplingPoint],
    duration_ms: u64,
    pick: fn(&SamplingPoint) -> i64,
) -> Result<f64> {
    let cutoff = points
        .last()
        .ok_or_else(|| anyhow!("missing row samples"))?
        .monotonic_ms
        .saturating_sub(duration_ms);
    let rows: Vec<(u64, i64)> = points
        .iter()
        .filter(|point| point.monotonic_ms >= cutoff)
        .map(|point| (point.monotonic_ms / 1_000, pick(point)))
        .collect();
    least_squares_slope_per_minute(&rows)
}

fn receipt_rows(point: &SamplingPoint) -> i64 {
    point.receipts
}

fn attempt_rows(point: &SamplingPoint) -> i64 {
    point.attempts
}

fn assignment_counter(point: &SamplingPoint) -> i64 {
    i64::try_from(point.assigned_attempts[0].saturating_add(point.assigned_attempts[1]))
        .unwrap_or(i64::MAX)
}

fn compact_sampling_window(
    points: &[SamplingPoint],
    start_ms: u64,
    end_ms: u64,
) -> SamplingWindowReport {
    let selected: Vec<&SamplingPoint> = points
        .iter()
        .filter(|point| point.monotonic_ms >= start_ms && point.monotonic_ms <= end_ms)
        .collect();
    let cpu: Vec<(u64, f64)> = selected
        .iter()
        .map(|point| {
            (
                point.monotonic_ms / 1_000,
                point.db_cpu_percent_of_four_cpus,
            )
        })
        .collect();
    let summary = cpu_summary(&cpu).ok();
    SamplingWindowReport {
        sample_count: selected.len(),
        first_monotonic_ms: selected.first().map(|point| point.monotonic_ms),
        last_monotonic_ms: selected.last().map(|point| point.monotonic_ms),
        db_cpu_mean_percent: summary.map(|summary| summary.0),
        db_cpu_max_percent: summary.map(|summary| summary.1),
        db_cpu_over_90_continuous_seconds: summary.map(|summary| summary.2),
        peak_runtime_connections: selected.iter().map(|point| point.runtime_connections).max(),
        receipt_first: selected.first().map(|point| point.receipts),
        receipt_final: selected.last().map(|point| point.receipts),
        attempt_first: selected.first().map(|point| point.attempts),
        attempt_final: selected.last().map(|point| point.attempts),
    }
}

fn validate_histogram(exposition: &str) -> Result<()> {
    let mut buckets = Vec::new();
    let mut count = None;
    let mut sum = None;
    for line in exposition.lines() {
        if let Some(tail) = line.strip_prefix("cp_fleet_poll_latency_milliseconds_bucket") {
            let (labels, value) = tail
                .rsplit_once(' ')
                .ok_or_else(|| anyhow!("malformed histogram bucket"))?;
            let boundary = labels
                .split('"')
                .nth(1)
                .ok_or_else(|| anyhow!("histogram bucket label was absent"))?;
            buckets.push((boundary.to_owned(), value.parse::<u64>()?));
        } else if let Some(value) = line.strip_prefix("cp_fleet_poll_latency_milliseconds_count ") {
            count = Some(value.parse::<u64>()?);
        } else if let Some(value) = line.strip_prefix("cp_fleet_poll_latency_milliseconds_sum ") {
            sum = Some(value.parse::<u64>()?);
        }
    }
    let count = count.ok_or_else(|| anyhow!("histogram count was absent"))?;
    let expected = ["5", "10", "25", "50", "100", "150", "250", "500", "+Inf"];
    if sum.is_none()
        || buckets.len() != 9
        || buckets
            .iter()
            .map(|(boundary, _)| boundary.as_str())
            .ne(expected)
        || buckets.last().map(|(_, value)| *value) != Some(count)
        || buckets.windows(2).any(|pair| pair[0].1 > pair[1].1)
    {
        bail!("histogram buckets are not monotonic with +Inf equal to count")
    }
    Ok(())
}

fn validate_rows(
    open_sessions: i64,
    tombstones: i64,
    capacity: i64,
    jobs: i64,
    fixture_jobs: i64,
    attempts: i64,
    sampled_attempts_created: i64,
    current_leases: i64,
    duplicate_current: i64,
    cross_tenant: i64,
) -> Result<()> {
    if open_sessions != 1_000
        || tombstones != 1_000
        || capacity != 1_000
        || jobs != fixture_jobs
        || attempts > sampled_attempts_created
        || current_leases > fixture_jobs
        || duplicate_current != 0
        || cross_tenant != 0
    {
        bail!("release row formula failed")
    }
    Ok(())
}

fn safe_report_path(path: &Path) -> Result<()> {
    let text = path.to_string_lossy();
    if text.contains("/Users/")
        || text.contains("/private/")
        || path.extension().and_then(|extension| extension.to_str()) != Some("json")
    {
        bail!("unsafe report path")
    }
    Ok(())
}

fn validate_report_bytes(bytes: &[u8]) -> Result<()> {
    if bytes.len() > usize::try_from(REPORT_MAX_BYTES)? {
        bail!("report exceeded its byte bound")
    }
    let text = std::str::from_utf8(bytes)?;
    if [
        "/Users/",
        "/private/",
        "postgresql://",
        "BEGIN PRIVATE",
        "token",
    ]
    .iter()
    .any(|marker| text.contains(marker))
    {
        bail!("report contains a forbidden sensitive marker")
    }
    Ok(())
}

fn validate_summary_line(line: &str) -> Result<()> {
    if line.is_empty()
        || line.len() > SUMMARY_MAX_BYTES
        || !(line.starts_with("FLEET_LOAD_FAILED ") || line.starts_with("FLEET_LOAD_PASS "))
        || !line.bytes().all(|byte| {
            byte.is_ascii_uppercase()
                || byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b' ' | b'_' | b'=' | b',' | b'.' | b'-')
        })
        || ["/", "token", "pem", "postgresql", "private", "users"]
            .iter()
            .any(|marker| line.to_ascii_lowercase().contains(marker))
    {
        bail!("load summary did not meet its redaction allowlist")
    }
    Ok(())
}

fn write_summary(path: &Path, line: &str) -> Result<()> {
    validate_summary_line(line)?;
    std::fs::write(path, format!("{line}\n"))?;
    Ok(())
}

#[test]
fn schedule_has_exact_release_population_split_mutation_rate_and_jitter() {
    let profile = Profile {
        kind: ProfileKind::Release,
        runners: 1_000,
        interval_ms: 10_000,
        warmup_seconds: 0,
        measured_seconds: 10,
        soak_seconds: 0,
        jobs: 1_000,
    };
    let polls = schedule(&profile);
    assert_eq!(polls.len(), 1_000);
    assert_eq!(polls.iter().filter(|poll| poll.server == 0).count(), 500);
    assert_eq!(polls.iter().filter(|poll| poll.server == 1).count(), 500);
    assert_eq!(polls.iter().filter(|poll| poll.mutation).count(), 100);
    assert!(polls.iter().all(|poll| poll.offset_ms < 10_000));
    assert_ne!(jitter_ms(0x4e45_2d46_4c45_4554, 1, 1, 10_000), 0);
}

#[test]
fn release_mutation_cohort_is_stable_between_cycles() {
    let profile = Profile {
        kind: ProfileKind::Release,
        runners: 1_000,
        interval_ms: 10_000,
        warmup_seconds: 0,
        measured_seconds: 20,
        soak_seconds: 0,
        jobs: 1_000,
    };
    let polls = schedule(&profile);
    let first = polls
        .iter()
        .filter(|poll| poll.mutation && poll.offset_ms < 10_000)
        .map(|poll| poll.runner)
        .collect::<BTreeSet<_>>();
    let second = polls
        .iter()
        .filter(|poll| poll.mutation && poll.offset_ms >= 10_000)
        .map(|poll| poll.runner)
        .collect::<BTreeSet<_>>();

    assert_eq!(first.len(), 100);
    assert_eq!(second.len(), 100);
    assert_eq!(first, second);
}

#[test]
fn mutation_poll_reports_one_releases_the_rest_and_limits_work_assignment() {
    let lease = |job_id: &str, lease_id: &str| {
        serde_json::from_value::<LeaseHeader>(serde_json::json!({
            "job_id": job_id,
            "lease_id": lease_id,
            "attempt_generation": 1,
            "lease_expires_at_unix_ms": 1,
            "contract": {"id": "ne.test.lease-header", "version": "v1"},
            "payload_digest": vec![0_u8; 32]
        }))
        .unwrap()
    };
    let first = lease("job-first", "00000000-0000-4000-8000-000000000001");
    let second = lease("job-second", "00000000-0000-4000-8000-000000000002");
    let third = lease("job-third", "00000000-0000-4000-8000-000000000003");
    let mut runner = Runner {
        client: Client::builder().build().unwrap(),
        process: FleetUuid::new_v4(),
        session: None,
        next_sequence: 1,
        accepts_work: true,
        leases: VecDeque::from([first]),
    };

    runner.remember_successful_poll(vec![second, third], false);
    runner.remember_successful_poll(Vec::new(), false);
    assert_eq!(runner.leases.len(), 3);

    let (terminals, releases) = lease_mutations(&runner.leases).unwrap();
    assert_eq!(terminals.len(), 1);
    assert_eq!(releases.len(), 2);
    assert_eq!(terminals[0].lease_id, runner.leases[0].lease_id);
    assert_eq!(releases[0].lease_id, runner.leases[1].lease_id);

    let request = poll_request(&runner, terminals, releases);
    assert_eq!(request.supported_contracts.len(), 1);
    assert_eq!(request.terminal_reports.len(), 1);
    assert_eq!(request.releases.len(), 2);

    runner.remember_successful_poll(Vec::new(), true);
    assert!(runner.leases.is_empty());
    let (terminals, releases) = lease_mutations(&runner.leases).unwrap();
    assert!(terminals.is_empty());
    assert!(releases.is_empty());

    runner.accepts_work = false;
    let request = poll_request(&runner, Vec::new(), Vec::new());
    assert!(request.supported_contracts.is_empty());
}

#[test]
fn oracle_math_and_histograms_fail_closed() {
    assert_eq!(percentile_ms(&[1, 2, 3, 4, 5], 95).unwrap(), 5);
    assert!(least_squares_slope_per_minute(&[(0, 0), (900, 1_800)]).unwrap() > 100.0);
    assert_eq!(cpu_percent(8_000, 1_000, 4).unwrap(), 200.0);
    assert!(validate_histogram("cp_fleet_poll_latency_milliseconds_bucket{le=\"5\"} 2\ncp_fleet_poll_latency_milliseconds_bucket{le=\"10\"} 1\ncp_fleet_poll_latency_milliseconds_bucket{le=\"+Inf\"} 2\ncp_fleet_poll_latency_milliseconds_count 2\ncp_fleet_poll_latency_milliseconds_sum 3\n").is_err());
    assert!(validate_rows(999, 1_000, 1_000, 4, 4, 0, 0, 0, 0, 0).is_err());
}

#[test]
fn report_and_cleanup_targets_reject_sensitive_or_broad_paths() {
    assert!(safe_report_path(Path::new("/tmp/fleet-load.json")).is_ok());
    assert!(safe_report_path(Path::new("/Users/name/fleet-load.json")).is_err());
    assert!(safe_report_path(Path::new("/private/tmp/fleet-load.json")).is_err());
    assert!(REPORT_MAX_BYTES < 1_000_000);
    assert!(validate_report_bytes(br#"{"evidence_kind":"safe"}"#).is_ok());
    assert!(validate_report_bytes(br#"{"path":"/private/tmp/secret"}"#).is_err());
    assert!(
        validate_summary_line(
            "FLEET_LOAD_FAILED reason=REPORT_BOUND failed_gates=NONE report_bytes=131073"
        )
        .is_ok()
    );
    assert!(validate_summary_line("FLEET_LOAD_FAILED reason=/private/token").is_err());
}

#[test]
fn raw_release_sampling_points_exceed_the_report_bound() {
    let points = (0_u64..480)
        .map(|index| SamplingPoint {
            monotonic_ms: index * 10_000,
            db_cpu_percent_of_four_cpus: 12.345_678,
            runtime_connections: 32,
            receipts: i64::try_from(index * 1_000).unwrap(),
            attempts: i64::try_from(index * 100).unwrap(),
            accepted_polls: [index * 500, index * 500],
            assigned_attempts: [index * 50, index * 50],
            postgres_available: [1, 1],
            maintenance_failures: [0, 0],
            metrics_available: [true, true],
        })
        .collect::<Vec<_>>();
    let bytes = serde_json::to_vec(&points).unwrap();
    assert!(
        bytes.len() > usize::try_from(REPORT_MAX_BYTES).unwrap(),
        "raw release sampling used {} bytes",
        bytes.len()
    );
}

#[test]
fn compact_release_shaped_report_has_headroom() {
    let mut metrics = BTreeMap::new();
    for index in 0..32 {
        metrics.insert(format!("cp_fleet_test_metric_{index:02}_total"), 1);
    }
    let mut sampling_windows = BTreeMap::new();
    for name in ["warmup", "measured", "soak"] {
        sampling_windows.insert(
            name,
            SamplingWindowReport {
                sample_count: 90,
                first_monotonic_ms: Some(0),
                last_monotonic_ms: Some(4_800_000),
                db_cpu_mean_percent: Some(12.3),
                db_cpu_max_percent: Some(45.6),
                db_cpu_over_90_continuous_seconds: Some(0),
                peak_runtime_connections: Some(32),
                receipt_first: Some(1),
                receipt_final: Some(120_000),
                attempt_first: Some(1),
                attempt_final: Some(50_000),
            },
        );
    }
    let report = Report {
        evidence_kind: "release-load-evidence",
        profile: "release",
        injected_fault_ids: Vec::new(),
        app_pool_cap: 32,
        cpu_normalization: "Docker CPU percent divided by the verified four logical CPU allocation",
        attempt_creation_counter: "sum(cp_fleet_leases_assigned_total)",
        accepted_terminal_counter: "sum(cp_fleet_leases_completed_total)",
        terminal_reconciliation: "driver accepted terminal responses == durable terminal rows == summed completed counter",
        windows: BTreeMap::new(),
        sampling: SamplingReport {
            cadence_seconds: 10,
            source: "docker stats CPU percent / verified 4 logical CPUs; pg_stat_activity runtime role; process-local metrics",
            errors: 0,
            sample_count: 480,
            first_monotonic_ms: Some(0),
            last_monotonic_ms: Some(4_800_000),
            peak_runtime_connections: 32,
            db_cpu_mean_percent: 12.3,
            db_cpu_max_percent: 45.6,
            db_cpu_over_90_continuous_seconds: 0,
            peak_60s_accepted_poll_rate: 100,
            windows: sampling_windows,
        },
        rows: RowReport {
            open_sessions: 1_000,
            process_tombstones: 1_000,
            current_capacity: 1_000,
            jobs: 50_000,
            attempts: 50_000,
            current_leased_attempts: 50_000,
            duplicate_current_attempts: 0,
            orphan_or_cross_tenant_attempts: 0,
            durable_terminal_rows: 45_000,
            receipt_rows: 120_000,
            receipt_final_15m_slope_per_minute: 0.0,
            attempt_final_15m_slope_per_minute: 0.0,
            assignment_final_15m_slope_per_minute: 0.0,
        },
        process_metrics: [metrics.clone(), metrics.clone()],
        combined_metrics: metrics,
        gates: vec![GateResult {
            name: "measured_and_soak_polling",
            passed: true,
        }],
        accepted_terminal_mutations: 45_000,
        release_formulas_applied: true,
    };
    let bytes = serde_json::to_vec(&report).unwrap();
    assert!(
        bytes.len() <= 64 * 1024,
        "compact release report used {} bytes",
        bytes.len()
    );
    validate_report_bytes(&bytes).unwrap();
}

#[derive(Clone, Default, Serialize)]
struct WindowReport {
    scheduled: u64,
    started: u64,
    completed: u64,
    missed_deadlines: u64,
    organic_errors: u64,
    injected_errors: u64,
    status_classes: BTreeMap<&'static str, u64>,
    p50_ms: u64,
    p95_ms: u64,
    p99_ms: u64,
    start_monotonic_ms: u64,
    end_monotonic_ms: u64,
}

#[derive(Serialize)]
struct RowReport {
    open_sessions: i64,
    process_tombstones: i64,
    current_capacity: i64,
    jobs: i64,
    attempts: i64,
    current_leased_attempts: i64,
    duplicate_current_attempts: i64,
    orphan_or_cross_tenant_attempts: i64,
    durable_terminal_rows: i64,
    receipt_rows: i64,
    receipt_final_15m_slope_per_minute: f64,
    attempt_final_15m_slope_per_minute: f64,
    assignment_final_15m_slope_per_minute: f64,
}

#[derive(Serialize)]
struct SamplingWindowReport {
    sample_count: usize,
    first_monotonic_ms: Option<u64>,
    last_monotonic_ms: Option<u64>,
    db_cpu_mean_percent: Option<f64>,
    db_cpu_max_percent: Option<f64>,
    db_cpu_over_90_continuous_seconds: Option<u64>,
    peak_runtime_connections: Option<i64>,
    receipt_first: Option<i64>,
    receipt_final: Option<i64>,
    attempt_first: Option<i64>,
    attempt_final: Option<i64>,
}

#[derive(Serialize)]
struct SamplingReport {
    cadence_seconds: u8,
    source: &'static str,
    errors: u64,
    sample_count: usize,
    first_monotonic_ms: Option<u64>,
    last_monotonic_ms: Option<u64>,
    peak_runtime_connections: i64,
    db_cpu_mean_percent: f64,
    db_cpu_max_percent: f64,
    db_cpu_over_90_continuous_seconds: u64,
    peak_60s_accepted_poll_rate: u64,
    windows: BTreeMap<&'static str, SamplingWindowReport>,
}

#[derive(Serialize)]
struct GateResult {
    name: &'static str,
    passed: bool,
}

fn release_polling_gates(windows: &BTreeMap<&str, WindowReport>) -> Vec<GateResult> {
    let mut gates = Vec::with_capacity(8);
    for name in ["measured", "soak"] {
        let window = windows.get(name).expect("release polling window");
        let seconds = (window.end_monotonic_ms - window.start_monotonic_ms) / 1_000;
        let (volume, error_rate, p95, p99) = match name {
            "measured" => (
                "measured_poll_volume",
                "measured_poll_error_rate",
                "measured_poll_p95",
                "measured_poll_p99",
            ),
            _ => (
                "soak_poll_volume",
                "soak_poll_error_rate",
                "soak_poll_p95",
                "soak_poll_p99",
            ),
        };
        gates.extend([
            GateResult {
                name: volume,
                passed: window.completed >= seconds.saturating_mul(100),
            },
            GateResult {
                name: error_rate,
                passed: validate_error_rate(window.organic_errors, window.completed).is_ok(),
            },
            GateResult {
                name: p95,
                passed: window.p95_ms <= 150,
            },
            GateResult {
                name: p99,
                passed: window.p99_ms <= 500,
            },
        ]);
    }
    gates
}

fn gate_failure_summary(
    failed_gates: &str,
    report_bytes: usize,
    windows: &BTreeMap<&str, WindowReport>,
) -> Result<String> {
    let measured = windows
        .get("measured")
        .ok_or_else(|| anyhow!("measured window was absent"))?;
    let soak = windows
        .get("soak")
        .ok_or_else(|| anyhow!("soak window was absent"))?;
    Ok(format!(
        "FLEET_LOAD_FAILED reason=GATES failed_gates={failed_gates} report_bytes={report_bytes} measured_completed={} measured_errors={} measured_p95_ms={} measured_p99_ms={} soak_completed={} soak_errors={} soak_p95_ms={} soak_p99_ms={}",
        measured.completed,
        measured.organic_errors,
        measured.p95_ms,
        measured.p99_ms,
        soak.completed,
        soak.organic_errors,
        soak.p95_ms,
        soak.p99_ms,
    ))
}

#[derive(Serialize)]
struct Report {
    evidence_kind: &'static str,
    profile: &'static str,
    injected_fault_ids: Vec<&'static str>,
    app_pool_cap: u8,
    cpu_normalization: &'static str,
    attempt_creation_counter: &'static str,
    accepted_terminal_counter: &'static str,
    terminal_reconciliation: &'static str,
    windows: BTreeMap<&'static str, WindowReport>,
    sampling: SamplingReport,
    rows: RowReport,
    process_metrics: [BTreeMap<String, u64>; 2],
    combined_metrics: BTreeMap<String, u64>,
    gates: Vec<GateResult>,
    accepted_terminal_mutations: u64,
    release_formulas_applied: bool,
}

struct Certificates {
    directory: TempDir,
    server_certificate: PathBuf,
    server_key: PathBuf,
    runner_ca: PathBuf,
    ca: rcgen::Certificate,
    ca_key: rcgen::KeyPair,
    ca_pem: Vec<u8>,
}

impl Certificates {
    fn new() -> Result<Self> {
        let (ca, ca_key) = certificate_authority("fleet-load-ca")?;
        let (server, server_key) = signed_certificate(
            &ca,
            &ca_key,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
            false,
        )?;
        let directory = TempDir::new()?;
        let server_certificate = directory.path().join("server.pem");
        let server_key_path = directory.path().join("server-key.pem");
        let runner_ca = directory.path().join("runner-ca.pem");
        write_pem(server_certificate.clone(), server.pem())?;
        write_pem(server_key_path.clone(), server_key.serialize_pem())?;
        write_pem(runner_ca.clone(), ca.pem())?;
        Ok(Self {
            directory,
            server_certificate,
            server_key: server_key_path,
            runner_ca,
            ca_pem: ca.pem().into_bytes(),
            ca,
            ca_key,
        })
    }

    fn runner_client(&self) -> Result<(Client, [u8; 32])> {
        let (certificate, key) = signed_certificate(
            &self.ca,
            &self.ca_key,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            false,
        )?;
        let fingerprint: [u8; 32] = Sha256::digest(certificate.der()).into();
        let mut identity = Zeroizing::new(certificate.pem().into_bytes());
        identity.extend_from_slice(key.serialize_pem().as_bytes());
        let client = Client::builder()
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(ReqwestCertificate::from_pem(&self.ca_pem)?)
            .identity(Identity::from_pem(&identity)?)
            .pool_max_idle_per_host(1)
            .build()?;
        Ok((client, fingerprint))
    }
}

struct Server {
    child: Child,
    api_port: u16,
    probe_port: u16,
}

impl Server {
    async fn start(
        environment: &IntegrationEnvironment,
        certificates: &Certificates,
        profile: &Profile,
    ) -> Result<Self> {
        let api_port = free_port()?;
        let probe_port = free_port()?;
        let settings = fleet_settings(profile)?;
        let mut command = TokioCommand::new(env!("CARGO_BIN_EXE_cp-server"));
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
            .arg(environment.transit_url().await?)
            .args([
                "--transit-mount",
                "transit",
                "--transit-key",
                "ne-snapshot-kek",
            ])
            .arg("--tls-cert-file")
            .arg(&certificates.server_certificate)
            .arg("--tls-key-file")
            .arg(&certificates.server_key)
            .arg("--runner-ca-file")
            .arg(&certificates.runner_ca)
            .args(["--api-bind", &format!("127.0.0.1:{api_port}")])
            .args(["--probe-bind", &format!("127.0.0.1:{probe_port}")])
            .args(["--database-pool-max", "16"])
            .env("NE_CP_FLEET_POLL_INTERVAL_MS", &settings[0])
            .env("NE_CP_FLEET_LEASE_DURATION_MS", &settings[1])
            .env("NE_CP_FLEET_RECEIPT_RETENTION_SECONDS", &settings[2])
            .env("NE_CP_FLEET_ATTEMPT_RETENTION_SECONDS", &settings[3])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = command.spawn()?;
        let probe = Client::builder().build()?;
        for _ in 0..100 {
            if probe
                .get(format!("http://127.0.0.1:{probe_port}/readyz/fleet"))
                .send()
                .await
                .is_ok_and(|response| response.status().is_success())
            {
                return Ok(Self {
                    child,
                    api_port,
                    probe_port,
                });
            }
            sleep(Duration::from_millis(50)).await;
        }
        let running = child.try_wait()?.is_none();
        let _ = child.kill().await;
        let status = child.wait().await?;
        let class = if running {
            "probe listener"
        } else {
            "unclassified startup"
        };
        let exit = status.code().unwrap_or(128);
        bail!("load server readiness timed out: {class} exit-{exit}")
    }

    fn poll_url(&self) -> String {
        format!("https://localhost:{}/v1/fleet/poll", self.api_port)
    }
    fn metrics_url(&self) -> String {
        format!("http://127.0.0.1:{}/metrics", self.probe_port)
    }
    async fn stop(&mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

struct Runner {
    client: Client,
    process: FleetUuid,
    session: Option<ne_protocol::fleet::FleetSession>,
    next_sequence: u64,
    accepts_work: bool,
    leases: VecDeque<LeaseHeader>,
}

impl Runner {
    fn remember_successful_poll(&mut self, returned: Vec<LeaseHeader>, terminal: bool) {
        if terminal {
            self.leases.clear();
        }
        self.leases.extend(returned);
    }
}

fn poll_request(
    runner: &Runner,
    terminal_reports: Vec<TerminalReport>,
    releases: Vec<LeaseRelease>,
) -> FleetPollRequest {
    FleetPollRequest {
        protocol: FleetProtocolRange::new(FLEET_PROTOCOL_V1, FLEET_PROTOCOL_V1).expect("v1"),
        process_instance_id: runner.process,
        session: runner.session.clone(),
        request_id: FleetUuid::new_v4(),
        sequence: runner.next_sequence,
        capacity: RunnerCapacity {
            revision: runner.next_sequence,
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
        supported_contracts: if runner.accepts_work {
            vec![JobContract::new("ne.test.lease-header", "v1").expect("contract")]
        } else {
            Vec::new()
        },
        renewals: Vec::new(),
        releases,
        terminal_reports,
    }
}

fn terminal(lease: &LeaseHeader) -> Result<TerminalReport> {
    Ok(TerminalReport {
        job_id: lease.job_id.clone(),
        lease_id: lease.lease_id,
        attempt_generation: lease.attempt_generation,
        outcome: TerminalOutcome::Succeeded,
        result_code: FleetResultCode::parse("LOAD_DONE")?,
        cpu_milliseconds: 1,
        output_bytes: 1,
    })
}

fn lease_mutations(
    leases: &VecDeque<LeaseHeader>,
) -> Result<(Vec<TerminalReport>, Vec<LeaseRelease>)> {
    let Some(first) = leases.front() else {
        return Ok((Vec::new(), Vec::new()));
    };
    let terminals = vec![terminal(first)?];
    let releases = leases
        .iter()
        .skip(1)
        .map(|lease| LeaseRelease {
            job_id: lease.job_id.clone(),
            lease_id: lease.lease_id,
            attempt_generation: lease.attempt_generation,
        })
        .collect();
    Ok((terminals, releases))
}

#[derive(Clone, Debug)]
enum PollFailure {
    Http { status: u16, code: &'static str },
    Transport,
    Decode,
}

impl PollFailure {
    fn aggregate_key(&self) -> String {
        match self {
            Self::Http { status, code } => format!("{status}:{code}"),
            Self::Transport => "TRANSPORT".to_owned(),
            Self::Decode => "DECODE".to_owned(),
        }
    }

    fn bootstrap_retryable(&self) -> bool {
        matches!(
            self,
            Self::Transport
                | Self::Http {
                    code: "RATE_LIMITED" | "UNAVAILABLE" | "INTERNAL",
                    ..
                }
        )
    }
}

fn classify_public_error(status: u16, code: Option<&str>) -> PollFailure {
    let code = match code {
        Some("MALFORMED_REQUEST") => "MALFORMED_REQUEST",
        Some("VALIDATION_FAILED") => "VALIDATION_FAILED",
        Some("PAYLOAD_TOO_LARGE") => "PAYLOAD_TOO_LARGE",
        Some("UNAUTHENTICATED") => "UNAUTHENTICATED",
        Some("LIFECYCLE_DENIED") => "LIFECYCLE_DENIED",
        Some("SEQUENCE_GAP") => "SEQUENCE_GAP",
        Some("RATE_LIMITED") => "RATE_LIMITED",
        Some("PROTOCOL_CONFLICT") => "PROTOCOL_CONFLICT",
        Some("REQUEST_CONFLICT") => "REQUEST_CONFLICT",
        Some("SESSION_FENCED") => "SESSION_FENCED",
        Some("INTERNAL") => "INTERNAL",
        Some("UNAVAILABLE") => "UNAVAILABLE",
        _ => "UNKNOWN_PUBLIC_CODE",
    };
    PollFailure::Http { status, code }
}

async fn send_poll(
    runner: &mut Runner,
    url: &str,
    request: &FleetPollRequest,
    mutation: bool,
) -> std::result::Result<(u64, bool), PollFailure> {
    let started = Instant::now();
    let response = runner
        .client
        .post(url)
        .json(request)
        .send()
        .await
        .map_err(|_| PollFailure::Transport)?;
    let latency = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let code = response
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|value| value.get("code")?.as_str().map(str::to_owned));
        return Err(classify_public_error(status, code.as_deref()));
    }
    let response: FleetPollResponse = response.json().await.map_err(|_| PollFailure::Decode)?;
    runner.session = Some(response.session);
    runner.next_sequence += 1;
    runner.remember_successful_poll(response.leases, mutation);
    Ok((latency, mutation))
}

async fn poll(runner: &mut Runner, url: &str, mutation: bool) -> Result<(u64, bool)> {
    let (terminals, releases) = if mutation {
        lease_mutations(&runner.leases)?
    } else {
        (Vec::new(), Vec::new())
    };
    let did_mutate = !terminals.is_empty();
    let request = poll_request(runner, terminals, releases);
    send_poll(runner, url, &request, did_mutate)
        .await
        .map_err(|failure| anyhow!("fleet poll failed: {}", failure.aggregate_key()))
}

#[derive(Default)]
struct Samples {
    scheduled: u64,
    started: u64,
    completed: u64,
    missed: u64,
    organic_errors: u64,
    terminal: u64,
    latencies: Vec<u64>,
    status_classes: BTreeMap<&'static str, u64>,
}

impl Samples {
    fn record_status(&mut self, status: &'static str) {
        *self.status_classes.entry(status).or_insert(0) += 1;
    }
}

fn sample_name(window: Window) -> &'static str {
    match window {
        Window::Warmup => "warmup",
        Window::Measured => "measured",
        Window::Soak => "soak",
    }
}

fn parse_metrics(text: &str) -> Result<BTreeMap<String, u64>> {
    let mut result = BTreeMap::new();
    for line in text.lines() {
        let Some((name, value)) = line.rsplit_once(' ') else {
            continue;
        };
        if !name.starts_with("cp_fleet_") {
            continue;
        }
        result.insert(name.to_owned(), value.parse()?);
    }
    Ok(result)
}

fn metric(metrics: &BTreeMap<String, u64>, name: &str) -> Result<u64> {
    metrics
        .get(name)
        .copied()
        .ok_or_else(|| anyhow!("required metric absent"))
}

fn combined_metric(
    first: &BTreeMap<String, u64>,
    second: &BTreeMap<String, u64>,
    name: &str,
) -> Result<u64> {
    metric(first, name)?
        .checked_add(metric(second, name)?)
        .ok_or_else(|| anyhow!("combined metric overflow"))
}

fn combine_process_metrics(
    first: &BTreeMap<String, u64>,
    second: &BTreeMap<String, u64>,
) -> Result<BTreeMap<String, u64>> {
    if first.len() != second.len() || first.keys().ne(second.keys()) {
        bail!("process-local metric sets differ")
    }
    first
        .iter()
        .map(|(name, value)| {
            Ok((
                name.clone(),
                value
                    .checked_add(metric(second, name)?)
                    .ok_or_else(|| anyhow!("combined metric overflow"))?,
            ))
        })
        .collect()
}

fn validate_histogram_map(metrics: &BTreeMap<String, u64>) -> Result<()> {
    let boundaries = ["5", "10", "25", "50", "100", "150", "250", "500", "+Inf"];
    let buckets: Vec<u64> = boundaries
        .iter()
        .map(|boundary| {
            metric(
                metrics,
                &format!("cp_fleet_poll_latency_milliseconds_bucket{{le=\"{boundary}\"}}"),
            )
        })
        .collect::<Result<_>>()?;
    let count = metric(metrics, "cp_fleet_poll_latency_milliseconds_count")?;
    metric(metrics, "cp_fleet_poll_latency_milliseconds_sum")?;
    if buckets.last().copied() != Some(count) || buckets.windows(2).any(|pair| pair[0] > pair[1]) {
        bail!("combined histogram buckets are not monotonic with +Inf equal to count")
    }
    Ok(())
}

fn valid_docker_id(value: &str) -> bool {
    value.len() >= 12 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Clone, Serialize)]
struct SamplingPoint {
    monotonic_ms: u64,
    db_cpu_percent_of_four_cpus: f64,
    runtime_connections: i64,
    receipts: i64,
    attempts: i64,
    accepted_polls: [u64; 2],
    assigned_attempts: [u64; 2],
    postgres_available: [u64; 2],
    maintenance_failures: [u64; 2],
    metrics_available: [bool; 2],
}

#[derive(Default)]
struct Sampling {
    points: Vec<SamplingPoint>,
    errors: u64,
}

struct Sampler {
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<Sampling>>,
}

impl Sampler {
    async fn stop(mut self) -> Sampling {
        let _ = self.stop.send(true);
        let Some(task) = self.task.take() else {
            return Sampling {
                errors: 1,
                ..Sampling::default()
            };
        };
        task.await.unwrap_or_else(|_| Sampling {
            errors: 1,
            ..Sampling::default()
        })
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.as_ref() {
            task.abort();
        }
    }
}

async fn docker_cpu_percent(container_id: &str) -> Result<f64> {
    if !valid_docker_id(container_id) {
        bail!("invalid PostgreSQL container target")
    }
    let output = TokioCommand::new("docker")
        .args([
            "stats",
            "--no-stream",
            "--format",
            "{{.CPUPerc}}",
            container_id,
        ])
        .output()
        .await?;
    if !output.status.success() {
        bail!("database CPU sampler failed")
    }
    let raw = String::from_utf8(output.stdout)?;
    let percent = raw
        .trim()
        .strip_suffix('%')
        .ok_or_else(|| anyhow!("database CPU sampler returned an invalid value"))?
        .parse::<f64>()?;
    if !percent.is_finite() || percent < 0.0 {
        bail!("database CPU sampler returned an invalid percentage")
    }
    // Docker reports percentage of a single host CPU.  Compose has already
    // verified a four-CPU cgroup allocation, so dividing makes 100 mean all
    // allocated database CPU rather than one host CPU.
    Ok(percent / 4.0)
}

async fn verify_postgres_resources(environment: &IntegrationEnvironment) -> Result<()> {
    if !valid_docker_id(&environment.postgres_container_id) {
        bail!("invalid PostgreSQL container target")
    }
    let (_, compose_project) = environment
        .integration_label
        .split_once('=')
        .ok_or_else(|| anyhow!("invalid integration label"))?;
    if compose_project.is_empty() {
        bail!("invalid integration label")
    }
    let output = TokioCommand::new("docker")
        .args([
            "inspect",
            "--format",
            "{{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{index .Config.Labels \"com.docker.compose.project\"}}",
            &environment.postgres_container_id,
        ])
        .output()
        .await?;
    if !output.status.success() {
        bail!("PostgreSQL resource inspection failed")
    }
    let fields: Vec<&str> = std::str::from_utf8(&output.stdout)?
        .split_whitespace()
        .collect();
    if fields.len() != 3
        || fields[0] != "4000000000"
        || fields[1] != "8589934592"
        || fields[2] != compose_project
    {
        bail!("PostgreSQL load-only resource or label validation failed")
    }
    Ok(())
}

async fn sample_once(
    postgres_container_id: &str,
    admin: &PgPool,
    metrics_urls: &[String; 2],
    probe: &Client,
    origin: Instant,
) -> Result<SamplingPoint> {
    let cpu = docker_cpu_percent(postgres_container_id).await?;
    let runtime_connections: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE usename = 'cp_server_runtime_login'",
    )
    .fetch_one(admin)
    .await?;
    let receipts: i64 = sqlx::query_scalar("SELECT count(*)::BIGINT FROM runner_poll_receipts")
        .fetch_one(admin)
        .await?;
    let attempts: i64 = sqlx::query_scalar("SELECT count(*)::BIGINT FROM job_attempts")
        .fetch_one(admin)
        .await?;
    let mut postgres_available = [0; 2];
    let mut maintenance_failures = [0; 2];
    let mut accepted_polls = [0; 2];
    let mut assigned_attempts = [0; 2];
    let mut metrics_available = [false; 2];
    for (index, url) in metrics_urls.iter().enumerate() {
        if let Ok(response) = probe.get(url).send().await
            && let Ok(text) = response.text().await
            && let Ok(metrics) = parse_metrics(&text)
        {
            postgres_available[index] =
                metric(&metrics, "cp_fleet_postgres_available").unwrap_or(0);
            maintenance_failures[index] =
                metric(&metrics, "cp_fleet_maintenance_failures_total").unwrap_or(u64::MAX);
            accepted_polls[index] = metric(&metrics, "cp_fleet_polls_accepted_total").unwrap_or(0);
            assigned_attempts[index] =
                metric(&metrics, "cp_fleet_leases_assigned_total").unwrap_or(0);
            metrics_available[index] = true;
        }
    }
    Ok(SamplingPoint {
        monotonic_ms: u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX),
        db_cpu_percent_of_four_cpus: cpu,
        runtime_connections,
        receipts,
        attempts,
        accepted_polls,
        assigned_attempts,
        postgres_available,
        maintenance_failures,
        metrics_available,
    })
}

fn start_sampler(
    postgres_container_id: String,
    admin: PgPool,
    metrics_urls: [String; 2],
    origin: Instant,
) -> Sampler {
    let (stop, mut stopped) = watch::channel(false);
    let task = tokio::spawn(async move {
        let probe = Client::builder().build().expect("metrics client");
        let mut timer = interval(Duration::from_secs(10));
        let mut sampling = Sampling::default();
        loop {
            tokio::select! {
                _ = stopped.changed() => break,
                _ = timer.tick() => {
                    match sample_once(&postgres_container_id, &admin, &metrics_urls, &probe, origin).await {
                        Ok(point) => sampling.points.push(point),
                        Err(_) => sampling.errors += 1,
                    }
                }
            }
        }
        sampling
    });
    Sampler {
        stop,
        task: Some(task),
    }
}

#[test]
fn metric_parser_and_profile_status_fail_closed() {
    let metrics = parse_metrics(
        "cp_fleet_leases_assigned_total 7\ncp_fleet_poll_latency_milliseconds_count 3\n",
    )
    .unwrap();
    assert_eq!(
        metric(&metrics, "cp_fleet_leases_assigned_total").unwrap(),
        7
    );
    assert!(metric(&metrics, "cp_fleet_leases_completed_total").is_err());
    assert_eq!(Profile::parse("smoke").unwrap().kind, ProfileKind::Smoke);
    assert_eq!(Profile::parse("release").unwrap().jobs, 50_000);
    assert!(Profile::parse("not-a-profile").is_err());
}

#[test]
fn each_profile_generates_complete_valid_fleet_settings_and_sampled_windows() {
    for profile in [
        Profile::parse("release").unwrap(),
        Profile::parse("smoke").unwrap(),
    ] {
        let settings = fleet_settings(&profile).unwrap();
        assert_eq!(settings.len(), 4);
        assert!(profile.total_cycles() > 0);
        assert!(profile.warmup_seconds * 1_000 / profile.interval_ms > 0);
        assert!(profile.measured_seconds * 1_000 / profile.interval_ms > 0);
        assert!(profile.soak_seconds * 1_000 / profile.interval_ms > 0);
    }
}

#[test]
fn release_evaluator_rejects_cpu_receipt_connection_error_and_cross_tenant_failures() {
    assert!(validate_cpu_window(&[(0, 70.0), (300, 91.0)], 80.0, 90.0).is_err());
    assert!(validate_receipt_caps(120_001, 125, 120_000).is_err());
    assert!(validate_connection_cap(33).is_err());
    assert!(validate_error_rate(1, 999).is_err());
    assert!(cross_tenant_result(0, 0, 0, 0).is_ok());
    assert!(cross_tenant_result(0, 0, 0, 1).is_err());
}

#[test]
fn release_polling_failure_summary_identifies_the_exact_safe_aggregate() {
    let mut windows = BTreeMap::new();
    windows.insert(
        "measured",
        WindowReport {
            completed: 90_000,
            organic_errors: 0,
            p95_ms: 120,
            p99_ms: 501,
            start_monotonic_ms: 300_000,
            end_monotonic_ms: 1_200_000,
            ..WindowReport::default()
        },
    );
    windows.insert(
        "soak",
        WindowReport {
            completed: 360_000,
            organic_errors: 0,
            p95_ms: 100,
            p99_ms: 200,
            start_monotonic_ms: 1_200_000,
            end_monotonic_ms: 4_800_000,
            ..WindowReport::default()
        },
    );

    let failed_gates = release_polling_gates(&windows)
        .into_iter()
        .filter(|gate| !gate.passed)
        .map(|gate| gate.name)
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(failed_gates, "measured_poll_p99");

    let summary = gate_failure_summary(&failed_gates, 7_608, &windows).unwrap();
    assert_eq!(
        summary,
        "FLEET_LOAD_FAILED reason=GATES failed_gates=measured_poll_p99 report_bytes=7608 measured_completed=90000 measured_errors=0 measured_p95_ms=120 measured_p99_ms=501 soak_completed=360000 soak_errors=0 soak_p95_ms=100 soak_p99_ms=200"
    );
    validate_summary_line(&summary).unwrap();
}

#[test]
fn sampler_evaluator_combines_processes_and_uses_both_receipt_caps() {
    let first = parse_metrics("cp_fleet_polls_accepted_total 61\n").unwrap();
    let second = parse_metrics("cp_fleet_polls_accepted_total 39\n").unwrap();
    assert_eq!(
        combined_metric(&first, &second, "cp_fleet_polls_accepted_total").unwrap(),
        100
    );
    assert_eq!(
        metric(
            &combine_process_metrics(&first, &second).unwrap(),
            "cp_fleet_polls_accepted_total",
        )
        .unwrap(),
        100
    );
    let mut histogram = BTreeMap::new();
    for boundary in ["5", "10", "25", "50", "100", "150", "250", "500", "+Inf"] {
        histogram.insert(
            format!("cp_fleet_poll_latency_milliseconds_bucket{{le=\"{boundary}\"}}"),
            2,
        );
    }
    histogram.insert("cp_fleet_poll_latency_milliseconds_count".to_owned(), 2);
    histogram.insert("cp_fleet_poll_latency_milliseconds_sum".to_owned(), 3);
    assert!(validate_histogram_map(&histogram).is_ok());
    let point = |monotonic_ms, receipts, attempts, accepted, assigned| SamplingPoint {
        monotonic_ms,
        db_cpu_percent_of_four_cpus: 10.0,
        runtime_connections: 2,
        receipts,
        attempts,
        accepted_polls: [accepted, 0],
        assigned_attempts: [assigned, 0],
        postgres_available: [1, 1],
        maintenance_failures: [0, 0],
        metrics_available: [true, true],
    };
    let points = vec![
        point(0, 0, 0, 0, 0),
        point(60_000, 6_000, 600, 6_000, 600),
        point(120_000, 12_000, 1_200, 12_000, 1_200),
    ];
    assert_eq!(peak_60s_accepted_rate(&points).unwrap(), 100);
    assert!(validate_receipt_caps(96_001, 100, 120_000).is_err());
    assert!(validate_receipt_caps(96_000, 100, 120_000).is_ok());
    assert!(final_slope(&points, 120_000, receipt_rows).unwrap() > 5_000.0);
    assert!(final_slope(&points, 120_000, attempt_rows).unwrap() > 500.0);
    assert!(valid_docker_id("f0e1d2c3b4a5968778695a4b3c2d1e0f"));
    assert!(!valid_docker_id("../../unsafe"));
}

#[test]
fn preflight_failure_classification_is_public_and_sanitized() {
    assert_eq!(
        classify_public_error(503, Some("UNAVAILABLE")).aggregate_key(),
        "503:UNAVAILABLE"
    );
    assert_eq!(
        classify_public_error(429, Some("RATE_LIMITED")).aggregate_key(),
        "429:RATE_LIMITED"
    );
    assert_eq!(
        classify_public_error(500, Some("sensitive response body")).aggregate_key(),
        "500:UNKNOWN_PUBLIC_CODE"
    );
    assert!(classify_public_error(503, Some("UNAVAILABLE")).bootstrap_retryable());
    assert!(classify_public_error(429, Some("RATE_LIMITED")).bootstrap_retryable());
    assert!(!classify_public_error(403, Some("LIFECYCLE_DENIED")).bootstrap_retryable());
}

async fn seed(
    profile: &Profile,
    pool: &PgPool,
    certificates: &Certificates,
) -> Result<Vec<Arc<Mutex<Runner>>>> {
    let tenant_a = "fleet-load-tenant-a";
    let tenant_b = "fleet-load-tenant-b";
    let mut transaction = pool.begin().await?;
    for tenant in [tenant_a, tenant_b] {
        sqlx::query("INSERT INTO tenants (tenant_id, state, created_at, disabled_at) VALUES ($1, 'active', 1, NULL)").bind(tenant).execute(&mut *transaction).await?;
    }
    let split = if profile.runners >= 500 {
        500
    } else {
        profile.runners / 2
    };
    let mut runners = Vec::with_capacity(profile.runners);
    for index in 0..profile.runners {
        let tenant = if index < split { tenant_a } else { tenant_b };
        let runner_id = format!("fleet-load-runner-{index:04}");
        let (client, fingerprint) = certificates.runner_client()?;
        sqlx::query("INSERT INTO runners (runner_id, tenant_id, state, created_at, revoked_at, updated_at) VALUES ($1, $2, 'active', 1, NULL, 1)").bind(&runner_id).bind(tenant).execute(&mut *transaction).await?;
        sqlx::query("INSERT INTO runner_certificates (certificate_sha256, runner_id, tenant_id, state, created_at, revoked_at) VALUES ($1, $2, $3, 'active', 1, NULL)").bind(fingerprint.as_slice()).bind(&runner_id).bind(tenant).execute(&mut *transaction).await?;
        runners.push(Arc::new(Mutex::new(Runner {
            client,
            process: FleetUuid::new_v4(),
            session: None,
            next_sequence: 1,
            accepts_work: index % 10 == 0,
            leases: VecDeque::new(),
        })));
    }
    transaction.commit().await?;

    // Intake is setup, not a measured load lane. Use the API-neutral service
    // in-process so CLI startup cost does not distort dispatch measurements.
    let service = JobService::new(Arc::new(PostgresJobStore::new(pool.clone())));
    for (tenant, prefix, count) in [
        (tenant_a, "a", profile.jobs / 2),
        (tenant_b, "b", profile.jobs - profile.jobs / 2),
    ] {
        let context = OperatorContext::database_session(TenantId::try_from(tenant.to_owned())?);
        for index in 0..count {
            let outcome = service
                .submit(
                    &context,
                    JobEnvelopeV1 {
                        intake_version: 1,
                        job_id: format!("fleet-load-job-{prefix}-{index:05}"),
                        contract: JobContract::new("ne.test.lease-header", "v1")?,
                        payload_sha256: "11".repeat(32),
                        required_profile: ExecutionProfile::Standard,
                        required_operation: WorkspaceOperation::Execute,
                        priority: 0,
                        not_before: None,
                        max_attempts: 16,
                    },
                )
                .await?;
            if !matches!(outcome, SubmitJobOutcome::Created(_)) {
                bail!("load job fixture was not newly created")
            }
        }
    }
    Ok(runners)
}

fn preflight_failure_summary(failures: &BTreeMap<String, u64>) -> String {
    failures
        .iter()
        .map(|(class, count)| format!("{class}={count}"))
        .collect::<Vec<_>>()
        .join(",")
}

async fn preflight(runners: &[Arc<Mutex<Runner>>], urls: &[String; 2]) -> Result<()> {
    const PREFLIGHT_CONCURRENCY: usize = 32;
    const TRANSIENT_RETRIES: u8 = 2;
    let mut tasks = JoinSet::new();
    let mut failures = BTreeMap::new();
    for (index, runner) in runners.iter().enumerate() {
        let runner = Arc::clone(runner);
        let url = urls[index % 2].clone();
        tasks.spawn(async move {
            let mut runner = runner.lock().await;
            // This object is created once and borrowed for every retry, so
            // retries preserve request ID and sequence and remain pinned to
            // the original deterministic server selection.
            let request = poll_request(&runner, Vec::new(), Vec::new());
            for attempt in 0..=TRANSIENT_RETRIES {
                match send_poll(&mut runner, &url, &request, false).await {
                    Ok(_) => return Ok(()),
                    Err(failure)
                        if failure.bootstrap_retryable() && attempt < TRANSIENT_RETRIES =>
                    {
                        sleep(Duration::from_millis(25 * (u64::from(attempt) + 1))).await;
                    }
                    Err(failure) => return Err(failure),
                }
            }
            unreachable!("bounded preflight retry loop always returns")
        });
        if tasks.len() >= PREFLIGHT_CONCURRENCY {
            match tasks.join_next().await.expect("task") {
                Ok(Ok(())) => {}
                Ok(Err(failure)) => *failures.entry(failure.aggregate_key()).or_insert(0) += 1,
                Err(_) => *failures.entry("TASK_JOIN".to_owned()).or_insert(0) += 1,
            }
        }
    }
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(failure)) => *failures.entry(failure.aggregate_key()).or_insert(0) += 1,
            Err(_) => *failures.entry("TASK_JOIN".to_owned()).or_insert(0) += 1,
        }
    }
    if !failures.is_empty() {
        bail!("PREFLIGHT_FAILED {}", preflight_failure_summary(&failures))
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the explicit RUN_FLEET_LOAD wrapper"]
async fn deterministic_fleet_load_driver() -> Result<()> {
    let profile =
        Profile::parse(&env::var("FLEET_LOAD_PROFILE").unwrap_or_else(|_| "release".to_owned()))?;
    let report_path = PathBuf::from(
        env::var("CP_FLEET_LOAD_REPORT_PATH").map_err(|_| anyhow!("report path missing"))?,
    );
    let summary_path = PathBuf::from(
        env::var("CP_FLEET_LOAD_SUMMARY_PATH").map_err(|_| anyhow!("summary path missing"))?,
    );
    if report_path.extension().and_then(|value| value.to_str()) != Some("json") {
        bail!("report path is not a JSON file")
    }
    let environment = IntegrationEnvironment::from_env()?;
    verify_postgres_resources(&environment).await?;
    migrate(&environment).await?;
    let admin = PgPoolOptions::new()
        .max_connections(4)
        .connect(&std::fs::read_to_string(
            &environment.admin_database_url_file,
        )?)
        .await?;
    let certificates = Certificates::new()?;
    let runners = seed(&profile, &admin, &certificates).await?;
    let mut first = Server::start(&environment, &certificates, &profile).await?;
    let mut second = Server::start(&environment, &certificates, &profile).await?;
    let urls = [first.poll_url(), second.poll_url()];
    let run_result: Result<()> = async {
    preflight(&runners, &urls).await?;

    let schedule = schedule(&profile);
    let mut samples: BTreeMap<&str, Samples> = BTreeMap::new();
    for name in ["warmup", "measured", "soak"] {
        samples.insert(name, Samples::default());
    }
    for item in &schedule {
        samples
            .get_mut(sample_name(item.window))
            .expect("window")
            .scheduled += 1;
    }
    let started = Instant::now();
    let collector = start_sampler(
        environment.postgres_container_id.clone(),
        admin.clone(),
        [first.metrics_url(), second.metrics_url()],
        started,
    );
    let mut tasks = JoinSet::new();
    for item in schedule {
        let deadline = started + Duration::from_millis(item.offset_ms);
        if Instant::now() < deadline {
            sleep(deadline - Instant::now()).await;
        }
        let runner = Arc::clone(&runners[item.runner]);
        let url = urls[item.server].clone();
        samples
            .get_mut(sample_name(item.window))
            .expect("window")
            .started += 1;
        tasks.spawn(async move {
            let mut runner = runner.lock().await;
            let missed = Instant::now() > deadline + Duration::from_millis(50);
            match poll(&mut runner, &url, item.mutation).await {
                Ok((latency, terminal)) => (item.window, latency, terminal, missed, false),
                Err(_) => (item.window, 0, false, missed, true),
            }
        });
        if tasks.len() >= 256 {
            let (window, latency, terminal, missed, organic_error) =
                tasks.join_next().await.expect("task")?;
            let sample = samples.get_mut(sample_name(window)).expect("window");
            sample.completed += 1;
            sample.missed += u64::from(missed);
            sample.terminal += u64::from(terminal);
            sample.organic_errors += u64::from(organic_error);
            if organic_error {
                sample.record_status("organic_client_or_transport_failure");
            } else {
                sample.latencies.push(latency);
                sample.record_status("http_success");
            }
        }
    }
    while let Some(result) = tasks.join_next().await {
        let (window, latency, terminal, missed, organic_error) = result?;
        let sample = samples.get_mut(sample_name(window)).expect("window");
        sample.completed += 1;
        sample.missed += u64::from(missed);
        sample.terminal += u64::from(terminal);
        sample.organic_errors += u64::from(organic_error);
        if organic_error {
            sample.record_status("organic_client_or_transport_failure");
        } else {
            sample.latencies.push(latency);
            sample.record_status("http_success");
        }
    }

    let sampling = collector.stop().await;
    // Smoke collects the same two process-local gauge endpoints but is not a
    // maintenance-window acceptance run. Release evidence spans maintenance.
    let probe = Client::builder().build()?;
    let first_text = probe.get(first.metrics_url()).send().await?.text().await?;
    let second_text = probe.get(second.metrics_url()).send().await?.text().await?;
    validate_histogram(&first_text)?;
    validate_histogram(&second_text)?;
    let first_metrics = parse_metrics(&first_text)?;
    let second_metrics = parse_metrics(&second_text)?;
    let combined_metrics = combine_process_metrics(&first_metrics, &second_metrics)?;
    validate_histogram_map(&combined_metrics)?;
    for gauge in [
        "cp_fleet_active_sessions",
        "cp_fleet_stale_capacity_rows",
        "cp_fleet_current_leases",
        "cp_fleet_dead_letter_jobs",
    ] {
        if metric(&first_metrics, gauge)? != metric(&second_metrics, gauge)? {
            bail!("cached database gauges disagree")
        }
    }
    let attempts_created = i64::try_from(metric(
        &combined_metrics,
        "cp_fleet_leases_assigned_total",
    )?)?;
    let completed_counter = metric(&combined_metrics, "cp_fleet_leases_completed_total")?;
    let open_sessions: i64 =
        sqlx::query_scalar("SELECT count(*)::BIGINT FROM runner_sessions WHERE closed_at IS NULL")
            .fetch_one(&admin)
            .await?;
    let tombstones: i64 =
        sqlx::query_scalar("SELECT count(*)::BIGINT FROM runner_process_instances")
            .fetch_one(&admin)
            .await?;
    let capacity: i64 = sqlx::query_scalar("SELECT count(*)::BIGINT FROM runner_capacity_current")
        .fetch_one(&admin)
        .await?;
    let jobs: i64 = sqlx::query_scalar("SELECT count(*)::BIGINT FROM jobs")
        .fetch_one(&admin)
        .await?;
    let attempts: i64 = sqlx::query_scalar("SELECT count(*)::BIGINT FROM job_attempts")
        .fetch_one(&admin)
        .await?;
    let current_leases: i64 =
        sqlx::query_scalar("SELECT count(*)::BIGINT FROM job_attempts WHERE state = 'leased'")
            .fetch_one(&admin)
            .await?;
    let durable_terminal: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM job_attempts WHERE state IN ('succeeded', 'failed_terminal')",
    )
    .fetch_one(&admin)
    .await?;
    let duplicate_current: i64 = sqlx::query_scalar("SELECT count(*)::BIGINT FROM (SELECT tenant_id, job_id FROM job_attempts WHERE state = 'leased' GROUP BY tenant_id, job_id HAVING count(*) > 1) duplicate").fetch_one(&admin).await?;
    // These four predicates are deliberately independent. The two exact-key
    // tests catch orphans; the same-id/different-tenant joins catch a future
    // ownership regression without relying on a contradictory join predicate.
    let (orphan_jobs, orphan_sessions, wrong_tenant_jobs, wrong_tenant_sessions):
        (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT \
         (SELECT count(*)::BIGINT FROM job_attempts a WHERE NOT EXISTS \
             (SELECT 1 FROM jobs j WHERE j.tenant_id = a.tenant_id AND j.job_id = a.job_id)), \
         (SELECT count(*)::BIGINT FROM job_attempts a WHERE NOT EXISTS \
             (SELECT 1 FROM runner_sessions s WHERE s.tenant_id = a.tenant_id AND s.runner_id = a.runner_id AND s.session_id = a.session_id)), \
         (SELECT count(*)::BIGINT FROM job_attempts a WHERE EXISTS \
             (SELECT 1 FROM jobs j WHERE j.job_id = a.job_id AND j.tenant_id <> a.tenant_id)), \
         (SELECT count(*)::BIGINT FROM job_attempts a WHERE EXISTS \
             (SELECT 1 FROM runner_sessions s WHERE s.session_id = a.session_id \
              AND (s.tenant_id <> a.tenant_id OR s.runner_id <> a.runner_id)))",
    )
    .fetch_one(&admin)
    .await?;
    let ownership_ok = cross_tenant_result(
        orphan_jobs,
        orphan_sessions,
        wrong_tenant_jobs,
        wrong_tenant_sessions,
    )
    .is_ok();
    let cross_tenant = orphan_jobs + orphan_sessions + wrong_tenant_jobs + wrong_tenant_sessions;
    let app_connections: i64 = sqlx::query_scalar(
        "SELECT count(*)::BIGINT FROM pg_stat_activity WHERE usename = 'cp_server_runtime_login'",
    )
    .fetch_one(&admin)
    .await?;
    let final_connection_cap_ok = validate_connection_cap(app_connections).is_ok();
    let accepted_terminals: u64 = samples.values().map(|sample| sample.terminal).sum();
    let terminal_reconciliation_ok = i64::try_from(accepted_terminals)? == durable_terminal
        && accepted_terminals == completed_counter;
    let row_formulas_ok = if profile.kind == ProfileKind::Release {
        validate_rows(
            open_sessions,
            tombstones,
            capacity,
            jobs,
            i64::try_from(profile.jobs)?,
            attempts,
            attempts_created,
            current_leases,
            duplicate_current,
            cross_tenant,
        )
        .is_ok()
    } else {
        true
    };

    let mut windows = BTreeMap::new();
    for (name, mut sample) in samples {
        sample.latencies.sort_unstable();
        let (start_ms, end_ms) = match name {
            "warmup" => (0, profile.warmup_seconds * 1_000),
            "measured" => (
                profile.warmup_seconds * 1_000,
                (profile.warmup_seconds + profile.measured_seconds) * 1_000,
            ),
            _ => (
                (profile.warmup_seconds + profile.measured_seconds) * 1_000,
                (profile.warmup_seconds + profile.measured_seconds + profile.soak_seconds) * 1_000,
            ),
        };
        windows.insert(
            name,
            WindowReport {
                scheduled: sample.scheduled,
                started: sample.started,
                completed: sample.completed,
                missed_deadlines: sample.missed,
                organic_errors: sample.organic_errors,
                injected_errors: 0,
                status_classes: sample.status_classes,
                p50_ms: percentile_ms(&sample.latencies, 50)?,
                p95_ms: percentile_ms(&sample.latencies, 95)?,
                p99_ms: percentile_ms(&sample.latencies, 99)?,
                start_monotonic_ms: start_ms,
                end_monotonic_ms: end_ms,
            },
        );
    }
    let measured_cpu: Vec<(u64, f64)> = sampling
        .points
        .iter()
        .filter(|point| {
            point.monotonic_ms >= profile.warmup_seconds * 1_000
                && point.monotonic_ms <= (profile.warmup_seconds + profile.measured_seconds) * 1_000
        })
        .map(|point| {
            (
                point.monotonic_ms / 1_000,
                point.db_cpu_percent_of_four_cpus,
            )
        })
        .collect();
    let all_cpu: Vec<(u64, f64)> = sampling
        .points
        .iter()
        .map(|point| {
            (
                point.monotonic_ms / 1_000,
                point.db_cpu_percent_of_four_cpus,
            )
        })
        .collect();
    let (cpu_mean, cpu_max, cpu_over_90) = cpu_summary(&all_cpu)?;
    let peak_connections = sampling
        .points
        .iter()
        .map(|point| point.runtime_connections)
        .max()
        .unwrap_or(app_connections)
        .max(app_connections);
    let peak_accepted_rate = peak_60s_accepted_rate(&sampling.points).unwrap_or(0);
    let receipt_slope =
        final_slope(&sampling.points, 900_000, receipt_rows).unwrap_or(f64::INFINITY);
    let attempt_slope =
        final_slope(&sampling.points, 900_000, attempt_rows).unwrap_or(f64::INFINITY);
    let assignment_slope =
        final_slope(&sampling.points, 900_000, assignment_counter).unwrap_or(0.0);
    let receipt_rows = sampling.points.last().map_or(0, |point| point.receipts);
    let sampler_health = sampling.errors == 0
        && sampling.points.iter().all(|point| {
            point.metrics_available == [true, true]
                && point.postgres_available == [1, 1]
                && point.maintenance_failures[0] != u64::MAX
                && point.maintenance_failures[1] != u64::MAX
        });
    let mut compact_windows = BTreeMap::new();
    for (name, window) in &windows {
        compact_windows.insert(
            *name,
            compact_sampling_window(
                &sampling.points,
                window.start_monotonic_ms,
                window.end_monotonic_ms,
            ),
        );
    }
    let mut gates = vec![
        GateResult {
            name: "resource_limits_and_sampler_health",
            passed: sampler_health,
        },
        GateResult {
            name: "runtime_connection_cap",
            passed: final_connection_cap_ok && validate_connection_cap(peak_connections).is_ok(),
        },
        GateResult {
            name: "attempt_terminal_and_ownership_oracles",
            passed: terminal_reconciliation_ok && ownership_ok,
        },
    ];
    if profile.kind == ProfileKind::Release {
        let cpu_ok = validate_cpu_window(&measured_cpu, 80.0, 90.0).is_ok();
        let receipt_ok = validate_receipt_caps(receipt_rows, peak_accepted_rate, 120_000).is_ok()
            && receipt_slope.abs() <= 100.0;
        let attempts_ok = attempt_slope <= assignment_slope * 1.01 && attempts <= attempts_created;
        gates.extend([
            GateResult {
                name: "measured_database_cpu",
                passed: cpu_ok,
            },
            GateResult {
                name: "receipt_caps_and_final_slope",
                passed: receipt_ok,
            },
            GateResult {
                name: "attempt_final_slope_and_counter",
                passed: attempts_ok,
            },
            GateResult {
                name: "release_row_formulas",
                passed: row_formulas_ok,
            },
        ]);
        gates.extend(release_polling_gates(&windows));
    }
    let failed_gates = gates
        .iter()
        .filter(|gate| !gate.passed)
        .map(|gate| gate.name)
        .collect::<Vec<_>>()
        .join(",");
    let gates_passed = failed_gates.is_empty();
    let report = Report {
        evidence_kind: if profile.kind == ProfileKind::Release {
            "release-load-evidence"
        } else {
            "plumbing-smoke-not-release"
        },
        profile: if profile.kind == ProfileKind::Release {
            "release"
        } else {
            "smoke"
        },
        injected_fault_ids: Vec::new(),
        app_pool_cap: 32,
        cpu_normalization: "Docker CPU percent divided by the verified four logical CPU allocation",
        attempt_creation_counter: "sum(cp_fleet_leases_assigned_total)",
        accepted_terminal_counter: "sum(cp_fleet_leases_completed_total)",
        terminal_reconciliation: "driver accepted terminal responses == durable terminal rows == summed completed counter",
        windows: windows.clone(),
        sampling: SamplingReport {
            cadence_seconds: 10,
            source: "docker stats CPU percent / verified 4 logical CPUs; pg_stat_activity runtime role; process-local metrics",
            errors: sampling.errors,
            sample_count: sampling.points.len(),
            first_monotonic_ms: sampling.points.first().map(|point| point.monotonic_ms),
            last_monotonic_ms: sampling.points.last().map(|point| point.monotonic_ms),
            peak_runtime_connections: peak_connections,
            db_cpu_mean_percent: cpu_mean,
            db_cpu_max_percent: cpu_max,
            db_cpu_over_90_continuous_seconds: cpu_over_90,
            peak_60s_accepted_poll_rate: peak_accepted_rate,
            windows: compact_windows,
        },
        rows: RowReport {
            open_sessions,
            process_tombstones: tombstones,
            current_capacity: capacity,
            jobs,
            attempts,
            current_leased_attempts: current_leases,
            duplicate_current_attempts: duplicate_current,
            orphan_or_cross_tenant_attempts: cross_tenant,
            durable_terminal_rows: durable_terminal,
            receipt_rows,
            receipt_final_15m_slope_per_minute: receipt_slope,
            attempt_final_15m_slope_per_minute: attempt_slope,
            assignment_final_15m_slope_per_minute: assignment_slope,
        },
        process_metrics: [first_metrics, second_metrics],
        combined_metrics,
        gates,
        accepted_terminal_mutations: accepted_terminals,
        release_formulas_applied: profile.kind == ProfileKind::Release,
    };
    let bytes = serde_json::to_vec(&report)?;
    if bytes.len() > usize::try_from(REPORT_MAX_BYTES)? {
        write_summary(
            &summary_path,
            &format!(
                "FLEET_LOAD_FAILED reason=REPORT_BOUND failed_gates=NONE report_bytes={}",
                bytes.len()
            ),
        )?;
        bail!("fleet load report exceeded its byte bound")
    }
    if validate_report_bytes(&bytes).is_err() {
        write_summary(
            &summary_path,
            &format!(
                "FLEET_LOAD_FAILED reason=REPORT_VALIDATION failed_gates=NONE report_bytes={}",
                bytes.len()
            ),
        )?;
        bail!("fleet load report failed redaction validation")
    }
    if std::fs::write(report_path, &bytes).is_err() {
        write_summary(
            &summary_path,
            &format!(
                "FLEET_LOAD_FAILED reason=REPORT_WRITE failed_gates=NONE report_bytes={}",
                bytes.len()
            ),
        )?;
        bail!("fleet load report write failed")
    }
    if !gates_passed {
        let summary = gate_failure_summary(&failed_gates, bytes.len(), &windows)?;
        write_summary(
            &summary_path,
            &summary,
        )?;
        bail!("fleet load profile acceptance gates failed")
    }
    write_summary(
        &summary_path,
        &format!(
            "FLEET_LOAD_PASS profile={} report_bytes={}",
            if profile.kind == ProfileKind::Release {
                "release"
            } else {
                "smoke"
            },
            bytes.len()
        ),
    )?;
    Ok(())
    }
    .await;
    // The collector is stopped before this scope ends; this explicit wait
    // prevents either server from surviving a failed evaluator or report step.
    first.stop().await;
    second.stop().await;
    run_result
}

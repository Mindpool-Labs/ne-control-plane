//! Bounded process-local fleet metrics for the local probe listener.

use std::{
    fmt::Write as _,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use cp_api::fleet::{FleetPollEvent, FleetPollObservation, FleetPollOutcome};
use cp_runner_svc::MaintenanceResult;

const LATENCY_BUCKETS_MS: [u64; 8] = [5, 10, 25, 50, 100, 150, 250, 500];

/// Process-local counters and last-successful global database gauges.
///
/// These metrics use no dimensions. Fleet identities and request data never
/// cross this observability boundary.
pub struct FleetMetrics {
    accepted_polls: AtomicU64,
    retried_polls: AtomicU64,
    rejected_polls: AtomicU64,
    failed_polls: AtomicU64,
    leases_assigned: AtomicU64,
    leases_renewed: AtomicU64,
    leases_released: AtomicU64,
    leases_completed: AtomicU64,
    leases_expired: AtomicU64,
    leases_fenced: AtomicU64,
    zero_work_polls: AtomicU64,
    contention: AtomicU64,
    cleanup: AtomicU64,
    maintenance_failures: AtomicU64,
    postgres_available: AtomicU64,
    latency_buckets: [AtomicU64; 8],
    latency_count: AtomicU64,
    latency_sum_ms: AtomicU64,
    active_sessions: AtomicU64,
    stale_capacity_rows: AtomicU64,
    current_leases: AtomicU64,
    dead_letter_jobs: AtomicU64,
}

impl Default for FleetMetrics {
    fn default() -> Self {
        Self {
            accepted_polls: AtomicU64::new(0),
            retried_polls: AtomicU64::new(0),
            rejected_polls: AtomicU64::new(0),
            failed_polls: AtomicU64::new(0),
            leases_assigned: AtomicU64::new(0),
            leases_renewed: AtomicU64::new(0),
            leases_released: AtomicU64::new(0),
            leases_completed: AtomicU64::new(0),
            leases_expired: AtomicU64::new(0),
            leases_fenced: AtomicU64::new(0),
            zero_work_polls: AtomicU64::new(0),
            contention: AtomicU64::new(0),
            cleanup: AtomicU64::new(0),
            maintenance_failures: AtomicU64::new(0),
            postgres_available: AtomicU64::new(0),
            latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            latency_count: AtomicU64::new(0),
            latency_sum_ms: AtomicU64::new(0),
            active_sessions: AtomicU64::new(0),
            stale_capacity_rows: AtomicU64::new(0),
            current_leases: AtomicU64::new(0),
            dead_letter_jobs: AtomicU64::new(0),
        }
    }
}

impl FleetMetrics {
    /// Record one typed fleet outcome and return its static event fields.
    ///
    /// The outcome arrives from the fleet route rather than HTTP status, so
    /// replay, obsolete receipt, fencing, and store failures stay distinct.
    #[must_use]
    pub fn record_poll(&self, outcome: FleetPollOutcome, duration: Duration) -> FleetPollEvent {
        let event = outcome.event();
        match outcome {
            FleetPollOutcome::AcceptedFresh | FleetPollOutcome::AcceptedSuspended => {
                self.record_poll_accepted(duration);
            }
            FleetPollOutcome::RetriedReplayed
            | FleetPollOutcome::RetriedObsolete
            | FleetPollOutcome::RetriedSequenceGap
            | FleetPollOutcome::RetriedRateLimit => self.record_poll_retried(duration),
            FleetPollOutcome::RejectedMalformed
            | FleetPollOutcome::RejectedValidation
            | FleetPollOutcome::RejectedSize
            | FleetPollOutcome::RejectedAuthentication
            | FleetPollOutcome::RejectedLifecycle
            | FleetPollOutcome::RejectedProtocol
            | FleetPollOutcome::RejectedConflict => {
                self.record_poll_rejected_with_latency(duration);
            }
            FleetPollOutcome::FencedSession => {
                self.leases_fenced.fetch_add(1, Ordering::Relaxed);
                self.record_poll_latency(duration);
            }
            FleetPollOutcome::FailedInternal | FleetPollOutcome::FailedUnavailable => {
                self.record_poll_failed_with_latency(duration);
            }
        }
        if outcome == FleetPollOutcome::RetriedRateLimit {
            self.contention.fetch_add(1, Ordering::Relaxed);
        }
        tracing::info!(
            event_class = event.event_class,
            outcome_class = event.class,
            outcome_detail = event.detail,
            "fleet poll completed"
        );
        event
    }

    /// Record one route-owned outcome and its authoritative bounded effects.
    #[must_use]
    pub fn record_observation(
        &self,
        observation: FleetPollObservation,
        duration: Duration,
    ) -> FleetPollEvent {
        let event = self.record_poll(observation.outcome(), duration);
        if observation.outcome() == FleetPollOutcome::AcceptedFresh {
            let operations = observation.operations();
            let (assigned, renewed, released, completed) = operations.counts();
            increment_bounded(&self.leases_assigned, assigned);
            increment_bounded(&self.leases_renewed, renewed);
            increment_bounded(&self.leases_released, released);
            increment_bounded(&self.leases_completed, completed);
            increment_bounded(
                &self.leases_expired,
                usize::from(operations.expired_leases()),
            );
            if operations.is_zero() {
                self.zero_work_polls.fetch_add(1, Ordering::Relaxed);
            }
        }
        event
    }

    /// Record the latest PostgreSQL availability observed by the server.
    pub fn set_postgres_available(&self, available: bool) {
        self.postgres_available
            .store(u64::from(available), Ordering::Relaxed);
    }

    /// Record an accepted poll and bounded duration.
    fn record_poll_accepted(&self, duration: Duration) {
        self.accepted_polls.fetch_add(1, Ordering::Relaxed);
        self.record_poll_latency(duration);
    }

    /// Record a retried poll and bounded duration.
    fn record_poll_retried(&self, duration: Duration) {
        self.retried_polls.fetch_add(1, Ordering::Relaxed);
        self.record_poll_latency(duration);
    }

    /// Record a rejected poll.
    fn record_poll_rejected(&self) {
        self.rejected_polls.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a rejected poll and its completed duration.
    fn record_poll_rejected_with_latency(&self, duration: Duration) {
        self.record_poll_rejected();
        self.record_poll_latency(duration);
    }

    /// Record a failed poll.
    fn record_poll_failed(&self) {
        self.failed_polls.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a failed poll and its completed duration.
    fn record_poll_failed_with_latency(&self, duration: Duration) {
        self.record_poll_failed();
        self.record_poll_latency(duration);
    }

    /// Record a successful bounded maintenance result and cache its global gauges.
    pub fn record_maintenance_success(&self, result: MaintenanceResult) {
        let deleted_rows = u64::from(result.receipts_deleted)
            + u64::from(result.attempts_deleted)
            + u64::from(result.jobs_deleted)
            + u64::from(result.sessions_deleted);
        saturating_add(&self.cleanup, deleted_rows);
        self.set_postgres_available(true);
        self.active_sessions
            .store(result.active_sessions, Ordering::Relaxed);
        self.stale_capacity_rows
            .store(result.stale_capacity_rows, Ordering::Relaxed);
        self.current_leases
            .store(result.current_leases, Ordering::Relaxed);
        self.dead_letter_jobs
            .store(result.dead_letter_jobs, Ordering::Relaxed);
    }

    /// Record a maintenance availability failure without changing cached gauges.
    pub fn record_maintenance_failure(&self) {
        saturating_add(&self.maintenance_failures, 1);
        self.set_postgres_available(false);
    }

    /// Render the bounded Prometheus exposition format.
    #[must_use]
    pub fn render(&self) -> String {
        let mut output = String::new();
        for (name, value) in [
            ("cp_fleet_polls_accepted_total", &self.accepted_polls),
            ("cp_fleet_polls_retried_total", &self.retried_polls),
            ("cp_fleet_polls_rejected_total", &self.rejected_polls),
            ("cp_fleet_polls_failed_total", &self.failed_polls),
            ("cp_fleet_leases_assigned_total", &self.leases_assigned),
            ("cp_fleet_leases_renewed_total", &self.leases_renewed),
            ("cp_fleet_leases_released_total", &self.leases_released),
            ("cp_fleet_leases_completed_total", &self.leases_completed),
            ("cp_fleet_leases_expired_total", &self.leases_expired),
            ("cp_fleet_leases_fenced_total", &self.leases_fenced),
            ("cp_fleet_zero_work_polls_total", &self.zero_work_polls),
            ("cp_fleet_contention_total", &self.contention),
            ("cp_fleet_cleanup_total", &self.cleanup),
            (
                "cp_fleet_maintenance_failures_total",
                &self.maintenance_failures,
            ),
            ("cp_fleet_postgres_available", &self.postgres_available),
        ] {
            write_atomic(&mut output, name, value);
        }
        for (index, upper_bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            let _ = writeln!(
                output,
                "cp_fleet_poll_latency_milliseconds_bucket{{le=\"{upper_bound}\"}} {}",
                self.latency_buckets[index].load(Ordering::Relaxed)
            );
        }
        let _ = writeln!(
            output,
            "cp_fleet_poll_latency_milliseconds_bucket{{le=\"+Inf\"}} {}",
            self.latency_count.load(Ordering::Relaxed)
        );
        write_atomic(
            &mut output,
            "cp_fleet_poll_latency_milliseconds_count",
            &self.latency_count,
        );
        write_atomic(
            &mut output,
            "cp_fleet_poll_latency_milliseconds_sum",
            &self.latency_sum_ms,
        );
        for (name, value) in [
            ("cp_fleet_active_sessions", &self.active_sessions),
            ("cp_fleet_stale_capacity_rows", &self.stale_capacity_rows),
            ("cp_fleet_current_leases", &self.current_leases),
            ("cp_fleet_dead_letter_jobs", &self.dead_letter_jobs),
        ] {
            write_atomic(&mut output, name, value);
        }
        output
    }

    fn record_poll_latency(&self, duration: Duration) {
        let milliseconds = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        self.latency_count.fetch_add(1, Ordering::Relaxed);
        self.latency_sum_ms
            .fetch_add(milliseconds, Ordering::Relaxed);
        for (index, upper_bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            if milliseconds <= *upper_bound {
                self.latency_buckets[index].fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn write_atomic(output: &mut String, name: &str, value: &AtomicU64) {
    let _ = writeln!(output, "{name} {}", value.load(Ordering::Relaxed));
}

fn increment_bounded(counter: &AtomicU64, count: usize) {
    for _ in 0..count {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

fn saturating_add(counter: &AtomicU64, amount: u64) {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current.saturating_add(amount);
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use cp_api::fleet::{FleetPollObservation, FleetPollOperations, FleetPollOutcome};

    use super::FleetMetrics;
    use cp_runner_svc::MaintenanceResult;

    /// This catches counting successful maintenance cycles instead of the
    /// bounded rows actually deleted by authoritative maintenance.
    #[test]
    fn successful_maintenance_counts_the_deleted_rows() {
        let metrics = FleetMetrics::default();

        metrics.record_maintenance_success(MaintenanceResult {
            receipts_deleted: 2,
            attempts_deleted: 3,
            jobs_deleted: 5,
            sessions_deleted: 7,
            ..MaintenanceResult::default()
        });

        assert!(metrics.render().contains("cp_fleet_cleanup_total 17\n"));
    }

    /// This captures every normative fleet outcome as a bounded structured
    /// event, so a future logging change cannot add request or identity data.
    #[test]
    fn records_all_normative_outcomes_as_static_structured_events() {
        let metrics = FleetMetrics::default();
        let expected = [
            (FleetPollOutcome::AcceptedFresh, "accepted", "fresh"),
            (FleetPollOutcome::RetriedReplayed, "retried", "replayed"),
            (FleetPollOutcome::RetriedObsolete, "retried", "obsolete"),
            (FleetPollOutcome::AcceptedSuspended, "accepted", "suspended"),
            (FleetPollOutcome::RejectedMalformed, "rejected", "malformed"),
            (
                FleetPollOutcome::RejectedValidation,
                "rejected",
                "validation",
            ),
            (FleetPollOutcome::RejectedSize, "rejected", "size"),
            (
                FleetPollOutcome::RejectedAuthentication,
                "rejected",
                "authentication",
            ),
            (FleetPollOutcome::RejectedLifecycle, "rejected", "lifecycle"),
            (
                FleetPollOutcome::RetriedSequenceGap,
                "retried",
                "sequence-gap",
            ),
            (FleetPollOutcome::RetriedRateLimit, "retried", "rate-limit"),
            (FleetPollOutcome::RejectedProtocol, "rejected", "protocol"),
            (FleetPollOutcome::RejectedConflict, "rejected", "conflict"),
            (FleetPollOutcome::FencedSession, "fenced", "session"),
            (FleetPollOutcome::FailedInternal, "failed", "internal"),
            (FleetPollOutcome::FailedUnavailable, "failed", "unavailable"),
        ];

        for (outcome, class, detail) in expected {
            let event = metrics.record_poll(outcome, Duration::from_millis(10));
            assert_eq!(event.event_class, "fleet_poll");
            assert_eq!(event.class, class);
            assert_eq!(event.detail, detail);
        }

        let exposition = metrics.render();
        assert!(exposition.contains("cp_fleet_polls_accepted_total 2\n"));
        assert!(exposition.contains("cp_fleet_polls_retried_total 4\n"));
        assert!(exposition.contains("cp_fleet_polls_rejected_total 7\n"));
        assert!(exposition.contains("cp_fleet_polls_failed_total 2\n"));
        assert!(exposition.contains("cp_fleet_leases_fenced_total 1\n"));
        assert!(exposition.contains("cp_fleet_contention_total 1\n"));
    }

    /// This catches counting replayed receipts as new authoritative lease work.
    #[test]
    fn records_lease_work_only_from_a_fresh_accepted_poll() {
        let metrics = FleetMetrics::default();
        let operations = FleetPollOperations::new(2, 3, 5, 7).with_expired_leases(11);

        let _ = metrics.record_observation(
            FleetPollObservation::with_operations(FleetPollOutcome::AcceptedFresh, operations),
            Duration::from_millis(10),
        );
        let _ = metrics.record_observation(
            FleetPollObservation::with_operations(FleetPollOutcome::RetriedReplayed, operations),
            Duration::from_millis(10),
        );
        let _ = metrics.record_observation(
            FleetPollObservation::with_operations(
                FleetPollOutcome::AcceptedFresh,
                FleetPollOperations::new(0, 0, 0, 0),
            ),
            Duration::from_millis(10),
        );

        let exposition = metrics.render();
        assert!(exposition.contains("cp_fleet_leases_assigned_total 2\n"));
        assert!(exposition.contains("cp_fleet_leases_renewed_total 3\n"));
        assert!(exposition.contains("cp_fleet_leases_released_total 5\n"));
        assert!(exposition.contains("cp_fleet_leases_completed_total 7\n"));
        assert!(exposition.contains("cp_fleet_leases_expired_total 11\n"));
        assert!(exposition.contains("cp_fleet_zero_work_polls_total 1\n"));
    }

    /// This catches a failed maintenance call clearing the globally
    /// authoritative snapshot that was last returned by PostgreSQL.
    #[test]
    fn maintenance_failure_preserves_the_last_successful_global_snapshot() {
        let metrics = FleetMetrics::default();
        metrics.record_maintenance_success(MaintenanceResult {
            active_sessions: 3,
            stale_capacity_rows: 5,
            current_leases: 7,
            dead_letter_jobs: 11,
            ..MaintenanceResult::default()
        });
        metrics.record_maintenance_failure();

        let exposition = metrics.render();
        for expected in [
            "cp_fleet_postgres_available 0\n",
            "cp_fleet_active_sessions 3\n",
            "cp_fleet_stale_capacity_rows 5\n",
            "cp_fleet_current_leases 7\n",
            "cp_fleet_dead_letter_jobs 11\n",
            "cp_fleet_polls_failed_total 0\n",
        ] {
            assert!(
                exposition.contains(expected),
                "missing {expected}: {exposition}"
            );
        }
    }

    /// This catches reporting a maintenance failure as a failed fleet poll or
    /// omitting the dedicated bounded maintenance-failure counter.
    #[test]
    fn maintenance_failure_has_its_own_counter_without_changing_poll_failures() {
        let metrics = FleetMetrics::default();

        metrics.record_maintenance_failure();

        let exposition = metrics.render();
        assert!(exposition.contains("cp_fleet_maintenance_failures_total 1\n"));
        assert!(exposition.contains("cp_fleet_polls_failed_total 0\n"));
        assert!(exposition.contains("cp_fleet_postgres_available 0\n"));
    }

    /// This catches cleanup counter wraparound when repeated successful
    /// maintenance results reach the `u64` metric bound.
    #[test]
    fn cleanup_counter_saturates_instead_of_wrapping() {
        let metrics = FleetMetrics::default();
        metrics
            .cleanup
            .store(u64::MAX - 1, std::sync::atomic::Ordering::Relaxed);

        metrics.record_maintenance_success(MaintenanceResult {
            receipts_deleted: 2,
            ..MaintenanceResult::default()
        });

        assert!(
            metrics
                .render()
                .contains("cp_fleet_cleanup_total 18446744073709551615\n")
        );
    }

    /// This catches adding process-local global gauges across independent
    /// control-plane instances instead of retaining each database snapshot.
    #[test]
    fn maintenance_snapshots_are_not_aggregated_across_metric_instances() {
        let first = FleetMetrics::default();
        let second = FleetMetrics::default();
        first.record_maintenance_success(MaintenanceResult {
            active_sessions: 3,
            ..MaintenanceResult::default()
        });
        second.record_maintenance_success(MaintenanceResult {
            active_sessions: 5,
            ..MaintenanceResult::default()
        });

        assert!(first.render().contains("cp_fleet_active_sessions 3\n"));
        assert!(second.render().contains("cp_fleet_active_sessions 5\n"));
    }
}

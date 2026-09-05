//! Process configuration and secret-file handling.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, Result, bail};
use clap::{Args, Parser, Subcommand};
use cp_api::authorization::TenantId;
use cp_kms::TransitConfig;
use reqwest::Url;
use zeroize::Zeroizing;

const API_BIND: &str = "0.0.0.0:8443";
const PROBE_BIND: &str = "127.0.0.1:8081";
const DEFAULT_FLEET_POLL_INTERVAL_MS: u32 = 10_000;
const DEFAULT_FLEET_LEASE_DURATION_MS: u32 = 30_000;
const DEFAULT_FLEET_RECEIPT_RETENTION_SECONDS: i64 = 900;
const DEFAULT_FLEET_ATTEMPT_RETENTION_SECONDS: i64 = 604_800;

/// Bounded settings shared by fleet polling and database maintenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FleetSettings {
    /// Nominal runner polling cadence.
    pub poll_interval_ms: u32,
    /// Authoritative lease lifetime.
    pub lease_duration_ms: u32,
    /// Retention period for accepted-poll receipts.
    pub receipt_retention_seconds: i64,
    /// Retention period for attempt records.
    pub attempt_retention_seconds: i64,
    /// Capacity staleness threshold derived from the polling cadence.
    pub stale_capacity_after_seconds: i32,
}

impl FleetSettings {
    /// Return the reviewed operational defaults.
    #[must_use]
    pub const fn defaults() -> Self {
        Self {
            poll_interval_ms: DEFAULT_FLEET_POLL_INTERVAL_MS,
            lease_duration_ms: DEFAULT_FLEET_LEASE_DURATION_MS,
            receipt_retention_seconds: DEFAULT_FLEET_RECEIPT_RETENTION_SECONDS,
            attempt_retention_seconds: DEFAULT_FLEET_ATTEMPT_RETENTION_SECONDS,
            stale_capacity_after_seconds: 30,
        }
    }

    /// Parse an all-or-nothing environment setting set.
    ///
    /// # Errors
    ///
    /// Returns a stable configuration error for missing companions, malformed
    /// values, unsupported bounds, or an invalid timing relationship.
    pub fn from_values(
        poll_interval_ms: Option<&str>,
        lease_duration_ms: Option<&str>,
        receipt_retention_seconds: Option<&str>,
        attempt_retention_seconds: Option<&str>,
    ) -> Result<Self> {
        let values = [
            poll_interval_ms,
            lease_duration_ms,
            receipt_retention_seconds,
            attempt_retention_seconds,
        ];
        if values.iter().all(Option::is_none) {
            return Ok(Self::defaults());
        }
        if values.iter().any(Option::is_none) {
            bail!("fleet settings must be set together");
        }
        let poll_interval_ms = parse_fleet_u32(poll_interval_ms, "fleet poll interval")?;
        let lease_duration_ms = parse_fleet_u32(lease_duration_ms, "fleet lease duration")?;
        let receipt_retention_seconds =
            parse_fleet_i64(receipt_retention_seconds, "fleet receipt retention")?;
        let attempt_retention_seconds =
            parse_fleet_i64(attempt_retention_seconds, "fleet attempt retention")?;
        if !(5_000..=60_000).contains(&poll_interval_ms)
            || !(15_000..=300_000).contains(&lease_duration_ms)
            || !(900..=3_600).contains(&receipt_retention_seconds)
            || !(86_400..=2_592_000).contains(&attempt_retention_seconds)
            || u64::from(lease_duration_ms)
                < u64::from(poll_interval_ms)
                    .checked_mul(3)
                    .ok_or_else(|| anyhow::anyhow!("fleet timing was invalid"))?
            || receipt_retention_seconds < 600
        {
            bail!("fleet settings were invalid");
        }
        let stale_capacity_after_seconds = i32::try_from(
            u64::from(poll_interval_ms)
                .checked_mul(9)
                .and_then(|value| value.checked_add(4_999))
                .ok_or_else(|| anyhow::anyhow!("fleet timing was invalid"))?
                / 5_000,
        )
        .map_err(|_| anyhow::anyhow!("fleet timing was invalid"))?
        .max(30);
        Ok(Self {
            poll_interval_ms,
            lease_duration_ms,
            receipt_retention_seconds,
            attempt_retention_seconds,
            stale_capacity_after_seconds,
        })
    }

    fn from_environment() -> Result<Self> {
        let poll_interval_ms = std::env::var("NE_CP_FLEET_POLL_INTERVAL_MS").ok();
        let lease_duration_ms = std::env::var("NE_CP_FLEET_LEASE_DURATION_MS").ok();
        let receipt_retention_seconds = std::env::var("NE_CP_FLEET_RECEIPT_RETENTION_SECONDS").ok();
        let attempt_retention_seconds = std::env::var("NE_CP_FLEET_ATTEMPT_RETENTION_SECONDS").ok();
        Self::from_values(
            poll_interval_ms.as_deref(),
            lease_duration_ms.as_deref(),
            receipt_retention_seconds.as_deref(),
            attempt_retention_seconds.as_deref(),
        )
    }

    /// Convert the reviewed server settings into the one fleet-store setting
    /// object used by PostgreSQL composition.
    #[must_use]
    pub const fn to_store_settings(self) -> cp_runner_svc::FleetStoreSettings {
        cp_runner_svc::FleetStoreSettings {
            poll_interval_ms: self.poll_interval_ms,
            lease_duration_ms: self.lease_duration_ms,
            receipt_retention_seconds: self.receipt_retention_seconds,
            attempt_retention_seconds: self.attempt_retention_seconds,
            stale_capacity_after_seconds: self.stale_capacity_after_seconds,
        }
    }
}

fn parse_fleet_u32(value: Option<&str>, name: &str) -> Result<u32> {
    value
        .ok_or_else(|| anyhow::anyhow!("fleet settings must be set together"))?
        .parse()
        .map_err(|_| anyhow::anyhow!("{name} was invalid"))
}

fn parse_fleet_i64(value: Option<&str>, name: &str) -> Result<i64> {
    value
        .ok_or_else(|| anyhow::anyhow!("fleet settings must be set together"))?
        .parse()
        .map_err(|_| anyhow::anyhow!("{name} was invalid"))
}

/// Control-plane process command line.
#[derive(Parser)]
#[command(name = "cp-server", version, about = "NeuronEdge control plane server")]
pub struct Cli {
    /// Permit development-only local settings.
    #[arg(long, global = true)]
    development: bool,
    /// File containing the PostgreSQL connection URL for the selected action.
    #[arg(long, global = true)]
    database_url_file: Option<PathBuf>,
    /// File containing the PostgreSQL administrative connection URL.
    #[arg(long, global = true)]
    admin_database_url_file: Option<PathBuf>,
    /// Process action to run.
    #[command(subcommand)]
    command: Command,
}

impl fmt::Debug for Cli {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Cli")
            .field("development", &self.development)
            .field("command", &self.command)
            .finish()
    }
}

impl Cli {
    /// Return the selected process action without exposing its configuration.
    #[must_use]
    pub fn command(&self) -> &Command {
        &self.command
    }

    /// Convert the `serve` command into validated runtime configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when the command is not `serve` or its Transit URL is
    /// not permitted for the selected environment.
    pub fn into_serve_config(self) -> Result<ServeConfig> {
        let Self {
            development,
            database_url_file,
            admin_database_url_file,
            command,
        } = self;
        let Command::Serve(arguments) = command else {
            bail!("serve configuration requires the serve command");
        };
        if admin_database_url_file.is_some() {
            bail!("serve does not accept an admin database URL");
        }
        (*arguments).into_config(development, database_url_file)
    }

    /// Convert the `migrate` command into its required database configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when the command is not `migrate`.
    pub fn into_migrate_config(self) -> Result<MigrateConfig> {
        let Command::Migrate(_) = self.command else {
            bail!("migration configuration requires the migrate command");
        };
        Ok(MigrateConfig {
            database_url_file: required_file(self.admin_database_url_file, "admin database URL")?,
        })
    }

    /// Convert a non-listening administrative command into its secret-backed
    /// database configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when a listener command is supplied or the database
    /// URL file was omitted.
    pub fn into_admin_config(self) -> Result<AdminConfig> {
        let Self {
            database_url_file: _,
            admin_database_url_file,
            command,
            ..
        } = self;
        match command {
            Command::Tenant(_)
            | Command::Runner(_)
            | Command::Certificate(_)
            | Command::Binding(_)
            | Command::Grant(_)
            | Command::Job(_) => {
                validate_administrative_tenant_ids(&command)?;
                validate_administrative_job_ids(&command)?;
                Ok(AdminConfig {
                    database_url_file: required_file(
                        admin_database_url_file,
                        "admin database URL",
                    )?,
                    command,
                })
            }
            _ => bail!("administrative configuration requires an administrative command"),
        }
    }
}

fn validate_administrative_tenant_ids(command: &Command) -> Result<()> {
    let tenant_id = match command {
        Command::Tenant(TenantArgs {
            action: TenantAction::Create { tenant_id } | TenantAction::Disable { tenant_id },
        })
        | Command::Runner(RunnerArgs {
            action:
                RunnerAction::Enroll(EnrollArgs { tenant_id, .. })
                | RunnerAction::Drain { tenant_id, .. }
                | RunnerAction::Attestation(RunnerAttestationArgs {
                    action: RunnerAttestationAction::Bind(BindAttestationArgs { tenant_id, .. }),
                }),
        })
        | Command::Certificate(CertificateArgs {
            action: CertificateAction::Rotate { tenant_id, .. },
        })
        | Command::Binding(BindingArgs {
            action: BindingAction::Revoke { tenant_id, .. },
        })
        | Command::Grant(GrantArgs {
            action: GrantAction::Create(GrantCreateArgs { tenant_id, .. }),
        })
        | Command::Job(JobArgs {
            action:
                JobAction::Submit { tenant_id, .. }
                | JobAction::Show { tenant_id, .. }
                | JobAction::Cancel { tenant_id, .. },
        }) => Some(tenant_id),
        Command::Runner(RunnerArgs {
            action:
                RunnerAction::Suspend { .. }
                | RunnerAction::Activate { .. }
                | RunnerAction::Revoke { .. },
        })
        | Command::Certificate(CertificateArgs {
            action: CertificateAction::Revoke { .. },
        })
        | Command::Grant(GrantArgs {
            action: GrantAction::Revoke { .. },
        })
        | Command::Migrate(_)
        | Command::Serve(_) => None,
    };
    if tenant_id.is_some_and(|tenant_id| TenantId::new(tenant_id.to_owned()).is_err()) {
        bail!("tenant identifier was invalid");
    }
    Ok(())
}

fn validate_administrative_job_ids(command: &Command) -> Result<()> {
    let job_id = match command {
        Command::Job(JobArgs {
            action: JobAction::Show { job_id, .. } | JobAction::Cancel { job_id, .. },
        }) => Some(job_id),
        Command::Job(JobArgs {
            action: JobAction::Submit { .. },
        })
        | Command::Tenant(_)
        | Command::Runner(_)
        | Command::Certificate(_)
        | Command::Binding(_)
        | Command::Grant(_)
        | Command::Migrate(_)
        | Command::Serve(_) => None,
    };
    if job_id.is_some_and(|job_id| cp_runner_svc::job::JobId::try_from(job_id.to_owned()).is_err())
    {
        bail!("job identifier was invalid");
    }
    Ok(())
}

/// Control-plane process actions.
#[derive(Subcommand)]
pub enum Command {
    /// Apply embedded PostgreSQL migrations and verify the result.
    Migrate(MigrateArgs),
    /// Verify preconditions required to start serving requests.
    Serve(Box<ServeArgs>),
    /// Create or disable durable tenant records without opening a listener.
    Tenant(TenantArgs),
    /// Apply runner lifecycle changes without opening a listener.
    Runner(RunnerArgs),
    /// Rotate or revoke a runner certificate without opening a listener.
    Certificate(CertificateArgs),
    /// Revoke an attestation identity binding without opening a listener.
    Binding(BindingArgs),
    /// Issue or revoke a restore grant without opening a listener.
    Grant(GrantArgs),
    /// Submit, show, or cancel tenant work without opening a listener.
    Job(JobArgs),
}

impl fmt::Debug for Command {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Migrate(_) => formatter.write_str("Migrate(<redacted>)"),
            Self::Serve(_) => formatter.write_str("Serve(<redacted>)"),
            Self::Tenant(_) => formatter.write_str("Tenant(<redacted>)"),
            Self::Runner(_) => formatter.write_str("Runner(<redacted>)"),
            Self::Certificate(_) => formatter.write_str("Certificate(<redacted>)"),
            Self::Binding(_) => formatter.write_str("Binding(<redacted>)"),
            Self::Grant(_) => formatter.write_str("Grant(<redacted>)"),
            Self::Job(_) => formatter.write_str("Job(<redacted>)"),
        }
    }
}

/// Tenant-scoped job management command arguments.
#[derive(Args)]
pub struct JobArgs {
    /// Job management action.
    #[command(subcommand)]
    pub action: JobAction,
}

/// Local job management action.
#[derive(Subcommand)]
pub enum JobAction {
    /// Submit one strict version-one intake document.
    Submit {
        /// Tenant that owns the job.
        #[arg(long)]
        tenant_id: String,
        /// JSON file with the version-one intake document.
        #[arg(long)]
        input_file: PathBuf,
    },
    /// Show one job and its retained attempt history.
    Show {
        /// Tenant that owns the job.
        #[arg(long)]
        tenant_id: String,
        /// Tenant-scoped job identifier.
        #[arg(long)]
        job_id: String,
    },
    /// Cancel one ready job.
    Cancel {
        /// Tenant that owns the job.
        #[arg(long)]
        tenant_id: String,
        /// Tenant-scoped job identifier.
        #[arg(long)]
        job_id: String,
        /// Bounded operational reason.
        #[arg(long)]
        reason: String,
    },
}

/// Tenant lifecycle command arguments.
#[derive(Args)]
pub struct TenantArgs {
    /// Tenant lifecycle action.
    #[command(subcommand)]
    pub action: TenantAction,
}

/// Tenant lifecycle action.
#[derive(Subcommand)]
pub enum TenantAction {
    /// Create an active tenant.
    Create {
        /// Tenant identifier.
        #[arg(long)]
        tenant_id: String,
    },
    /// Disable a tenant terminally.
    Disable {
        /// Tenant identifier.
        #[arg(long)]
        tenant_id: String,
    },
}

/// Runner lifecycle and verified-enrollment command arguments.
#[derive(Args)]
pub struct RunnerArgs {
    /// Runner action.
    #[command(subcommand)]
    pub action: RunnerAction,
}

/// Runner action.
#[derive(Subcommand)]
pub enum RunnerAction {
    /// Enroll one runner, certificate, and verified policy identity.
    Enroll(EnrollArgs),
    /// Add a verified replacement attestation identity for an enrolled runner.
    Attestation(RunnerAttestationArgs),
    /// Stop new fleet work for an active runner while allowing it to drain.
    Drain {
        /// Tenant that owns the runner.
        #[arg(long)]
        tenant_id: String,
        /// Runner identifier.
        #[arg(long)]
        runner_id: String,
    },
    /// Suspend an active runner.
    Suspend {
        /// Runner identifier.
        #[arg(long)]
        runner_id: String,
    },
    /// Reactivate a suspended runner.
    Activate {
        /// Runner identifier.
        #[arg(long)]
        runner_id: String,
    },
    /// Revoke a runner terminally.
    Revoke {
        /// Runner identifier.
        #[arg(long)]
        runner_id: String,
    },
}

/// Verified runner-attestation lifecycle commands.
#[derive(Args)]
pub struct RunnerAttestationArgs {
    /// Attestation lifecycle action.
    #[command(subcommand)]
    pub action: RunnerAttestationAction,
}

/// Verified runner-attestation lifecycle action.
#[derive(Subcommand)]
pub enum RunnerAttestationAction {
    /// Verify evidence and bind its identity to an existing active runner.
    Bind(BindAttestationArgs),
}

/// Inputs required to bind a verified replacement identity.
#[derive(Args)]
pub struct BindAttestationArgs {
    /// Tenant that owns the existing runner.
    #[arg(long)]
    pub tenant_id: String,
    /// Existing runner identifier.
    #[arg(long)]
    pub runner_id: String,
    /// Existing leaf-first PEM certificate bundle.
    #[arg(long)]
    pub certificate_file: PathBuf,
    /// Runner CA PEM bundle that must validate the leaf certificate.
    #[arg(long)]
    pub runner_ca_file: PathBuf,
    /// Strict sealing-policy JSON file.
    #[arg(long)]
    pub policy_file: PathBuf,
    /// Strict attestation evidence JSON file.
    #[arg(long)]
    pub evidence_file: PathBuf,
    /// Raw evidence nonce file.
    #[arg(long)]
    pub nonce_file: PathBuf,
}

/// Verified enrollment inputs.
#[derive(Args)]
pub struct EnrollArgs {
    /// Tenant to own the runner.
    #[arg(long)]
    pub tenant_id: String,
    /// Runner to enroll.
    #[arg(long)]
    pub runner_id: String,
    /// Leaf-first PEM certificate bundle.
    #[arg(long)]
    pub certificate_file: PathBuf,
    /// Runner CA PEM bundle that must validate the leaf certificate.
    #[arg(long)]
    pub runner_ca_file: PathBuf,
    /// Strict sealing-policy JSON file.
    #[arg(long)]
    pub policy_file: PathBuf,
    /// Attestation evidence JSON file.
    #[arg(long)]
    pub evidence_file: PathBuf,
    /// Raw enrollment nonce file.
    #[arg(long)]
    pub nonce_file: PathBuf,
}

/// Certificate lifecycle command arguments.
#[derive(Args)]
pub struct CertificateArgs {
    /// Certificate action.
    #[command(subcommand)]
    pub action: CertificateAction,
}

/// Certificate action.
#[derive(Subcommand)]
pub enum CertificateAction {
    /// Add a new active certificate without revoking the old certificate.
    Rotate {
        /// Tenant identifier.
        #[arg(long)]
        tenant_id: String,
        /// Runner identifier.
        #[arg(long)]
        runner_id: String,
        /// Leaf-first PEM certificate bundle.
        #[arg(long)]
        certificate_file: PathBuf,
        /// Runner CA PEM bundle that must validate the leaf certificate.
        #[arg(long)]
        runner_ca_file: PathBuf,
    },
    /// Revoke a parsed leaf certificate terminally.
    Revoke {
        /// Leaf-first PEM certificate bundle.
        #[arg(long)]
        certificate_file: PathBuf,
    },
}

/// Binding lifecycle command arguments.
#[derive(Args)]
pub struct BindingArgs {
    /// Binding action.
    #[command(subcommand)]
    pub action: BindingAction,
}

/// Binding action.
#[derive(Subcommand)]
pub enum BindingAction {
    /// Revoke an existing identity-policy binding.
    Revoke {
        /// Tenant identifier.
        #[arg(long)]
        tenant_id: String,
        /// Runner identifier.
        #[arg(long)]
        runner_id: String,
        /// Strict sealing-policy JSON file.
        #[arg(long)]
        policy_file: PathBuf,
        /// Attestation provider name.
        #[arg(long)]
        provider: String,
        /// Hex SHA-256 hash of the exact verified identity bytes.
        #[arg(long)]
        identity_sha256: String,
    },
}

/// Restore-grant lifecycle command arguments.
#[derive(Args)]
pub struct GrantArgs {
    /// Grant action.
    #[command(subcommand)]
    pub action: GrantAction,
}

/// Restore-grant action.
#[derive(Subcommand)]
pub enum GrantAction {
    /// Issue a bounded same-runner restore grant.
    Create(GrantCreateArgs),
    /// Revoke a restore grant terminally.
    Revoke {
        /// Restore-grant identifier.
        #[arg(long)]
        grant_id: String,
    },
}

/// Restore-grant issuance inputs.
#[derive(Args)]
pub struct GrantCreateArgs {
    /// Restore-grant identifier.
    #[arg(long)]
    pub grant_id: String,
    /// Owning tenant identifier.
    #[arg(long)]
    pub tenant_id: String,
    /// Destination runner identifier.
    #[arg(long)]
    pub runner_id: String,
    /// Immutable snapshot identifier.
    #[arg(long)]
    pub snapshot_id: String,
    /// Destination workspace identifier.
    #[arg(long)]
    pub destination_workspace_id: String,
    /// Grant validity start, as Unix seconds.
    #[arg(long)]
    pub not_before: i64,
    /// Grant validity end, as Unix seconds.
    #[arg(long)]
    pub expires_at: i64,
}

/// Arguments unique to the migration command.
#[derive(Args)]
pub struct MigrateArgs {}

/// Arguments used to configure the server process.
#[derive(Args)]
pub struct ServeArgs {
    /// Acknowledge that production does not serve legacy v1 control-plane seals.
    #[arg(long)]
    confirm_no_v1_control_plane_seals: bool,
    /// File containing the development bearer token.
    #[arg(long)]
    development_bearer_token_file: Option<PathBuf>,
    /// Expose v1 aliases only with development bearer authentication.
    #[arg(long)]
    development_v1_migration: bool,
    /// File containing the Transit bearer token.
    #[arg(long)]
    transit_token_file: Option<PathBuf>,
    /// Optional PEM CA bundle used to validate the Transit TLS endpoint.
    #[arg(long)]
    transit_ca_cert_file: Option<PathBuf>,
    /// HTTPS URL for the Transit-compatible KMS endpoint.
    #[arg(long)]
    transit_url: Option<String>,
    /// Transit mount that exposes the KMS API.
    #[arg(long)]
    transit_mount: Option<String>,
    /// Transit key used for control-plane DEK wrapping.
    #[arg(long)]
    transit_key: Option<String>,
    /// PEM certificate presented by the API listener.
    #[arg(long)]
    tls_cert_file: Option<PathBuf>,
    /// PEM private key presented by the API listener.
    #[arg(long)]
    tls_key_file: Option<PathBuf>,
    /// PEM CA bundle used to authenticate runners.
    #[arg(long)]
    runner_ca_file: Option<PathBuf>,
    /// API listener address.
    #[arg(long)]
    api_bind: Option<SocketAddr>,
    /// Probe listener address.
    #[arg(long, default_value = PROBE_BIND)]
    probe_bind: SocketAddr,
    /// Maximum duration for an outer API request, in seconds.
    #[arg(long, default_value_t = 15)]
    request_timeout_seconds: u64,
    /// Maximum duration for one Transit request, in seconds.
    #[arg(long, default_value_t = 5)]
    transit_timeout_seconds: u64,
    /// Maximum duration to acquire a PostgreSQL connection, in seconds.
    #[arg(long, default_value_t = 2)]
    database_acquire_timeout_seconds: u64,
    /// Maximum number of PostgreSQL connections.
    #[arg(long, default_value_t = 16)]
    database_pool_max: u32,
    /// Maximum in-flight API requests.
    #[arg(long, default_value_t = 256)]
    concurrency_limit: usize,
    /// Maximum admitted API TCP connections.
    #[arg(long, default_value_t = 1024)]
    connection_limit: usize,
    /// Maximum graceful shutdown drain duration, in seconds.
    #[arg(long, default_value_t = 30)]
    shutdown_drain_timeout_seconds: u64,
    /// Delay between aggregate readiness checks, in seconds.
    #[arg(long, default_value_t = 30)]
    readiness_interval_seconds: u64,
}

impl ServeArgs {
    fn into_config(
        self,
        development: bool,
        database_url_file: Option<PathBuf>,
    ) -> Result<ServeConfig> {
        if !development && !self.confirm_no_v1_control_plane_seals {
            bail!("production requires --confirm-no-v1-control-plane-seals");
        }
        if self.request_timeout_seconds == 0 {
            bail!("request timeout must be greater than zero");
        }
        if self.concurrency_limit == 0 {
            bail!("concurrency limit must be greater than zero");
        }
        if self.connection_limit == 0 {
            bail!("connection limit must be greater than zero");
        }
        let api_bind = match self.api_bind {
            Some(address) => address,
            None if development => "127.0.0.1:8443"
                .parse()
                .map_err(|_| anyhow::anyhow!("development API bind was invalid"))?,
            None => API_BIND
                .parse()
                .map_err(|_| anyhow::anyhow!("API bind was invalid"))?,
        };
        if development {
            let development_bearer_token_file = self
                .development_bearer_token_file
                .map(SecretFile::new)
                .ok_or_else(|| {
                    anyhow::anyhow!("development requires --development-bearer-token-file")
                })?;
            if !api_bind.ip().is_loopback() || !self.probe_bind.ip().is_loopback() {
                bail!("development listeners must use loopback addresses");
            }
            development_bearer_token_file.read_bearer_token()?;
            return Ok(ServeConfig {
                database_url_file: None,
                transit_token_file: None,
                transit_ca_cert_file: None,
                transit_url: None,
                transit_mount: None,
                transit_key: None,
                tls_cert_file: None,
                tls_key_file: None,
                runner_ca_file: None,
                development_bearer_token_file: Some(development_bearer_token_file),
                development_v1_migration: self.development_v1_migration,
                development: true,
                api_bind,
                probe_bind: self.probe_bind,
                request_timeout: Duration::from_secs(self.request_timeout_seconds),
                transit_timeout: Duration::from_secs(self.transit_timeout_seconds),
                database_acquire_timeout: Duration::from_secs(
                    self.database_acquire_timeout_seconds,
                ),
                database_pool_max: self.database_pool_max,
                concurrency_limit: self.concurrency_limit,
                connection_limit: self.connection_limit,
                shutdown_drain_timeout: Duration::from_secs(self.shutdown_drain_timeout_seconds),
                readiness_interval: Duration::from_secs(self.readiness_interval_seconds),
                transit_mode: None,
                fleet_settings: FleetSettings::defaults(),
            });
        }
        let fleet_settings = FleetSettings::from_environment()?;
        let database_url_file = required_file(database_url_file, "database URL")?;
        let transit_token_file = required_file(self.transit_token_file, "Transit token")?;
        let transit_ca_cert_file = self.transit_ca_cert_file.map(SecretFile::new);
        let tls_cert_file = required_file(self.tls_cert_file, "TLS certificate")?;
        let tls_key_file = required_file(self.tls_key_file, "TLS key")?;
        let runner_ca_file = required_file(self.runner_ca_file, "runner CA")?;
        let transit_url = required_value(self.transit_url, "Transit URL")?;
        let transit_mount = required_value(self.transit_mount, "Transit mount")?;
        let transit_key = required_value(self.transit_key, "Transit key")?;
        let transit_mode = transit_mode(&transit_url, false)?;

        Ok(ServeConfig {
            database_url_file: Some(database_url_file),
            transit_token_file: Some(transit_token_file),
            transit_ca_cert_file,
            transit_url: Some(transit_url),
            transit_mount: Some(transit_mount),
            transit_key: Some(transit_key),
            tls_cert_file: Some(tls_cert_file),
            tls_key_file: Some(tls_key_file),
            runner_ca_file: Some(runner_ca_file),
            development_bearer_token_file: None,
            development_v1_migration: false,
            development: false,
            api_bind,
            probe_bind: self.probe_bind,
            request_timeout: Duration::from_secs(self.request_timeout_seconds),
            transit_timeout: Duration::from_secs(self.transit_timeout_seconds),
            database_acquire_timeout: Duration::from_secs(self.database_acquire_timeout_seconds),
            database_pool_max: self.database_pool_max,
            concurrency_limit: self.concurrency_limit,
            connection_limit: self.connection_limit,
            shutdown_drain_timeout: Duration::from_secs(self.shutdown_drain_timeout_seconds),
            readiness_interval: Duration::from_secs(self.readiness_interval_seconds),
            transit_mode: Some(transit_mode),
            fleet_settings,
        })
    }
}

/// Validated server settings.
#[derive(Clone)]
pub struct ServeConfig {
    database_url_file: Option<SecretFile>,
    transit_token_file: Option<SecretFile>,
    transit_ca_cert_file: Option<SecretFile>,
    transit_url: Option<String>,
    transit_mount: Option<String>,
    transit_key: Option<String>,
    tls_cert_file: Option<SecretFile>,
    tls_key_file: Option<SecretFile>,
    runner_ca_file: Option<SecretFile>,
    development_bearer_token_file: Option<SecretFile>,
    development_v1_migration: bool,
    development: bool,
    /// API listener address.
    pub api_bind: SocketAddr,
    /// Aggregate probe listener address.
    pub probe_bind: SocketAddr,
    /// Maximum duration for an outer API request.
    pub request_timeout: Duration,
    /// Maximum duration for one Transit request.
    pub transit_timeout: Duration,
    /// Maximum duration to acquire a PostgreSQL connection.
    pub database_acquire_timeout: Duration,
    /// Maximum number of PostgreSQL connections.
    pub database_pool_max: u32,
    /// Maximum in-flight API requests.
    pub concurrency_limit: usize,
    /// Maximum admitted API TCP connections.
    pub connection_limit: usize,
    /// Maximum graceful shutdown drain duration.
    pub shutdown_drain_timeout: Duration,
    /// Delay between aggregate readiness checks.
    pub readiness_interval: Duration,
    /// Transport security mode used for Transit.
    pub transit_mode: Option<TransitMode>,
    /// Validated fleet timing and retention settings.
    pub fleet_settings: FleetSettings,
}

impl fmt::Debug for ServeConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServeConfig")
            .field("configuration", &"<redacted>")
            .finish()
    }
}

impl ServeConfig {
    /// Read the configured PostgreSQL URL into a zeroized buffer.
    ///
    /// # Errors
    ///
    /// Returns an error when the configured secret file cannot be read or is
    /// empty after trimming whitespace.
    pub fn database_url(&self) -> Result<Zeroizing<String>> {
        self.database_url_file
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("PostgreSQL was unavailable"))?
            .read()
    }

    /// Build the reviewed Transit backend configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL cannot be represented by the HTTP client.
    pub fn transit_config(&self) -> Result<TransitConfig> {
        let endpoint = self
            .transit_url
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Transit was unavailable"))?
            .parse::<Url>()
            .context("Transit URL was invalid")?;
        Ok(TransitConfig {
            endpoint,
            mount: self
                .transit_mount
                .clone()
                .ok_or_else(|| anyhow::anyhow!("Transit was unavailable"))?,
            key_name: self
                .transit_key
                .clone()
                .ok_or_else(|| anyhow::anyhow!("Transit was unavailable"))?,
            token_file: self
                .transit_token_file
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("Transit was unavailable"))?
                .path(),
            ca_cert_file: self.transit_ca_cert_file.as_ref().map(SecretFile::path),
            request_timeout: self.transit_timeout,
            allow_loopback_http: self.transit_mode == Some(TransitMode::DevelopmentLoopbackHttp),
        })
    }

    /// Return the API certificate path without exposing it through `Debug`.
    pub fn tls_certificate_file(&self) -> Result<&Path> {
        self.tls_cert_file
            .as_ref()
            .map(SecretFile::as_path)
            .ok_or_else(|| anyhow::anyhow!("TLS was unavailable"))
    }

    /// Return the API private-key path without exposing it through `Debug`.
    pub fn tls_key_file(&self) -> Result<&Path> {
        self.tls_key_file
            .as_ref()
            .map(SecretFile::as_path)
            .ok_or_else(|| anyhow::anyhow!("TLS was unavailable"))
    }

    /// Return the runner trust-anchor path without exposing it through `Debug`.
    pub fn runner_ca_file(&self) -> Result<&Path> {
        self.runner_ca_file
            .as_ref()
            .map(SecretFile::as_path)
            .ok_or_else(|| anyhow::anyhow!("TLS was unavailable"))
    }

    /// Whether this is the explicit non-persistent development mode.
    #[must_use]
    pub const fn is_development(&self) -> bool {
        self.development
    }

    /// Whether development explicitly requested v1 migration aliases.
    #[must_use]
    pub const fn development_v1_migration(&self) -> bool {
        self.development_v1_migration
    }

    /// Read and validate the development bearer token without broad trimming.
    pub fn development_bearer_token(&self) -> Result<cp_api::auth::BearerToken> {
        let token = self
            .development_bearer_token_file
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("development bearer token was unavailable"))?
            .read_bearer_token()?;
        cp_api::auth::BearerToken::new(token.to_string())
            .map_err(|_| anyhow::anyhow!("development bearer token was invalid"))
    }
}

/// Settings needed only by the explicit migration command.
#[derive(Clone)]
pub struct MigrateConfig {
    database_url_file: SecretFile,
}

/// Secret-backed inputs common to local administrative actions.
pub struct AdminConfig {
    database_url_file: SecretFile,
    pub(crate) command: Command,
}

impl AdminConfig {
    pub(crate) fn database_url(&self) -> Result<Zeroizing<String>> {
        self.database_url_file.read()
    }
}

impl fmt::Debug for MigrateConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MigrateConfig")
            .field("configuration", &"<redacted>")
            .finish()
    }
}

impl MigrateConfig {
    /// Read the configured PostgreSQL URL into a zeroized buffer.
    ///
    /// # Errors
    ///
    /// Returns an error when the configured secret file cannot be read or is
    /// empty after trimming whitespace.
    pub fn database_url(&self) -> Result<Zeroizing<String>> {
        self.database_url_file.read()
    }
}

/// Transit transport security selected during configuration validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransitMode {
    /// HTTPS with certificate validation.
    Tls,
    /// HTTP for an explicit loopback development endpoint only.
    DevelopmentLoopbackHttp,
}

#[derive(Clone)]
struct SecretFile(PathBuf);

impl SecretFile {
    fn new(path: PathBuf) -> Self {
        Self(path)
    }

    fn as_path(&self) -> &Path {
        &self.0
    }

    fn path(&self) -> PathBuf {
        self.0.clone()
    }

    fn read(&self) -> Result<Zeroizing<String>> {
        let bytes = Zeroizing::new(
            std::fs::read(&self.0).map_err(|_| anyhow::anyhow!("secret file was unavailable"))?,
        );
        let content =
            std::str::from_utf8(&bytes).map_err(|_| anyhow::anyhow!("secret file was invalid"))?;
        let secret = Zeroizing::new(content.trim().to_owned());
        if secret.is_empty() {
            bail!("secret file was empty");
        }
        Ok(secret)
    }

    fn read_bearer_token(&self) -> Result<Zeroizing<String>> {
        let mut bytes = Zeroizing::new(
            std::fs::read(&self.0).map_err(|_| anyhow::anyhow!("secret file was unavailable"))?,
        );
        if bytes.ends_with(b"\r\n") {
            let length = bytes.len().saturating_sub(2);
            bytes.truncate(length);
        } else if bytes.ends_with(b"\n") {
            let length = bytes.len().saturating_sub(1);
            bytes.truncate(length);
        }
        let value =
            std::str::from_utf8(&bytes).map_err(|_| anyhow::anyhow!("secret file was invalid"))?;
        if value.len() < cp_api::auth::MIN_TOKEN_LEN
            || value.bytes().any(|byte| byte.is_ascii_whitespace())
        {
            bail!("development bearer token was invalid");
        }
        Ok(Zeroizing::new(value.to_owned()))
    }
}

impl fmt::Debug for SecretFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

fn required_file(path: Option<PathBuf>, name: &str) -> Result<SecretFile> {
    path.map(SecretFile::new)
        .ok_or_else(|| anyhow::anyhow!("{name} is required"))
}

fn required_value(value: Option<String>, name: &str) -> Result<String> {
    value
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow::anyhow!("{name} is required"))
}

fn transit_mode(value: &str, development: bool) -> Result<TransitMode> {
    let url = value.parse::<Url>().context("Transit URL was invalid")?;
    match url.scheme() {
        "https" => Ok(TransitMode::Tls),
        "http" if development && is_loopback(url.host_str()) => {
            Ok(TransitMode::DevelopmentLoopbackHttp)
        }
        "http" => bail!("Transit URL must use HTTPS outside explicit loopback development"),
        _ => bail!("Transit URL must use HTTPS"),
    }
}

fn is_loopback(host: Option<&str>) -> bool {
    host.is_some_and(|host| {
        host == "localhost"
            || host
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback())
    })
}

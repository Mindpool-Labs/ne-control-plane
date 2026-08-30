//! Process configuration and secret-file handling.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, Result, bail};
use clap::{Args, Parser, Subcommand};
use cp_kms::TransitConfig;
use reqwest::Url;
use zeroize::Zeroizing;

const API_BIND: &str = "0.0.0.0:8443";
const PROBE_BIND: &str = "127.0.0.1:8081";

/// Control-plane process command line.
#[derive(Parser)]
#[command(name = "cp-server", version, about = "NeuronEdge control plane server")]
pub struct Cli {
    /// Permit development-only local settings.
    #[arg(long, global = true)]
    development: bool,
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
            command,
        } = self;
        let Command::Serve(arguments) = command else {
            bail!("serve configuration requires the serve command");
        };
        (*arguments).into_config(development)
    }

    /// Convert the `migrate` command into its required database configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when the command is not `migrate`.
    pub fn into_migrate_config(self) -> Result<MigrateConfig> {
        let Command::Migrate(arguments) = self.command else {
            bail!("migration configuration requires the migrate command");
        };
        Ok(MigrateConfig {
            database_url_file: SecretFile::new(arguments.database_url_file),
        })
    }
}

/// Control-plane process actions.
#[derive(Subcommand)]
pub enum Command {
    /// Apply embedded PostgreSQL migrations and verify the result.
    Migrate(MigrateArgs),
    /// Verify preconditions required to start serving requests.
    Serve(Box<ServeArgs>),
}

impl fmt::Debug for Command {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Migrate(_) => formatter.write_str("Migrate(<redacted>)"),
            Self::Serve(_) => formatter.write_str("Serve(<redacted>)"),
        }
    }
}

/// Arguments unique to the migration command.
#[derive(Args)]
pub struct MigrateArgs {
    /// File containing the PostgreSQL connection URL.
    #[arg(long)]
    database_url_file: PathBuf,
}

/// Arguments used to configure the server process.
#[derive(Args)]
pub struct ServeArgs {
    /// File containing the PostgreSQL connection URL.
    #[arg(long, required_unless_present = "development")]
    database_url_file: Option<PathBuf>,
    /// File containing the Transit bearer token.
    #[arg(long, required_unless_present = "development")]
    transit_token_file: Option<PathBuf>,
    /// Optional PEM CA bundle used to validate the Transit TLS endpoint.
    #[arg(long)]
    transit_ca_cert_file: Option<PathBuf>,
    /// HTTPS URL for the Transit-compatible KMS endpoint.
    #[arg(long, required_unless_present = "development")]
    transit_url: Option<String>,
    /// Transit mount that exposes the KMS API.
    #[arg(long, required_unless_present = "development")]
    transit_mount: Option<String>,
    /// Transit key used for control-plane DEK wrapping.
    #[arg(long, required_unless_present = "development")]
    transit_key: Option<String>,
    /// PEM certificate presented by the API listener.
    #[arg(long, required_unless_present = "development")]
    tls_cert_file: Option<PathBuf>,
    /// PEM private key presented by the API listener.
    #[arg(long, required_unless_present = "development")]
    tls_key_file: Option<PathBuf>,
    /// PEM CA bundle used to authenticate runners.
    #[arg(long, required_unless_present = "development")]
    runner_ca_file: Option<PathBuf>,
    /// API listener address.
    #[arg(long, default_value = API_BIND)]
    api_bind: SocketAddr,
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
    fn into_config(self, development: bool) -> Result<ServeConfig> {
        if self.request_timeout_seconds == 0 {
            bail!("request timeout must be greater than zero");
        }
        if self.concurrency_limit == 0 {
            bail!("concurrency limit must be greater than zero");
        }
        if self.connection_limit == 0 {
            bail!("connection limit must be greater than zero");
        }
        let database_url_file = required_file(self.database_url_file, "database URL")?;
        let transit_token_file = required_file(self.transit_token_file, "Transit token")?;
        let transit_ca_cert_file = self.transit_ca_cert_file.map(SecretFile::new);
        let tls_cert_file = required_file(self.tls_cert_file, "TLS certificate")?;
        let tls_key_file = required_file(self.tls_key_file, "TLS key")?;
        let runner_ca_file = required_file(self.runner_ca_file, "runner CA")?;
        let transit_url = required_value(self.transit_url, "Transit URL")?;
        let transit_mount = required_value(self.transit_mount, "Transit mount")?;
        let transit_key = required_value(self.transit_key, "Transit key")?;
        let transit_mode = transit_mode(&transit_url, development)?;

        Ok(ServeConfig {
            database_url_file,
            transit_token_file,
            transit_ca_cert_file,
            transit_url,
            transit_mount,
            transit_key,
            tls_cert_file,
            tls_key_file,
            runner_ca_file,
            api_bind: self.api_bind,
            probe_bind: self.probe_bind,
            request_timeout: Duration::from_secs(self.request_timeout_seconds),
            transit_timeout: Duration::from_secs(self.transit_timeout_seconds),
            database_acquire_timeout: Duration::from_secs(self.database_acquire_timeout_seconds),
            database_pool_max: self.database_pool_max,
            concurrency_limit: self.concurrency_limit,
            connection_limit: self.connection_limit,
            shutdown_drain_timeout: Duration::from_secs(self.shutdown_drain_timeout_seconds),
            readiness_interval: Duration::from_secs(self.readiness_interval_seconds),
            transit_mode,
        })
    }
}

/// Validated server settings.
#[derive(Clone)]
pub struct ServeConfig {
    database_url_file: SecretFile,
    transit_token_file: SecretFile,
    transit_ca_cert_file: Option<SecretFile>,
    transit_url: String,
    transit_mount: String,
    transit_key: String,
    tls_cert_file: SecretFile,
    tls_key_file: SecretFile,
    runner_ca_file: SecretFile,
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
    pub transit_mode: TransitMode,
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
        self.database_url_file.read()
    }

    /// Build the reviewed Transit backend configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL cannot be represented by the HTTP client.
    pub fn transit_config(&self) -> Result<TransitConfig> {
        let endpoint = self
            .transit_url
            .parse::<Url>()
            .context("Transit URL was invalid")?;
        Ok(TransitConfig {
            endpoint,
            mount: self.transit_mount.clone(),
            key_name: self.transit_key.clone(),
            token_file: self.transit_token_file.path(),
            ca_cert_file: self.transit_ca_cert_file.as_ref().map(SecretFile::path),
            request_timeout: self.transit_timeout,
            allow_loopback_http: self.transit_mode == TransitMode::DevelopmentLoopbackHttp,
        })
    }

    /// Return the API certificate path without exposing it through `Debug`.
    #[must_use]
    pub fn tls_certificate_file(&self) -> &Path {
        self.tls_cert_file.as_path()
    }

    /// Return the API private-key path without exposing it through `Debug`.
    #[must_use]
    pub fn tls_key_file(&self) -> &Path {
        self.tls_key_file.as_path()
    }

    /// Return the runner trust-anchor path without exposing it through `Debug`.
    #[must_use]
    pub fn runner_ca_file(&self) -> &Path {
        self.runner_ca_file.as_path()
    }
}

/// Settings needed only by the explicit migration command.
#[derive(Clone)]
pub struct MigrateConfig {
    database_url_file: SecretFile,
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

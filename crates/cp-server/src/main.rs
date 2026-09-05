//! Control plane server binary entry point.

use anyhow::Result;
use clap::Parser;
use cp_postgres::PostgresNonceStore;
use cp_server::{Cli, Command, admin, serve, tls::install_ring_provider};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().json().init();
    install_ring_provider()?;
    let cli = Cli::parse();

    match cli.command_name() {
        CommandName::Migrate => migrate(cli).await,
        CommandName::Serve => serve(cli.into_serve_config()?).await,
        CommandName::Admin => admin::run(cli.into_admin_config()?).await,
    }
}

enum CommandName {
    Migrate,
    Serve,
    Admin,
}

trait CommandNameExt {
    fn command_name(&self) -> CommandName;
}

impl CommandNameExt for Cli {
    fn command_name(&self) -> CommandName {
        match self.command() {
            Command::Migrate(_) => CommandName::Migrate,
            Command::Serve(_) => CommandName::Serve,
            Command::Tenant(_)
            | Command::Runner(_)
            | Command::Certificate(_)
            | Command::Binding(_)
            | Command::Grant(_)
            | Command::Job(_) => CommandName::Admin,
        }
    }
}

async fn migrate(cli: Cli) -> Result<()> {
    let config = cli.into_migrate_config()?;
    let database_url = config.database_url()?;
    let store = PostgresNonceStore::connect(&database_url).await?;
    store.migrate().await?;
    store.schema_is_current().await?;
    Ok(())
}

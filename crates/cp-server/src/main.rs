//! Control plane server binary entry point.

use anyhow::Result;
use clap::Parser;
use cp_postgres::PostgresNonceStore;
use cp_server::{Cli, Command};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().json().init();
    let cli = Cli::parse();

    match cli.command_name() {
        CommandName::Migrate => migrate(cli).await,
        CommandName::Serve => serve(cli).await,
    }
}

enum CommandName {
    Migrate,
    Serve,
}

trait CommandNameExt {
    fn command_name(&self) -> CommandName;
}

impl CommandNameExt for Cli {
    fn command_name(&self) -> CommandName {
        match self.command() {
            Command::Migrate(_) => CommandName::Migrate,
            Command::Serve(_) => CommandName::Serve,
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

async fn serve(cli: Cli) -> Result<()> {
    let config = cli.into_serve_config()?;
    let database_url = config.database_url()?;
    let store = PostgresNonceStore::connect(&database_url).await?;
    store.schema_is_current().await?;
    Ok(())
}

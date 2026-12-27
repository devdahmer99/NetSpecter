//! Binary entry point for `netspecter`.

mod app;
mod banner;
mod cli;
mod output;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    let args = cli::Cli::parse();

    let filter = if args.verbose {
        EnvFilter::new("debug")
    } else {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"))
    };

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    if !args.no_banner
        && args.format == cli::OutputFormat::Table
        && !matches!(
            args.command,
            cli::Commands::Tui | cli::Commands::Completions { .. }
        )
    {
        banner::print_banner();
    }

    app::run(args).await
}

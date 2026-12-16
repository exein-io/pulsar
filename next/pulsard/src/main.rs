//! `pulsard-next`: the prototype daemon, next to `pulsard`. Needs root.

use std::path::PathBuf;

use clap::Parser;
use pulsar_next_core::OssPulsar;
use pulsar_next_oss::{Config, OssDefaults};
use tokio::signal::unix::{SignalKind, signal};

#[derive(Parser)]
struct Args {
    /// pulsar.toml; defaults apply without it.
    #[arg(long, short)]
    config: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args = Args::parse();
    let config = match &args.config {
        Some(path) => Config::load(path)?,
        None => Config::default(),
    };

    // Bound first: a Pulsar already running fails this start before any
    // probe is loaded.
    let api = config.bind_api()?;
    let pulsar = OssPulsar::builder(config.core()?)
        .oss_defaults(&config)?
        .build()
        .await?;
    let api = api.serve(pulsar.observer())?;
    log::info!("pulsard-next running");
    let stats = pulsar.with_graceful_shutdown(shutdown_signal()).await?;
    drop(api);
    log::info!("stopped: {stats:?}");
    Ok(())
}

async fn shutdown_signal() {
    let mut terminate = signal(SignalKind::terminate()).expect("installing SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
}

//! `pulsard-example`: Pulsar with an extension, built the way
//! pulsar-enterprise would be, from public APIs only. Needs root.
//!
//! The extension adds a probe that counts syscalls per process, its payload
//! and threat kind, a tracker, a detector, a reporter and a rule (`rules/`).
//! Its rule is loaded with the others when `rules_path` in the configuration
//! covers it.

mod detector;
mod probe;
mod reporter;
mod schema;
mod syscalls;
mod tracker;

use std::path::PathBuf;

use clap::Parser;
use pulsar_next_core::module::Module;
use pulsar_next_oss::{Config, OssDefaults};
use tokio::signal::unix::{SignalKind, signal};

use crate::{
    detector::AnomalyStub, probe::SyscallProbe, reporter::PlatformStub, schema::ExtPulsar,
    tracker::DepthTracker,
};

/// Its own, so it can run next to pulsard-next.
const PIN_DIR: &str = "/sys/fs/bpf/pulsar-example/v1";

#[derive(Parser)]
struct Args {
    /// pulsar.toml; defaults apply without it. `daemon.pin_dir` is ignored.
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
    let mut core = config.core()?;
    core.loader.pin_dir = PathBuf::from(PIN_DIR);

    let api = config.bind_api()?;
    let builder = ExtPulsar::builder_with(core, DepthTracker::default());
    let detector = AnomalyStub {
        depths: builder.tracked(),
    };
    let pulsar = builder
        .oss_defaults(&config)?
        .module(Module::new("syscall-monitor").probe(SyscallProbe))
        .module(Module::new("anomaly-stub").detector(detector))
        .module(Module::new("platform-stub").reporter(PlatformStub))
        .build()
        .await?;
    let api = api.serve(pulsar.observer())?;
    log::info!("pulsard-example running");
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

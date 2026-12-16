//! The daemon under test.
//!
//! Every test starts its own daemon, after its helpers are running, and stops
//! it when they are done. That costs a probe load and a read of /proc per test,
//! and tests can't run in parallel, because they share the pin directory. In
//! exchange:
//!
//! - A helper's own start (the exec of `/proc/self/exe`, procspawn's socket)
//!   happens before anything is watching. The daemon learns about helpers
//!   from /proc, like about any process started before Pulsar, so their image
//!   is the real path of this binary.
//! - Every test starts with an empty ring, process table and interest map, so
//!   nothing left over from an earlier test can change its result.
//! - Every test knows how many records were lost, shed or invalid while it
//!   ran, and fails as incomplete when any were. A test without them that
//!   misses an event fails for real, never as a side effect of losses.

use std::{sync::Arc, time::Duration};

use anyhow::{Context, bail};
use pulsar_next_core::{
    CoreConfig, Pulsar,
    detector::{Detector, Interest, OnEventCtx},
    event::Event,
    module::Module,
    payload::{OssPayload, OssPayloadKind, PayloadSet},
    probe::ProcessProbe,
    processor::Stats,
    threat::{OssThreatKind, ThreatKindSet},
    tracker::Empty,
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, timeout_at},
};

use crate::{Outcome, Verdict};

/// The module of a test's probes.
pub type Probes<P> = Module<P, OssThreatKind, Empty>;

/// Not the daemon's: a start removes stale pins, which would break a
/// `pulsard-next` running on the same machine.
const PIN_DIR: &str = "/sys/fs/bpf/pulsar-next-tests";

/// How long the records of an exited helper may take to be read, unless the
/// test sets its own with [`TestDaemon::read_timeout`].
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// A daemon whose payloads are `P`: [`OssPayload`], or an extension's.
pub struct TestDaemon<P = OssPayload> {
    events: mpsc::UnboundedReceiver<Arc<Event<P>>>,
    shutdown: oneshot::Sender<()>,
    running: JoinHandle<anyhow::Result<Stats>>,
    read_timeout: Duration,
}

/// What the daemon produced while a test ran.
pub struct Recording<P = OssPayload> {
    pub events: Vec<Arc<Event<P>>>,
    pub stats: Stats,
}

impl<P> Recording<P> {
    /// The outcome of a test that found `verdict` on these events.
    pub fn outcome(&self, verdict: Verdict) -> Outcome {
        Outcome {
            verdict,
            lost: self.stats.lost,
            shed: self.stats.shed.total(),
            missed: self.stats.missed,
            invalid: self.stats.invalid,
        }
    }
}

impl TestDaemon {
    /// With the OSS probes and the default configuration. Returns once the
    /// probes are attached and /proc was read.
    pub async fn start() -> anyhow::Result<Self> {
        Self::start_configured(|_| {}).await
    }

    /// With the OSS probes and the configuration `configure` makes of the
    /// default.
    pub async fn start_configured(configure: impl FnOnce(&mut CoreConfig)) -> anyhow::Result<Self> {
        Self::start_with(configure, |probes| probes.probe(ProcessProbe)).await
    }
}

impl<P: PayloadSet> TestDaemon<P> {
    /// With the configuration `configure` makes of the default, and the
    /// probes `probes` adds to a module of their own. Returns once they are
    /// attached and /proc was read. The daemon has the OSS threat kinds:
    /// probes never see them.
    pub async fn start_with(
        configure: impl FnOnce(&mut CoreConfig),
        probes: impl FnOnce(Probes<P>) -> Probes<P>,
    ) -> anyhow::Result<Self> {
        let mut config = CoreConfig::default();
        config.loader.pin_dir = PIN_DIR.into();
        // Helpers run this binary, which is the daemon's own.
        config.filtering.ignore_self = false;
        configure(&mut config);
        let (collected, events) = mpsc::unbounded_channel();
        let running = Pulsar::builder(config)
            .module(probes(Module::new("probes")))
            .module(Module::new("collector").detector(Collector(collected)))
            .build()
            .await
            .context("starting the daemon")?;
        let (shutdown, stop) = oneshot::channel();
        let running = tokio::spawn(running.with_graceful_shutdown(async {
            stop.await.ok();
        }));
        Ok(Self {
            events,
            shutdown,
            running,
            read_timeout: DEFAULT_READ_TIMEOUT,
        })
    }

    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Stops the daemon now, and returns every event read until then. Records
    /// still in the ring are not read.
    pub async fn stop(mut self) -> anyhow::Result<Recording<P>> {
        self.shutdown.send(()).ok();
        let stats = self.running.await??;
        let mut events = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            events.push(event);
        }
        Ok(Recording { events, stats })
    }

    /// Stops the daemon once the exit of `pid` was read, and returns every
    /// event read until then. The ring keeps the order records were written
    /// in, so everything written before that exit was read too.
    pub async fn stop_after_exit(mut self, pid: u32) -> anyhow::Result<Recording<P>> {
        let deadline = Instant::now() + self.read_timeout;
        let mut events = Vec::new();
        let missing = loop {
            match timeout_at(deadline, self.events.recv()).await {
                Err(_) => break Some(format!("no exit of {pid} within {:?}", self.read_timeout)),
                Ok(None) => break Some("the daemon stopped".to_owned()),
                Ok(Some(event)) => {
                    let exited = event.payload.kind() == OssPayloadKind::Exit.into()
                        && subject_pid(&event) == Some(pid);
                    events.push(event);
                    if exited {
                        break None;
                    }
                }
            }
        };
        self.shutdown.send(()).ok();
        let stats = self.running.await??;
        // The exit may be one of the records lost, never written or invalid:
        // the test then fails as incomplete, not as broken.
        if let Some(missing) = missing
            && stats.lost == 0
            && stats.missed == 0
            && stats.invalid == 0
        {
            bail!(missing);
        }
        Ok(Recording { events, stats })
    }
}

pub fn subject_pid<P>(event: &Event<P>) -> Option<u32> {
    event.header.subject.as_ref().map(|subject| subject.pid)
}

/// Hands every event to the test. The channel is unbounded, so the collector
/// neither blocks the processor nor drops events.
struct Collector<P>(mpsc::UnboundedSender<Arc<Event<P>>>);

impl<P: PayloadSet, T: ThreatKindSet> Detector<P, T> for Collector<P> {
    fn name(&self) -> &'static str {
        "test-collector"
    }

    fn interest(&self) -> Interest<P::Kind> {
        Interest::All
    }

    fn on_event(&mut self, cx: &mut OnEventCtx<'_, P, T>) {
        // Fails only once the test stopped reading.
        self.0.send(Arc::clone(cx.event())).ok();
    }
}

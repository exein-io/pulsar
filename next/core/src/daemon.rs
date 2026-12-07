//! Composing and running Pulsar: probes, detectors and reporters around one
//! processor.

use std::{
    future::{self, Future, IntoFuture},
    marker::PhantomData,
    os::unix::ffi::OsStringExt,
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use anyhow::Context;
use bpf_filtering::{
    config::{Config as FilteringConfig, Rule},
    maps::{Image, RuleMap},
};
use pulsar_next_bpf::{
    loader::{LoadedProbe, Loader, LoaderConfig},
    ring::{LossCounters, Ring, Shed},
};
use tokio::{
    sync::{broadcast, mpsc, oneshot},
    task::JoinHandle,
};

use crate::{
    payload::PayloadSet,
    probe::Probe,
    processor::{Detector, Input, Processor, Reporter, Stats, Tapped},
    seed,
    table::TableConfig,
    threat::{Threat, ThreatKindSet},
};

/// How often the records shed by the probes are counted into the stream.
const SHED_COUNT_PERIOD: Duration = Duration::from_secs(1);

#[derive(Clone, Debug)]
pub struct CoreConfig {
    pub loader: LoaderConfig,
    pub filtering: FilteringConfig,
    pub table: TableConfig,
    /// Records between the ring and the processor.
    pub input_queue: usize,
    /// Threats waiting for each reporter; the oldest is dropped when full.
    pub threat_queue: usize,
    pub tap_queue: usize,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            loader: LoaderConfig::default(),
            filtering: FilteringConfig::default(),
            table: TableConfig::default(),
            input_queue: 4096,
            threat_queue: 1024,
            tap_queue: 1024,
        }
    }
}

pub struct Pulsar<P, T>(PhantomData<(P, T)>);

impl<P: PayloadSet, T: ThreatKindSet> Pulsar<P, T> {
    pub fn builder(config: CoreConfig) -> PulsarBuilder<P, T> {
        PulsarBuilder {
            config,
            probes: Vec::new(),
            detectors: Vec::new(),
            reporters: Vec::new(),
        }
    }
}

type StartReporter<P, T> =
    Box<dyn FnOnce(broadcast::Receiver<Arc<Threat<P, T>>>) -> JoinHandle<()> + Send>;

pub struct PulsarBuilder<P, T> {
    config: CoreConfig,
    probes: Vec<Box<dyn Probe<P>>>,
    detectors: Vec<Box<dyn Detector<P, T>>>,
    reporters: Vec<StartReporter<P, T>>,
}

impl<P: PayloadSet, T: ThreatKindSet> PulsarBuilder<P, T> {
    pub fn probe(mut self, probe: impl Probe<P>) -> Self {
        self.probes.push(Box::new(probe));
        self
    }

    pub fn detector(mut self, detector: impl Detector<P, T>) -> Self {
        self.detectors.push(Box::new(detector));
        self
    }

    pub fn reporter(mut self, reporter: impl Reporter<P, T>) -> Self {
        self.reporters.push(Box::new(|threats| {
            tokio::spawn(run_reporter(reporter, threats))
        }));
        self
    }

    /// Starts everything, in an order that loses nothing at start:
    ///
    /// 1. Remove stale pins and load every object; the first creates the ring.
    /// 2. Start reading the ring and the processor.
    /// 3. Install the image rules, with Pulsar itself ignored.
    /// 4. Attach the lifecycle probes.
    /// 5. Read /proc into the interest map and the process table; the stream
    ///    already knows the processes started since step 4.
    /// 6. Attach the other probes, then start the reporters.
    pub async fn build(mut self) -> anyhow::Result<Running<P, T>> {
        // Lifecycle probes first: they must be attached before /proc is read.
        self.probes.sort_by_key(|probe| !probe.reports_lifecycle());
        let config = self.config;

        let mut loader = Loader::new(config.loader.clone())?;
        let mut loaded = Vec::new();
        let (tap, _) = broadcast::channel(config.tap_queue);
        let mut processor = Processor::new(config.table.clone(), tap.clone());
        for probe in self.probes {
            let object = loader.load(probe.spec())?;
            let lifecycle = probe.reports_lifecycle();
            processor.add_probe(object.producer(), probe);
            loaded.push((object, lifecycle));
        }
        for detector in self.detectors {
            processor.add_detector(detector);
        }
        let (threats, _) = broadcast::channel(config.threat_queue);
        let reporters: Vec<_> = self
            .reporters
            .into_iter()
            .map(|start| (start, threats.subscribe()))
            .collect();

        let (inputs, inputs_rx) = mpsc::channel(config.input_queue);
        let ring = Ring::open(loader.pin_dir())?;
        let counters = LossCounters::open(loader.pin_dir())?;
        let ingest = tokio::spawn(ring.run(inputs.clone()));
        let (stop_shed, stop) = oneshot::channel();
        let shed = tokio::spawn(count_shed(counters, inputs.clone(), stop));
        let processor = tokio::spawn(processor.run(inputs_rx, threats.clone()));

        let lifecycle_object = loaded
            .iter_mut()
            .find(|(_, lifecycle)| *lifecycle)
            .map(|(object, _)| object);
        let rules = match lifecycle_object {
            Some(object) => Some(install_rules(object, &config.filtering).await?),
            None => None,
        };
        for (object, _) in loaded.iter_mut().filter(|(_, lifecycle)| *lifecycle) {
            loader.attach(object)?;
        }
        let processes = tokio::task::spawn_blocking(seed::read_proc).await??;
        if let Some((object, _)) = loaded.iter_mut().find(|(_, lifecycle)| *lifecycle) {
            seed::seed_interest(object.ebpf_mut(), &config.filtering, &processes)?;
        }
        log::info!("{} running processes read from /proc", processes.len());
        inputs.send(Input::Seed(processes)).await?;
        drop(inputs);
        for (object, _) in loaded.iter_mut().filter(|(_, lifecycle)| !*lifecycle) {
            loader.attach(object)?;
        }

        let reporters = reporters
            .into_iter()
            .map(|(start, threats)| start(threats))
            .collect();
        Ok(Running {
            loader,
            _rules: rules,
            objects: loaded.into_iter().map(|(object, _)| object).collect(),
            ingest,
            shed,
            stop_shed,
            processor,
            reporters,
            tap,
        })
    }
}

/// Sends the records shed since the last count into the stream, every
/// [`SHED_COUNT_PERIOD`] and once more when `stop` completes.
async fn count_shed(
    counters: LossCounters,
    inputs: mpsc::Sender<Input>,
    mut stop: oneshot::Receiver<()>,
) {
    let mut counted = Shed::default();
    let mut period = tokio::time::interval(SHED_COUNT_PERIOD);
    loop {
        let stopping = tokio::select! {
            _ = period.tick() => false,
            _ = &mut stop => true,
        };
        let shed = match counters.shed() {
            Ok(shed) => shed,
            Err(err) => {
                log::warn!("reading the counts of shed records: {err}");
                return;
            }
        };
        if shed != counted {
            let new = shed.since(&counted);
            counted = shed;
            log::warn!(
                "the ring is filling up: {} control and {} bulk records shed",
                new.control,
                new.bulk
            );
            if inputs.send(Input::Shed(new)).await.is_err() {
                return;
            }
        }
        if stopping {
            return;
        }
    }
}

/// The returned map must outlive the programs: it is taken out of the object,
/// and the programs, loaded at attach, refer to it by its file descriptor.
async fn install_rules(
    object: &mut LoadedProbe,
    config: &FilteringConfig,
) -> anyhow::Result<RuleMap> {
    let mut rules = config.rules.clone();
    if config.ignore_self {
        let exe = tokio::fs::read_link("/proc/self/exe")
            .await
            .context("reading /proc/self/exe")?;
        rules.push(Rule {
            image: Image::try_from(exe.into_os_string().into_vec())?,
            with_children: true,
            track: false,
        });
    }
    let mut map = RuleMap::load(object.ebpf_mut(), &config.rule_map_name)?;
    map.clear()?;
    map.install(&rules)?;
    Ok(map)
}

async fn run_reporter<P: PayloadSet, T: ThreatKindSet>(
    mut reporter: impl Reporter<P, T>,
    mut threats: broadcast::Receiver<Arc<Threat<P, T>>>,
) {
    loop {
        match threats.recv().await {
            Ok(threat) => {
                if let Err(err) = reporter.report(threat).await {
                    log::warn!("{}: {err}", reporter.name());
                }
            }
            Err(broadcast::error::RecvError::Lagged(dropped)) => {
                log::warn!("{}: {dropped} threats dropped", reporter.name());
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

pub struct Running<P, T> {
    loader: Loader,
    _rules: Option<RuleMap>,
    objects: Vec<LoadedProbe>,
    ingest: JoinHandle<std::io::Result<()>>,
    shed: JoinHandle<()>,
    stop_shed: oneshot::Sender<()>,
    processor: JoinHandle<Stats>,
    reporters: Vec<JoinHandle<()>>,
    tap: broadcast::Sender<Tapped<P, T>>,
}

impl<P: PayloadSet, T: ThreatKindSet> Running<P, T> {
    /// Every event and threat, for observers that may lose some.
    pub fn tap(&self) -> broadcast::Receiver<Tapped<P, T>> {
        self.tap.subscribe()
    }

    /// Runs until `signal` completes, then detaches the probes and lets the
    /// processor and the reporters finish what they have. Stops earlier, with
    /// an error, when the pipeline can't go on: reading the ring failed, or
    /// the processor panicked.
    pub async fn with_graceful_shutdown(
        self,
        signal: impl Future<Output = ()>,
    ) -> anyhow::Result<Stats> {
        let Self {
            loader,
            objects,
            mut ingest,
            shed,
            stop_shed,
            mut processor,
            reporters,
            ..
        } = self;
        // Neither task ends by itself unless something failed: the reader
        // ends when reading fails or the processor is gone, and the processor,
        // whose inputs are held by the reader and the shed counter, only when
        // it panics.
        let mut read = None;
        let mut processed = None;
        tokio::select! {
            () = signal => {}
            result = &mut ingest => read = Some(result),
            result = &mut processor => processed = Some(result),
        }
        drop(objects);
        // No probe sheds any more: the last count is final.
        stop_shed.send(()).ok();
        if let Err(err) = shed.await {
            log::warn!("counting shed records: {err}");
        }
        // Reading stops; the processor drains its queue and returns.
        let read = match read {
            Some(read) => read,
            None => {
                ingest.abort();
                ingest.await
            }
        };
        let stats = match processed {
            Some(stats) => stats,
            None => processor.await,
        }
        .context("running the processor")?;
        for reporter in reporters {
            reporter.await?;
        }
        if let Err(err) = loader.remove_pins() {
            log::warn!("removing pins: {err}");
        }
        match read {
            Ok(read) => read.context("reading the ring")?,
            Err(err) if err.is_cancelled() => {}
            Err(err) => return Err(anyhow::Error::new(err).context("reading the ring")),
        }
        Ok(stats)
    }
}

/// Runs with no shutdown signal: until the pipeline can't go on.
impl<P: PayloadSet, T: ThreatKindSet> IntoFuture for Running<P, T> {
    type Output = anyhow::Result<Stats>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.with_graceful_shutdown(future::pending()))
    }
}

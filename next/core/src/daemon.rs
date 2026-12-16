//! Composing and running Pulsar: modules of probes, detectors and reporters,
//! and a tracker, around one processor.

use std::{
    future::{self, Future, IntoFuture},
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
    loader::{LoadedProbe, Loader, LoaderConfig, ProbeSpec},
    misses::Misses,
    ring::{LossCounters, Ring, Shed},
};
use tokio::{
    sync::{broadcast, mpsc, oneshot},
    task::JoinHandle,
};

use crate::{
    module::{Module, check_names},
    observer::{ModuleParts, Observer, Parts, ProbeStatus},
    payload::{OssPayload, PayloadSet},
    processor::{Count, Input, Processor, Reporter, Stats},
    seed,
    table::TableConfig,
    threat::{OssThreatKind, Threat, ThreatKindSet},
    tracker::{Empty, NoTracker, Tracked, Tracker},
};

/// How often the records shed by the probes, and the runs the kernel
/// skipped, are counted into the stream.
const LOSS_COUNT_PERIOD: Duration = Duration::from_secs(1);

/// How Pulsar's core runs.
#[derive(Clone, Debug)]
pub struct CoreConfig {
    /// How the probes are loaded.
    pub loader: LoaderConfig,
    /// Which processes the probes watch.
    pub filtering: FilteringConfig,
    /// How the process table behaves.
    pub table: TableConfig,
    /// Records between the ring and the processor.
    pub input_queue: usize,
    /// Threats waiting for each reporter, and for each observer of the
    /// threats; the oldest is dropped when full.
    pub threat_queue: usize,
    /// Events and threats waiting for each observer of the tap; the oldest
    /// is dropped when full.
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

/// Pulsar before it starts: made by [`Pulsar::builder`] or
/// [`Pulsar::builder_with`], started by [`PulsarBuilder::build`].
pub struct PulsarBuilder<P, T, K: Tracker<P>> {
    /// How the core runs.
    config: CoreConfig,
    /// The tracker, shared with the detectors through [`Tracked`].
    tracker: Arc<K>,
    /// The modules, in the order they were added.
    modules: Vec<Module<P, T, K::Ctx>>,
}

impl<P: PayloadSet, T: ThreatKindSet, K: Tracker<P>> PulsarBuilder<P, T, K> {
    /// Adds a module after the others. Its detectors are called after those
    /// of the modules before it.
    pub fn module(mut self, module: Module<P, T, K::Ctx>) -> Self {
        self.modules.push(module);
        self
    }

    /// Adds a module that the configuration turns off. It has no parts, but
    /// no other module can take its name.
    pub fn disabled_module(mut self, name: &'static str) -> Self {
        self.modules.push(Module::disabled(name));
        self
    }

    /// The tracker, for detectors to read. See [`Tracked`].
    pub fn tracked(&self) -> Tracked<K> {
        Tracked::new(Arc::clone(&self.tracker))
    }

    /// Starts everything, in an order that loses nothing at start. Fails when
    /// two modules have the same name, or two of their probes, detectors or
    /// reporters do (see [`module`](crate::module)).
    ///
    /// 1. Remove stale pins and load every object; the first creates the ring.
    /// 2. Start reading the ring and the processor.
    /// 3. Install the image rules, with Pulsar itself ignored.
    /// 4. Attach the lifecycle probes.
    /// 5. Read the running processes into the interest map and the process
    ///    table, with the process probe's iterator (or from /proc on kernels
    ///    without BTF); the stream already knows the processes started since
    ///    step 4.
    /// 6. Attach the other probes, then start the reporters.
    pub async fn build(self) -> anyhow::Result<Pulsar<P, T, K::Ctx>> {
        check_names(&self.modules)?;
        let config = self.config;
        let mut loader = Loader::new(config.loader.clone())?;
        let mut probes = Vec::new();
        let mut detectors = Vec::new();
        let mut starts = Vec::new();
        let mut modules = Vec::new();
        for module in self.modules {
            modules.push(ModuleParts {
                name: module.name,
                enabled: module.enabled,
                probes: (module.probes.iter())
                    .map(|probe| probe_status(probe.spec(), &loader))
                    .collect(),
                detectors: module
                    .detectors
                    .iter()
                    .map(|detector| detector.name())
                    .collect(),
                reporters: (module.reporters.iter())
                    .map(|reporter| (reporter.name, Arc::clone(&reporter.dropped)))
                    .collect(),
            });
            probes.extend(module.probes);
            detectors.extend(module.detectors);
            starts.extend(module.reporters.into_iter().map(|reporter| reporter.start));
        }
        // Lifecycle probes first: they must be attached before the running
        // processes are read.
        probes.sort_by_key(|probe| !probe.reports_lifecycle());

        let mut loaded = Vec::new();
        let (tap, _) = broadcast::channel(config.tap_queue);
        let mut processor = Processor::new(config.table.clone(), self.tracker, tap.clone());
        for probe in probes {
            let object = loader.load(probe.spec())?;
            let lifecycle = probe.reports_lifecycle();
            processor.add_probe(object.producer(), probe);
            loaded.push((object, lifecycle));
        }
        for detector in detectors {
            processor.add_detector(detector);
        }
        let (threats, _) = broadcast::channel(config.threat_queue);
        let reporters: Vec<_> = starts
            .into_iter()
            .map(|start| (start, threats.subscribe()))
            .collect();

        let (inputs, inputs_rx) = mpsc::channel(config.input_queue);
        let ring = Ring::open(loader.pin_dir())?;
        let counters = LossCounters::open(loader.pin_dir())?;
        let ingest = tokio::spawn(ring.run(inputs.clone()));
        let observer = Observer::new(
            tap.downgrade(),
            threats.downgrade(),
            Parts {
                btf: config.loader.btf_path.clone(),
                modules,
                counters: processor.counters(),
            },
        );
        let processor = tokio::spawn(processor.run(inputs_rx, threats.clone()));

        let lifecycle_object = loaded
            .iter_mut()
            .find(|(_, lifecycle)| *lifecycle)
            .map(|(object, _)| object);
        let rules = image_rules(&config.filtering).await?;
        let rule_map = match lifecycle_object {
            Some(object) => Some(install_rules(object, &config.filtering, &rules)?),
            None => None,
        };
        for (object, _) in loaded.iter_mut().filter(|(_, lifecycle)| *lifecycle) {
            loader.attach(object)?;
        }
        let lifecycle_object = loaded
            .iter_mut()
            .find(|(_, lifecycle)| *lifecycle)
            .map(|(object, _)| object);
        let processes = match lifecycle_object {
            Some(object) => match seed::read_processes(&loader, object) {
                Ok(processes) => {
                    seed::seed_interest(object.ebpf_mut(), &config.filtering, &rules, &processes)?;
                    processes
                }
                Err(err) => {
                    log::warn!("reading processes with an iterator: {err:#}; reading /proc");
                    let processes = tokio::task::spawn_blocking(seed::read_proc).await??;
                    seed::seed_interest(object.ebpf_mut(), &config.filtering, &rules, &processes)?;
                    processes
                }
            },
            None => tokio::task::spawn_blocking(seed::read_proc).await??,
        };
        log::info!("{} running processes read", processes.len());
        inputs.send(Input::Seed(processes)).await?;
        for (object, _) in loaded.iter_mut().filter(|(_, lifecycle)| !*lifecycle) {
            loader.attach(object)?;
        }
        // Not needed to run, so a kernel without BTF only loses what they
        // would fill.
        for (object, _) in &mut loaded {
            for (program, target) in object.fill() {
                if let Err(err) = loader.iterate(object, program, target) {
                    log::warn!("{:#}", anyhow::Error::from(err));
                }
            }
        }
        // Both are counted in the kernel since the objects were loaded, so
        // starting now loses no count.
        let misses = Misses::new(loaded.iter().map(|(object, _)| object))?;
        let (stop_losses, stop) = oneshot::channel();
        let losses = tokio::spawn(count_losses(counters, misses, inputs, stop));

        let reporters = reporters
            .into_iter()
            .map(|(start, threats)| start(threats))
            .collect();
        Ok(Pulsar {
            loader,
            _rules: rule_map,
            objects: loaded.into_iter().map(|(object, _)| object).collect(),
            ingest,
            losses,
            stop_losses,
            processor,
            reporters,
            observer,
        })
    }
}

/// The status of the probe of `spec`, once `loader` loads it: the programs
/// it attaches depend only on the kernel's features, which the loader knows.
fn probe_status(spec: &ProbeSpec, loader: &Loader) -> ProbeStatus {
    let mut hooks = Vec::new();
    for program in (spec.programs)(loader.features()) {
        if !hooks.contains(&program.kind()) {
            hooks.push(program.kind());
        }
    }
    ProbeStatus {
        name: spec.name,
        hooks,
    }
}

/// Sends the records shed and the program runs skipped since the last count
/// into the stream, every [`LOSS_COUNT_PERIOD`] and once more when `stop`
/// completes.
async fn count_losses(
    counters: LossCounters,
    misses: Misses,
    inputs: mpsc::Sender<Input>,
    mut stop: oneshot::Receiver<()>,
) {
    let mut counted = Shed::default();
    let mut missed = Vec::new();
    let mut period = tokio::time::interval(LOSS_COUNT_PERIOD);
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
        match misses.read() {
            Ok(now) => {
                let new = skipped(&missed, &now);
                missed = now;
                if !new.is_empty() {
                    let total = new.iter().map(|(_, count)| count).sum();
                    let programs: Vec<_> = new
                        .iter()
                        .map(|(index, count)| format!("{} {count}", misses.name(*index)))
                        .collect();
                    log::warn!(
                        "{total} runs of probe programs skipped, while a preempted run \
                         held them: {}",
                        programs.join(", ")
                    );
                    if inputs.send(Input::Missed(total)).await.is_err() {
                        return;
                    }
                }
            }
            Err(err) => log::warn!("reading the runs skipped by the kernel: {err}"),
        }
        if stopping {
            return;
        }
    }
}

/// The index and the count of every program that skipped runs between the
/// readings `before` and `now`. An empty `before` is a reading of zeros.
fn skipped(before: &[u64], now: &[u64]) -> Vec<(usize, u64)> {
    now.iter()
        .enumerate()
        .map(|(index, now)| (index, now - before.get(index).copied().unwrap_or(0)))
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// The image rules of `config`, with Pulsar itself ignored when it says so.
/// The probes apply them at exec, and the seeding to running processes.
async fn image_rules(config: &FilteringConfig) -> anyhow::Result<Vec<Rule>> {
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
    Ok(rules)
}

/// The returned map must outlive the programs: it is taken out of the object,
/// and the programs, loaded at attach, refer to it by its file descriptor.
fn install_rules(
    object: &mut LoadedProbe,
    config: &FilteringConfig,
    rules: &[Rule],
) -> anyhow::Result<RuleMap> {
    let mut map = RuleMap::load(object.ebpf_mut(), &config.rule_map_name)?;
    map.clear()?;
    map.install(rules)?;
    Ok(map)
}

/// Hands `reporter` the threats from `threats` until the processor is gone.
pub(crate) async fn run_reporter<P: PayloadSet, T: ThreatKindSet, C: Send + Sync + 'static>(
    mut reporter: impl Reporter<P, T, C>,
    mut threats: broadcast::Receiver<Arc<Threat<P, T, C>>>,
    dropped: Arc<Count>,
) {
    loop {
        match threats.recv().await {
            Ok(threat) => {
                if let Err(err) = reporter.report(threat).await {
                    log::warn!("{}: {err}", reporter.name());
                }
            }
            Err(broadcast::error::RecvError::Lagged(lost)) => {
                dropped.add(lost);
                log::warn!("{}: {lost} threats dropped", reporter.name());
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

/// Pulsar, running: made by [`PulsarBuilder::build`]. `C` is the context
/// its tracker attaches to threats.
pub struct Pulsar<P, T, C> {
    /// The loader of the probes, which removes their pins at the end.
    loader: Loader,
    /// The image rules, which the probes refer to.
    _rules: Option<RuleMap>,
    /// The probes' objects: dropping them detaches the probes.
    objects: Vec<LoadedProbe>,
    /// Reads the ring.
    ingest: JoinHandle<std::io::Result<()>>,
    /// Counts the records shed and the probe runs skipped.
    losses: JoinHandle<()>,
    /// Stops `losses`, after its last count.
    stop_losses: oneshot::Sender<()>,
    /// The processor.
    processor: JoinHandle<Stats>,
    /// One task per reporter.
    reporters: Vec<JoinHandle<()>>,
    /// What observers see.
    observer: Observer<P, T, C>,
}

/// Pulsar with the OSS payloads and threat kinds, and no tracker.
pub type OssPulsar = Pulsar<OssPayload, OssThreatKind, Empty>;

impl<P: PayloadSet, T: ThreatKindSet> Pulsar<P, T, Empty> {
    /// A builder for Pulsar without a tracker: its threats carry [`Empty`].
    pub fn builder(config: CoreConfig) -> PulsarBuilder<P, T, NoTracker> {
        Self::builder_with(config, NoTracker)
    }
}

impl<P: PayloadSet, T: ThreatKindSet, C> Pulsar<P, T, C> {
    /// A builder for Pulsar with `tracker`. Its threats carry the tracker's
    /// context, so the tracker comes before any reporter.
    pub fn builder_with<K: Tracker<P, Ctx = C>>(
        config: CoreConfig,
        tracker: K,
    ) -> PulsarBuilder<P, T, K> {
        PulsarBuilder {
            config,
            tracker: Arc::new(tracker),
            modules: Vec::new(),
        }
    }

    /// A view of this Pulsar while it runs: its status, events and threats.
    pub fn observer(&self) -> Observer<P, T, C> {
        self.observer.clone()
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
            losses,
            stop_losses,
            mut processor,
            reporters,
            ..
        } = self;
        // Neither task ends by itself unless something failed: the reader
        // ends when reading fails or the processor is gone, and the processor,
        // whose inputs are held by the reader and the loss counter, only when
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
        stop_losses.send(()).ok();
        if let Err(err) = losses.await {
            log::warn!("counting losses: {err}");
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
impl<P: PayloadSet, T: ThreatKindSet, C: Send + Sync + 'static> IntoFuture for Pulsar<P, T, C> {
    type Output = anyhow::Result<Stats>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.with_graceful_shutdown(future::pending()))
    }
}

#[cfg(test)]
mod tests {
    use super::skipped;

    #[test]
    fn skipped_counts_only_programs_that_missed_runs() {
        assert_eq!(skipped(&[], &[0, 2, 0]), [(1, 2)]);
        assert_eq!(skipped(&[1, 2, 0], &[1, 5, 4]), [(1, 3), (2, 4)]);
        assert!(skipped(&[1, 2], &[1, 2]).is_empty());
    }
}

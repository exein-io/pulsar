//! The processor: the one consumer of the ring. It decodes records, keeps the
//! process table, calls the tracker and the detectors, and completes their
//! threats.
//!
//! For each record, in this order:
//!
//! 1. the table applies it, and tells the tracker about every process it adds
//!    or removes;
//! 2. for each of the record's events, the tracker sees it, then every
//!    detector interested in its kind;
//! 3. each threat the detectors reported gets its subject from the table and
//!    its context from the tracker.
//!
//! The core, [`Processor::process`], is synchronous and never blocks.
//! [`Processor::run`] drives it from a tokio channel; embedders can call
//! `process` themselves.

use std::{
    collections::HashMap,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::SystemTime,
};

use pulsar_next_bpf::{
    ProducerId,
    ring::{LossCursor, Record, Shed},
};
use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

#[cfg(doc)]
use crate::tracker::Tracked;
use crate::{
    detector::{Detector, Found, KindFilter, OnEventCtx},
    event::{Event, Header, Subject},
    payload::PayloadSet,
    probe::{Decoded, Probe},
    seed::SeedProcess,
    table::{ProcessTable, TableConfig},
    threat::{Threat, ThreatKindSet},
    time::boot_to_system,
    tracker::{Tracker, track},
};

/// What the processor consumes, in stream order.
pub enum Input {
    /// A record read from the ring.
    Record(Record),
    /// Processes running at start, placed where reading them finished.
    Seed(Vec<SeedProcess>),
    /// Records the probes shed since the last count, about here in the
    /// stream: they are counted every second or so.
    Shed(Shed),
    /// Runs of probe programs the kernel skipped since the last count, so
    /// their records were never written. Counted like shed records.
    Missed(u64),
}

impl From<Record> for Input {
    fn from(record: Record) -> Self {
        Input::Record(record)
    }
}

/// What a reporter returns when it fails to report a threat.
pub type ReportError = Box<dyn std::error::Error + Send + Sync>;

/// Receives threats on its own task, from a queue that drops the oldest
/// threat when the reporter falls behind. `C` is the context the build's
/// tracker attaches to threats.
pub trait Reporter<P: PayloadSet, T: ThreatKindSet, C>: Send + 'static {
    /// Its name, for the logs.
    fn name(&self) -> &'static str;

    /// Reports one threat. An error is logged, and the next threat comes
    /// anyway.
    fn report(
        &mut self,
        threat: Arc<Threat<P, T, C>>,
    ) -> impl Future<Output = Result<(), ReportError>> + Send;
}

/// Everything the processor produced, for the tap. Lossy.
pub enum Tapped<P, T, C> {
    /// An event, after the detectors saw it.
    Event(Arc<Event<P>>),
    /// A threat.
    Threat(Arc<Threat<P, T, C>>),
}

// Written out: a derive would require every parameter to be `Clone`.
impl<P, T, C> Clone for Tapped<P, T, C> {
    fn clone(&self) -> Self {
        match self {
            Self::Event(event) => Self::Event(Arc::clone(event)),
            Self::Threat(threat) => Self::Threat(Arc::clone(threat)),
        }
    }
}

/// Counts since start.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    /// Records read from the ring.
    pub records: u64,
    /// Records that failed validation or decoding.
    pub invalid: u64,
    /// Records of a producer no probe decodes.
    pub unknown_producer: u64,
    /// Records lost in the kernel, seen as jumps of the header's counter.
    pub lost: u64,
    /// Records the probes shed, per class.
    pub shed: Shed,
    /// Runs of probe programs the kernel skipped (`recursion_misses`).
    pub missed: u64,
    /// Threats built.
    pub threats: u64,
}

/// [`Stats`] as the processor counts them: readable while it runs.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) records: Count,
    pub(crate) invalid: Count,
    pub(crate) unknown_producer: Count,
    pub(crate) lost: Count,
    pub(crate) shed_control: Count,
    pub(crate) shed_bulk: Count,
    pub(crate) missed: Count,
    pub(crate) threats: Count,
}

impl Counters {
    /// The counts so far.
    pub(crate) fn stats(&self) -> Stats {
        Stats {
            records: self.records.get(),
            invalid: self.invalid.get(),
            unknown_producer: self.unknown_producer.get(),
            lost: self.lost.get(),
            shed: Shed {
                control: self.shed_control.get(),
                bulk: self.shed_bulk.get(),
            },
            missed: self.missed.get(),
            threats: self.threats.get(),
        }
    }
}

/// A count that any task can add to and read.
///
/// A u64 can't overflow here: the processor handles less than a million
/// records a second, and at a million additions a second a u64 lasts more
/// than 500,000 years. A count is atomic only to be read from other tasks,
/// so it is added to and read with `Relaxed`: it orders no other memory.
#[derive(Debug, Default)]
pub(crate) struct Count(AtomicU64);

impl Count {
    /// Adds `n`.
    pub(crate) fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    /// The count. It may miss the latest additions of other tasks.
    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// A detector with the filter of its [`Interest`](crate::detector::Interest).
type FilteredDetector<P, T> = (KindFilter<<P as PayloadSet>::Kind>, Box<dyn Detector<P, T>>);

/// The one consumer of the ring. See the [module documentation](self).
pub struct Processor<P: PayloadSet, T, K: Tracker<P>> {
    /// The probes, by the producer of their records.
    probes: HashMap<ProducerId, Box<dyn Probe<P>>>,
    /// The detectors, in the order they were added.
    detectors: Vec<FilteredDetector<P, T>>,
    /// What the processor knows about each process.
    table: ProcessTable,
    /// The build's tracker. Detectors get it as a [`Tracked`].
    tracker: Arc<K>,
    /// Finds the records lost in the kernel.
    cursor: LossCursor,
    /// Where every event and threat goes, for observers.
    tap: broadcast::Sender<Tapped<P, T, K::Ctx>>,
    /// The record being processed, decoded. Kept to reuse its allocations.
    decoded: Decoded<P>,
    /// What detectors reported about the record being processed.
    found: Vec<Found<P, T>>,
    /// Counts since start, readable while the processor runs.
    counters: Arc<Counters>,
}

impl<P: PayloadSet, T: ThreatKindSet, K: Tracker<P>> Processor<P, T, K> {
    /// A processor with no probes and no detectors yet.
    pub fn new(
        table: TableConfig,
        tracker: Arc<K>,
        tap: broadcast::Sender<Tapped<P, T, K::Ctx>>,
    ) -> Self {
        Self {
            probes: HashMap::new(),
            detectors: Vec::new(),
            table: ProcessTable::new(table),
            tracker,
            cursor: LossCursor::default(),
            tap,
            decoded: Decoded::default(),
            found: Vec::new(),
            counters: Arc::default(),
        }
    }

    /// Records from `producer` are decoded by `probe`.
    pub fn add_probe(&mut self, producer: ProducerId, probe: Box<dyn Probe<P>>) {
        self.probes.insert(producer, probe);
    }

    /// Adds a detector after the others.
    pub fn add_detector(&mut self, detector: Box<dyn Detector<P, T>>) {
        self.detectors
            .push((detector.interest().filter(), detector));
    }

    /// What the processor knows about each process.
    pub fn table(&self) -> &ProcessTable {
        &self.table
    }

    /// Counts since start.
    pub fn stats(&self) -> Stats {
        self.counters.stats()
    }

    /// The counts, for reading while the processor runs.
    pub(crate) fn counters(&self) -> Arc<Counters> {
        Arc::clone(&self.counters)
    }

    /// Processes one input and appends the threats it caused to `threats`.
    pub fn process(&mut self, input: Input, threats: &mut Vec<Arc<Threat<P, T, K::Ctx>>>) {
        match input {
            Input::Record(record) => self.record(&record, threats),
            Input::Seed(processes) => self.table.seed(processes, &*self.tracker),
            Input::Shed(shed) => {
                self.counters.shed_control.add(shed.control);
                self.counters.shed_bulk.add(shed.bulk);
                self.tracker.on_loss(shed.total());
            }
            Input::Missed(missed) => {
                self.counters.missed.add(missed);
                self.tracker.on_loss(missed);
            }
        }
    }

    /// Processes inputs until `inputs` closes, sending threats to `threats`.
    pub async fn run(
        mut self,
        mut inputs: mpsc::Receiver<Input>,
        threats: broadcast::Sender<Arc<Threat<P, T, K::Ctx>>>,
    ) -> Stats {
        let mut found = Vec::new();
        while let Some(input) = inputs.recv().await {
            self.process(input, &mut found);
            for threat in found.drain(..) {
                // No receiver means no reporter: nothing to do.
                let _ = threats.send(threat);
            }
        }
        self.counters.stats()
    }

    /// Decodes `record` into `self.decoded`, then handles it.
    fn record(&mut self, record: &Record, threats: &mut Vec<Arc<Threat<P, T, K::Ctx>>>) {
        self.counters.records.add(1);
        let view = match record.view() {
            Ok(view) => view,
            Err(err) => {
                self.counters.invalid.add(1);
                log::debug!("invalid record: {err}");
                return;
            }
        };
        let lost = self.cursor.advance(view.header());
        if lost > 0 {
            self.counters.lost.add(u64::from(lost));
            self.tracker.on_loss(u64::from(lost));
        }
        let Some(probe) = self.probes.get(&view.producer()) else {
            self.counters.unknown_producer.add(1);
            return;
        };
        self.decoded.clear();
        if let Err(err) = probe.decode(&view, &mut self.decoded) {
            self.counters.invalid.add(1);
            log::debug!("{}: {err}", probe.spec().name);
            return;
        }

        let raw = view.header();
        let header = Header {
            timestamp: boot_to_system(raw.timestamp),
            source: probe.spec().name,
            subject: view.subject().map(Subject::from),
            image: None,
            container: None,
            fork_time: None,
        };
        self.handle(header, raw.timestamp, threats);
    }

    /// Handles the record in `self.decoded`, whose header is `header` before
    /// enrichment, and whose boot-clock time is `timestamp`. Steps 1 to 3 of
    /// the [module documentation](self).
    fn handle(
        &mut self,
        mut header: Header,
        timestamp: u64,
        threats: &mut Vec<Arc<Threat<P, T, K::Ctx>>>,
    ) {
        if let (Some(lifecycle), Some(subject)) = (&self.decoded.lifecycle, &header.subject) {
            self.table
                .apply(subject, timestamp, lifecycle, &*self.tracker);
        }
        self.table.enrich(&mut header, &*self.tracker);

        for payload in self.decoded.payloads.drain(..) {
            let event = Arc::new(Event {
                header: header.clone(),
                payload,
            });
            let seen = track(&*self.tracker, &event, &self.table);
            let kind = event.payload.kind();
            for (filter, detector) in &mut self.detectors {
                if !filter.wants(kind) {
                    continue;
                }
                let mut cx = OnEventCtx::new(seen, &self.table, detector.name(), &mut self.found);
                detector.on_event(&mut cx);
            }
            let _ = self.tap.send(Tapped::Event(event));
        }

        for found in self.found.drain(..) {
            let threat = Arc::new(Threat {
                id: Uuid::now_v7(),
                detector: found.detector,
                kind: found.kind,
                description: found.description,
                event: found.event,
                subject: found
                    .process
                    .map(|id| self.table.snapshot(id))
                    .unwrap_or_default(),
                context: self.tracker.context(found.process),
                timestamp: SystemTime::now(),
            });
            self.counters.threats.add(1);
            let _ = self.tap.send(Tapped::Threat(Arc::clone(&threat)));
            threats.push(threat);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::{
        detector::Interest,
        payload::OssPayload,
        table::Lifecycle,
        threat::{Category, OssThreatKind, RuleThreat, Severity},
        tracker::{TableChange, Tracked},
    };

    /// Writes down each of its calls, and what detectors tell it.
    #[derive(Default)]
    struct Log(Mutex<Vec<String>>);

    impl Log {
        fn push(&self, entry: String) {
            self.0.lock().unwrap().push(entry);
        }

        fn take(&self) -> Vec<String> {
            std::mem::take(&mut self.0.lock().unwrap())
        }
    }

    impl Tracker<OssPayload> for Log {
        /// The log until the threat was built.
        type Ctx = Vec<String>;

        fn on_change(&self, change: &TableChange, _: &ProcessTable) {
            self.push(match change {
                TableChange::Added { id, forked, .. } => format!("added {} {forked}", id.pid),
                TableChange::Removed { id } => format!("removed {}", id.pid),
            });
        }

        fn on_event(&self, event: &Arc<Event<OssPayload>>, _: &ProcessTable) {
            self.push(format!("event {}", pid(event)));
        }

        fn on_loss(&self, records: u64) {
            self.push(format!("lost {records}"));
        }

        fn context(&self, process: Option<crate::event::ProcessId>) -> Vec<String> {
            self.push(format!("context {}", process.unwrap().pid));
            self.0.lock().unwrap().clone()
        }
    }

    /// Writes into the log through the tracker, and reports every event.
    struct Reporting(Tracked<Log>);

    impl Detector<OssPayload, OssThreatKind> for Reporting {
        fn name(&self) -> &'static str {
            "reporting"
        }

        fn interest(&self) -> Interest<crate::payload::OssPayloadKind> {
            Interest::All
        }

        fn on_event(&mut self, cx: &mut OnEventCtx<'_, OssPayload, OssThreatKind>) {
            let pid = pid(cx.event());
            self.0.get(cx).push(format!("detector {pid}"));
            let threat = RuleThreat {
                rule: "test".to_string(),
                category: Category::Generic,
                severity: Severity::Low,
            };
            cx.report(threat, "test");
        }
    }

    fn pid(event: &Event<OssPayload>) -> u32 {
        event.header.subject.as_ref().unwrap().pid
    }

    /// The subject of a process whose start time is its pid, in seconds.
    fn subject(pid: u32, ppid: u32) -> Subject {
        Subject {
            pid,
            ppid,
            uid: 0,
            gid: 0,
            start_time: u64::from(pid) * 1_000_000_000,
            exec_id: 0,
            cgroup_id: 0,
        }
    }

    fn processor() -> Processor<OssPayload, OssThreatKind, Log> {
        let (tap, _) = broadcast::channel(16);
        let mut processor: Processor<OssPayload, OssThreatKind, Log> =
            Processor::new(TableConfig::default(), Arc::default(), tap);
        let tracked = Tracked::new(Arc::clone(&processor.tracker));
        processor.add_detector(Box::new(Reporting(tracked)));
        processor
    }

    /// Handles a fork record of `pid` from `ppid`, at boot-clock time
    /// `timestamp`.
    fn fork(
        processor: &mut Processor<OssPayload, OssThreatKind, Log>,
        pid: u32,
        ppid: u32,
        timestamp: u64,
    ) -> Vec<Arc<Threat<OssPayload, OssThreatKind, Vec<String>>>> {
        processor.decoded.clear();
        processor.decoded.lifecycle = Some(Lifecycle::Fork { membership: None });
        processor.decoded.payloads.push(OssPayload::Fork {
            ppid,
            uid: 0,
            gid: 0,
        });
        let header = Header {
            timestamp: SystemTime::UNIX_EPOCH,
            source: "test",
            subject: Some(subject(pid, ppid)),
            image: None,
            container: None,
            fork_time: None,
        };
        let mut threats = Vec::new();
        processor.handle(header, timestamp, &mut threats);
        threats
    }

    #[test]
    fn the_tracker_sees_a_record_before_the_detectors_and_the_threats() {
        let mut processor = processor();
        let init = SeedProcess {
            pid: 1,
            ppid: 0,
            start_time: 1_000_000_000,
            exact_start: true,
            uid: 0,
            gid: 0,
            image: None,
            membership: None,
        };
        processor.process(Input::Seed(vec![init]), &mut Vec::new());
        let threats = fork(&mut processor, 10, 1, 0);
        let order = [
            "added 1 false",
            "added 10 true",
            "event 10",
            "detector 10",
            "context 10",
        ];
        assert_eq!(threats.len(), 1);
        assert_eq!(threats[0].context, order);
        assert_eq!(threats[0].subject.pid, Some(10));
    }

    #[test]
    fn the_tracker_hears_of_losses() {
        let mut processor = processor();
        processor.process(Input::Missed(2), &mut Vec::new());
        assert_eq!(processor.tracker.take(), ["lost 2"]);
    }
}

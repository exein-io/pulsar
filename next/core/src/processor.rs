//! The processor: the one consumer of the ring. It decodes records, keeps the
//! process table, runs detectors and completes their threats.
//!
//! The core, [`Processor::process`], is synchronous and never blocks.
//! [`Processor::run`] drives it from a tokio channel; embedders and tests can
//! call `process` themselves.

use std::{collections::HashMap, future::Future, sync::Arc, time::SystemTime};

use pulsar_next_bpf::{
    ProducerId,
    ring::{LossCursor, Record, Shed},
};
use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

use crate::{
    detector::{Detector, Found, KindFilter, OnEventCtx},
    event::{Event, Header, Subject},
    payload::PayloadSet,
    probe::{Decoded, Probe},
    seed::SeedProcess,
    table::{ProcessTable, TableConfig},
    threat::{Threat, ThreatKindSet},
    time::boot_to_system,
};

/// What the processor consumes, in stream order.
pub enum Input {
    Record(Record),
    /// Processes read from /proc at start, placed where the reading finished.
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

pub type ReportError = Box<dyn std::error::Error + Send + Sync>;

/// Receives threats on its own task, from a queue that drops the oldest
/// threat when the reporter falls behind.
pub trait Reporter<P: PayloadSet, T: ThreatKindSet>: Send + 'static {
    fn name(&self) -> &'static str;

    fn report(
        &mut self,
        threat: Arc<Threat<P, T>>,
    ) -> impl Future<Output = Result<(), ReportError>> + Send;
}

/// Everything the processor produced, for the tap. Lossy.
#[derive(Clone)]
pub enum Tapped<P, T> {
    Event(Arc<Event<P>>),
    Threat(Arc<Threat<P, T>>),
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub records: u64,
    /// Records that failed validation or decoding.
    pub invalid: u64,
    pub unknown_producer: u64,
    /// Records lost in the kernel, seen as jumps of the header's counter.
    pub lost: u64,
    /// Records the probes shed, per class.
    pub shed: Shed,
    /// Runs of probe programs the kernel skipped (`recursion_misses`).
    pub missed: u64,
    pub threats: u64,
}

/// A detector with the filter of its [`Interest`](crate::detector::Interest).
type FilteredDetector<P, T> = (KindFilter<<P as PayloadSet>::Kind>, Box<dyn Detector<P, T>>);

pub struct Processor<P: PayloadSet, T> {
    probes: HashMap<ProducerId, Box<dyn Probe<P>>>,
    detectors: Vec<FilteredDetector<P, T>>,
    table: ProcessTable<P>,
    cursor: LossCursor,
    tap: broadcast::Sender<Tapped<P, T>>,
    decoded: Decoded<P>,
    found: Vec<Found<P, T>>,
    stats: Stats,
}

impl<P: PayloadSet, T: ThreatKindSet> Processor<P, T> {
    pub fn new(table: TableConfig, tap: broadcast::Sender<Tapped<P, T>>) -> Self {
        Self {
            probes: HashMap::new(),
            detectors: Vec::new(),
            table: ProcessTable::new(table),
            cursor: LossCursor::default(),
            tap,
            decoded: Decoded::default(),
            found: Vec::new(),
            stats: Stats::default(),
        }
    }

    /// Records from `producer` are decoded by `probe`.
    pub fn add_probe(&mut self, producer: ProducerId, probe: Box<dyn Probe<P>>) {
        self.probes.insert(producer, probe);
    }

    pub fn add_detector(&mut self, detector: Box<dyn Detector<P, T>>) {
        self.detectors.push((detector.interest().filter(), detector));
    }

    pub fn table(&self) -> &ProcessTable<P> {
        &self.table
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// Processes one input and appends the threats it caused to `threats`.
    pub fn process(&mut self, input: Input, threats: &mut Vec<Arc<Threat<P, T>>>) {
        match input {
            Input::Record(record) => self.record(&record, threats),
            Input::Seed(processes) => self.table.seed(processes),
            Input::Shed(shed) => {
                self.stats.shed += shed;
                self.table.note_loss(shed.total());
            }
            Input::Missed(missed) => {
                self.stats.missed += missed;
                self.table.note_loss(missed);
            }
        }
    }

    /// Processes inputs until `inputs` closes, sending threats to `threats`.
    pub async fn run(
        mut self,
        mut inputs: mpsc::Receiver<Input>,
        threats: broadcast::Sender<Arc<Threat<P, T>>>,
    ) -> Stats {
        let mut found = Vec::new();
        while let Some(input) = inputs.recv().await {
            self.process(input, &mut found);
            for threat in found.drain(..) {
                // No receiver means no reporter: nothing to do.
                let _ = threats.send(threat);
            }
        }
        self.stats
    }

    fn record(&mut self, record: &Record, threats: &mut Vec<Arc<Threat<P, T>>>) {
        self.stats.records += 1;
        let view = match record.view() {
            Ok(view) => view,
            Err(err) => {
                self.stats.invalid += 1;
                log::debug!("invalid record: {err}");
                return;
            }
        };
        let lost = self.cursor.advance(view.header());
        if lost > 0 {
            self.stats.lost += u64::from(lost);
            self.table.note_loss(u64::from(lost));
        }
        let Some(probe) = self.probes.get(&view.producer()) else {
            self.stats.unknown_producer += 1;
            return;
        };
        self.decoded.clear();
        if let Err(err) = probe.decode(&view, &mut self.decoded) {
            self.stats.invalid += 1;
            log::debug!("{}: {err}", probe.spec().name);
            return;
        }

        let raw = view.header();
        let mut header = Header {
            timestamp: boot_to_system(raw.timestamp),
            source: probe.spec().name,
            subject: view.subject().map(Subject::from),
            image: None,
            container: None,
            fork_time: None,
        };
        if let (Some(lifecycle), Some(subject)) = (&self.decoded.lifecycle, &header.subject) {
            self.table.apply(subject, raw.timestamp, lifecycle);
        }
        self.table.enrich(&mut header);

        for payload in self.decoded.payloads.drain(..) {
            let event = Arc::new(Event {
                header: header.clone(),
                payload,
            });
            self.table.remember(&event);
            let kind = event.payload.kind();
            for (filter, detector) in &mut self.detectors {
                if !filter.wants(kind) {
                    continue;
                }
                let mut cx = OnEventCtx::new(&self.table, &event, detector.name(), &mut self.found);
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
                lineage: found
                    .process
                    .map(|id| self.table.lineage(id))
                    .unwrap_or_default(),
                timestamp: SystemTime::now(),
            });
            self.stats.threats += 1;
            let _ = self.tap.send(Tapped::Threat(Arc::clone(&threat)));
            threats.push(threat);
        }
    }
}

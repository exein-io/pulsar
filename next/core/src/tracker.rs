//! Trackers: state a build keeps about processes, next to the process table.
//!
//! The process table knows what records say about each process: its parent,
//! image, credentials and container. A build that needs more, such as a count
//! or a score per process, keeps it in a [`Tracker`]. The processor calls the
//! tracker in stream order, on its own task:
//!
//! 1. [`Tracker::on_change`] for every process the table adds or removes,
//!    while it applies a record or the processes read at start;
//! 2. [`Tracker::on_event`] for every event of the record, before any
//!    detector sees it;
//! 3. [`Tracker::context`] for every threat of the record, once the
//!    detectors are done with it. The threat carries the result as
//!    [`Threat::context`].
//!
//! [`Tracker::on_loss`] marks where records were lost.
//!
//! A detector could keep such state itself, but only its own threats could
//! carry it. A tracker's state is shared: detectors read it through
//! [`Tracked`], and every threat carries its context, whichever detector
//! reported it. Reporters see only that context.
//!
//! A build without a tracker uses [`NoTracker`]. Its context is [`Empty`].
//!
//! # Example
//!
//! A tracker that counts the execs of every process, a detector that reports
//! a process at its fourth exec, and a reporter that prints the count each
//! threat carries:
//!
//! ```no_run
//! use std::{
//!     collections::HashMap,
//!     sync::{Arc, Mutex},
//! };
//!
//! use pulsar_next_core::{
//!     CoreConfig, Pulsar,
//!     detector::{Detector, Interest, OnEventCtx},
//!     event::{Event, ProcessId},
//!     module::Module,
//!     payload::{OssPayload, OssPayloadKind},
//!     probe::ProcessProbe,
//!     processor::{ReportError, Reporter},
//!     table::ProcessTable,
//!     threat::Threat,
//!     tracker::{TableChange, Tracked, Tracker},
//! };
//!
//! pulsar_next_core::compose_threat_kind! {
//!     pub ThreatKind { ManyExecs { execs: u32 } }
//! }
//!
//! /// The build: its payloads, its threat kinds and its tracker's context.
//! type ExamplePulsar = Pulsar<OssPayload, ThreatKind, u32>;
//!
//! /// The execs of every process in the table.
//! #[derive(Default)]
//! struct Execs(Mutex<HashMap<ProcessId, u32>>);
//!
//! impl Execs {
//!     fn of(&self, process: ProcessId) -> u32 {
//!         self.0.lock().unwrap().get(&process).copied().unwrap_or(0)
//!     }
//! }
//!
//! impl Tracker<OssPayload> for Execs {
//!     type Ctx = u32;
//!
//!     fn on_change(&self, change: &TableChange, _: &ProcessTable) {
//!         if let TableChange::Removed { id } = change {
//!             self.0.lock().unwrap().remove(id);
//!         }
//!     }
//!
//!     fn on_event(&self, event: &Arc<Event<OssPayload>>, _: &ProcessTable) {
//!         if let (OssPayload::Exec { .. }, Some(subject)) = (&event.payload, &event.header.subject) {
//!             *self.0.lock().unwrap().entry(subject.id()).or_default() += 1;
//!         }
//!     }
//!
//!     fn context(&self, process: Option<ProcessId>) -> u32 {
//!         process.map_or(0, |process| self.of(process))
//!     }
//! }
//!
//! struct ExecLimit {
//!     execs: Tracked<Execs>,
//! }
//!
//! impl Detector<OssPayload, ThreatKind> for ExecLimit {
//!     fn name(&self) -> &'static str {
//!         "exec-limit"
//!     }
//!
//!     fn interest(&self) -> Interest<OssPayloadKind> {
//!         Interest::Kinds(vec![OssPayloadKind::Exec])
//!     }
//!
//!     fn on_event(&mut self, cx: &mut OnEventCtx<'_, OssPayload, ThreatKind>) {
//!         let Some(subject) = &cx.event().header.subject else {
//!             return;
//!         };
//!         // The tracker has already counted this exec.
//!         let execs = self.execs.get(cx).of(subject.id());
//!         if execs == 4 {
//!             cx.report(ThreatKind::ManyExecs { execs }, "a fourth exec");
//!         }
//!     }
//! }
//!
//! struct Print;
//!
//! impl Reporter<OssPayload, ThreatKind, u32> for Print {
//!     fn name(&self) -> &'static str {
//!         "print"
//!     }
//!
//!     async fn report(
//!         &mut self,
//!         threat: Arc<Threat<OssPayload, ThreatKind, u32>>,
//!     ) -> Result<(), ReportError> {
//!         println!("{} after {} execs", threat.description, threat.context);
//!         Ok(())
//!     }
//! }
//!
//! # async fn run() -> anyhow::Result<()> {
//! let builder = ExamplePulsar::builder_with(CoreConfig::default(), Execs::default());
//! let detector = ExecLimit {
//!     execs: builder.tracked(),
//! };
//! let pulsar = builder
//!     .module(Module::new("process-monitor").probe(ProcessProbe))
//!     .module(Module::new("exec-limit").detector(detector).reporter(Print))
//!     .build()
//!     .await?;
//! pulsar.await?;
//! # Ok(())
//! # }
//! ```

use std::sync::Arc;

use serde::Serialize;

#[cfg(doc)]
use crate::{daemon::PulsarBuilder, detector::Detector, threat::Threat};
use crate::{
    detector::OnEventCtx,
    event::{Event, ProcessId},
    table::ProcessTable,
};

/// What the process table added or removed, as [`Tracker::on_change`] gets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableChange {
    /// A new process: from its fork record, from the processes read at start,
    /// or from the first record about a process the table didn't know.
    ///
    /// A process read from /proc, on kernels without BTF, has a start time
    /// only as precise as a clock tick. The first record about it gives the
    /// exact one, which changes its id, so the table removes it and adds it
    /// again.
    Added {
        /// The new process.
        id: ProcessId,
        /// Its parent, `None` when the table doesn't know it.
        parent: Option<ProcessId>,
        /// Whether its fork record added it.
        forked: bool,
    },
    /// A process left the table: retired after its exit (see
    /// [`TableConfig::retire_after`](crate::table::TableConfig::retire_after)),
    /// or replaced by a new process with the same pid.
    Removed {
        /// The process that left.
        id: ProcessId,
    },
}

/// State a build keeps about processes, next to the process table. See the
/// [module documentation](self).
///
/// Its methods run on the processor task, in stream order, and must not
/// block. They take `&self`, because detectors share the tracker through
/// [`Tracked`]. A tracker with state keeps it behind a lock of its own, which
/// is never contended: everything that reads the tracker runs on the
/// processor task.
pub trait Tracker<P>: Send + Sync + 'static {
    /// What the tracker attaches to every threat, as [`Threat::context`].
    type Ctx: Serialize + Send + Sync + 'static;

    /// The table added or removed a process. `table` already shows the
    /// change.
    fn on_change(&self, _change: &TableChange, _table: &ProcessTable) {}

    /// An event, after the table has applied its record and before any
    /// detector sees it. It gives a tracker what table changes don't: the
    /// events themselves, and execs, which change a process's image but not
    /// the tree.
    fn on_event(&self, _event: &Arc<Event<P>>, _table: &ProcessTable) {}

    /// `records` records were lost at about this point of the stream, so the
    /// tracker may have missed changes and events. Shed records and skipped
    /// probe runs are counted every second, so their position is less exact.
    fn on_loss(&self, _records: u64) {}

    /// The context of a threat about `process` (`None`: about no process).
    /// Called when the detectors are done with the record that caused the
    /// threat.
    fn context(&self, process: Option<ProcessId>) -> Self::Ctx;
}

/// The tracker of a build that needs none. It does nothing, and the compiler
/// removes its calls.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoTracker;

/// The context of [`NoTracker`]: nothing. Serialized as `null`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Empty;

impl<P> Tracker<P> for NoTracker {
    type Ctx = Empty;

    fn context(&self, _process: Option<ProcessId>) -> Empty {
        Empty
    }
}

/// Two trackers as one. Each method calls `A` first, then `B`. The context is
/// the pair of their contexts.
impl<P, A: Tracker<P>, B: Tracker<P>> Tracker<P> for (A, B) {
    type Ctx = (A::Ctx, B::Ctx);

    fn on_change(&self, change: &TableChange, table: &ProcessTable) {
        self.0.on_change(change, table);
        self.1.on_change(change, table);
    }

    fn on_event(&self, event: &Arc<Event<P>>, table: &ProcessTable) {
        self.0.on_event(event, table);
        self.1.on_event(event, table);
    }

    fn on_loss(&self, records: u64) {
        self.0.on_loss(records);
        self.1.on_loss(records);
    }

    fn context(&self, process: Option<ProcessId>) -> Self::Ctx {
        (self.0.context(process), self.1.context(process))
    }
}

/// The tracker as detectors see it. [`PulsarBuilder::tracked`] hands it out,
/// and it can be cloned for several detectors.
///
/// It holds the processor's tracker, but can be read only with
/// [`Tracked::get`], which needs the [`OnEventCtx`] of a detector call. So a
/// detector reads the tracker only inside [`Detector::on_event`], when the
/// tracker has seen everything up to the current event. Read anywhere else,
/// for example from a worker thread, the tracker would describe a later point
/// of the stream, where the event's process may have exited and its pid may
/// belong to another process. So this doesn't compile:
///
/// ```compile_fail,E0521
/// # use pulsar_next_core::{detector::OnEventCtx, tracker::Tracked};
/// # struct Counts;
/// # impl Counts {
/// #     fn of(&self, pid: u32) -> u32 { 0 }
/// # }
/// fn on_event(counts: &Tracked<Counts>, cx: &OnEventCtx<'_, (), ()>) {
///     let counts = counts.get(cx);
///     let pid = cx.event().header.subject.as_ref().unwrap().pid;
///     std::thread::spawn(move || counts.of(pid));
/// }
/// ```
pub struct Tracked<K>(Arc<K>);

impl<K> Tracked<K> {
    /// Wraps the tracker the processor calls.
    pub(crate) fn new(tracker: Arc<K>) -> Self {
        Self(tracker)
    }

    /// The tracker, while a detector handles an event: `cx` exists only
    /// then. By that time the tracker has seen the event and every record
    /// before it. The returned reference can't outlive the call.
    pub fn get<'a, P, T>(&'a self, _cx: &'a OnEventCtx<'_, P, T>) -> &'a K {
        &self.0
    }
}

impl<K> Clone for Tracked<K> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

/// Proof that the tracker has seen `event`: [`OnEventCtx::new`] takes one, so
/// no detector sees an event before the tracker. Its field is private to this
/// module, so only [`track`] makes one.
pub(crate) struct Seen<'e, P> {
    /// The event the tracker has seen.
    event: &'e Arc<Event<P>>,
}

impl<'e, P> Seen<'e, P> {
    /// The event the tracker has seen.
    pub(crate) fn event(self) -> &'e Arc<Event<P>> {
        self.event
    }
}

// Written out: a derive would require `P: Clone`.
impl<P> Clone for Seen<'_, P> {
    fn clone(&self) -> Self {
        *self
    }
}

/// One `Seen` serves every detector of the event.
impl<P> Copy for Seen<'_, P> {}

/// Shows `event` to `tracker`, and returns the proof that it did.
pub(crate) fn track<'e, P, K: Tracker<P>>(
    tracker: &K,
    event: &'e Arc<Event<P>>,
    table: &ProcessTable,
) -> Seen<'e, P> {
    tracker.on_event(event, table);
    Seen { event }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::payload::OssPayload;

    /// Counts the records lost.
    #[derive(Default)]
    struct Lost(AtomicU64);

    impl Tracker<OssPayload> for Lost {
        type Ctx = u64;

        fn on_loss(&self, records: u64) {
            self.0.fetch_add(records, Ordering::Relaxed);
        }

        fn context(&self, _: Option<ProcessId>) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    #[test]
    fn a_pair_calls_both_and_pairs_their_contexts() {
        let pair = (Lost::default(), NoTracker);
        Tracker::<OssPayload>::on_loss(&pair, 3);
        assert_eq!(Tracker::<OssPayload>::context(&pair, None), (3, Empty));
    }

    #[test]
    fn an_empty_context_is_null() {
        assert_eq!(serde_json::to_string(&Empty).unwrap(), "null");
    }
}

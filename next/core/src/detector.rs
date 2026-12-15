//! Detectors: they look at events and report threats.
//!
//! Detectors run on the processor task. For every event, the processor calls
//! each detector interested in the event's kind, one after another, in the
//! order they were added, after the build's tracker has seen the event. What
//! they report becomes threats once the record is done.
//!
//! This module is separate from the processor's, so that the processor can't
//! make an [`OnEventCtx`] from its fields: it has to go through
//! `OnEventCtx::new`, which needs the proof that the tracker has seen the
//! event.

use std::{marker::PhantomData, sync::Arc};

use crate::{
    event::{Event, ProcessId, Subject},
    payload::{PayloadKind, PayloadSet},
    table::ProcessTable,
    threat::ThreatKindSet,
    tracker::Seen,
};

/// The payload kinds a detector wants to see.
pub enum Interest<K> {
    /// Every kind.
    All,
    /// Only these kinds.
    Kinds(Vec<K>),
}

impl<K: PayloadKind> Interest<K> {
    /// The filter that the processor checks events against.
    pub(crate) fn filter(&self) -> KindFilter<K> {
        let wanted = match self {
            Interest::All => vec![true; K::ALL.len()],
            Interest::Kinds(kinds) => {
                let mut wanted = vec![false; K::ALL.len()];
                for kind in kinds {
                    wanted[kind.index()] = true;
                }
                wanted
            }
        };
        KindFilter {
            wanted,
            kind: PhantomData,
        }
    }
}

// TODO: get rid of the indices, for example with a perfect hash map of the
// wanted kinds, or with a check closure, `impl FnMut(K) -> bool`, in place of
// this type.
/// The kinds an [`Interest`] accepts, in a form that is quick to check.
pub(crate) struct KindFilter<K> {
    /// Whether each kind is wanted, at its [`PayloadKind::index`]. Only
    /// [`KindFilter::wants`] reads it, so no index leaves this type.
    wanted: Vec<bool>,
    /// The kinds that `wanted` is indexed by.
    kind: PhantomData<K>,
}

impl<K: PayloadKind> KindFilter<K> {
    /// Whether events of `kind` are wanted.
    pub(crate) fn wants(&self, kind: K) -> bool {
        self.wanted[kind.index()]
    }
}

/// Looks at events and reports threats.
pub trait Detector<P: PayloadSet, T: ThreatKindSet>: Send + 'static {
    /// Its name, which the threats it reports carry.
    fn name(&self) -> &'static str;

    /// The kinds of events it gets. Read once, when it is added.
    fn interest(&self) -> Interest<P::Kind>;

    /// Called for every event of a kind in [`Detector::interest`], after the
    /// tracker. The event is [`cx.event()`](OnEventCtx::event). Must not
    /// block: it runs on the processor, between two records.
    fn on_event(&mut self, cx: &mut OnEventCtx<'_, P, T>);
}

/// What a detector can read, and how it reports. Exists only during
/// [`Detector::on_event`].
pub struct OnEventCtx<'a, P, T> {
    /// The process table, with the event's record applied.
    table: &'a ProcessTable,
    /// The event being handled.
    event: &'a Arc<Event<P>>,
    /// The name of the detector being called.
    detector: &'static str,
    /// What detectors reported so far in this record.
    found: &'a mut Vec<Found<P, T>>,
}

impl<'a, P, T> OnEventCtx<'a, P, T> {
    /// The context of a call of `detector`. The event comes from `seen`, so
    /// it is one the tracker has seen.
    pub(crate) fn new(
        seen: Seen<'a, P>,
        table: &'a ProcessTable,
        detector: &'static str,
        found: &'a mut Vec<Found<P, T>>,
    ) -> Self {
        Self {
            table,
            event: seen.event(),
            detector,
            found,
        }
    }

    /// The event being handled. It borrows the event, not `self`, so a
    /// detector can keep it while it reports.
    pub fn event(&self) -> &'a Arc<Event<P>> {
        self.event
    }

    /// The process table, with the event's record applied. It borrows the
    /// table, not `self`, so a detector can keep it while it reports.
    pub fn table(&self) -> &'a ProcessTable {
        self.table
    }

    /// Reports a threat triggered by the current event.
    pub fn report(&mut self, kind: impl Into<T>, description: impl Into<String>) {
        self.found.push(Found {
            detector: self.detector,
            kind: kind.into(),
            description: description.into(),
            event: Some(Arc::clone(self.event)),
            process: self.event.header.subject.as_ref().map(Subject::id),
        });
    }

    /// Reports a threat about a process, not tied to one event.
    pub fn report_process(
        &mut self,
        process: ProcessId,
        kind: impl Into<T>,
        description: impl Into<String>,
    ) {
        self.found.push(Found {
            detector: self.detector,
            kind: kind.into(),
            description: description.into(),
            event: None,
            process: Some(process),
        });
    }
}

/// A threat as a detector reported it, before the processor completes it.
pub(crate) struct Found<P, T> {
    /// The name of the detector that reported it.
    pub(crate) detector: &'static str,
    /// What the detector found.
    pub(crate) kind: T,
    /// The detector's description of it.
    pub(crate) description: String,
    /// The event that triggered it, if any.
    pub(crate) event: Option<Arc<Event<P>>>,
    /// The process it is about, if any.
    pub(crate) process: Option<ProcessId>,
}

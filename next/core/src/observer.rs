//! What can be seen of a running Pulsar from outside: its status, and its
//! events and threats as they come.
//!
//! [`Pulsar::observer`](crate::Pulsar::observer) hands out an [`Observer`].
//! It doesn't keep Pulsar running: it holds only weak senders, so the
//! channels close, and the reporters end, when Pulsar stops, however many
//! observers remain.

use std::{path::PathBuf, sync::Arc};

use tokio::sync::broadcast;

use crate::{
    processor::{Count, Counters, Stats, Tapped},
    threat::Threat,
};

/// A view of a running Pulsar. Cheap to clone.
pub struct Observer<P, T, C> {
    /// The processor's tap.
    tap: broadcast::WeakSender<Tapped<P, T, C>>,
    /// The threats the reporters get.
    threats: broadcast::WeakSender<Arc<Threat<P, T, C>>>,
    /// What status reports.
    parts: Arc<Parts>,
}

// Written out: a derive would require every parameter to be `Clone`.
impl<P, T, C> Clone for Observer<P, T, C> {
    fn clone(&self) -> Self {
        Self {
            tap: self.tap.clone(),
            threats: self.threats.clone(),
            parts: Arc::clone(&self.parts),
        }
    }
}

impl<P, T, C> Observer<P, T, C> {
    pub(crate) fn new(
        tap: broadcast::WeakSender<Tapped<P, T, C>>,
        threats: broadcast::WeakSender<Arc<Threat<P, T, C>>>,
        parts: Parts,
    ) -> Self {
        Self {
            tap,
            threats,
            parts: Arc::new(parts),
        }
    }

    /// Every event and threat, in the order the processor made them, from
    /// now on. The receiver shares one queue of `tap_queue` items between
    /// events and threats, and loses the oldest when it falls behind. `None`
    /// once Pulsar has stopped.
    pub fn tap(&self) -> Option<broadcast::Receiver<Tapped<P, T, C>>> {
        self.tap.upgrade().map(|tap| tap.subscribe())
    }

    /// Every threat, as the reporters get them, from now on. The receiver
    /// has a queue of `threat_queue` threats, and loses the oldest when it
    /// falls behind, so its losses are threats only, whatever the rate of
    /// events. `None` once Pulsar has stopped.
    pub fn threats(&self) -> Option<broadcast::Receiver<Arc<Threat<P, T, C>>>> {
        self.threats.upgrade().map(|threats| threats.subscribe())
    }

    /// What Pulsar is made of, and what it has counted so far.
    pub fn status(&self) -> Status {
        let parts = &*self.parts;
        let modules = parts.modules.iter().map(|module| ModuleStatus {
            name: module.name,
            enabled: module.enabled,
            probes: module.probes.clone(),
            detectors: module.detectors.clone(),
            reporters: (module.reporters.iter())
                .map(|(name, dropped)| ReporterStatus {
                    name,
                    dropped: dropped.get(),
                })
                .collect(),
        });
        Status {
            btf: parts.btf.clone(),
            modules: modules.collect(),
            stats: parts.counters.stats(),
        }
    }
}

/// What status reports: the parts of the build, fixed when it started, and
/// the counts the processor and the reporters keep.
pub(crate) struct Parts {
    /// See [`Status::btf`].
    pub(crate) btf: Option<PathBuf>,
    /// The modules, in the order they were added.
    pub(crate) modules: Vec<ModuleParts>,
    /// The processor's counts.
    pub(crate) counters: Arc<Counters>,
}

/// A module, by its parts.
pub(crate) struct ModuleParts {
    /// See [`ModuleStatus::name`].
    pub(crate) name: &'static str,
    /// See [`ModuleStatus::enabled`].
    pub(crate) enabled: bool,
    /// See [`ModuleStatus::probes`].
    pub(crate) probes: Vec<ProbeStatus>,
    /// See [`ModuleStatus::detectors`].
    pub(crate) detectors: Vec<&'static str>,
    /// Each reporter's name, and the threats it dropped.
    pub(crate) reporters: Vec<(&'static str, Arc<Count>)>,
}

/// What a running Pulsar is made of, and what it has counted so far.
#[derive(Clone, Debug)]
pub struct Status {
    /// The file the kernel's BTF was read from, or `None` for the kernel's
    /// own. With a file, LSM programs can't be loaded, and probes attach
    /// their kprobe fallbacks.
    pub btf: Option<PathBuf>,
    /// The modules, in the order they were added, disabled ones included.
    pub modules: Vec<ModuleStatus>,
    /// The processor's counts since start.
    pub stats: Stats,
}

/// A module of a running Pulsar.
#[derive(Clone, Debug)]
pub struct ModuleStatus {
    /// Its name, such as `network-monitor`.
    pub name: &'static str,
    /// Whether the configuration turns it on. A disabled module has no
    /// parts.
    pub enabled: bool,
    /// Its probes.
    pub probes: Vec<ProbeStatus>,
    /// Its detectors' names.
    pub detectors: Vec<&'static str>,
    /// Its reporters.
    pub reporters: Vec<ReporterStatus>,
}

/// A probe of a running Pulsar.
#[derive(Clone, Debug)]
pub struct ProbeStatus {
    /// Its name, such as `process`.
    pub name: &'static str,
    /// The kinds of hook its programs are attached to on this kernel, such
    /// as `lsm` or `kprobe`, each once.
    pub hooks: Vec<&'static str>,
}

/// A reporter of a running Pulsar.
#[derive(Clone, Debug)]
pub struct ReporterStatus {
    /// Its name.
    pub name: &'static str,
    /// The threats it lost because it fell behind.
    pub dropped: u64,
}

#[cfg(test)]
mod tests {
    use tokio::sync::broadcast::error::TryRecvError;

    use super::*;
    use crate::{payload::OssPayload, threat::OssThreatKind, tracker::Empty};

    type TestObserver = Observer<OssPayload, OssThreatKind, Empty>;

    fn parts(counters: &Arc<Counters>, dropped: &Arc<Count>) -> Parts {
        Parts {
            btf: None,
            modules: vec![ModuleParts {
                name: "m",
                enabled: true,
                probes: Vec::new(),
                detectors: vec!["d"],
                reporters: vec![("r", Arc::clone(dropped))],
            }],
            counters: Arc::clone(counters),
        }
    }

    #[test]
    fn an_observer_doesnt_keep_the_channels_open() {
        let (tap, _) = broadcast::channel(1);
        let (threats, _) = broadcast::channel(1);
        let observer: TestObserver = Observer::new(
            tap.downgrade(),
            threats.downgrade(),
            parts(&Arc::default(), &Arc::default()),
        );
        let mut receiver = observer.threats().unwrap();
        drop(threats);
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Closed)));
        assert!(observer.threats().is_none());
        assert!(observer.tap().is_some());
        drop(tap);
        assert!(observer.tap().is_none());
    }

    #[test]
    fn status_reads_the_counts_of_now() {
        let counters = Arc::default();
        let dropped = Arc::default();
        let (tap, _) = broadcast::channel(1);
        let (threats, _) = broadcast::channel(1);
        let observer: TestObserver = Observer::new(
            tap.downgrade(),
            threats.downgrade(),
            parts(&counters, &dropped),
        );
        assert_eq!(observer.status().stats.threats, 0);
        counters.threats.add(2);
        dropped.add(3);
        let status = observer.status();
        assert_eq!(status.stats.threats, 2);
        assert_eq!(status.modules[0].reporters[0].dropped, 3);
    }
}

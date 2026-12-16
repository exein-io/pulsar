//! Modules: the named parts of a build, such as `network-monitor`.
//!
//! A module groups the probes, detectors and reporters that a configuration
//! turns on or off as one. Its name is the one users know: a section of the
//! configuration, and what [`Status`](crate::observer::Status) reports on.
//! Modules are fixed when Pulsar is built: none can be started or stopped
//! while it runs.
//!
//! A build adds its modules with [`PulsarBuilder::module`], and the ones its
//! configuration turns off with [`PulsarBuilder::disabled_module`].
//! [`PulsarBuilder::build`] fails when two modules have the same name, and
//! so do two probes, two detectors or two reporters, in any modules.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use anyhow::bail;
use tokio::{sync::broadcast, task::JoinHandle};

#[cfg(doc)]
use crate::daemon::PulsarBuilder;
use crate::{
    daemon::run_reporter,
    detector::Detector,
    payload::PayloadSet,
    probe::Probe,
    processor::{Count, Reporter},
    threat::{Threat, ThreatKindSet},
};

/// Starts a reporter's task, given its queue of threats.
pub(crate) type StartReporter<P, T, C> =
    Box<dyn FnOnce(broadcast::Receiver<Arc<Threat<P, T, C>>>) -> JoinHandle<()> + Send>;

/// A reporter of a module, before it starts.
pub(crate) struct ModuleReporter<P, T, C> {
    /// The reporter's name.
    pub(crate) name: &'static str,
    /// The threats it lost because it fell behind.
    pub(crate) dropped: Arc<Count>,
    /// Starts it.
    pub(crate) start: StartReporter<P, T, C>,
}

/// A named group of probes, detectors and reporters. `C` is the context the
/// build's tracker attaches to threats.
pub struct Module<P, T, C> {
    /// Its name.
    pub(crate) name: &'static str,
    /// Whether the configuration turns it on. A disabled module has no
    /// parts.
    pub(crate) enabled: bool,
    /// Its probes.
    pub(crate) probes: Vec<Box<dyn Probe<P>>>,
    /// Its detectors, in the order they were added.
    pub(crate) detectors: Vec<Box<dyn Detector<P, T>>>,
    /// Its reporters.
    pub(crate) reporters: Vec<ModuleReporter<P, T, C>>,
}

impl<P, T, C> Module<P, T, C> {
    /// The module `name`, with no parts yet.
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            enabled: true,
            probes: Vec::new(),
            detectors: Vec::new(),
            reporters: Vec::new(),
        }
    }

    /// The module `name`, turned off.
    pub(crate) fn disabled(name: &'static str) -> Self {
        Self {
            enabled: false,
            ..Self::new(name)
        }
    }
}

impl<P: PayloadSet, T: ThreatKindSet, C: Send + Sync + 'static> Module<P, T, C> {
    /// Adds a probe.
    pub fn probe(mut self, probe: impl Probe<P>) -> Self {
        self.probes.push(Box::new(probe));
        self
    }

    /// Adds a detector after the others: for every event, it is called after
    /// them, and after the detectors of the modules added before this one.
    pub fn detector(mut self, detector: impl Detector<P, T>) -> Self {
        self.detectors.push(Box::new(detector));
        self
    }

    /// Adds a reporter, which gets every threat on its own task.
    pub fn reporter(mut self, reporter: impl Reporter<P, T, C>) -> Self {
        let dropped = Arc::new(Count::default());
        self.reporters.push(ModuleReporter {
            name: reporter.name(),
            dropped: Arc::clone(&dropped),
            start: Box::new(|threats| tokio::spawn(run_reporter(reporter, threats, dropped))),
        });
        self
    }
}

/// Fails when two of `modules` have the same name, or two of their probes,
/// detectors or reporters do.
pub(crate) fn check_names<P: PayloadSet, T: ThreatKindSet, C>(
    modules: &[Module<P, T, C>],
) -> anyhow::Result<()> {
    let mut names = HashSet::new();
    for module in modules {
        if !names.insert(module.name) {
            bail!("two modules named {}", module.name);
        }
    }
    unique(
        "probes",
        modules.iter().flat_map(|module| {
            let probes = module.probes.iter();
            probes.map(|probe| (module.name, probe.spec().name))
        }),
    )?;
    unique(
        "detectors",
        modules.iter().flat_map(|module| {
            let detectors = module.detectors.iter();
            detectors.map(|detector| (module.name, detector.name()))
        }),
    )?;
    unique(
        "reporters",
        modules.iter().flat_map(|module| {
            let reporters = module.reporters.iter();
            reporters.map(|reporter| (module.name, reporter.name))
        }),
    )
}

/// Fails when two `parts`, each a module's name and a part's, have the same
/// part name. `what` names the parts.
fn unique(
    what: &str,
    parts: impl Iterator<Item = (&'static str, &'static str)>,
) -> anyhow::Result<()> {
    let mut modules = HashMap::new();
    for (module, name) in parts {
        match modules.insert(name, module) {
            None => {}
            Some(first) if first == module => bail!("two {what} named {name} in module {module}"),
            Some(first) => bail!("two {what} named {name}, in modules {first} and {module}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use pulsar_next_bpf::{
        loader::ProbeSpec,
        record::{DecodeError, RecordView},
    };

    use super::*;
    use crate::{
        detector::{Interest, OnEventCtx},
        payload::OssPayload,
        probe::Decoded,
        processor::ReportError,
        threat::OssThreatKind,
    };

    type TestModule = Module<OssPayload, OssThreatKind, ()>;

    static SPEC: ProbeSpec = ProbeSpec {
        name: "p",
        objects: &[],
        programs: |_| Vec::new(),
        fill: &[],
    };

    struct TestProbe;

    impl Probe<OssPayload> for TestProbe {
        fn spec(&self) -> &'static ProbeSpec {
            &SPEC
        }

        fn decode(
            &self,
            _: &RecordView<'_>,
            _: &mut Decoded<OssPayload>,
        ) -> Result<(), DecodeError> {
            Ok(())
        }
    }

    /// A detector or a reporter.
    struct Named(&'static str);

    impl Detector<OssPayload, OssThreatKind> for Named {
        fn name(&self) -> &'static str {
            self.0
        }

        fn interest(&self) -> Interest<crate::payload::OssPayloadKind> {
            Interest::All
        }

        fn on_event(&mut self, _: &mut OnEventCtx<'_, OssPayload, OssThreatKind>) {}
    }

    impl Reporter<OssPayload, OssThreatKind, ()> for Named {
        fn name(&self) -> &'static str {
            self.0
        }

        async fn report(
            &mut self,
            _: Arc<Threat<OssPayload, OssThreatKind, ()>>,
        ) -> Result<(), ReportError> {
            Ok(())
        }
    }

    fn error(modules: &[TestModule]) -> String {
        check_names(modules).unwrap_err().to_string()
    }

    #[test]
    fn different_names_pass() {
        let modules = [
            TestModule::new("a").probe(TestProbe).detector(Named("x")),
            TestModule::new("b").reporter(Named("x")),
            TestModule::disabled("c"),
        ];
        check_names(&modules).unwrap();
    }

    #[test]
    fn a_module_name_is_taken_once_even_by_a_disabled_module() {
        let modules = [TestModule::new("a"), TestModule::disabled("a")];
        assert_eq!(error(&modules), "two modules named a");
    }

    #[test]
    fn a_part_name_is_taken_once_in_all_modules() {
        let modules = [
            TestModule::new("a").detector(Named("x")),
            TestModule::new("b").detector(Named("x")),
        ];
        assert_eq!(error(&modules), "two detectors named x, in modules a and b");
        let modules = [TestModule::new("a")
            .reporter(Named("x"))
            .reporter(Named("x"))];
        assert_eq!(error(&modules), "two reporters named x in module a");
        let modules = [TestModule::new("a").probe(TestProbe).probe(TestProbe)];
        assert_eq!(error(&modules), "two probes named p in module a");
    }
}

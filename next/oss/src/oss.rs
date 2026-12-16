//! Pulsar's configuration, `pulsar.toml`, and the OSS components it enables.
//! Daemons are built on it: `pulsard-next`, and builds that extend Pulsar.

use std::path::{Path, PathBuf};

use anyhow::Context;
use bpf_filtering::config::Config as FilteringConfig;
use pulsar_next_api::{DEFAULT_SOCKET, server::Listener};
use pulsar_next_bpf::loader::{
    DEFAULT_PIN_DIR, DEFAULT_SLOTS_PER_CPU, LoaderConfig, LogLevel, ShedThresholds,
    default_ring_size,
};
use pulsar_next_core::{
    CoreConfig,
    daemon::PulsarBuilder,
    module,
    payload::PayloadSet,
    probe::{FileProbe, NetworkProbe, ProcessProbe},
    threat::ThreatKindSet,
    tracker::Tracker,
};
use pulsar_next_desktop_notifier::DesktopNotifier;
use pulsar_next_rules_engine::RulesDetector;
use pulsar_next_smtp_notifier::SmtpNotifier;
use pulsar_next_threat_logger::ThreatLogger;
use serde::{Deserialize, de::DeserializeOwned};

/// `pulsar.toml`.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub daemon: DaemonConfig,
    pub module: Modules,
}

#[derive(Deserialize)]
#[serde(default)]
pub struct DaemonConfig {
    pub pin_dir: PathBuf,
    /// Bytes; a power of two. Default: 2 MiB per CPU, between 8 and 128 MiB.
    pub ring_size: Option<u32>,
    /// Percent of the ring in use above which file operations, connections
    /// and the records of extensions are shed. Default: 75.
    pub shed_control_above: u8,
    /// Percent of the ring in use above which packets are shed. Default: 50.
    pub shed_bulk_above: u8,
    /// "disabled", "error" or "debug"; probe logs go to trace_pipe.
    pub bpf_log_level: String,
    /// Raw BTF of the running kernel, for kernels without
    /// `/sys/kernel/btf/vmlinux`.
    pub btf_path: Option<PathBuf>,
    /// Scratch slots per CPU, in which variable-size records are built; a
    /// record that finds none free is lost. Each takes about 18 KiB per CPU
    /// and per pool. Default: 4.
    pub slots_per_cpu: u32,
    /// One pool of slots for every probe instead of one each: a third of the
    /// memory, but a flood of one kind of record, such as file opens, can
    /// take the slots of the others, the process lifecycle included. Use 8
    /// slots per CPU then. Default: false.
    pub shared_slots: bool,
    /// The Unix socket of the API. Default: `/var/run/pulsar.sock`.
    pub api_socket_path: PathBuf,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        let shed = ShedThresholds::default();
        Self {
            pin_dir: PathBuf::from(DEFAULT_PIN_DIR),
            ring_size: None,
            shed_control_above: shed.control,
            shed_bulk_above: shed.bulk,
            bpf_log_level: "error".to_string(),
            btf_path: None,
            slots_per_cpu: DEFAULT_SLOTS_PER_CPU,
            shared_slots: false,
            api_socket_path: PathBuf::from(DEFAULT_SOCKET),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Modules {
    #[serde(rename = "process-monitor")]
    pub process_monitor: Module<FilteringConfig>,
    #[serde(rename = "file-system-monitor")]
    pub file_system_monitor: Module<NoConfig>,
    #[serde(rename = "network-monitor")]
    pub network_monitor: Module<NoConfig>,
    #[serde(rename = "rules-engine")]
    pub rules_engine: Module<pulsar_next_rules_engine::Config>,
    #[serde(rename = "threat-logger")]
    pub threat_logger: Module<pulsar_next_threat_logger::Config>,
    #[serde(rename = "desktop-notifier")]
    pub desktop_notifier: OptInModule,
    #[serde(rename = "smtp-notifier")]
    pub smtp_notifier: OptInModule,
}

/// The configuration of a module that has none.
#[derive(Default, Deserialize)]
pub struct NoConfig {}

#[derive(Deserialize)]
pub struct Module<C> {
    #[serde(default = "enabled")]
    pub enabled: bool,
    #[serde(flatten)]
    pub config: C,
}

fn enabled() -> bool {
    true
}

/// A module that runs only with `enabled = true`. Its settings are read only
/// then, so a disabled section may leave out the ones it requires.
#[derive(Default, Deserialize)]
pub struct OptInModule {
    #[serde(default)]
    pub enabled: bool,
    #[serde(flatten)]
    settings: toml::Table,
}

impl OptInModule {
    pub fn config<C: DeserializeOwned>(&self) -> Result<C, toml::de::Error> {
        toml::Value::Table(self.settings.clone()).try_into()
    }
}

impl<C: Default> Default for Module<C> {
    fn default() -> Self {
        Self {
            enabled: true,
            config: C::default(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    /// Binds the API's socket. Its server starts with
    /// [`Listener::serve`], once Pulsar is built.
    pub fn bind_api(&self) -> anyhow::Result<Listener> {
        Listener::bind(&self.daemon.api_socket_path).context("the API")
    }

    pub fn core(&self) -> anyhow::Result<CoreConfig> {
        let log_level = match self.daemon.bpf_log_level.as_str() {
            "disabled" => LogLevel::Disabled,
            "error" => LogLevel::Error,
            "debug" => LogLevel::Debug,
            other => anyhow::bail!("unknown bpf_log_level {other:?}"),
        };
        Ok(CoreConfig {
            loader: LoaderConfig {
                pin_dir: self.daemon.pin_dir.clone(),
                ring_size: self.daemon.ring_size.unwrap_or_else(default_ring_size),
                shed: ShedThresholds {
                    control: self.daemon.shed_control_above,
                    bulk: self.daemon.shed_bulk_above,
                },
                log_level,
                btf_path: self.daemon.btf_path.clone(),
                slots_per_cpu: self.daemon.slots_per_cpu,
                shared_slots: self.daemon.shared_slots,
                ..LoaderConfig::default()
            },
            filtering: self.module.process_monitor.config.clone(),
            ..CoreConfig::default()
        })
    }
}

/// Adds the OSS modules, with the parts of those that `config` enables.
pub trait OssDefaults: Sized {
    fn oss_defaults(self, config: &Config) -> anyhow::Result<Self>;
}

impl<P: PayloadSet, T: ThreatKindSet, K: Tracker<P>> OssDefaults for PulsarBuilder<P, T, K> {
    fn oss_defaults(self, config: &Config) -> anyhow::Result<Self> {
        let modules = &config.module;
        let builder = add(
            self,
            "process-monitor",
            modules.process_monitor.enabled,
            |module| Ok(module.probe(ProcessProbe)),
        )?;
        let builder = add(
            builder,
            "file-system-monitor",
            modules.file_system_monitor.enabled,
            |module| Ok(module.probe(FileProbe)),
        )?;
        let builder = add(
            builder,
            "network-monitor",
            modules.network_monitor.enabled,
            |module| Ok(module.probe(NetworkProbe)),
        )?;
        let builder = add(
            builder,
            "rules-engine",
            modules.rules_engine.enabled,
            |module| {
                let rules = RulesDetector::<P>::new(&modules.rules_engine.config)?;
                Ok(module.detector(rules))
            },
        )?;
        let builder = add(
            builder,
            "threat-logger",
            modules.threat_logger.enabled,
            |module| {
                let (logger, syslog_unreachable) = ThreatLogger::new(&modules.threat_logger.config);
                if syslog_unreachable {
                    log::warn!("threat-logger: syslog unreachable");
                }
                Ok(module.reporter(logger))
            },
        )?;
        let builder = add(
            builder,
            "desktop-notifier",
            modules.desktop_notifier.enabled,
            |module| {
                let config = modules.desktop_notifier.config()?;
                Ok(module.reporter(DesktopNotifier::new(config)))
            },
        )?;
        add(
            builder,
            "smtp-notifier",
            modules.smtp_notifier.enabled,
            |module| {
                let config = modules.smtp_notifier.config()?;
                Ok(module.reporter(SmtpNotifier::new(config)?))
            },
        )
    }
}

/// Adds the module `name` to `builder`, with the parts `parts` gives it when
/// it is `enabled`, or else as disabled. `parts` runs only for an enabled
/// module, so a disabled one may have an incomplete configuration.
fn add<P: PayloadSet, T: ThreatKindSet, K: Tracker<P>>(
    builder: PulsarBuilder<P, T, K>,
    name: &'static str,
    enabled: bool,
    parts: impl FnOnce(module::Module<P, T, K::Ctx>) -> anyhow::Result<module::Module<P, T, K::Ctx>>,
) -> anyhow::Result<PulsarBuilder<P, T, K>> {
    if !enabled {
        return Ok(builder.disabled_module(name));
    }
    let parts = parts(module::Module::new(name)).with_context(|| format!("module.{name}"))?;
    Ok(builder.module(parts))
}

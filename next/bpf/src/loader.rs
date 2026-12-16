//! Loading probe objects so that they all write into one ring.
//!
//! Every object is loaded with the same pin directory and ring size: the
//! first one creates and pins `pulsar_events` and `pulsar_lost`, every later
//! one, extensions included, reuses them by name.

use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

use aya::{
    Btf, Ebpf, EbpfError, EbpfLoader, Endianness,
    maps::{ArrayOfMaps, MapData, MapError, Stack},
    programs::{
        CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, Iter, KProbe, Lsm, RawTracePoint,
    },
    util::{KernelVersion, nr_cpus, online_cpus},
};
use bpf_feature_autodetect::autodetect_features;
use bpf_features::BpfFeatures;
use nix::sys::resource::{Resource, setrlimit};
use thiserror::Error;

use crate::{
    ProducerId,
    abi::{
        PULSAR_ABI_VERSION, PULSAR_CLASS_BULK, PULSAR_CLASS_CONTROL, PULSAR_CLASS_LIFECYCLE,
        PULSAR_CLASS_MAX, PULSAR_PRODUCER_MAX,
    },
    objects,
    ring::RING_MAP,
};

pub const DEFAULT_PIN_DIR: &str = "/sys/fs/bpf/pulsar-next/v1";

/// Where cgroup v2 is usually mounted.
pub const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// What [`Loader`] needs to load and attach a probe.
pub struct ProbeSpec {
    pub name: &'static str,
    /// One object per set of kernel features (see
    /// `pulsar_next_bpf_builder::embed`).
    pub objects: &'static [(BpfFeatures, &'static [u8])],
    /// The programs to attach on a kernel with the given features.
    pub programs: fn(&BpfFeatures) -> Vec<Attach>,
    /// Iterator programs, with their target such as "task_file", to run once
    /// after the programs are attached: they fill the probe's maps with what
    /// existed before.
    pub fill: &'static [(&'static str, &'static str)],
}

/// A program of the object and where to attach it.
#[derive(Clone, Copy, Debug)]
pub enum Attach {
    /// Program named like the tracepoint.
    RawTracePoint(&'static str),
    /// Program named like the kernel function.
    Kprobe(&'static str),
    /// Program named like the LSM hook.
    Lsm(&'static str),
    /// Program run on packets leaving sockets of the root cgroup.
    CgroupSkbEgress(&'static str),
    /// Program run on packets reaching sockets of the root cgroup.
    CgroupSkbIngress(&'static str),
}

impl Attach {
    /// The kind of hook: "raw_tracepoint", "kprobe", "lsm" or "cgroup_skb".
    pub fn kind(&self) -> &'static str {
        match self {
            Attach::RawTracePoint(_) => "raw_tracepoint",
            Attach::Kprobe(_) => "kprobe",
            Attach::Lsm(_) => "lsm",
            Attach::CgroupSkbEgress(_) | Attach::CgroupSkbIngress(_) => "cgroup_skb",
        }
    }

    fn program(&self) -> &'static str {
        match self {
            Attach::RawTracePoint(name)
            | Attach::Kprobe(name)
            | Attach::Lsm(name)
            | Attach::CgroupSkbEgress(name)
            | Attach::CgroupSkbIngress(name) => name,
        }
    }
}

/// The `log_level` of the probes (`LOG_LEVEL_*` in common.bpf.h).
#[derive(Clone, Copy, Debug)]
pub enum LogLevel {
    Disabled = 0,
    Error = 1,
    Debug = 2,
}

#[derive(Clone, Debug)]
pub struct LoaderConfig {
    pub pin_dir: PathBuf,
    /// Size of the shared ring in bytes: a power of two and a multiple of the
    /// page size.
    pub ring_size: u32,
    pub shed: ShedThresholds,
    pub log_level: LogLevel,
    /// The root of cgroup v2, where packet programs are attached.
    pub cgroup_root: PathBuf,
    /// Raw BTF of the running kernel, for kernels without
    /// `/sys/kernel/btf/vmlinux`. LSM programs need the BTF in the kernel, so
    /// there the kprobe fallbacks are attached instead.
    pub btf_path: Option<PathBuf>,
    /// Scratch slots per CPU, in which variable-size records are built (see
    /// `pulsar/ring.bpf.h`): a record that finds every slot of its CPU taken
    /// is lost. A slot takes about 18 KiB, per CPU and per pool.
    pub slots_per_cpu: u32,
    /// One pool of slots for every probe, instead of one per probe: less
    /// memory, but a flood of one kind of record, such as file opens, can
    /// then take the slots of the others, the process lifecycle included.
    /// More slots per CPU make up for it.
    pub shared_slots: bool,
}

/// The default of [`LoaderConfig::slots_per_cpu`].
pub const DEFAULT_SLOTS_PER_CPU: u32 = 4;

/// The scratch slots of every CPU.
const SLOTS_MAP: &str = "pulsar_slots";

/// The stack of free scratch slots of every CPU.
const FREE_SLOTS_MAP: &str = "pulsar_free_slots";

impl Default for LoaderConfig {
    fn default() -> Self {
        Self {
            pin_dir: PathBuf::from(DEFAULT_PIN_DIR),
            ring_size: default_ring_size(),
            shed: ShedThresholds::default(),
            log_level: LogLevel::Error,
            cgroup_root: PathBuf::from(DEFAULT_CGROUP_ROOT),
            btf_path: None,
            slots_per_cpu: DEFAULT_SLOTS_PER_CPU,
            shared_slots: false,
        }
    }
}

/// When the probes shed records: those of a class are shed while the bytes
/// waiting in the ring are more than this percentage of its size. Lifecycle
/// records never are. 100 never sheds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShedThresholds {
    /// File operations, connections and the records of extensions.
    pub control: u8,
    /// Packets.
    pub bulk: u8,
}

/// Packets are shed first, from half of the ring, and the rest from three
/// quarters: the last quarter is left to the lifecycle.
impl Default for ShedThresholds {
    fn default() -> Self {
        Self {
            control: 75,
            bulk: 50,
        }
    }
}

impl ShedThresholds {
    /// `PULSAR_SHED_ABOVE` of ring.bpf.h for a ring of `ring_size` bytes.
    fn bytes(&self, ring_size: u32) -> [u32; PULSAR_CLASS_MAX as usize] {
        // Thresholds are at most 100, so the result fits.
        let above = |percent: u8| (u64::from(ring_size) * u64::from(percent) / 100) as u32;
        let mut bytes = [0; PULSAR_CLASS_MAX as usize];
        bytes[PULSAR_CLASS_LIFECYCLE as usize] = ring_size;
        bytes[PULSAR_CLASS_CONTROL as usize] = above(self.control);
        bytes[PULSAR_CLASS_BULK as usize] = above(self.bulk);
        bytes
    }
}

/// 2 MiB per CPU, rounded up to a power of two, between 8 and 128 MiB.
pub fn default_ring_size() -> u32 {
    const MIB: usize = 1024 * 1024;
    let cpus = online_cpus().map_or(1, |cpus| cpus.len());
    let size = (2 * MIB * cpus)
        .next_power_of_two()
        .clamp(8 * MIB, 128 * MIB);
    size as u32
}

#[derive(Debug, Error)]
pub enum LoadError {
    #[error("raising the memlock limit")]
    Memlock(#[source] nix::Error),
    #[error("at least one scratch slot per CPU is needed")]
    NoSlots,
    #[error("reading the number of possible CPUs from {0}")]
    PossibleCpus(&'static str, #[source] io::Error),
    #[error("{probe}: filling the stacks of free scratch slots")]
    FreeSlots {
        probe: &'static str,
        #[source]
        source: MapError,
    },
    #[error("{probe}: running the iterator {program}")]
    Iterate {
        probe: &'static str,
        program: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("ring size {0} is not a power of two multiple of the page size")]
    RingSize(u32),
    #[error("shed threshold {0}% is above 100%")]
    ShedThreshold(u8),
    #[error("preparing the pin directory {path}")]
    PinDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("reading the kernel BTF")]
    Btf(#[from] aya::BtfError),
    #[error("reading the kernel version: {0}")]
    KernelVersion(String),
    #[error("{probe}: no object built for {features:?}")]
    NoVariant {
        probe: &'static str,
        features: BpfFeatures,
    },
    #[error("{probe}: all {PULSAR_PRODUCER_MAX} producer ids are taken")]
    TooManyProducers { probe: &'static str },
    #[error("{probe}: object not built against ABI version {PULSAR_ABI_VERSION}")]
    AbiMismatch { probe: &'static str },
    #[error("{probe}: loading the object")]
    Load {
        probe: &'static str,
        #[source]
        source: Box<EbpfError>,
    },
    #[error("{probe}: program {program} not found")]
    ProgramNotFound {
        probe: &'static str,
        program: &'static str,
    },
    #[error("{probe}: opening the cgroup {path}")]
    Cgroup {
        probe: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{probe}: attaching {attach:?}")]
    Attach {
        probe: &'static str,
        attach: Attach,
        #[source]
        source: Box<aya::programs::ProgramError>,
    },
}

/// Loads probe objects into the shared ring, giving each its producer id.
pub struct Loader {
    config: LoaderConfig,
    features: BpfFeatures,
    btf: Btf,
    kernel_version: u32,
    /// `PULSAR_SHED_ABOVE` of every object.
    shed_above: [u32; PULSAR_CLASS_MAX as usize],
    next_producer: u32,
    /// The CPUs the kernel may ever use: the slots have one stack per CPU.
    possible_cpus: u32,
    /// The shared pool of slots was created, by the first object loaded.
    shared_slots_filled: bool,
}

impl Loader {
    /// Removes the pins of an earlier run: they would be reused as they are.
    pub fn new(config: LoaderConfig) -> Result<Self, LoadError> {
        let page_size = nix::unistd::sysconf(nix::unistd::SysconfVar::PAGE_SIZE)
            .ok()
            .flatten()
            .unwrap_or(4096) as u32;
        if !config.ring_size.is_power_of_two() || !config.ring_size.is_multiple_of(page_size) {
            return Err(LoadError::RingSize(config.ring_size));
        }
        let ShedThresholds { control, bulk } = config.shed;
        if let Some(percent) = [control, bulk].into_iter().find(|percent| *percent > 100) {
            return Err(LoadError::ShedThreshold(percent));
        }
        if config.slots_per_cpu == 0 {
            return Err(LoadError::NoSlots);
        }
        let possible_cpus =
            nr_cpus().map_err(|(path, source)| LoadError::PossibleCpus(path, source))? as u32;
        // Map memory is charged to RLIMIT_MEMLOCK before kernel 5.11.
        setrlimit(Resource::RLIMIT_MEMLOCK, u64::MAX, u64::MAX).map_err(LoadError::Memlock)?;
        reset_pin_dir(&config.pin_dir).map_err(|source| LoadError::PinDir {
            path: config.pin_dir.clone(),
            source,
        })?;
        let kernel_version = KernelVersion::current()
            .map_err(|err| LoadError::KernelVersion(err.to_string()))?
            .code();
        let btf = match &config.btf_path {
            Some(path) => Btf::parse_file(path, Endianness::default())?,
            None => Btf::from_sys_fs()?,
        };
        Ok(Self {
            features: autodetect_features(),
            btf,
            kernel_version,
            shed_above: config.shed.bytes(config.ring_size),
            // 0 is never assigned, so an object loaded some other way stands out.
            next_producer: 1,
            possible_cpus,
            shared_slots_filled: false,
            config,
        })
    }

    pub fn features(&self) -> &BpfFeatures {
        &self.features
    }

    pub fn pin_dir(&self) -> &Path {
        &self.config.pin_dir
    }

    /// Loads the object of `spec` built for this kernel, under a new producer
    /// id. Nothing is attached yet.
    pub fn load(&mut self, spec: &ProbeSpec) -> Result<LoadedProbe, LoadError> {
        let probe = spec.name;
        let object =
            objects::select(spec.objects, &self.features).ok_or_else(|| LoadError::NoVariant {
                probe,
                features: self.features.clone(),
            })?;
        let producer = self.next_producer;
        if producer >= PULSAR_PRODUCER_MAX {
            return Err(LoadError::TooManyProducers { probe });
        }
        // The value doesn't matter: only an object built against this ABI
        // version has a global with this name (see ring.bpf.h).
        let stamp = format!("PULSAR_ABI_V{PULSAR_ABI_VERSION}");
        let mut loader = EbpfLoader::new();
        let pins = [SLOTS_MAP, FREE_SLOTS_MAP].map(|map| (map, self.config.pin_dir.join(map)));
        if self.config.shared_slots {
            // The first object creates and pins the pool, the others reuse it.
            for (map, path) in &pins {
                loader.map_pin_path(map, path.as_path());
            }
        }
        let mut ebpf = loader
            .btf(Some(&self.btf))
            .default_map_pin_directory(&self.config.pin_dir)
            .map_max_entries(RING_MAP, self.config.ring_size)
            .map_max_entries(SLOTS_MAP, self.config.slots_per_cpu)
            .map_max_entries(FREE_SLOTS_MAP, self.possible_cpus)
            .override_global(&stamp, &0u32, true)
            .override_global("PULSAR_PRODUCER_ID", &producer, true)
            .override_global("PULSAR_SHED_ABOVE", &self.shed_above, true)
            .override_global("log_level", &(self.config.log_level as i32), true)
            .override_global("LINUX_KERNEL_VERSION", &self.kernel_version, true)
            .load(object)
            .map_err(|source| match source {
                EbpfError::ParseError(aya_obj::ParseError::SymbolNotFound { ref name })
                    if *name == stamp =>
                {
                    LoadError::AbiMismatch { probe }
                }
                source => LoadError::Load {
                    probe,
                    source: Box::new(source),
                },
            })?;
        if !(self.config.shared_slots && self.shared_slots_filled) {
            fill_free_slots(&mut ebpf, self.possible_cpus, self.config.slots_per_cpu)
                .map_err(|source| LoadError::FreeSlots { probe, source })?;
            self.shared_slots_filled = self.config.shared_slots;
        }
        self.next_producer += 1;
        Ok(LoadedProbe {
            name: probe,
            producer: ProducerId(producer),
            programs: (spec.programs)(&self.features),
            fill: spec.fill,
            ebpf,
        })
    }

    /// Loads and attaches every program of `probe`.
    pub fn attach(&self, probe: &mut LoadedProbe) -> Result<(), LoadError> {
        for &attach in &probe.programs {
            let name = probe.name;
            let not_found = || LoadError::ProgramNotFound {
                probe: name,
                program: attach.program(),
            };
            let failed = |source| LoadError::Attach {
                probe: name,
                attach,
                source: Box::new(source),
            };
            let program = probe
                .ebpf
                .program_mut(attach.program())
                .ok_or_else(not_found)?;
            match attach {
                Attach::RawTracePoint(tracepoint) => {
                    let program: &mut RawTracePoint = program.try_into().map_err(failed)?;
                    program.load().map_err(failed)?;
                    program.attach(tracepoint).map_err(failed)?;
                }
                Attach::Kprobe(function) => {
                    let program: &mut KProbe = program.try_into().map_err(failed)?;
                    program.load().map_err(failed)?;
                    program.attach(function, 0).map_err(failed)?;
                }
                Attach::Lsm(hook) => {
                    let program: &mut Lsm = program.try_into().map_err(failed)?;
                    program.load(hook, &self.btf).map_err(failed)?;
                    program.attach().map_err(failed)?;
                }
                Attach::CgroupSkbEgress(_) | Attach::CgroupSkbIngress(_) => {
                    let attach_type = match attach {
                        Attach::CgroupSkbEgress(_) => CgroupSkbAttachType::Egress,
                        _ => CgroupSkbAttachType::Ingress,
                    };
                    let path = &self.config.cgroup_root;
                    let cgroup = fs::File::open(path).map_err(|source| LoadError::Cgroup {
                        probe: name,
                        path: path.clone(),
                        source,
                    })?;
                    let program: &mut CgroupSkb = program.try_into().map_err(failed)?;
                    program.load().map_err(failed)?;
                    // From 5.7 aya attaches with a link, which takes no
                    // flags and leaves room for other programs, such as
                    // another Pulsar's. `Single` is no flags.
                    program
                        .attach(cgroup, attach_type, CgroupAttachMode::Single)
                        .map_err(failed)?;
                }
            }
        }
        Ok(())
    }

    /// Runs the iterator `program` of `probe` over `target`, such as "task"
    /// or "task_file", and returns what it wrote. Needs the BTF in the
    /// kernel.
    pub fn iterate(
        &self,
        probe: &mut LoadedProbe,
        program: &'static str,
        target: &str,
    ) -> Result<Vec<u8>, LoadError> {
        let name = probe.name;
        let failed = |source: Box<dyn std::error::Error + Send + Sync>| LoadError::Iterate {
            probe: name,
            program,
            source,
        };
        let iter: &mut Iter = probe
            .ebpf
            .program_mut(program)
            .ok_or_else(|| LoadError::ProgramNotFound {
                probe: name,
                program,
            })?
            .try_into()
            .map_err(|err| failed(Box::new(err)))?;
        if iter.fd().is_err() {
            iter.load(target, &self.btf)
                .map_err(|err| failed(Box::new(err)))?;
        }
        let link = iter.attach().map_err(|err| failed(Box::new(err)))?;
        let link = iter.take_link(link).map_err(|err| failed(Box::new(err)))?;
        let mut file = link.into_file().map_err(|err| failed(Box::new(err)))?;
        let mut written = Vec::new();
        file.read_to_end(&mut written)
            .map_err(|err| failed(Box::new(err)))?;
        Ok(written)
    }

    /// Removes the pins. Maps stay alive while something still uses them.
    pub fn remove_pins(&self) -> io::Result<()> {
        reset_pin_dir(&self.config.pin_dir)?;
        fs::remove_dir(&self.config.pin_dir)
    }
}

/// Creates the stack of free slots of every CPU, with exactly `slots`
/// entries: the kernel doesn't compare the capacity of an inner stack with
/// the template in C.
fn fill_free_slots(ebpf: &mut Ebpf, cpus: u32, slots: u32) -> Result<(), MapError> {
    let Some(map) = ebpf.map_mut(FREE_SLOTS_MAP) else {
        return Ok(());
    };
    let mut stacks: ArrayOfMaps<_, Stack<MapData, u32>> = ArrayOfMaps::try_from(map)?;
    for cpu in 0..cpus {
        let mut free = Stack::<MapData, u32>::create(slots, 0)?;
        // Pushed last, slot 0 is the first taken.
        for index in (0..slots).rev() {
            free.push(index, 0)?;
        }
        stacks.set(cpu, &free, 0)?;
    }
    Ok(())
}

/// Creates `dir` and removes the pins in it. Only files directly in `dir` are
/// removed, so a wrong path can't take a whole tree with it.
fn reset_pin_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// A loaded object. Dropping it detaches its programs.
pub struct LoadedProbe {
    name: &'static str,
    producer: ProducerId,
    programs: Vec<Attach>,
    fill: &'static [(&'static str, &'static str)],
    ebpf: Ebpf,
}

impl LoadedProbe {
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// See [`ProbeSpec::fill`].
    pub fn fill(&self) -> &'static [(&'static str, &'static str)] {
        self.fill
    }

    pub fn producer(&self) -> ProducerId {
        self.producer
    }

    pub fn ebpf(&self) -> &Ebpf {
        &self.ebpf
    }

    /// For the maps a probe is configured through.
    pub fn ebpf_mut(&mut self) -> &mut Ebpf {
        &mut self.ebpf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shed_thresholds_in_bytes() {
        const RING: u32 = 4096;
        let bytes = ShedThresholds::default().bytes(RING);
        assert_eq!(bytes[PULSAR_CLASS_LIFECYCLE as usize], RING);
        assert_eq!(bytes[PULSAR_CLASS_CONTROL as usize], RING / 4 * 3);
        assert_eq!(bytes[PULSAR_CLASS_BULK as usize], RING / 2);
        let never = ShedThresholds {
            control: 100,
            bulk: 100,
        };
        assert_eq!(never.bytes(RING), [RING; PULSAR_CLASS_MAX as usize]);
    }

    #[test]
    fn shed_threshold_above_100_is_refused() {
        let config = LoaderConfig {
            ring_size: 1 << 20,
            shed: ShedThresholds {
                control: 75,
                bulk: 101,
            },
            ..LoaderConfig::default()
        };
        assert!(matches!(
            Loader::new(config),
            Err(LoadError::ShedThreshold(101))
        ));
    }
}

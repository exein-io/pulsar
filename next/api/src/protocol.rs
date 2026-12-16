//! What the API sends, as JSON. The server and the client share these types.

use serde::{Deserialize, Serialize};

/// The body of `GET /status`: what a running Pulsar is made of, and what it
/// has counted so far.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The file the kernel's BTF was read from, or `None` for the kernel's
    /// own. With a file, LSM programs can't be loaded, and probes attach
    /// their kprobe fallbacks.
    pub btf: Option<String>,
    /// The modules, in the order they were added, disabled ones included.
    pub modules: Vec<Module>,
    /// The counts since start.
    pub stats: Stats,
}

/// A module: probes, detectors and reporters that the configuration turns on
/// or off as one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Module {
    /// Its name, such as `network-monitor`.
    pub name: String,
    /// Whether the configuration turns it on. A disabled module has no
    /// parts.
    pub enabled: bool,
    /// Its probes.
    pub probes: Vec<Probe>,
    /// Its detectors' names.
    pub detectors: Vec<String>,
    /// Its reporters.
    pub reporters: Vec<Reporter>,
}

/// A probe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    /// Its name, such as `process`.
    pub name: String,
    /// The kinds of hook its programs are attached to on this kernel, each
    /// once: `lsm`, `kprobe`, `raw_tracepoint` or `cgroup_skb`.
    pub hooks: Vec<String>,
}

/// A reporter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reporter {
    /// Its name.
    pub name: String,
    /// The threats it lost because it fell behind.
    pub dropped: u64,
}

/// The counts since start.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// Records read from the ring.
    pub records: u64,
    /// Records that failed validation or decoding.
    pub invalid: u64,
    /// Records of a producer no probe decodes.
    pub unknown_producer: u64,
    /// Records lost in the kernel because the ring was full.
    pub lost: u64,
    /// Records the probes shed before the ring was full, per class.
    pub shed: Shed,
    /// Runs of probe programs the kernel skipped.
    pub missed: u64,
    /// Threats built.
    pub threats: u64,
}

/// Records shed, per class.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shed {
    /// File operations, connections and the records of extensions.
    pub control: u64,
    /// Packets.
    pub bulk: u64,
}

/// A line of `GET /monitor`, such as `{"threat":{...}}` or `{"lost":12}`.
/// `E` is an event, `T` a threat: a client that doesn't know a build's types
/// can read them as `serde_json::Value`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Line<E, T> {
    /// An event, after the detectors saw it. Only with `?all`.
    Event(E),
    /// A threat.
    Threat(T),
    /// How many items the monitor lost here because it fell behind: threats
    /// only without `?all`, events and threats with it.
    Lost(u64),
}

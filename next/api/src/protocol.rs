//! What the API sends, as JSON. The server and the client share these types.

use std::{fmt, time::SystemTime};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, Visitor},
};
use serde_json::value::RawValue;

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

/// A threat, as a client reads it from a monitor: the fields it uses. The
/// server sends more, which are ignored.
#[derive(Clone, Debug, Deserialize)]
pub struct Threat {
    /// When the processor built it.
    pub timestamp: SystemTime,
    /// The detector that reported it.
    pub detector: String,
    /// What the detector found.
    pub kind: ThreatKind,
    /// The detector's description of it.
    pub description: String,
    /// The process it is about, as the process table knew it.
    pub subject: Process,
    /// The event that triggered it, if any.
    pub event: Option<Event>,
}

/// A process as the process table knew it. Every field can be unknown.
#[derive(Clone, Debug, Deserialize)]
pub struct Process {
    /// Its pid.
    pub pid: Option<u32>,
    /// The file it executed last.
    pub image: Option<Text>,
    /// Its container; `None` also on the host.
    pub container: Option<Container>,
}

/// An event, as a client reads it from a monitor.
#[derive(Clone, Debug, Deserialize)]
pub struct Event {
    /// What every event has.
    pub header: Header,
    /// What happened.
    pub payload: Payload,
}

/// The header of an event.
#[derive(Clone, Debug, Deserialize)]
pub struct Header {
    /// When the record was written.
    pub timestamp: SystemTime,
    /// The probe that wrote the record.
    pub source: String,
    /// The process the record is about, unless the probe couldn't tell.
    pub subject: Option<Subject>,
    /// The file the process executed last, if known.
    pub image: Option<Text>,
    /// The process's container; `None` also on the host.
    pub container: Option<Container>,
}

/// The process of a record.
#[derive(Clone, Debug, Deserialize)]
pub struct Subject {
    /// Its pid.
    pub pid: u32,
}

/// A string a probe may have read only in part.
#[derive(Clone, Debug, Deserialize)]
pub struct Text {
    /// What was read.
    pub value: String,
}

/// A container.
#[derive(Clone, Debug, Deserialize)]
pub struct Container {
    /// `docker` or `podman`.
    pub engine: String,
    /// Its id.
    pub id: String,
}

/// A payload: the name of its variant, and its fields as the server wrote
/// them. Builds define their own variants, so the fields are kept as JSON.
/// Written as `{"type": "Exec", "content": {...}}`, without `content` for a
/// variant with no fields.
#[derive(Clone, Debug, Deserialize)]
pub struct Payload {
    /// The variant's name, such as `Exec`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The variant's fields.
    pub content: Option<Box<RawValue>>,
}

/// A threat kind: the name of its variant, and its fields as the server
/// wrote them. Builds define their own kinds, so the fields are kept as
/// JSON. Written as `{"Rule": {...}}`, or `"Rule"` for a kind with no
/// fields.
#[derive(Clone, Debug)]
pub struct ThreatKind {
    /// The variant's name, such as `Rule`.
    pub name: String,
    /// The variant's fields.
    pub fields: Option<Box<RawValue>>,
}

impl<'de> Deserialize<'de> for ThreatKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KindVisitor;

        impl<'de> Visitor<'de> for KindVisitor {
            type Value = ThreatKind;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a variant's name, or a map from it to its fields")
            }

            fn visit_str<E: de::Error>(self, name: &str) -> Result<ThreatKind, E> {
                Ok(ThreatKind {
                    name: name.to_string(),
                    fields: None,
                })
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ThreatKind, A::Error> {
                let Some((name, fields)) = map.next_entry::<String, Box<RawValue>>()? else {
                    return Err(de::Error::invalid_length(0, &self));
                };
                if map.next_key::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(2, &self));
                }
                Ok(ThreatKind {
                    name,
                    fields: Some(fields),
                })
            }
        }

        deserializer.deserialize_any(KindVisitor)
    }
}

/// What the server writes, read back with the client's types: the two must
/// not drift apart.
#[cfg(all(test, feature = "server"))]
mod tests {
    use std::{sync::Arc, time::Duration};

    use pulsar_next_core::{
        event as core_event,
        payload::{Cut, OssPayload, Text as CoreText},
        threat::{self as core_threat, Category, OssThreatKind, RuleThreat, Severity},
        tracker::Empty,
    };

    use super::*;

    fn text(value: &str) -> CoreText {
        CoreText {
            value: value.to_string(),
            cut: Cut::Whole,
        }
    }

    fn event() -> core_event::Event<OssPayload> {
        core_event::Event {
            header: core_event::Header {
                timestamp: SystemTime::UNIX_EPOCH + Duration::from_millis(1500),
                source: "process",
                subject: Some(core_event::Subject {
                    pid: 42,
                    ppid: 1,
                    uid: 0,
                    gid: 0,
                    start_time: 7,
                    exec_id: 1,
                    cgroup_id: 1,
                }),
                image: Some(text("/usr/bin/cat")),
                container: Some(core_event::Container {
                    engine: "docker".to_string(),
                    id: "0123456789abcdef".to_string(),
                }),
                fork_time: None,
            },
            payload: OssPayload::Exit { exit_code: 3 },
        }
    }

    fn round_trip(line: &impl Serialize) -> Line<Event, Threat> {
        serde_json::from_str(&serde_json::to_string(line).unwrap()).unwrap()
    }

    #[test]
    fn an_event_reads_back() {
        let Line::Event(event) = round_trip(&Line::<_, ()>::Event(&event())) else {
            panic!("not an event");
        };
        let header = &event.header;
        assert_eq!(
            header.timestamp,
            SystemTime::UNIX_EPOCH + Duration::from_millis(1500)
        );
        assert_eq!(header.source, "process");
        assert_eq!(header.subject.as_ref().map(|subject| subject.pid), Some(42));
        assert_eq!(
            header.image.as_ref().map(|image| &*image.value),
            Some("/usr/bin/cat")
        );
        let container = header.container.as_ref().unwrap();
        assert_eq!(
            (&*container.engine, &*container.id),
            ("docker", "0123456789abcdef")
        );
        assert_eq!(event.payload.kind, "Exit");
        assert_eq!(event.payload.content.unwrap().get(), r#"{"exit_code":3}"#);
    }

    #[test]
    fn a_threat_reads_back() {
        let threat = core_threat::Threat {
            id: uuid::Uuid::now_v7(),
            detector: "rules-engine",
            kind: OssThreatKind::Rule(RuleThreat {
                rule: "cat".to_string(),
                category: Category::Execution,
                severity: Severity::Low,
            }),
            description: "cat ran".to_string(),
            event: Some(Arc::new(event())),
            subject: core_threat::ProcessSnapshot {
                pid: Some(42),
                image: Some(text("/usr/bin/cat")),
                ..Default::default()
            },
            context: Empty,
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(2),
        };
        let Line::Threat(threat) = round_trip(&Line::<(), _>::Threat(&threat)) else {
            panic!("not a threat");
        };
        assert_eq!(
            threat.timestamp,
            SystemTime::UNIX_EPOCH + Duration::from_secs(2)
        );
        assert_eq!(
            (&*threat.detector, &*threat.description),
            ("rules-engine", "cat ran")
        );
        assert_eq!(threat.kind.name, "Rule");
        assert_eq!(
            threat.kind.fields.unwrap().get(),
            r#"{"rule":"cat","category":"execution","severity":"low"}"#
        );
        assert_eq!(threat.subject.pid, Some(42));
        assert!(threat.subject.container.is_none());
        assert_eq!(threat.event.unwrap().payload.kind, "Exit");
    }

    #[test]
    fn a_kind_without_fields_is_its_name_and_a_map_has_one_entry() {
        let kind: ThreatKind = serde_json::from_str(r#""Exhausted""#).unwrap();
        assert_eq!((&*kind.name, kind.fields.is_none()), ("Exhausted", true));
        assert!(serde_json::from_str::<ThreatKind>(r#"{"A":1,"B":2}"#).is_err());
        assert!(serde_json::from_str::<ThreatKind>("{}").is_err());
    }
}

//! Pulsar's userspace core: the event model, the process table, the processor
//! and the builder that wires modules of probes, detectors and reporters,
//! and a tracker, together.
//!
//! ```text
//! ring (pulsar_next_bpf) ─▶ ingest task ─▶ processor task ─▶ threats ─▶ reporter tasks
//!                                           decode, table, tracker, detectors
//! ```
//!
//! An extension (pulsar-enterprise, a community crate) brings its own probes,
//! payload variants, threat kinds, tracker, detectors and reporters.
//! Components are generic over the two enums of a build: its payloads,
//! [`PayloadSet`](payload::PayloadSet), and its threat kinds,
//! [`ThreatKindSet`](threat::ThreatKindSet); see [`compose_payload!`] and
//! [`compose_threat_kind!`]. Threats and reporters are also generic over the
//! context of the build's [`Tracker`](tracker::Tracker). The [`tracker`]
//! module shows how the parts connect.
//!
//! A running Pulsar can be watched through an
//! [`Observer`](observer::Observer): its status, its threats, and every event.

pub mod daemon;
pub mod detector;
pub mod event;
pub mod module;
pub mod observer;
pub mod payload;
pub mod probe;
pub mod processor;
pub mod seed;
pub mod table;
pub mod threat;
pub mod time;
pub mod tracker;

pub use daemon::{CoreConfig, OssPulsar, Pulsar};

//! Pulsar's userspace core: the event model, the process table, the processor
//! and the builder that wires probes, detectors and reporters together.
//!
//! ```text
//! ring (pulsar_next_bpf) ─▶ ingest task ─▶ processor task ─▶ threats ─▶ reporter tasks
//!                                           decode, table, detectors
//! ```
//!
//! An extension (pulsar-enterprise, a community crate) brings its own probes,
//! payload variants, threat kinds, detectors and reporters. Components are
//! generic over the two enums of a build: its payloads,
//! [`PayloadSet`](payload::PayloadSet), and its threat kinds,
//! [`ThreatKindSet`](threat::ThreatKindSet); see [`compose_payload!`] and
//! [`compose_threat_kind!`].

pub mod daemon;
pub mod detector;
pub mod event;
pub mod payload;
pub mod probe;
pub mod processor;
pub mod seed;
pub mod table;
pub mod threat;
pub mod time;

pub use daemon::{CoreConfig, Pulsar};

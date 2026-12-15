//! Stand-in for pulsar-enterprise's platform connector: prints every threat as
//! one JSON line in the shape the platform receives, with the depth of its
//! process from the extension's tracker.

use std::sync::Arc;

use pulsar_next_core::{
    event::Event,
    processor::{ReportError, Reporter},
    threat::{Threat, ThreatKindSet},
};
use serde::Serialize;

use crate::{
    schema::{ExtPayload, ExtThreatKind},
    tracker::Depth,
};

/// Prints threats to stdout.
pub struct PlatformStub;

/// A threat as the platform receives it.
#[derive(Serialize)]
struct PlatformThreat<'a> {
    /// The threat's id.
    id: String,
    /// The name of the threat kind.
    threat_type: &'static str,
    /// The threat kind, with its fields.
    threat: &'a ExtThreatKind,
    /// The detector that reported it.
    detector: &'static str,
    /// The detector's description of it.
    description: &'a str,
    /// The event that triggered it.
    event: Option<&'a Event<ExtPayload>>,
    /// The pid of its process.
    pid: Option<u32>,
    /// The image of its process.
    image: Option<&'a str>,
    /// The depth of its process.
    depth: Depth,
}

impl Reporter<ExtPayload, ExtThreatKind, Depth> for PlatformStub {
    fn name(&self) -> &'static str {
        "platform-stub"
    }

    async fn report(
        &mut self,
        threat: Arc<Threat<ExtPayload, ExtThreatKind, Depth>>,
    ) -> Result<(), ReportError> {
        let message = PlatformThreat {
            id: threat.id.to_string(),
            threat_type: threat.kind.name(),
            threat: &threat.kind,
            detector: threat.detector,
            description: &threat.description,
            event: threat.event.as_deref(),
            pid: threat.subject.pid,
            image: threat
                .subject
                .image
                .as_ref()
                .map(|image| image.value.as_str()),
            depth: threat.context,
        };
        println!("{}", serde_json::to_string(&message)?);
        Ok(())
    }
}

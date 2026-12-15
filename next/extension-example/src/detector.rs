//! Stand-in for pulsar-enterprise's anomaly detection. The model is replaced by
//! a trivial score; what it shows is a detector on an extension kind that
//! reads the extension's tracker and reports an extension threat kind.

use pulsar_next_core::{
    detector::{Detector, Interest, OnEventCtx},
    tracker::Tracked,
};

use crate::{
    schema::{ExtPayload, ExtPayloadKind, ExtThreatKind},
    tracker::DepthTracker,
};

/// Scores at or above it are reported.
const THRESHOLD: f32 = 0.4;

/// Reports processes that use many different syscalls.
pub struct AnomalyStub {
    /// How deep each process is, for the description.
    pub depths: Tracked<DepthTracker>,
}

impl Detector<ExtPayload, ExtThreatKind> for AnomalyStub {
    fn name(&self) -> &'static str {
        "anomaly-stub"
    }

    fn interest(&self) -> Interest<ExtPayloadKind> {
        Interest::Kinds(vec![ExtPayloadKind::SyscallActivity])
    }

    fn on_event(&mut self, cx: &mut OnEventCtx<'_, ExtPayload, ExtThreatKind>) {
        let event = cx.event();
        let ExtPayload::SyscallActivity { histogram, .. } = &event.payload else {
            return;
        };
        // The share of syscall numbers the process used.
        let used = histogram.iter().filter(|count| **count > 0).count();
        let score = used as f32 / histogram.len() as f32;
        if score < THRESHOLD {
            return;
        }
        let mut description = format!("{used} different syscalls");
        let depth = event
            .header
            .subject
            .as_ref()
            .and_then(|subject| self.depths.get(cx).depth(subject.id()));
        if let Some(depth) = depth {
            description += &format!(", {depth} forks deep");
        }
        cx.report(ExtThreatKind::Ml { score }, description);
    }
}

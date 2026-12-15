//! Stand-in for pulsar-enterprise's anomaly detection. The model is replaced by
//! a trivial score; what it shows is a detector on an extension kind that
//! reads the process table and reports an extension threat kind.

use pulsar_next_core::{
    detector::{Detector, Interest, OnEventCtx},
    payload::{PayloadKind, PayloadSet},
};

use crate::schema::{ExtPayload, ExtPayloadKind, ExtThreatKind};

/// Scores at or above it are reported.
const THRESHOLD: f32 = 0.4;

pub struct AnomalyStub;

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
        // The model's context: the last events of the process.
        let window = event
            .header
            .subject
            .as_ref()
            .and_then(|subject| cx.table().window(subject.id()));
        if let Some((events, spans_gap)) = window {
            let kinds: Vec<_> = events
                .iter()
                .map(|event| event.payload.kind().name())
                .collect();
            description += &format!(", after {}", kinds.join(", "));
            if spans_gap {
                description += " (some lost)";
            }
        }
        cx.report(ExtThreatKind::Ml { score }, description);
    }
}

//! The extension's payloads and threat kinds: Pulsar's, plus its own.

use pulsar_next_core::Pulsar;

use crate::tracker::Depth;

pulsar_next_core::compose_payload! {
    pub ExtPayload, kind = ExtPayloadKind {
        /// The syscalls of a process, counted until it exited.
        SyscallActivity {
            total: u64,
            /// By syscall number, for the lowest numbers.
            #[validatron(skip)]
            histogram: Vec<u64>,
        },
    }
}

pulsar_next_core::compose_threat_kind! {
    pub ExtThreatKind {
        /// The model found the process anomalous.
        Ml { score: f32 },
    }
}

/// Pulsar with the extension.
pub type ExtPulsar = Pulsar<ExtPayload, ExtThreatKind, Depth>;

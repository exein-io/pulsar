//! Threats: what detectors report and reporters receive.

use std::{fmt, sync::Arc, time::SystemTime};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    event::{Container, Event},
    payload::{Argv, Text},
};

/// A threat kind enum, composed by [`compose_threat_kind!`](crate::compose_threat_kind).
/// Rule threats convert into it, so the rules engine works in any build.
pub trait ThreatKindSet:
    Serialize + Clone + fmt::Debug + Send + Sync + From<RuleThreat> + 'static
{
    /// The name of the variant.
    fn name(&self) -> &'static str;
}

/// Declares a threat kind enum with the OSS kind, `Rule`, followed by the
/// given ones:
///
/// ```ignore
/// pulsar_next_core::compose_threat_kind! {
///     pub ExtThreatKind { Ml { score: f32 } }
/// }
/// ```
///
/// The enum derives `serde::Serialize`, so the calling crate depends on `serde`.
#[macro_export]
macro_rules! compose_threat_kind {
    ($(#[$meta:meta])* $vis:vis $name:ident {
        $( $(#[$vmeta:meta])* $var:ident { $( $field:ident : $fty:ty ),* $(,)? } ),* $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, serde::Serialize)]
        $vis enum $name {
            Rule($crate::threat::RuleThreat),
            $( $(#[$vmeta])* $var { $( $field : $fty ),* }, )*
        }

        impl $crate::threat::ThreatKindSet for $name {
            fn name(&self) -> &'static str {
                match self {
                    Self::Rule(_) => "Rule",
                    $( Self::$var { .. } => stringify!($var), )*
                }
            }
        }

        impl From<$crate::threat::RuleThreat> for $name {
            fn from(threat: $crate::threat::RuleThreat) -> Self {
                Self::Rule(threat)
            }
        }
    };
}

compose_threat_kind! {
    /// The threat kinds of Pulsar's own detectors.
    pub OssThreatKind {}
}

/// A rule of the rules engine matched.
#[derive(Clone, Debug, Serialize)]
pub struct RuleThreat {
    /// The rule's name.
    pub rule: String,
    /// The rule's category.
    pub category: Category,
    /// The rule's severity.
    pub severity: Severity,
}

/// The category of a rule, after the tactics of MITRE ATT&CK.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    CommandAndControl,
    CredentialAccess,
    DefenseEvasion,
    Discovery,
    Execution,
    Exfiltration,
    Generic,
    Impact,
    InitialAccess,
    LateralMovement,
    Persistence,
    PrivilegeEscalation,
    Reconnaissance,
    ResourceDevelopment,
}

/// How severe the threats of a rule are.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// A process as the process table knew it. Every field can be unknown.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ProcessSnapshot {
    /// Its pid.
    pub pid: Option<u32>,
    /// When it was forked.
    pub start_time: Option<SystemTime>,
    /// Its parent's pid.
    pub ppid: Option<u32>,
    /// Its user id.
    pub uid: Option<u32>,
    /// Its group id.
    pub gid: Option<u32>,
    /// The file it executed last.
    pub image: Option<Text>,
    /// The arguments of that exec.
    pub argv: Option<Argv>,
    /// Its container; `None` also on the host.
    pub container: Option<Container>,
    /// Whether it had exited.
    pub exited: bool,
}

/// What a detector found, completed by the processor. `C` is the context of
/// the build's tracker, [`Empty`](crate::tracker::Empty) without one.
#[derive(Serialize)]
pub struct Threat<P, T, C> {
    /// UUID v7: sorts by creation time.
    pub id: Uuid,
    /// The name of the detector that reported it.
    pub detector: &'static str,
    /// What the detector found.
    pub kind: T,
    /// The detector's description of it.
    pub description: String,
    /// The event that triggered it; `None` for a threat about a process, not
    /// tied to one event.
    pub event: Option<Arc<Event<P>>>,
    /// The process it is about, as the table knew it when the processor
    /// built the threat. Every field is unknown for a threat about no
    /// process.
    pub subject: ProcessSnapshot,
    /// What the build's tracker attaches to it: its
    /// [`context`](crate::tracker::Tracker::context) of the subject.
    pub context: C,
    /// When the processor built it.
    pub timestamp: SystemTime,
}

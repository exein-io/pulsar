//! The rules engine as a detector: TOML rules over the events of any build,
//! extension kinds included.

use std::{path::PathBuf, sync::Arc};

use engine::RuleEngine;
use pulsar_next_core::{
    event::Event,
    payload::PayloadSet,
    processor::{DetectCtx, Detector, Interest},
    threat::{RuleThreat, ThreatKindSet},
};
use serde::Deserialize;

mod dsl;
mod engine;
mod ruleset;

pub use engine::{Metadata, RuleEngineError};

const DEFAULT_RULES_PATH: &str = "/etc/pulsar/rules";

pub struct RulesDetector<P: PayloadSet> {
    engine: RuleEngine<P>,
}

impl<P: PayloadSet> RulesDetector<P> {
    pub fn new(config: &Config) -> Result<Self, RuleEngineError> {
        Ok(Self {
            engine: RuleEngine::new(&config.rules_path)?,
        })
    }
}

impl<P: PayloadSet, T: ThreatKindSet> Detector<P, T> for RulesDetector<P> {
    fn name(&self) -> &'static str {
        "rules-engine"
    }

    fn interest(&self) -> Interest<P::Kind> {
        Interest::Kinds(self.engine.kinds())
    }

    fn on_event(&mut self, event: &Arc<Event<P>>, cx: &mut DetectCtx<'_, P, T>) {
        for (rule, metadata) in self.engine.matches(event) {
            cx.report(
                RuleThreat {
                    rule: rule.to_string(),
                    category: metadata.category.clone(),
                    severity: metadata.severity.clone(),
                },
                metadata.description.clone(),
            );
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Directory scanned recursively for rule files.
    pub rules_path: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            rules_path: PathBuf::from(DEFAULT_RULES_PATH),
        }
    }
}

//! Shows threats as desktop notifications, with `notify-send` run as the user
//! of the desktop.

use std::{process::Stdio, sync::Arc};

use pulsar_next_core::{
    payload::PayloadSet,
    processor::{ReportError, Reporter},
    threat::{Threat, ThreatKindSet},
};
use serde::Deserialize;
use tokio::process::Command;

pub struct DesktopNotifier {
    config: Config,
}

impl DesktopNotifier {
    pub fn new(config: Config) -> Self {
        Self { config }
    }
}

impl<P: PayloadSet, T: ThreatKindSet, C: Send + Sync> Reporter<P, T, C> for DesktopNotifier {
    fn name(&self) -> &'static str {
        "desktop-notifier"
    }

    async fn report(&mut self, threat: Arc<Threat<P, T, C>>) -> Result<(), ReportError> {
        let title = format!("Pulsar detector {} identified a threat", threat.detector);
        let mut body = format!("{} - {}", threat.kind.name(), threat.description);
        if let Some(event) = &threat.event {
            body += &format!("\n Source event: {:?}", event.payload);
        }
        let output = Command::new(&self.config.notify_send_executable)
            .args([title, body])
            .env("DISPLAY", &self.config.display)
            .env("DBUS_SESSION_BUS_ADDRESS", self.config.bus_address())
            .uid(self.config.user_id)
            .stdin(Stdio::null())
            .output()
            .await
            .map_err(|err| format!("running {}: {err}", self.config.notify_send_executable))?;
        if !output.status.success() {
            return Err(format!(
                "notify-send exited with code {:?}\nStdout: {:?}\nStderr: {:?}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            )
            .into());
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Id of the user running the target desktop environment.
    user_id: u32,
    /// Display the notification is sent to.
    display: String,
    /// Executable used to send the notification.
    notify_send_executable: String,
    /// Address of the target session bus. Defaults to the bus of `user_id`.
    bus_address: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            user_id: 1000,
            display: ":0".to_string(),
            notify_send_executable: "notify-send".to_string(),
            bus_address: None,
        }
    }
}

impl Config {
    fn bus_address(&self) -> String {
        self.bus_address
            .clone()
            .unwrap_or_else(|| format!("unix:path=/run/user/{}/bus", self.user_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_keys_keep_defaults() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.user_id, 1000);
        assert_eq!(config.display, ":0");
        assert_eq!(config.notify_send_executable, "notify-send");
        assert_eq!(config.bus_address(), "unix:path=/run/user/1000/bus");
    }

    #[test]
    fn bus_address_follows_user_id() {
        let config: Config = toml::from_str("user_id = 1001").unwrap();
        assert_eq!(config.bus_address(), "unix:path=/run/user/1001/bus");
    }

    #[test]
    fn explicit_bus_address_wins() {
        let config: Config = toml::from_str(r#"bus_address = "unix:path=/custom""#).unwrap();
        assert_eq!(config.bus_address(), "unix:path=/custom");
    }
}

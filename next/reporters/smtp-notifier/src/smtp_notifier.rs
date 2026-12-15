//! Sends threats by email.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, header::ContentType},
    transport::smtp::authentication::Credentials,
};
use pulsar_next_core::{
    payload::PayloadSet,
    processor::{ReportError, Reporter},
    threat::{Threat, ThreatKindSet},
};
use serde::{Deserialize, Deserializer, de};

mod template;

pub struct SmtpNotifier {
    config: Config,
    template: template::Template,
}

impl SmtpNotifier {
    pub fn new(config: Config) -> Result<Self> {
        Ok(Self {
            config,
            template: template::Template::new()?,
        })
    }
}

impl<P: PayloadSet, T: ThreatKindSet, C: Send + Sync> Reporter<P, T, C> for SmtpNotifier {
    fn name(&self) -> &'static str {
        "smtp-notifier"
    }

    async fn report(&mut self, threat: Arc<Threat<P, T, C>>) -> Result<(), ReportError> {
        let config = &self.config;
        let image = threat
            .subject
            .image
            .as_ref()
            .map_or_else(|| "unknown".to_string(), ToString::to_string);
        let event = threat.event.as_ref().map_or_else(
            || "none".to_string(),
            |event| format!("{:?}", event.payload),
        );
        let description = format!("{} - {}", threat.kind.name(), threat.description);
        let body = self.template.render(
            &threat.timestamp,
            threat.detector,
            &image,
            &description,
            &event,
        )?;

        let mut message_builder = Message::builder()
            .subject(format!("Pulsar Threat Notification - {}", threat.id))
            .from(config.sender.clone())
            .header(ContentType::TEXT_HTML);

        for receiver in config.receivers.iter() {
            message_builder = message_builder.to(receiver.clone())
        }

        let message = message_builder.body(body)?;

        let smtp_transport = match config.encryption {
            Encryption::None => {
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(config.server.as_str())
            }
            Encryption::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(config.server.as_str())?,
            Encryption::StartTls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(config.server.as_str())?
            }
        };

        smtp_transport
            .credentials(Credentials::new(
                config.username.clone(),
                config.password.clone(),
            ))
            .port(config.port)
            .build()
            .send(message)
            .await?;

        Ok(())
    }
}

#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Encryption {
    #[default]
    Tls,
    StartTls,
    None,
}

#[derive(Clone, Debug)]
pub struct Config {
    server: String,
    username: String,
    password: String,
    receivers: Vec<Mailbox>,
    port: u16,
    encryption: Encryption,
    sender: Mailbox,
}

// TODO: drop the intermediate struct once serde can express both the `sender`
// fallback to `username` and a non-empty `receivers`.
#[derive(Deserialize)]
struct RawConfig {
    /// Address of the SMTP server.
    server: String,
    /// User credential for the SMTP server.
    username: String,
    /// Password credential for the SMTP server.
    password: String,
    /// Addresses notifications are sent to. Must not be empty.
    receivers: Vec<Mailbox>,
    /// Port of the SMTP server.
    #[serde(default = "default_port")]
    port: u16,
    /// Encryption used to reach the SMTP server.
    #[serde(default)]
    encryption: Encryption,
    /// Address notifications are sent from. Defaults to `username`.
    sender: Option<Mailbox>,
}

fn default_port() -> u16 {
    465
}

impl TryFrom<RawConfig> for Config {
    type Error = anyhow::Error;

    fn try_from(raw: RawConfig) -> Result<Self> {
        if raw.receivers.is_empty() {
            bail!("`receivers` must not be empty");
        }

        let sender = match raw.sender {
            Some(sender) => sender,
            None => raw.username.parse::<Mailbox>().with_context(|| {
                "if `username` is not an email address, `sender` must be set".to_string()
            })?,
        };

        Ok(Config {
            server: raw.server,
            username: raw.username,
            password: raw.password,
            receivers: raw.receivers,
            port: raw.port,
            encryption: raw.encryption,
            sender,
        })
    }
}

impl<'de> Deserialize<'de> for Config {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = RawConfig::deserialize(deserializer)?;
        Config::try_from(raw).map_err(|err| de::Error::custom(format!("{err:#}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUIRED: &str = r#"
        server = "smtp.example.com"
        password = "secret"
        receivers = ["admin@example.com"]
    "#;

    fn parse(extra: &str) -> Result<Config, toml::de::Error> {
        toml::from_str(&format!("{REQUIRED}\n{extra}"))
    }

    #[test]
    fn sender_defaults_to_username() {
        let config = parse(r#"username = "pulsar@example.com""#).unwrap();
        assert_eq!(config.sender.email.to_string(), "pulsar@example.com");
        assert_eq!(config.port, 465);
    }

    #[test]
    fn sender_overrides_username() {
        let config = parse(
            r#"
            username = "login-name"
            sender = "pulsar@example.com"
            "#,
        )
        .unwrap();
        assert_eq!(config.sender.email.to_string(), "pulsar@example.com");
    }

    #[test]
    fn username_must_be_an_email_without_a_sender() {
        let err = parse(r#"username = "login-name""#).unwrap_err();
        assert!(err.to_string().contains("`sender` must be set"));
    }

    #[test]
    fn empty_receivers_are_rejected() {
        let err = toml::from_str::<Config>(
            r#"
            server = "smtp.example.com"
            username = "pulsar@example.com"
            password = "secret"
            receivers = []
            "#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("must not be empty"));
    }

    #[test]
    fn encryption_parses_from_lowercase() {
        let config = parse(
            r#"
            username = "pulsar@example.com"
            encryption = "starttls"
            "#,
        )
        .unwrap();
        assert!(matches!(config.encryption, Encryption::StartTls));
    }
}

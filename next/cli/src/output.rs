//! What `pulsar-next` prints, in the structure of the old `pulsar` command:
//! a table of the modules for `status`, and for `monitor` one line per item,
//! `[time KIND process] [source] payload`.
//!
//! Text is always written with its styles: the output stream drops them
//! when they don't belong, such as off a terminal (see `anstream`).

use std::{
    io::{self, Write},
    time::SystemTime,
};

use anstyle::{AnsiColor, Color, Style};
use jiff::Timestamp;
use pulsar_next_api::protocol::{Container, Event, Line, Payload, Status, Text, Threat};

/// Bold black on yellow, as the old command's threats.
const THREAT: Style = Style::new()
    .bold()
    .fg_color(Some(Color::Ansi(AnsiColor::Black)))
    .bg_color(Some(Color::Ansi(AnsiColor::Yellow)));
/// Bold black on cyan, as the old command's events.
const EVENT: Style = Style::new()
    .bold()
    .fg_color(Some(Color::Ansi(AnsiColor::Black)))
    .bg_color(Some(Color::Ansi(AnsiColor::Cyan)));
/// The table's header.
const HEADER: Style = Style::new().bold();
/// A module's name, as the old command's.
const MODULE: Style = Style::new()
    .bold()
    .fg_color(Some(Color::Ansi(AnsiColor::Cyan)));
/// A module that runs.
const RUNNING: Style = Style::new()
    .bold()
    .fg_color(Some(Color::Ansi(AnsiColor::Green)));
/// A module turned off.
const DISABLED: Style = Style::new()
    .bold()
    .fg_color(Some(Color::Ansi(AnsiColor::Yellow)));

/// Writes `status`: a table of the modules, sorted by name, then the BTF and
/// the counts.
pub fn status(out: &mut impl Write, status: &Status) -> io::Result<()> {
    let mut modules: Vec<_> = status.modules.iter().collect();
    modules.sort_by(|a, b| a.name.cmp(&b.name));
    let width = (modules.iter())
        .map(|module| module.name.len())
        .chain(["MODULE".len()])
        .max()
        .unwrap_or_default();
    writeln!(
        out,
        "{HEADER}{:width$}  {:8}  PARTS{HEADER:#}",
        "MODULE", "STATUS"
    )?;
    for module in modules {
        let mut parts = Vec::new();
        for probe in &module.probes {
            parts.push(format!("probe {} ({})", probe.name, probe.hooks.join(", ")));
        }
        for detector in &module.detectors {
            parts.push(format!("detector {detector}"));
        }
        for reporter in &module.reporters {
            match reporter.dropped {
                0 => parts.push(format!("reporter {}", reporter.name)),
                dropped => parts.push(format!("reporter {} ({dropped} dropped)", reporter.name)),
            }
        }
        // Padded inside the styles: their codes take no room on screen.
        let name = format!("{MODULE}{:width$}{MODULE:#}", module.name);
        let state = match module.enabled {
            true => format!("{RUNNING}{:8}{RUNNING:#}", "Running"),
            false => format!("{DISABLED}{:8}{DISABLED:#}", "Disabled"),
        };
        let mut parts = parts.into_iter();
        let row = format!("{name}  {state}  {}", parts.next().unwrap_or_default());
        writeln!(out, "{}", row.trim_end())?;
        for part in parts {
            writeln!(out, "{:width$}  {:8}  {part}", "", "")?;
        }
    }
    writeln!(out)?;
    match &status.btf {
        None => writeln!(out, "BTF: the kernel's")?,
        Some(path) => writeln!(out, "BTF: {path}, so no LSM program")?,
    }
    let stats = &status.stats;
    writeln!(
        out,
        "records {}, invalid {}, of no probe {}, lost {}, shed {} control and {} bulk, \
         skipped runs {}, threats {}",
        stats.records,
        stats.invalid,
        stats.unknown_producer,
        stats.lost,
        stats.shed.control,
        stats.shed.bulk,
        stats.missed,
        stats.threats,
    )
}

/// Writes a line of a monitor. `all`: the monitor has events too.
pub fn line(out: &mut impl Write, line: &Line<Event, Threat>, all: bool) -> io::Result<()> {
    match line {
        Line::Threat(threat) => {
            let subject = &threat.subject;
            let process = process(
                subject.container.as_ref(),
                subject.image.as_ref(),
                subject.pid,
            );
            let payload = threat.event.as_ref().map(|event| payload(&event.payload));
            writeln!(
                out,
                "[{} {THREAT}THREAT{THREAT:#} {process}] [{} - {}] {}",
                utc(threat.timestamp),
                threat.detector,
                threat.description,
                payload.unwrap_or_default(),
            )
        }
        Line::Event(event) => {
            let header = &event.header;
            let pid = header.subject.as_ref().map(|subject| subject.pid);
            let process = process(header.container.as_ref(), header.image.as_ref(), pid);
            writeln!(
                out,
                "[{} {EVENT}EVENT{EVENT:#} {process}] [{}] {}",
                utc(header.timestamp),
                header.source,
                payload(&event.payload),
            )
        }
        Line::Lost(lost) if all => writeln!(out, "-- {lost} events and threats lost here --"),
        Line::Lost(lost) => writeln!(out, "-- {lost} threats lost here --"),
    }
}

/// A process as `[engine id] image (pid)`, with `?` for what is unknown.
fn process(container: Option<&Container>, image: Option<&Text>, pid: Option<u32>) -> String {
    let image = image.map_or("?", |image| image.value.as_str());
    let pid = pid.map_or_else(|| "?".to_string(), |pid| pid.to_string());
    match container {
        // Short ids, as engines print them.
        Some(container) => {
            let id = container.id.get(..12).unwrap_or(&container.id);
            format!("{} {id} {image} ({pid})", container.engine)
        }
        None => format!("{image} ({pid})"),
    }
}

/// A payload as its variant's name, then its fields as compact JSON.
fn payload(payload: &Payload) -> String {
    match &payload.content {
        Some(fields) => format!("{} {}", payload.kind, fields.get()),
        None => payload.kind.clone(),
    }
}

/// `time` in RFC 3339, to the second, in UTC: `2026-12-16T10:06:00Z`.
fn utc(time: SystemTime) -> String {
    match Timestamp::try_from(time) {
        Ok(timestamp) => format!("{timestamp:.0}"),
        // Outside the years -9999 to 9999.
        Err(_) => format!("{time:?}"),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use pulsar_next_api::{
        client::parse,
        protocol::{Module, Probe, Reporter, Shed, Stats},
    };

    use super::*;

    /// What `write` writes, without its styles.
    fn written(write: impl FnOnce(&mut Vec<u8>) -> io::Result<()>) -> String {
        let mut out = Vec::new();
        write(&mut out).unwrap();
        anstream::adapter::strip_str(&String::from_utf8(out).unwrap()).to_string()
    }

    #[test]
    fn status_is_a_table_of_modules_by_name_then_the_counts() {
        let status = Status {
            btf: None,
            modules: vec![
                Module {
                    name: "process-monitor".to_string(),
                    enabled: true,
                    probes: vec![Probe {
                        name: "process".to_string(),
                        hooks: vec!["lsm".to_string(), "raw_tracepoint".to_string()],
                    }],
                    detectors: Vec::new(),
                    reporters: Vec::new(),
                },
                Module {
                    name: "network-monitor".to_string(),
                    enabled: false,
                    probes: Vec::new(),
                    detectors: Vec::new(),
                    reporters: Vec::new(),
                },
                Module {
                    name: "logs".to_string(),
                    enabled: true,
                    probes: Vec::new(),
                    detectors: vec!["rules-engine".to_string()],
                    reporters: vec![Reporter {
                        name: "threat-logger".to_string(),
                        dropped: 2,
                    }],
                },
            ],
            stats: Stats {
                records: 10,
                shed: Shed {
                    control: 1,
                    bulk: 2,
                },
                threats: 3,
                ..Stats::default()
            },
        };
        assert_eq!(
            written(|out| super::status(out, &status)),
            "\
MODULE           STATUS    PARTS
logs             Running   detector rules-engine
                           reporter threat-logger (2 dropped)
network-monitor  Disabled
process-monitor  Running   probe process (lsm, raw_tracepoint)

BTF: the kernel's
records 10, invalid 0, of no probe 0, lost 0, shed 1 control and 2 bulk, skipped runs 0, threats 3
"
        );
    }

    #[test]
    fn times_are_rfc_3339_to_the_second() {
        let at = |secs| utc(UNIX_EPOCH + Duration::from_secs(secs));
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(at(1_797_351_152), "2026-12-15T16:12:32Z");
    }

    #[test]
    fn lines_have_the_structure_of_the_old_command() {
        let time = r#"{"secs_since_epoch":1797351152,"nanos_since_epoch":97000000}"#;
        let threat = parse(&format!(
            r#"{{"threat":{{"timestamp":{time},"detector":"rules-engine",
            "kind":{{"Rule":{{"rule":"x"}}}},"description":"cat ran",
            "subject":{{"pid":42,"image":{{"value":"/usr/bin/cat","cut":"whole"}},"container":null}},
            "event":{{"header":{{"timestamp":{time},"source":"process","subject":{{"pid":42}},
            "image":null,"container":null}},"payload":{{"type":"Exit","content":{{"exit_code":0}}}}}}}}}}"#
        ))
        .unwrap();
        assert_eq!(
            written(|out| line(out, &threat, false)),
            "[2026-12-15T16:12:32Z THREAT /usr/bin/cat (42)] [rules-engine - cat ran] \
             Exit {\"exit_code\":0}\n"
        );
        let event = parse(&format!(
            r#"{{"event":{{"header":{{"timestamp":{time},"source":"file","subject":null,
            "image":null,"container":{{"engine":"docker","id":"0123456789abcdef"}}}},
            "payload":{{"type":"Stop"}}}}}}"#
        ))
        .unwrap();
        assert_eq!(
            written(|out| line(out, &event, true)),
            "[2026-12-15T16:12:32Z EVENT docker 0123456789ab ? (?)] [file] Stop\n"
        );
        let lost = parse(r#"{"lost":3}"#).unwrap();
        assert_eq!(
            written(|out| line(out, &lost, false)),
            "-- 3 threats lost here --\n"
        );
    }
}

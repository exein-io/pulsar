//! The processes that were running before the probes were attached, read
//! with the process probe's iterator, or from /proc on kernels without BTF.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
};

use anyhow::Context;
use aya::{Ebpf, maps::HashMap as BpfHashMap};
use bpf_common::{
    Pid,
    containers::ContainerId,
    parsing::procfs::{self, ProcfsError},
};
use bpf_filtering::{
    config::{Config as FilteringConfig, Rule},
    maps::PolicyDecision,
};
use nix::unistd::{SysconfVar, sysconf};
use pulsar_next_bpf::{
    loader::{LoadedProbe, Loader},
    process::{self, ProcessRecord},
    record::records,
};

use crate::{
    event::Container,
    payload::{Cut, Text},
    probe::{membership, text},
    table::Membership,
};

pub struct SeedProcess {
    pub pid: u32,
    pub ppid: u32,
    /// Boot-clock nanoseconds.
    pub start_time: u64,
    /// Whether `start_time` is exact, as the probes write it, or only as
    /// precise as /proc, which counts clock ticks.
    pub exact_start: bool,
    pub uid: u32,
    pub gid: u32,
    pub image: Option<Text>,
    pub membership: Option<Membership>,
}

/// Nanoseconds per clock tick of /proc (USER_HZ).
pub fn tick_ns() -> u64 {
    let hz = sysconf(SysconfVar::CLK_TCK).ok().flatten().unwrap_or(100);
    1_000_000_000 / hz as u64
}

/// Every process, parents before their children, from the iterator of the
/// process probe `object`.
pub fn read_processes(
    loader: &Loader,
    object: &mut LoadedProbe,
) -> anyhow::Result<Vec<SeedProcess>> {
    let written = loader.iterate(object, process::SEED_ITERATOR, "task")?;
    let mut processes = Vec::new();
    for view in records(&written) {
        let view = view?;
        let subject = view.subject().context("a seed record without subject")?;
        let ProcessRecord::Seed { image, container } = process::decode(&view)? else {
            anyhow::bail!("not a seed record: kind {}", view.kind());
        };
        processes.push(SeedProcess {
            pid: subject.tgid,
            ppid: subject.ppid,
            start_time: subject.start_time,
            exact_start: true,
            uid: subject.uid,
            gid: subject.gid,
            image: image.map(text),
            membership: Some(container.map_or(Membership::Host, membership)),
        });
    }
    Ok(parents_first(processes))
}

/// Every process in /proc, parents before their children. Processes that
/// exit while being read are skipped.
pub fn read_proc() -> Result<Vec<SeedProcess>, ProcfsError> {
    let processes = procfs::get_running_processes()?
        .into_iter()
        .filter_map(read_process)
        .collect();
    Ok(parents_first(processes))
}

fn parents_first(processes: Vec<SeedProcess>) -> Vec<SeedProcess> {
    let mut processes: HashMap<u32, SeedProcess> = processes
        .into_iter()
        .map(|process| (process.pid, process))
        .collect();
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for process in processes.values() {
        children.entry(process.ppid).or_default().push(process.pid);
    }
    let mut queue: VecDeque<u32> = processes
        .values()
        .filter(|process| !processes.contains_key(&process.ppid))
        .map(|process| process.pid)
        .collect();
    let mut ordered = Vec::with_capacity(processes.len());
    let mut seen = HashSet::new();
    while let Some(pid) = queue.pop_front() {
        if !seen.insert(pid) {
            continue;
        }
        queue.extend(children.get(&pid).into_iter().flatten());
        if let Some(process) = processes.remove(&pid) {
            ordered.push(process);
        }
    }
    ordered
}

fn read_process(pid: Pid) -> Option<SeedProcess> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Fields after the parenthesised command name start at field 3 (state);
    // starttime is field 22.
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let start_ticks: u64 = fields.get(22 - 3)?.parse().ok()?;
    let membership = match procfs::get_process_container_id(pid).ok()? {
        None => Membership::Host,
        Some(ContainerId::Docker(id)) => Membership::Container(Container {
            engine: "docker".to_string(),
            id,
        }),
        Some(ContainerId::Libpod(id)) => Membership::Container(Container {
            engine: "podman".to_string(),
            id,
        }),
    };
    Some(SeedProcess {
        pid: pid.as_raw() as u32,
        ppid: procfs::get_process_parent_pid(pid).ok()?.as_raw() as u32,
        start_time: start_ticks * tick_ns(),
        exact_start: false,
        uid: procfs::get_process_user_id(pid).ok()?.as_raw(),
        gid: procfs::get_process_group_id(pid).ok()?.as_raw(),
        image: procfs::get_process_image(pid).ok().map(|image| Text {
            value: image.to_string_lossy().into_owned(),
            cut: Cut::Whole,
        }),
        membership: Some(membership),
    })
}

/// Fills the probes' interest map for `processes`, the way bpf-filtering's
/// initializer does, with `rules`: the image rules the probes have. Processes
/// the probes already added are left alone.
pub fn seed_interest(
    ebpf: &mut Ebpf,
    config: &FilteringConfig,
    rules: &[Rule],
    processes: &[SeedProcess],
) -> anyhow::Result<()> {
    let map = ebpf
        .map_mut(&config.interest_map_name)
        .with_context(|| format!("map {} not found", config.interest_map_name))?;
    let mut interest: BpfHashMap<_, i32, u8> = BpfHashMap::try_from(map)?;
    let mut decided: HashMap<u32, PolicyDecision> = HashMap::new();
    for process in processes {
        let inherited = decided
            .get(&process.ppid)
            .map_or(config.track_by_default, |parent| {
                parent.children_interesting
            });
        let mut decision = PolicyDecision {
            interesting: inherited,
            children_interesting: inherited,
        };
        // A cut image can't match the path of a rule.
        let image = process
            .image
            .as_ref()
            .filter(|image| image.cut == Cut::Whole)
            .map_or("", |image| image.value.as_str());
        if let Some(rule) = rules.iter().find(|rule| rule.image.to_string() == image) {
            decision.interesting = rule.track;
            if rule.with_children {
                decision.children_interesting = rule.track;
            }
        }
        if let Some(rule) = config
            .pid_targets
            .iter()
            .find(|rule| rule.pid.as_raw() as u32 == process.pid)
        {
            decision.interesting = true;
            if rule.with_children {
                decision.children_interesting = true;
            }
        }
        decided.insert(process.pid, decision);
        let pid = process.pid as i32;
        if interest.get(&pid, 0).is_err() {
            interest.insert(pid, decision.as_raw(), 0)?;
        }
    }
    Ok(())
}

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    future::Future,
    pin::Pin,
};

use bpf_common::{
    Gid, Pid, Uid,
    containers::{ContainerId, ContainerInfo},
    time::Timestamp,
};
use thiserror::Error;
use tokio::{
    sync::{mpsc, oneshot},
    time,
};

use crate::event::Namespaces;

pub fn start_process_tracker() -> ProcessTrackerHandle {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut process_tracker = ProcessTracker::new(rx);
    tokio::spawn(async move { process_tracker.run().await });
    ProcessTrackerHandle { tx }
}

#[derive(Clone)]
pub struct ProcessTrackerHandle {
    tx: mpsc::UnboundedSender<TrackerRequest>,
}

#[derive(Debug)]
enum TrackerRequest {
    GetProcessInfo(InfoRequest),
    UpdateProcess(TrackerUpdate),
    IsDescendantOf(DescendantRequest),
}

#[derive(Debug)]
pub enum TrackerUpdate {
    Fork {
        pid: Pid,
        uid: Uid,
        gid: Gid,
        timestamp: Timestamp,
        ppid: Pid,
        namespaces: Namespaces,
        container_id: Option<ContainerId>,
    },
    Exec {
        pid: Pid,
        uid: Uid,
        timestamp: Timestamp,
        image: String,
        argv: Vec<String>,
        namespaces: Namespaces,
        container_id: Option<ContainerId>,
    },
    SetNewParent {
        pid: Pid,
        ppid: Pid,
    },
    Exit {
        pid: Pid,
        timestamp: Timestamp,
    },
}

#[derive(Debug)]
struct InfoRequest {
    pid: Pid,
    ts: Timestamp,
    tx_reply: oneshot::Sender<Result<ProcessInfo, TrackerError>>,
}

#[derive(Debug)]
struct DescendantRequest {
    pid: Pid,
    image: String,
    tx_reply: oneshot::Sender<bool>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrackerError {
    #[error("process not found")]
    ProcessNotFound,
    #[error("process started later")]
    ProcessNotStartedYet,
    #[error("process exited")]
    ProcessExited,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    pub image: String,
    pub ppid: Pid,
    pub uid: Uid,
    pub gid: Gid,
    pub fork_time: Timestamp,
    pub argv: Vec<String>,
    pub namespaces: Namespaces,
    pub container: Option<ContainerInfo>,
}

impl ProcessTrackerHandle {
    pub async fn get(&self, pid: Pid, ts: Timestamp) -> Result<ProcessInfo, TrackerError> {
        let (tx_reply, rx_reply) = oneshot::channel();
        let r = self.tx.send(TrackerRequest::GetProcessInfo(InfoRequest {
            pid,
            ts,
            tx_reply,
        }));
        // ProcessTracker can only be shut down by dropping all ProcessTrackerHandle,
        // so we can unwrap the result.
        assert!(r.is_ok());
        rx_reply.await.unwrap()
    }

    pub fn update(&self, request: TrackerUpdate) {
        let r = self.tx.send(TrackerRequest::UpdateProcess(request));
        assert!(r.is_ok());
    }

    /// Check if the process with the given PID is a descendant of the given image.
    pub async fn is_descendant_of(&self, pid: Pid, image: String) -> bool {
        let (tx_reply, rx_reply) = oneshot::channel();
        let r = self
            .tx
            .send(TrackerRequest::IsDescendantOf(DescendantRequest {
                pid,
                image,
                tx_reply,
            }));
        assert!(r.is_ok());
        rx_reply.await.unwrap()
    }
}

struct ProcessTracker {
    /// commands receiver
    rx: mpsc::UnboundedReceiver<TrackerRequest>,
    /// current processes
    processes: HashMap<Pid, ProcessData>,
    /// scheduled removal of exited processes
    next_cleanup: Timestamp,
    /// pending info requests arrived before the process was created
    pending_requests: Vec<(time::Instant, InfoRequest)>,
    /// pending process updates arrived before its fork
    pending_updates: HashMap<Pid, Vec<TrackerUpdate>>,
    /// containers whose details couldn't be read, warned about once
    unresolved_containers: HashSet<String>,
}

#[derive(Debug)]
struct ProcessData {
    ppid: Pid,
    uid: Uid,
    gid: Gid,
    fork_time: Timestamp,
    exit_time: Option<Timestamp>,
    original_image: String,
    exec_changes: BTreeMap<
        Timestamp, // exec event timestamp
        String,    // new image name
    >,
    argv: Vec<String>,
    namespaces: Namespaces,
    container: Option<ContainerInfo>,
}

/// Cleanup timeout in nanoseconds. This is how long an exited process
/// is kept inside process tracker before being eligible for delete.
const CLEANUP_TIMEOUT: u64 = 5_000_000_000; // 5 seconds
/// How long to consider a process still alive after it exited. Some eBPF probes
/// might be processed after sched_process_exit, like on_tcp_set_state.
const EXIT_THRESHOLD: u64 = 5_000_000; // 5 millis

impl ProcessTracker {
    fn new(rx: mpsc::UnboundedReceiver<TrackerRequest>) -> Self {
        let mut processes = HashMap::new();
        // Some eBPF events (eg. TCP connections closed) may be reported
        // to PID 0, which is part of the kernel.
        processes.insert(
            Pid::from_raw(0),
            ProcessData {
                uid: Uid::from_raw(0),
                gid: Gid::from_raw(0),
                ppid: Pid::from_raw(0),
                fork_time: Timestamp::from(0),
                exit_time: None,
                original_image: "kernel".to_string(),
                exec_changes: BTreeMap::new(),
                argv: Vec::new(),
                namespaces: Namespaces::default(),
                container: None,
            },
        );
        Self {
            rx,
            processes,
            next_cleanup: Timestamp::now() + CLEANUP_TIMEOUT,
            pending_requests: Vec::new(),
            pending_updates: HashMap::new(),
            unresolved_containers: HashSet::new(),
        }
    }

    async fn run(&mut self) {
        loop {
            let timeout = async {
                match self.pending_requests.first() {
                    Some(pending) => time::sleep_until(pending.0).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                msg = self.rx.recv() => match msg {
                    Some(msg) => {
                        self.handle_message(msg).await;
                        self.cleanup();
                        // We check pending requests here and not periodically because
                        // the only way we can get a response is by handling a message.
                        self.check_pending_requests();
                    },
                    None => break,
                },
                () = timeout => {
                    self.cancel_timed_out_requests();
                },
            }
        }
    }

    async fn handle_message(&mut self, req: TrackerRequest) {
        match req {
            TrackerRequest::UpdateProcess(update) => {
                self.handle_update(update).await;
            }
            TrackerRequest::GetProcessInfo(info_request) => {
                let r = self.get_info(info_request.pid, info_request.ts);
                match r {
                    Err(TrackerError::ProcessNotFound) => {
                        // Since pulsar events are asynchronous, sometimes we may read a process event before
                        // its creation (the fork event). This would result in processes no found.
                        // We store tx_reply and check again in a certain time.
                        log::debug!("Saving pending info request for {}", info_request.pid);
                        let timeout = time::Instant::now() + time::Duration::from_millis(100);
                        self.pending_requests.push((timeout, info_request));
                    }
                    x => {
                        let _ = info_request.tx_reply.send(x);
                    }
                }
            }
            TrackerRequest::IsDescendantOf(descendant_request) => {
                let r = self.is_descendant_of(descendant_request.pid, &descendant_request.image);
                match r {
                    Err(e) => {
                        log::warn!(
                            "Error in the descendant request for {} with image {}: {:?}",
                            descendant_request.pid,
                            descendant_request.image,
                            e
                        );
                        let _ = descendant_request.tx_reply.send(false);
                    }
                    Ok(x) => {
                        let _ = descendant_request.tx_reply.send(x);
                    }
                }
            }
        }
    }

    fn handle_update<'a>(
        &'a mut self,
        mut update: TrackerUpdate,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            match update {
                TrackerUpdate::Fork {
                    pid,
                    uid,
                    gid,
                    timestamp,
                    ppid,
                    namespaces,
                    container_id,
                } => {
                    let container = match container_id {
                        Some(container_id) => Some(self.container_info(container_id, uid).await),
                        None => None,
                    };

                    self.processes.insert(
                        pid,
                        ProcessData {
                            ppid,
                            uid,
                            gid,
                            fork_time: timestamp,
                            exit_time: None,
                            original_image: self.get_image(ppid, timestamp),
                            exec_changes: BTreeMap::new(),
                            argv: self
                                .processes
                                .get(&ppid)
                                .map(|parent| parent.argv.clone())
                                .unwrap_or_default(),
                            namespaces,
                            container,
                        },
                    );
                    if let Some(pending_updates) = self.pending_updates.remove(&pid) {
                        for update in pending_updates {
                            self.handle_update(update).await;
                        }
                    }
                }
                TrackerUpdate::Exec {
                    pid,
                    uid,
                    timestamp,
                    ref mut image,
                    ref mut argv,
                    namespaces,
                    ref container_id,
                } => {
                    let container = match container_id {
                        Some(container_id) => {
                            Some(self.container_info(container_id.clone(), uid).await)
                        }
                        None => None,
                    };

                    if let Some(p) = self.processes.get_mut(&pid) {
                        p.exec_changes.insert(timestamp, std::mem::take(image));
                        p.argv = std::mem::take(argv);
                        p.namespaces = namespaces;
                        p.container = container;
                    } else {
                        // if exec arrived before the fork, we save the event as pending
                        log::debug!(
                            "(exec) Process {pid} not found in process tree, saving for later"
                        );
                        self.pending_updates.entry(pid).or_default().push(update);
                    }
                }
                TrackerUpdate::Exit { pid, timestamp } => {
                    if let Some(p) = self.processes.get_mut(&pid) {
                        p.exit_time = Some(timestamp);
                    } else {
                        // if exit arrived before the fork, we save the event as pending
                        log::debug!(
                            "(exit) Process {pid} not found in process tree, saving for later"
                        );
                        self.pending_updates.entry(pid).or_default().push(update);
                    }
                }
                TrackerUpdate::SetNewParent { pid, ppid } => {
                    if let Some(p) = self.processes.get_mut(&pid) {
                        p.ppid = ppid;
                    } else {
                        log::warn!("{ppid} is the new parent of {pid}, but we couldn't find it")
                    }
                }
            }
        })
    }

    /// The process is in a container even when the engine's metadata for it
    /// can't be read, so then the container keeps its id and nothing else.
    async fn container_info(&mut self, container_id: ContainerId, uid: Uid) -> ContainerInfo {
        let id = container_id.to_string();
        match ContainerInfo::from_container_id(container_id, uid).await {
            Ok(Some(container)) => return container,
            Ok(None) => {}
            Err(err) => {
                if self.unresolved_containers.insert(id.clone()) {
                    log::warn!(
                        "container {id} is reported without name and image: {:#}",
                        anyhow::Error::from(err)
                    );
                }
            }
        }
        ContainerInfo {
            id,
            name: String::new(),
            image: String::new(),
            image_digest: String::new(),
            layers: Vec::new(),
        }
    }

    fn get_info(&self, pid: Pid, ts: Timestamp) -> Result<ProcessInfo, TrackerError> {
        let process = self
            .processes
            .get(&pid)
            .ok_or(TrackerError::ProcessNotFound)?;
        if ts < process.fork_time {
            log::warn!(
                "{} not forked yet {} < {} ({}ms)",
                pid,
                ts,
                process.fork_time,
                (process.fork_time - ts).raw() / 1000000,
            );
            return Err(TrackerError::ProcessNotStartedYet);
        }
        if let Some(exit_time) = process.exit_time
            && exit_time + EXIT_THRESHOLD < ts
        {
            log::warn!("{} exited {} < {}", pid, exit_time, ts);
            return Err(TrackerError::ProcessExited);
        }
        Ok(ProcessInfo {
            image: self.get_image(pid, ts),
            uid: process.uid,
            gid: process.gid,
            ppid: process.ppid,
            fork_time: process.fork_time,
            argv: process.argv.clone(),
            namespaces: process.namespaces,
            container: process.container.clone(),
        })
    }

    /// get image name at a certain point of time
    fn get_image(&self, pid: Pid, ts: Timestamp) -> String {
        match self.processes.get(&pid) {
            Some(p) => p
                .exec_changes
                .range(..=ts)
                .next_back()
                .map(|(_timestamp, image)| image)
                .unwrap_or(&p.original_image)
                .clone(),
            None => String::new(),
        }
    }

    /// Every CLEANUP_TIMEOUT, we check all processes and remove the ones
    /// exited by more than CLEANUP_TIMEOUT.
    fn cleanup(&mut self) {
        let now = Timestamp::now();
        if now > self.next_cleanup {
            log::trace!("periodic process_tracker cleanup");
            self.processes.retain(|pid, v| match v.exit_time {
                Some(exit_time) if (now - exit_time) > CLEANUP_TIMEOUT.into() => {
                    log::trace!(
                        "deleting [{}:{:?}] from process_tracker",
                        pid,
                        v.exec_changes.iter().last()
                    );
                    false
                }
                _ => true,
            });
            if !self.unresolved_containers.is_empty() {
                let live: HashSet<&str> = self
                    .processes
                    .values()
                    .filter_map(|p| p.container.as_ref())
                    .map(|container| container.id.as_str())
                    .collect();
                self.unresolved_containers
                    .retain(|id| live.contains(id.as_str()));
            }
            self.next_cleanup = now + CLEANUP_TIMEOUT;
        }
    }

    /// Check if the response for a pending request is finally available
    fn check_pending_requests(&mut self) {
        let mut pending_requests = Vec::new();
        std::mem::swap(&mut self.pending_requests, &mut pending_requests);
        pending_requests.into_iter().for_each(|(deadline, req)| {
            let response = self.get_info(req.pid, req.ts);
            if matches!(response, Err(TrackerError::ProcessNotFound)) {
                // keep waiting
                self.pending_requests.push((deadline, req));
            } else {
                let _ = req.tx_reply.send(response);
            }
        });
    }

    /// Check the timeout of every pending request (info requests for which there
    /// was no running process at the time)
    fn cancel_timed_out_requests(&mut self) {
        let now = time::Instant::now();
        let mut pending_requests = Vec::new();
        std::mem::swap(&mut self.pending_requests, &mut pending_requests);
        pending_requests.into_iter().for_each(|(deadline, req)| {
            if now > deadline {
                let _ = req.tx_reply.send(Err(TrackerError::ProcessNotFound));
            } else {
                self.pending_requests.push((deadline, req));
            }
        });
    }

    /// Check if a PID is descendant of a target image
    fn is_descendant_of(&self, pid: Pid, target_image: &str) -> Result<bool, TrackerError> {
        let mut process = self
            .processes
            .get(&pid)
            .ok_or(TrackerError::ProcessNotFound)?;

        // Loop through the parent processes until we find the target image
        // Exit if we reach the root process
        loop {
            if process.original_image.eq(target_image)
                || process
                    .exec_changes
                    .values()
                    .any(|image| image.eq(target_image))
            {
                return Ok(true);
            }

            if process.ppid == Pid::from_raw(0) {
                return Ok(false);
            }

            process = self
                .processes
                .get(&process.ppid)
                .ok_or(TrackerError::ProcessNotFound)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PID_1: Pid = Pid::from_raw(42);
    const PID_2: Pid = Pid::from_raw(43);
    const UID_USER: Uid = Uid::from_raw(1000);
    const GID_USER: Gid = Gid::from_raw(1000);

    const NAMESPACES_1: Namespaces = Namespaces {
        uts: 4026531835,
        ipc: 4026531839,
        mnt: 4026531841,
        pid: 4026531836,
        net: 4026531840,
        time: 4026531834,
        cgroup: 4026531838,
    };

    #[tokio::test]
    async fn no_processes_by_default() {
        let process_tracker = start_process_tracker();
        assert_eq!(
            process_tracker.get(PID_1, 0.into()).await,
            Err(TrackerError::ProcessNotFound)
        );
    }

    #[tokio::test]
    async fn different_response_depending_on_timestamp() {
        let process_tracker = start_process_tracker();
        assert_eq!(
            process_tracker.get(PID_2, 0.into()).await,
            Err(TrackerError::ProcessNotFound)
        );
        process_tracker.update(TrackerUpdate::Fork {
            ppid: PID_1,
            pid: PID_2,
            uid: UID_USER,
            gid: GID_USER,
            timestamp: 10.into(),
            namespaces: NAMESPACES_1,
            container_id: None,
        });
        process_tracker.update(TrackerUpdate::Exec {
            pid: PID_2,
            uid: UID_USER,
            image: "/bin/after_exec".to_string(),
            timestamp: 15.into(),
            argv: Vec::new(),
            namespaces: NAMESPACES_1,
            container_id: None,
        });
        process_tracker.update(TrackerUpdate::Exit {
            pid: PID_2,
            timestamp: 100.into(),
        });
        time::sleep(time::Duration::from_millis(10)).await;
        assert_eq!(
            process_tracker.get(PID_2, 0.into()).await,
            Err(TrackerError::ProcessNotStartedYet)
        );
        assert_eq!(
            process_tracker.get(PID_2, 10.into()).await.unwrap(),
            ProcessInfo {
                image: String::new(),
                ppid: PID_1,
                uid: UID_USER,
                gid: GID_USER,
                fork_time: 10.into(),
                argv: Vec::new(),
                namespaces: NAMESPACES_1,
                container: None,
            }
        );
        assert_eq!(
            process_tracker.get(PID_2, 15.into()).await.unwrap(),
            ProcessInfo {
                image: "/bin/after_exec".to_string(),
                ppid: PID_1,
                uid: UID_USER,
                gid: GID_USER,
                fork_time: 10.into(),
                argv: Vec::new(),
                namespaces: NAMESPACES_1,
                container: None,
            }
        );
        assert_eq!(
            process_tracker
                .get(PID_2, (101 + EXIT_THRESHOLD).into())
                .await,
            Err(TrackerError::ProcessExited)
        );
    }

    #[tokio::test]
    async fn pending_events() {
        // on multi-core machines we could get the exec/exit events before its fork
        let process_tracker = start_process_tracker();
        process_tracker.update(TrackerUpdate::Exit {
            pid: PID_2,
            timestamp: 18.into(),
        });
        process_tracker.update(TrackerUpdate::Exec {
            pid: PID_2,
            uid: UID_USER,
            image: "/bin/after_exec".to_string(),
            timestamp: 15.into(),
            argv: Vec::new(),
            namespaces: NAMESPACES_1,
            container_id: None,
        });
        process_tracker.update(TrackerUpdate::Fork {
            ppid: PID_1,
            pid: PID_2,
            uid: UID_USER,
            gid: GID_USER,
            timestamp: 10.into(),
            namespaces: NAMESPACES_1,
            container_id: None,
        });
        assert_eq!(
            process_tracker.get(PID_2, 9.into()).await,
            Err(TrackerError::ProcessNotStartedYet)
        );
        assert_eq!(
            process_tracker.get(PID_2, 13.into()).await,
            Ok(ProcessInfo {
                image: "".to_string(),
                ppid: PID_1,
                uid: UID_USER,
                gid: GID_USER,
                fork_time: 10.into(),
                argv: Vec::new(),
                namespaces: NAMESPACES_1,
                container: None,
            })
        );
        assert_eq!(
            process_tracker.get(PID_2, 17.into()).await,
            Ok(ProcessInfo {
                image: "/bin/after_exec".to_string(),
                ppid: PID_1,
                uid: UID_USER,
                gid: GID_USER,
                fork_time: 10.into(),
                argv: Vec::new(),
                namespaces: NAMESPACES_1,
                container: None,
            })
        );
        time::sleep(time::Duration::from_millis(1)).await;
        assert_eq!(
            process_tracker
                .get(PID_2, (22 + EXIT_THRESHOLD).into())
                .await,
            Err(TrackerError::ProcessExited)
        );
    }

    /// No engine has metadata for this id on the test machine.
    const MISSING_CONTAINER: &str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    fn missing_container() -> Option<ContainerId> {
        Some(ContainerId::Docker(MISSING_CONTAINER.to_string()))
    }

    fn fork(pid: Pid, container_id: Option<ContainerId>) -> TrackerUpdate {
        TrackerUpdate::Fork {
            ppid: Pid::from_raw(0),
            pid,
            uid: UID_USER,
            gid: GID_USER,
            timestamp: 10.into(),
            namespaces: NAMESPACES_1,
            container_id,
        }
    }

    #[tokio::test]
    async fn container_without_metadata_keeps_its_id() {
        let only_id = Some(ContainerInfo {
            id: MISSING_CONTAINER.to_string(),
            name: String::new(),
            image: String::new(),
            image_digest: String::new(),
            layers: Vec::new(),
        });
        let process_tracker = start_process_tracker();

        process_tracker.update(fork(PID_1, missing_container()));
        let info = process_tracker.get(PID_1, 12.into()).await.unwrap();
        assert_eq!(info.container, only_id);

        process_tracker.update(fork(PID_2, None));
        process_tracker.update(TrackerUpdate::Exec {
            pid: PID_2,
            uid: UID_USER,
            image: "/bin/after_exec".to_string(),
            timestamp: 15.into(),
            argv: Vec::new(),
            namespaces: NAMESPACES_1,
            container_id: missing_container(),
        });
        let info = process_tracker.get(PID_2, 17.into()).await.unwrap();
        assert_eq!(info.container, only_id);
    }

    #[tokio::test]
    async fn unresolved_container_is_forgotten_with_its_processes() {
        let (_tx, rx) = mpsc::unbounded_channel();
        let mut tracker = ProcessTracker::new(rx);
        for pid in [PID_1, PID_2] {
            tracker.handle_update(fork(pid, missing_container())).await;
        }
        assert_eq!(tracker.unresolved_containers.len(), 1);

        for pid in [PID_1, PID_2] {
            tracker
                .handle_update(TrackerUpdate::Exit {
                    pid,
                    timestamp: 20.into(),
                })
                .await;
        }
        tracker.next_cleanup = 0.into();
        tracker.cleanup();
        assert!(!tracker.processes.contains_key(&PID_1));
        assert!(tracker.unresolved_containers.is_empty());
    }
}

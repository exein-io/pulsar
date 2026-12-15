//! The process table: what the processor knows about each process.
//!
//! Only the processor writes it, from lifecycle records, in stream order.
//! Every answer is checked against the identity and the exec id of the record
//! that asks: a process the table can't vouch for is unknown, never guessed.
//!
//! The table tells the build's [`Tracker`] about every process it adds or
//! removes, as a [`TableChange`].

use std::collections::{HashMap, VecDeque};

use crate::{
    event::{Container, Header, ProcessId, Subject},
    payload::{Argv, Text},
    seed::SeedProcess,
    threat::ProcessSnapshot,
    time::boot_to_system,
    tracker::{TableChange, Tracker},
};

/// How the process table behaves.
#[derive(Clone, Debug)]
pub struct TableConfig {
    /// How long an exited process stays, for records that arrive after its
    /// exit (boot-clock nanoseconds).
    pub retire_after: u64,
}

impl Default for TableConfig {
    fn default() -> Self {
        Self {
            retire_after: 5_000_000_000,
        }
    }
}

/// Whether a process runs in a container.
#[derive(Clone, Debug)]
pub enum Membership {
    /// It runs on the host.
    Host,
    /// It runs in this container.
    Container(Container),
}

/// What a lifecycle record changes. `None` means the probe couldn't read it.
#[derive(Clone, Debug)]
pub enum Lifecycle {
    /// The process was forked. The record's subject is the child.
    Fork {
        /// The child's container.
        membership: Option<Membership>,
    },
    /// The process executed a file.
    Exec {
        /// The executed file.
        image: Option<Text>,
        /// Its arguments.
        argv: Option<Argv>,
        /// The container after the exec.
        membership: Option<Membership>,
    },
    /// The process exited.
    Exit,
    /// The process got a new parent, because its parent exited.
    ChangeParent {
        /// The new parent.
        ppid: u32,
    },
    /// The process changed its credentials.
    CredsChange {
        /// The new user id.
        uid: u32,
        /// The new group id.
        gid: u32,
    },
}

/// What the table knows about one process.
struct Node {
    /// The process.
    id: ProcessId,
    /// False for processes read from /proc, whose start time is only known
    /// to the clock tick.
    exact_start: bool,
    /// Its parent's pid, as the kernel last said.
    ppid: u32,
    /// Its parent, if the table knew it when `ppid` was set.
    parent: Option<ProcessId>,
    /// The exec id `image` and `argv` belong to.
    exec_id: Option<u64>,
    /// The file it executed last.
    image: Option<Text>,
    /// The arguments of that exec.
    argv: Option<Argv>,
    /// Its container.
    membership: Option<Membership>,
    /// Its user id.
    uid: Option<u32>,
    /// Its group id.
    gid: Option<u32>,
    /// Whether it exited. It stays until it is retired.
    exited: bool,
}

impl Node {
    /// A process the table knows only by its id and parent.
    fn new(id: ProcessId, ppid: u32, parent: Option<ProcessId>) -> Self {
        Self {
            id,
            exact_start: true,
            ppid,
            parent,
            exec_id: None,
            image: None,
            argv: None,
            membership: None,
            uid: None,
            gid: None,
            exited: false,
        }
    }
}

/// What the processor knows about each process. See the
/// [module documentation](self).
pub struct ProcessTable {
    /// How the table behaves.
    config: TableConfig,
    /// The processes, by pid.
    nodes: HashMap<u32, Node>,
    /// Container membership learned from fork and exec records, by cgroup id:
    /// it also covers processes whose own fork and exec were lost.
    cgroups: HashMap<u64, Membership>,
    /// Exited processes, each with the boot-clock time it is retired at, in
    /// that order.
    retiring: VecDeque<(u64, ProcessId)>,
    /// Nanoseconds per clock tick of /proc.
    tick_ns: u64,
}

impl ProcessTable {
    /// An empty table.
    pub fn new(config: TableConfig) -> Self {
        Self {
            config,
            nodes: HashMap::new(),
            cgroups: HashMap::new(),
            retiring: VecDeque::new(),
            tick_ns: crate::seed::tick_ns(),
        }
    }

    /// Applies a lifecycle record, with its boot-clock `timestamp`. Runs
    /// before the same record is enriched.
    pub(crate) fn apply<P, K: Tracker<P>>(
        &mut self,
        subject: &Subject,
        timestamp: u64,
        lifecycle: &Lifecycle,
        tracker: &K,
    ) {
        self.retire(timestamp, tracker);
        match lifecycle {
            Lifecycle::Fork { membership } => {
                self.learn(subject.cgroup_id, membership);
                let parent = self.live(subject.ppid).map(|parent| parent.id);
                let mut node = Node::new(subject.id(), subject.ppid, parent);
                if let Some(parent) = parent.and_then(|parent| self.nodes.get_mut(&parent.pid)) {
                    // A process read from /proc has an image but no exec id
                    // yet: bind it to its child's, as `enrich` does to the
                    // first one seen.
                    if parent.exec_id.is_none() && parent.image.is_some() {
                        parent.exec_id = Some(subject.exec_id);
                    }
                    // A fork copies the exec id, so the parent's image is the
                    // child's only if the table knows the parent's current exec.
                    if parent.exec_id == Some(subject.exec_id) {
                        node.image = parent.image.clone();
                        node.argv = parent.argv.clone();
                    }
                }
                node.exec_id = Some(subject.exec_id);
                node.membership = membership.clone();
                node.uid = Some(subject.uid);
                node.gid = Some(subject.gid);
                self.insert(node, true, tracker);
            }
            Lifecycle::Exec {
                image,
                argv,
                membership,
            } => {
                self.learn(subject.cgroup_id, membership);
                let node = self.node_for(subject, tracker);
                node.exec_id = Some(subject.exec_id);
                node.image = image.clone();
                node.argv = argv.clone();
                if membership.is_some() {
                    node.membership = membership.clone();
                }
            }
            Lifecycle::Exit => {
                let deadline = timestamp + self.config.retire_after;
                self.node_for(subject, tracker).exited = true;
                self.retiring.push_back((deadline, subject.id()));
            }
            Lifecycle::ChangeParent { ppid } => {
                let parent = self.live(*ppid).map(|parent| parent.id);
                let node = self.node_for(subject, tracker);
                node.ppid = *ppid;
                node.parent = parent;
            }
            Lifecycle::CredsChange { uid, gid } => {
                let node = self.node_for(subject, tracker);
                node.uid = Some(*uid);
                node.gid = Some(*gid);
            }
        }
    }

    /// Fills the header fields that come from the table.
    pub(crate) fn enrich<P, K: Tracker<P>>(&mut self, header: &mut Header, tracker: &K) {
        let Some(subject) = &header.subject else {
            return;
        };
        let learned = self.cgroups.get(&subject.cgroup_id).cloned();
        let node = self.node_for(subject, tracker);
        // A process read from /proc has an image but no exec id yet: bind it
        // to the first one seen.
        if node.exec_id.is_none() && node.image.is_some() {
            node.exec_id = Some(subject.exec_id);
        }
        header.image = if node.exec_id == Some(subject.exec_id) {
            node.image.clone()
        } else {
            None
        };
        header.container = match node.membership.clone().or(learned) {
            Some(Membership::Container(container)) => Some(container),
            Some(Membership::Host) | None => None,
        };
        header.fork_time = Some(boot_to_system(subject.start_time));
    }

    /// Adds processes running at start, in parent-first order. Processes the
    /// stream already told about are left alone.
    pub(crate) fn seed<P, K: Tracker<P>>(&mut self, processes: Vec<SeedProcess>, tracker: &K) {
        for process in processes {
            if self.nodes.contains_key(&process.pid) {
                continue;
            }
            let id = ProcessId {
                pid: process.pid,
                start_time: process.start_time,
            };
            let parent = self.live(process.ppid).map(|parent| parent.id);
            let mut node = Node::new(id, process.ppid, parent);
            node.exact_start = process.exact_start;
            node.image = process.image;
            node.membership = process.membership;
            node.uid = Some(process.uid);
            node.gid = Some(process.gid);
            self.insert(node, false, tracker);
        }
    }

    /// `id` as the table knows it now. Every field is unknown when the table
    /// doesn't know `id`.
    pub fn snapshot(&self, id: ProcessId) -> ProcessSnapshot {
        self.lookup(id)
            .map(|node| self.snapshot_of(node))
            .unwrap_or_default()
    }

    /// The parent of `id`: the process that forked it, or the one it was
    /// given to when that one exited. `None` unless the table knows both.
    pub fn parent(&self, id: ProcessId) -> Option<ProcessId> {
        let parent = self.lookup(id)?.parent?;
        self.lookup_to_tick(parent).map(|node| node.id)
    }

    /// The ancestors of `id` the table knows, nearest first. It stops at the
    /// first one the table doesn't know.
    pub fn ancestors(&self, id: ProcessId) -> impl Iterator<Item = ProcessId> + '_ {
        // Bounded, so that links broken by pid reuse can't make it loop.
        std::iter::successors(self.parent(id), |parent| self.parent(*parent)).take(self.nodes.len())
    }

    /// The node of `id`, if the table knows it.
    fn lookup(&self, id: ProcessId) -> Option<&Node> {
        self.nodes
            .get(&id.pid)
            .filter(|node| self.same_start(node, id.start_time))
    }

    /// The node of `id`, comparing start times to the tick: for an id taken
    /// from a process read from /proc, before the first record about it gave
    /// its exact start time.
    fn lookup_to_tick(&self, id: ProcessId) -> Option<&Node> {
        self.nodes
            .get(&id.pid)
            .filter(|node| node.id.start_time / self.tick_ns == id.start_time / self.tick_ns)
    }

    /// The current process with this pid, whichever it is.
    fn live(&self, pid: u32) -> Option<&Node> {
        self.nodes.get(&pid).filter(|node| !node.exited)
    }

    /// Whether `node` started at `start_time`, to the tick when the table
    /// knows its start only from /proc.
    fn same_start(&self, node: &Node, start_time: u64) -> bool {
        if node.exact_start {
            node.id.start_time == start_time
        } else {
            node.id.start_time / self.tick_ns == start_time / self.tick_ns
        }
    }

    /// The node of the record's subject. A process the table doesn't know, or
    /// knows under an older start time (pid reuse), gets a new node with only
    /// what the record says. A process read from /proc gets its exact start
    /// time, and so a new id.
    fn node_for<P, K: Tracker<P>>(&mut self, subject: &Subject, tracker: &K) -> &mut Node {
        let id = subject.id();
        match self.nodes.get(&id.pid) {
            Some(node) if node.id == id => {}
            Some(node) if self.same_start(node, id.start_time) => {
                let mut node = self.remove(id.pid, tracker).expect("matched above");
                node.id = id;
                node.parent = node
                    .parent
                    .and_then(|parent| self.lookup_to_tick(parent))
                    .map(|parent| parent.id);
                self.insert(node, false, tracker);
            }
            _ => {
                let parent = self.live(subject.ppid).map(|parent| parent.id);
                let mut node = Node::new(id, subject.ppid, parent);
                node.uid = Some(subject.uid);
                node.gid = Some(subject.gid);
                self.insert(node, false, tracker);
            }
        }
        let node = self
            .nodes
            .get_mut(&id.pid)
            .expect("present or inserted above");
        node.exact_start = true;
        node
    }

    /// Puts `node` in the table, in place of any process with its pid, and
    /// tells `tracker`. `forked`: a fork record added it.
    fn insert<P, K: Tracker<P>>(&mut self, node: Node, forked: bool, tracker: &K) {
        let (id, parent) = (node.id, node.parent);
        self.remove(id.pid, tracker);
        self.nodes.insert(id.pid, node);
        tracker.on_change(&TableChange::Added { id, parent, forked }, self);
    }

    /// Takes the process with this pid out of the table, if any, and tells
    /// `tracker`.
    fn remove<P, K: Tracker<P>>(&mut self, pid: u32, tracker: &K) -> Option<Node> {
        let node = self.nodes.remove(&pid)?;
        tracker.on_change(&TableChange::Removed { id: node.id }, self);
        Some(node)
    }

    /// What a threat carries about `node`.
    fn snapshot_of(&self, node: &Node) -> ProcessSnapshot {
        ProcessSnapshot {
            pid: Some(node.id.pid),
            start_time: Some(boot_to_system(node.id.start_time)),
            ppid: Some(node.ppid),
            uid: node.uid,
            gid: node.gid,
            image: node.image.clone(),
            argv: node.argv.clone(),
            container: match &node.membership {
                Some(Membership::Container(container)) => Some(container.clone()),
                _ => None,
            },
            exited: node.exited,
        }
    }

    /// Remembers the container of the processes in a cgroup.
    fn learn(&mut self, cgroup_id: u64, membership: &Option<Membership>) {
        if let Some(membership) = membership {
            self.cgroups.insert(cgroup_id, membership.clone());
        }
    }

    /// Removes the exited processes whose time is up at `now`.
    fn retire<P, K: Tracker<P>>(&mut self, now: u64, tracker: &K) {
        while let Some(&(deadline, id)) = self.retiring.front() {
            if deadline > now {
                break;
            }
            self.retiring.pop_front();
            if self
                .nodes
                .get(&id.pid)
                .is_some_and(|node| node.exited && node.id == id)
            {
                self.remove(id.pid, tracker);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::{payload::OssPayload, tracker::Empty};

    /// Writes down every change, after checking that the table shows it.
    #[derive(Default)]
    struct Changes(Mutex<Vec<TableChange>>);

    impl Changes {
        fn take(&self) -> Vec<TableChange> {
            std::mem::take(&mut self.0.lock().unwrap())
        }
    }

    impl Tracker<OssPayload> for Changes {
        type Ctx = Empty;

        fn on_change(&self, change: &TableChange, table: &ProcessTable) {
            match change {
                TableChange::Added { id, .. } => assert!(table.lookup(*id).is_some()),
                TableChange::Removed { id } => assert!(table.lookup(*id).is_none()),
            }
            self.0.lock().unwrap().push(*change);
        }

        fn context(&self, _: Option<ProcessId>) -> Empty {
            Empty
        }
    }

    const SECOND: u64 = 1_000_000_000;

    /// A process whose start time is its pid, in seconds.
    fn id(pid: u32) -> ProcessId {
        ProcessId {
            pid,
            start_time: u64::from(pid) * SECOND,
        }
    }

    fn subject(id: ProcessId, ppid: u32) -> Subject {
        Subject {
            pid: id.pid,
            ppid,
            uid: 0,
            gid: 0,
            start_time: id.start_time,
            exec_id: 0,
            cgroup_id: 0,
        }
    }

    fn seeded(pid: u32, ppid: u32, exact_start: bool) -> SeedProcess {
        SeedProcess {
            pid,
            ppid,
            start_time: id(pid).start_time,
            exact_start,
            uid: 0,
            gid: 0,
            image: None,
            membership: None,
        }
    }

    fn added(id: ProcessId, parent: Option<ProcessId>, forked: bool) -> TableChange {
        TableChange::Added { id, parent, forked }
    }

    /// A table with init, read at start.
    fn table(changes: &Changes) -> ProcessTable {
        let mut table = ProcessTable::new(TableConfig::default());
        table.seed(vec![seeded(1, 0, true)], changes);
        assert_eq!(changes.take(), [added(id(1), None, false)]);
        table
    }

    fn fork(table: &mut ProcessTable, changes: &Changes, pid: u32, ppid: u32) {
        let fork = Lifecycle::Fork { membership: None };
        table.apply(&subject(id(pid), ppid), 0, &fork, changes);
    }

    /// Applies a record about `id` that changes only its credentials.
    fn touch(table: &mut ProcessTable, changes: &Changes, id: ProcessId, timestamp: u64) {
        let creds = Lifecycle::CredsChange { uid: 0, gid: 0 };
        table.apply(&subject(id, 1), timestamp, &creds, changes);
    }

    #[test]
    fn a_fork_adds_the_child_with_its_parent() {
        let changes = Changes::default();
        let mut table = table(&changes);
        fork(&mut table, &changes, 10, 1);
        assert_eq!(changes.take(), [added(id(10), Some(id(1)), true)]);
        assert_eq!(table.parent(id(10)), Some(id(1)));
    }

    #[test]
    fn the_first_record_about_an_unknown_process_adds_it() {
        let changes = Changes::default();
        let mut table = table(&changes);
        touch(&mut table, &changes, id(10), 0);
        assert_eq!(changes.take(), [added(id(10), Some(id(1)), false)]);
    }

    #[test]
    fn an_exited_process_is_removed_when_retired() {
        let changes = Changes::default();
        let mut table = table(&changes);
        fork(&mut table, &changes, 10, 1);
        table.apply(&subject(id(10), 1), 0, &Lifecycle::Exit, &changes);
        changes.take();
        let retire_after = TableConfig::default().retire_after;
        touch(&mut table, &changes, id(1), retire_after - 1);
        assert_eq!(changes.take(), []);
        touch(&mut table, &changes, id(1), retire_after);
        assert_eq!(changes.take(), [TableChange::Removed { id: id(10) }]);
    }

    #[test]
    fn a_reused_pid_replaces_the_process() {
        let changes = Changes::default();
        let mut table = table(&changes);
        fork(&mut table, &changes, 10, 1);
        changes.take();
        let reused = ProcessId {
            pid: 10,
            start_time: 99 * SECOND,
        };
        touch(&mut table, &changes, reused, 0);
        assert_eq!(
            changes.take(),
            [
                TableChange::Removed { id: id(10) },
                added(reused, Some(id(1)), false)
            ]
        );
    }

    #[test]
    fn a_process_read_from_proc_is_added_again_with_its_exact_start() {
        let changes = Changes::default();
        let mut table = table(&changes);
        table.seed(vec![seeded(5, 1, false), seeded(6, 5, false)], &changes);
        changes.take();
        let exact = ProcessId {
            pid: 5,
            start_time: id(5).start_time + table.tick_ns / 2,
        };
        touch(&mut table, &changes, exact, 0);
        assert_eq!(
            changes.take(),
            [
                TableChange::Removed { id: id(5) },
                added(exact, Some(id(1)), false)
            ]
        );
        assert_eq!(table.parent(id(6)), Some(exact));
    }

    #[test]
    fn ancestors_stop_at_the_first_unknown_one() {
        let changes = Changes::default();
        let mut table = table(&changes);
        fork(&mut table, &changes, 2, 1);
        fork(&mut table, &changes, 3, 2);
        assert!(table.ancestors(id(3)).eq([id(2), id(1)]));
        table.apply(&subject(id(2), 1), 0, &Lifecycle::Exit, &changes);
        touch(
            &mut table,
            &changes,
            id(1),
            TableConfig::default().retire_after,
        );
        assert!(table.ancestors(id(3)).eq([]));
    }
}

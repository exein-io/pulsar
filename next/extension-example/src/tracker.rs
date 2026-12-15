//! The extension's tracker: how deep each process is in the process tree.

use std::{collections::HashMap, sync::Mutex};

use pulsar_next_core::{
    event::ProcessId,
    table::ProcessTable,
    tracker::{TableChange, Tracker},
};
use serde::Serialize;

/// How many forks separate each process from the oldest ancestor the process
/// table knows. Set when the table adds the process, so it stays the same
/// after its ancestors exit.
#[derive(Default)]
pub struct DepthTracker {
    /// The depth of every process in the table.
    depths: Mutex<HashMap<ProcessId, u32>>,
}

impl DepthTracker {
    /// The depth of `process`, `None` when the table doesn't know it.
    pub fn depth(&self, process: ProcessId) -> Option<u32> {
        self.depths.lock().unwrap().get(&process).copied()
    }
}

/// The depth of a threat's process, `None` when unknown. Serialized as a
/// number or `null`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Depth(pub Option<u32>);

impl<P> Tracker<P> for DepthTracker {
    type Ctx = Depth;

    fn on_change(&self, change: &TableChange, _: &ProcessTable) {
        let mut depths = self.depths.lock().unwrap();
        match *change {
            TableChange::Added { id, parent, .. } => {
                let depth = parent
                    .and_then(|parent| depths.get(&parent))
                    .map_or(0, |depth| depth + 1);
                depths.insert(id, depth);
            }
            TableChange::Removed { id } => {
                depths.remove(&id);
            }
        }
    }

    fn context(&self, process: Option<ProcessId>) -> Depth {
        Depth(process.and_then(|process| self.depth(process)))
    }
}

#[cfg(test)]
mod tests {
    use pulsar_next_core::{payload::OssPayload, table::TableConfig};

    use super::*;

    fn id(pid: u32) -> ProcessId {
        ProcessId { pid, start_time: 0 }
    }

    fn added(tracker: &DepthTracker, pid: u32, parent: Option<u32>) {
        let change = TableChange::Added {
            id: id(pid),
            parent: parent.map(id),
            forked: true,
        };
        let table = ProcessTable::new(TableConfig::default());
        Tracker::<OssPayload>::on_change(tracker, &change, &table);
    }

    fn context(tracker: &DepthTracker, pid: u32) -> Depth {
        Tracker::<OssPayload>::context(tracker, Some(id(pid)))
    }

    #[test]
    fn depth_counts_forks_from_the_oldest_known_ancestor() {
        let tracker = DepthTracker::default();
        added(&tracker, 1, None);
        added(&tracker, 2, Some(1));
        added(&tracker, 3, Some(2));
        assert_eq!(context(&tracker, 1), Depth(Some(0)));
        assert_eq!(context(&tracker, 3), Depth(Some(2)));
    }

    #[test]
    fn depth_stays_after_the_parent_is_removed() {
        let tracker = DepthTracker::default();
        added(&tracker, 1, None);
        added(&tracker, 2, Some(1));
        let table = ProcessTable::new(TableConfig::default());
        let removed = TableChange::Removed { id: id(1) };
        Tracker::<OssPayload>::on_change(&tracker, &removed, &table);
        assert_eq!(context(&tracker, 1), Depth(None));
        assert_eq!(context(&tracker, 2), Depth(Some(1)));
    }

    #[test]
    fn an_unknown_depth_is_null() {
        assert_eq!(serde_json::to_string(&Depth(None)).unwrap(), "null");
        assert_eq!(serde_json::to_string(&Depth(Some(3))).unwrap(), "3");
    }
}

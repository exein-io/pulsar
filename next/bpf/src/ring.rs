//! Reading the shared ring and its loss counters.

use std::{io, ops::AddAssign, path::Path};

use aya::maps::{Array, Map, MapData, MapError, PerCpuArray, RingBuf};
use tokio::{
    io::{Interest, unix::AsyncFd},
    sync::mpsc,
};

use crate::{
    ProducerId,
    abi::{PULSAR_CLASS_BULK, PULSAR_CLASS_CONTROL, PULSAR_LOST_TOTAL, pulsar_record_header},
    record::{DecodeError, RecordView},
};

pub const RING_MAP: &str = "pulsar_events";
pub const LOST_MAP: &str = "pulsar_lost";
pub const SHED_MAP: &str = "pulsar_shed";

/// One record, copied out of the ring.
pub struct Record(Box<[u8]>);

impl Record {
    pub fn view(&self) -> Result<RecordView<'_>, DecodeError> {
        RecordView::parse(&self.0)
    }
}

/// The ring every probe writes into.
pub struct Ring {
    fd: AsyncFd<RingBuf<MapData>>,
}

impl Ring {
    /// Opens the ring pinned in `pin_dir`; at least one object must be
    /// loaded. Must run inside a tokio runtime.
    pub fn open(pin_dir: &Path) -> io::Result<Self> {
        let map = MapData::from_pin(pin_dir.join(RING_MAP))
            .and_then(Map::from_map_data)
            .map_err(io::Error::other)?;
        let ring = RingBuf::try_from(map).map_err(io::Error::other)?;
        // SAFETY: `ring` owns the map's fd and moves into the `AsyncFd`, so the
        // fd stays open and unchanged until the `AsyncFd` is dropped.
        let fd = unsafe { AsyncFd::register_with_interest(ring, Interest::READABLE) }
            .map_err(io::Error::from)?;
        Ok(Self { fd })
    }

    /// Copies every record into `tx`, in ring order, until the receiver is
    /// dropped.
    ///
    /// A full channel stops the reading: the ring then fills up and probes
    /// lose records, which the following records report. Records are never
    /// dropped or reordered here.
    pub async fn run<T: From<Record>>(mut self, tx: mpsc::Sender<T>) -> io::Result<()> {
        loop {
            let mut guard = self.fd.readable_mut().await?;
            while let Some(item) = guard.get_inner_mut().next() {
                let record = Record(Box::from(&*item));
                drop(item);
                if tx.send(record.into()).await.is_err() {
                    return Ok(());
                }
            }
            guard.clear_ready();
        }
    }
}

/// How many records the probes failed to write, in total and per producer,
/// and how many they shed, per class.
pub struct LossCounters {
    lost: Array<MapData, u64>,
    shed: PerCpuArray<MapData, u64>,
}

impl LossCounters {
    /// Opens the counters pinned in `pin_dir`; at least one object must be
    /// loaded.
    pub fn open(pin_dir: &Path) -> Result<Self, MapError> {
        let open = |name| -> Result<Map, MapError> {
            Map::from_map_data(MapData::from_pin(pin_dir.join(name))?)
        };
        Ok(Self {
            lost: Array::try_from(open(LOST_MAP)?)?,
            shed: PerCpuArray::try_from(open(SHED_MAP)?)?,
        })
    }

    pub fn total(&self) -> Result<u64, MapError> {
        self.lost.get(&PULSAR_LOST_TOTAL, 0)
    }

    pub fn of(&self, producer: ProducerId) -> Result<u64, MapError> {
        self.lost.get(&(PULSAR_LOST_TOTAL + 1 + producer.0), 0)
    }

    pub fn shed(&self) -> Result<Shed, MapError> {
        let class = |class| -> Result<u64, MapError> { Ok(self.shed.get(&class, 0)?.iter().sum()) };
        Ok(Shed {
            control: class(PULSAR_CLASS_CONTROL)?,
            bulk: class(PULSAR_CLASS_BULK)?,
        })
    }
}

/// Records the probes shed, per class. Lifecycle records are never shed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shed {
    /// File operations, connections and the records of extensions.
    pub control: u64,
    /// Packets.
    pub bulk: u64,
}

impl Shed {
    pub fn total(&self) -> u64 {
        self.control + self.bulk
    }

    /// The records shed since `earlier`, an earlier reading of the same
    /// counters.
    pub fn since(&self, earlier: &Shed) -> Shed {
        Shed {
            control: self.control.saturating_sub(earlier.control),
            bulk: self.bulk.saturating_sub(earlier.bulk),
        }
    }
}

impl AddAssign for Shed {
    fn add_assign(&mut self, other: Shed) {
        self.control += other.control;
        self.bulk += other.bulk;
    }
}

/// Finds the positions in the stream where records were lost, from the loss
/// counter that every header carries.
#[derive(Default)]
pub struct LossCursor {
    // The counter starts at 0: pins of earlier runs are removed at load.
    seen: u32,
}

impl LossCursor {
    /// The number of records lost right before the one with `header`.
    pub fn advance(&mut self, header: &pulsar_record_header) -> u32 {
        // The counter is 32 bits wide and wraps. A record written concurrently
        // on another CPU can carry an older value than the record before it;
        // that is not a gap.
        let gap = header.lost.wrapping_sub(self.seen) as i32;
        if gap > 0 {
            self.seen = header.lost;
            gap as u32
        } else {
            0
        }
    }
}

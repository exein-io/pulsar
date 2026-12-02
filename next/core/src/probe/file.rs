//! `probes/file.bpf.c`.

use pulsar_next_bpf::{
    file::{self, FileRecord},
    loader::ProbeSpec,
    record::{DecodeError, RecordView},
};

use super::{Decoded, Probe, text};
use crate::{
    Schema,
    payload::{FileFlags, OssPayload},
};

pub struct FileProbe;

impl<S: Schema> Probe<S> for FileProbe {
    fn spec(&self) -> &'static ProbeSpec {
        &file::SPEC
    }

    fn decode(
        &self,
        record: &RecordView<'_>,
        out: &mut Decoded<S::Payload>,
    ) -> Result<(), DecodeError> {
        let payload = match file::decode(record)? {
            FileRecord::Created { path } => OssPayload::FileCreated {
                filename: path.map(text),
            },
            FileRecord::Deleted { path } => OssPayload::FileDeleted {
                filename: path.map(text),
            },
            FileRecord::DirCreated { path } => OssPayload::DirCreated {
                dirname: path.map(text),
            },
            FileRecord::DirDeleted { path } => OssPayload::DirDeleted {
                dirname: path.map(text),
            },
            FileRecord::Opened { filename, flags } => OssPayload::FileOpened {
                filename: filename.map(text),
                flags: FileFlags(flags),
            },
            FileRecord::Link {
                source,
                destination,
                hard,
            } => OssPayload::FileLink {
                source: source.map(text),
                destination: destination.map(text),
                hard_link: hard,
            },
            FileRecord::Rename {
                source,
                destination,
            } => OssPayload::FileRename {
                source: source.map(text),
                destination: destination.map(text),
            },
        };
        out.payloads.push(payload.into());
        Ok(())
    }
}

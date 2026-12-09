//! The file producer, `probes/file.bpf.c`.

use std::mem::offset_of;

use bpf_features::BpfFeatures;

use crate::{
    abi::{
        PULSAR_FILE_CREATED, PULSAR_FILE_DELETED, PULSAR_FILE_DIR_CREATED, PULSAR_FILE_DIR_DELETED,
        PULSAR_FILE_LINK, PULSAR_FILE_LINK_HARD, PULSAR_FILE_OPENED, PULSAR_FILE_RENAME,
        pulsar_file_link, pulsar_file_link_record, pulsar_file_opened, pulsar_file_opened_record,
        pulsar_file_path, pulsar_file_path_record, pulsar_file_rename, pulsar_file_rename_record,
    },
    loader::{Attach, ProbeSpec},
    objects,
    record::{DecodeError, Field, RecordView, tail_offset},
};

pub static SPEC: ProbeSpec = ProbeSpec {
    name: "file",
    objects: objects::FILE,
    programs,
    fill: &[],
};

fn programs(features: &BpfFeatures) -> Vec<Attach> {
    if features.lsm {
        [
            "path_mknod",
            "path_unlink",
            "path_mkdir",
            "path_rmdir",
            "path_rename",
            "file_open",
            "path_link",
            "path_symlink",
        ]
        .map(Attach::Lsm)
        .to_vec()
    } else {
        [
            "security_path_mknod",
            "security_path_unlink",
            "security_path_mkdir",
            "security_path_rmdir",
            "security_path_rename",
            "security_file_open",
            "security_path_link",
            "security_path_symlink",
        ]
        .map(Attach::Kprobe)
        .to_vec()
    }
}

const _: () = {
    assert!(tail_offset::<pulsar_file_path>() == offset_of!(pulsar_file_path_record, tail));
    assert!(tail_offset::<pulsar_file_opened>() == offset_of!(pulsar_file_opened_record, tail));
    assert!(tail_offset::<pulsar_file_link>() == offset_of!(pulsar_file_link_record, tail));
    assert!(tail_offset::<pulsar_file_rename>() == offset_of!(pulsar_file_rename_record, tail));
};

/// A file record. `None` means the probe couldn't read the path.
#[derive(Debug)]
pub enum FileRecord<'a> {
    /// Also for a regular file that open(2) created.
    Created {
        path: Option<Field<'a>>,
    },
    Deleted {
        path: Option<Field<'a>>,
    },
    DirCreated {
        path: Option<Field<'a>>,
    },
    DirDeleted {
        path: Option<Field<'a>>,
    },
    Opened {
        filename: Option<Field<'a>>,
        /// The `O_*` flags of the open.
        flags: u32,
    },
    /// The source is the new link, the destination what it links to: for a
    /// symbolic link, the target as written.
    Link {
        source: Option<Field<'a>>,
        destination: Option<Field<'a>>,
        hard: bool,
    },
    Rename {
        source: Option<Field<'a>>,
        destination: Option<Field<'a>>,
    },
}

pub fn decode<'a>(view: &RecordView<'a>) -> Result<FileRecord<'a>, DecodeError> {
    let path = || {
        let (body, tail) = view.body_and_tail::<pulsar_file_path>()?;
        tail.field(&body.path)
    };
    Ok(match view.kind() {
        PULSAR_FILE_CREATED => FileRecord::Created { path: path()? },
        PULSAR_FILE_DELETED => FileRecord::Deleted { path: path()? },
        PULSAR_FILE_DIR_CREATED => FileRecord::DirCreated { path: path()? },
        PULSAR_FILE_DIR_DELETED => FileRecord::DirDeleted { path: path()? },
        PULSAR_FILE_OPENED => {
            let (body, tail) = view.body_and_tail::<pulsar_file_opened>()?;
            FileRecord::Opened {
                filename: tail.field(&body.filename)?,
                flags: body.flags,
            }
        }
        PULSAR_FILE_LINK => {
            let (body, tail) = view.body_and_tail::<pulsar_file_link>()?;
            FileRecord::Link {
                source: tail.field(&body.source)?,
                destination: tail.field(&body.destination)?,
                hard: body.flags & PULSAR_FILE_LINK_HARD != 0,
            }
        }
        PULSAR_FILE_RENAME => {
            let (body, tail) = view.body_and_tail::<pulsar_file_rename>()?;
            FileRecord::Rename {
                source: tail.field(&body.source)?,
                destination: tail.field(&body.destination)?,
            }
        }
        _ => {
            return Err(DecodeError::UnknownKind {
                producer: view.producer(),
                kind: view.kind(),
            });
        }
    })
}

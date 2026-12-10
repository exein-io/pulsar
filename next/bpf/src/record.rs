//! Checked access to one record read from the ring.
//!
//! Layouts come from the generated [`crate::abi`] types and every read is a
//! bounds-checked copy, so a short or malformed record is an error, never a
//! panic or an out-of-bounds read.

use std::{
    borrow::Cow,
    mem::{align_of, size_of},
};

use thiserror::Error;
use zerocopy::FromBytes;

use crate::{
    ProducerId,
    abi::{
        PULSAR_F_UNATTRIBUTED, PULSAR_FIELD_MISSING, PULSAR_FIELD_PRESENT, PULSAR_FIELD_TRUNCATED,
        PULSAR_FIELD_TRUNCATED_BOTH, PULSAR_FIELD_TRUNCATED_START, pulsar_buffer_index,
        pulsar_record_header, pulsar_subject, pulsar_tail,
    },
};

/// Bytes before the body of every record.
pub const HEADER_SIZE: usize = size_of::<pulsar_record_header>();

/// Offset of the `pulsar_tail` after a body of type `B`, as C lays out
/// `struct { struct pulsar_record_header header; B body; struct pulsar_tail tail; }`.
pub const fn tail_offset<B>() -> usize {
    (HEADER_SIZE + size_of::<B>()).next_multiple_of(align_of::<pulsar_tail>())
}

#[derive(Debug, Error)]
pub enum DecodeError {
    #[error("record of {len} bytes, at least {needed} expected")]
    Short { len: usize, needed: usize },
    #[error("header gives {header} bytes, the ring delivered {ring}")]
    SizeMismatch { header: u32, ring: usize },
    #[error("tail announces {announced} bytes, the record has {present}")]
    TailMismatch { announced: u32, present: usize },
    #[error("field at {start}+{len} is outside the {tail} tail bytes")]
    FieldOutOfBounds { start: u16, len: u16, tail: usize },
    #[error("unknown field status {0}")]
    FieldStatus(u32),
    #[error("producer {producer} has no kind {kind}")]
    UnknownKind { producer: ProducerId, kind: u32 },
}

/// A record whose size matches its header.
#[derive(Clone, Copy)]
pub struct RecordView<'a> {
    header: pulsar_record_header,
    bytes: &'a [u8],
}

impl<'a> RecordView<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        let (header, _) =
            pulsar_record_header::read_from_prefix(bytes).map_err(|_| DecodeError::Short {
                len: bytes.len(),
                needed: HEADER_SIZE,
            })?;
        if header.size as usize != bytes.len() {
            return Err(DecodeError::SizeMismatch {
                header: header.size,
                ring: bytes.len(),
            });
        }
        Ok(Self { header, bytes })
    }

    pub fn header(&self) -> &pulsar_record_header {
        &self.header
    }

    pub fn producer(&self) -> ProducerId {
        ProducerId(self.header.producer.into())
    }

    pub fn kind(&self) -> u32 {
        self.header.kind.into()
    }

    /// The process the record is about, unless the probe couldn't tell.
    pub fn subject(&self) -> Option<&pulsar_subject> {
        (self.header.flags & PULSAR_F_UNATTRIBUTED == 0).then_some(&self.header.subject)
    }

    /// The body of the record.
    pub fn body<B: FromBytes>(&self) -> Result<B, DecodeError> {
        B::read_from_prefix(&self.bytes[HEADER_SIZE..])
            .map(|(body, _)| body)
            .map_err(|_| DecodeError::Short {
                len: self.bytes.len(),
                needed: HEADER_SIZE + size_of::<B>(),
            })
    }

    /// The body and the tail of a variable-size record.
    pub fn body_and_tail<B: FromBytes>(&self) -> Result<(B, Tail<'a>), DecodeError> {
        let body = self.body::<B>()?;
        let offset = tail_offset::<B>();
        let data_start = offset + size_of::<pulsar_tail>();
        let short = DecodeError::Short {
            len: self.bytes.len(),
            needed: data_start,
        };
        let (tail, data) = self
            .bytes
            .get(offset..)
            .and_then(|bytes| pulsar_tail::read_from_prefix(bytes).ok())
            .ok_or(short)?;
        if tail.len as usize != data.len() {
            return Err(DecodeError::TailMismatch {
                announced: tail.len,
                present: data.len(),
            });
        }
        Ok((body, Tail { data }))
    }
}

/// The records of `bytes`, written one after the other, like the output of an
/// iterator program.
pub fn records(mut bytes: &[u8]) -> impl Iterator<Item = Result<RecordView<'_>, DecodeError>> {
    std::iter::from_fn(move || {
        if bytes.is_empty() {
            return None;
        }
        let size = match pulsar_record_header::read_from_prefix(bytes) {
            Ok((header, _)) => header.size as usize,
            Err(_) => {
                let len = bytes.len();
                bytes = &[];
                return Some(Err(DecodeError::Short {
                    len,
                    needed: HEADER_SIZE,
                }));
            }
        };
        if !(HEADER_SIZE..=bytes.len()).contains(&size) {
            let ring = bytes.len();
            bytes = &[];
            return Some(Err(DecodeError::SizeMismatch {
                header: size as u32,
                ring,
            }));
        }
        let (record, rest) = bytes.split_at(size);
        bytes = rest;
        Some(RecordView::parse(record))
    })
}

/// The bytes after the body of a variable-size record.
#[derive(Clone, Copy)]
pub struct Tail<'a> {
    data: &'a [u8],
}

impl<'a> Tail<'a> {
    /// The field `index` points to, or `None` when the probe couldn't read it.
    pub fn field(&self, index: &pulsar_buffer_index) -> Result<Option<Field<'a>>, DecodeError> {
        let cut = match u32::from(index.status) {
            PULSAR_FIELD_MISSING => return Ok(None),
            PULSAR_FIELD_PRESENT => Cut::Whole,
            PULSAR_FIELD_TRUNCATED => Cut::End,
            PULSAR_FIELD_TRUNCATED_START => Cut::Start,
            PULSAR_FIELD_TRUNCATED_BOTH => Cut::Both,
            status => return Err(DecodeError::FieldStatus(status)),
        };
        let start = usize::from(index.start);
        let bytes = self.data.get(start..start + usize::from(index.len)).ok_or(
            DecodeError::FieldOutOfBounds {
                start: index.start,
                len: index.len,
                tail: self.data.len(),
            },
        )?;
        Ok(Some(Field { bytes, cut }))
    }
}

/// A variable-size field, of which `bytes` may be only a part.
#[derive(Clone, Copy, Debug)]
pub struct Field<'a> {
    pub bytes: &'a [u8],
    pub cut: Cut,
}

/// The ends of a field's value that are missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    Whole,
    Start,
    End,
    Both,
}

impl<'a> Field<'a> {
    pub fn to_string_lossy(&self) -> Cow<'a, str> {
        String::from_utf8_lossy(self.bytes)
    }

    /// The NUL-terminated strings of the field, like `argv`. A field cut
    /// before its last NUL ends with the beginning of a string.
    pub fn split_nul(&self) -> impl Iterator<Item = Cow<'a, str>> {
        // Only an empty field has no strings: a lone NUL is one empty string.
        let empty = self.bytes.is_empty();
        let bytes = self.bytes.strip_suffix(&[0]).unwrap_or(self.bytes);
        bytes
            .split(|byte| *byte == 0)
            .filter(move |_| !empty)
            .map(String::from_utf8_lossy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(bytes: &[u8]) -> Vec<String> {
        Field {
            bytes,
            cut: Cut::Whole,
        }
        .split_nul()
        .map(String::from)
        .collect()
    }

    #[test]
    fn split_nul_keeps_empty_strings() {
        assert_eq!(split(b""), Vec::<String>::new());
        assert_eq!(split(b"\0"), [""]);
        assert_eq!(split(b"a\0"), ["a"]);
        assert_eq!(split(b"a\0b\0"), ["a", "b"]);
        assert_eq!(split(b"\0b\0"), ["", "b"]);
        assert_eq!(split(b"a\0\0"), ["a", ""]);
    }

    #[test]
    fn split_nul_of_a_cut_field_ends_with_a_partial_string() {
        assert_eq!(split(b"a\0bc"), ["a", "bc"]);
    }
}

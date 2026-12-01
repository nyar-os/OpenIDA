//! Raw byte-range export to a caller-chosen file.
//!
//! Where [`crate::OpenIda::read`] hands a range back as hex text, this module
//! writes the bytes to disk unchanged, so a range can be fed to a second tool
//! without a lossy round trip. The range itself is selected by
//! `data-binary-inspect::dump::window`, which keeps the `binary/range` policy:
//! a range that runs past the end of the file is rejected and nothing is
//! written. Requests above 64 MiB are clamped to the cap.
//!
//! Only the file publishing step (the write to `options.output` and the
//! `written` count) belongs to the product; the window itself is the upstream
//! implementation, not a local copy.

use std::path::Path;

use data_binary_inspect::{BinarySession, dump::window};
use serde::{Deserialize, Serialize};

use crate::Result;

/// Hard cap on the number of bytes one dump request can export.
const MAX_DUMP_LENGTH: usize = 64 * 1024 * 1024;

/// Inputs of one [`crate::OpenIda::dump`] call.
///
/// Fields keep their natural `snake_case` names; the Node-API binding owns the
/// JavaScript key spelling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DumpOptions {
    /// File offset of the first byte to export.
    pub offset: u64,
    /// Number of bytes to export; requests above 64 MiB are clamped to the cap.
    pub length: usize,
    /// Destination file the raw bytes are written to.
    pub output: String,
}

/// Result of one [`crate::OpenIda::dump`] call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DumpReport {
    /// File offset the export started at.
    pub offset: u64,
    /// Requested length after the 64 MiB clamp.
    pub length: usize,
    /// Number of bytes actually written to the output file.
    pub written: usize,
    /// Destination file the bytes were written to.
    pub output: String,
}

/// Exports the byte range described by `options` into `options.output`.
pub fn dump(session: &BinarySession, options: &DumpOptions) -> Result<DumpReport> {
    let length = options.length.min(MAX_DUMP_LENGTH);
    let bytes = session.read(0, session.size())?;
    let range = window(bytes, options.offset, Some(length as u64))?;
    std::fs::write(Path::new(&options.output), range)?;
    Ok(DumpReport { offset: options.offset, length, written: range.len(), output: options.output.clone() })
}

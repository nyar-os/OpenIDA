//! Shannon entropy per section and for the whole file, plus the `PE` overlay.
//!
//! The measurement belongs to `data-binary-inspect::entropy`; this projection
//! only supplies the ranges, rounds the reported value and adds the `PE`
//! overlay. The overlay starts after the highest section raw end; a file with
//! no trailing bytes reports no overlay at all. There is no local entropy or
//! section implementation to keep in sync.

use data_binary_inspect::{BinaryFormat, BinarySession, SectionInfo, entropy};
use serde::{Deserialize, Serialize};

use crate::Result;

/// Decimal places kept in reported entropy values.
const ENTROPY_SCALE: f64 = 10_000.0;

/// Entropy of one section payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionEntropy {
    /// Section name as stored in the container.
    pub name: String,
    /// Raw file offset of the section payload.
    pub offset: u64,
    /// Declared raw size in bytes.
    pub size: u64,
    /// Shannon entropy in bits per byte.
    pub entropy: f64,
}

/// Bytes that follow the last section payload of a `PE` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayInfo {
    /// File offset where the overlay starts.
    pub offset: u64,
    /// Overlay length in bytes.
    pub size: u64,
}

/// Entropy summary of one binary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntropyReport {
    /// File size in bytes.
    pub file_size: u64,
    /// Shannon entropy of the whole file in bits per byte.
    pub file_entropy: f64,
    /// Per-section entropy; empty when sections are unavailable.
    pub sections: Vec<SectionEntropy>,
    /// `PE` overlay, or `None` when there are no trailing bytes.
    pub overlay: Option<OverlayInfo>,
}

/// End of the highest section payload, clamped to `file_size`.
///
/// The entropy and overlay projections share this rule, so both report the
/// same overlay start instead of each re-deriving it.
pub(crate) fn payload_end(sections: &[SectionInfo], file_size: u64) -> u64 {
    sections.iter().map(|section| section.raw_pointer.saturating_add(section.raw_size)).max().unwrap_or(0).min(file_size)
}

/// Summarizes one open session.
pub fn analyze(session: &BinarySession) -> Result<EntropyReport> {
    let file_size = session.size();
    let bytes = session.read(0, file_size)?;

    let raw_sections = match session.format() {
        BinaryFormat::Pe | BinaryFormat::Elf | BinaryFormat::MachO => session.sections()?,
        _ => Vec::new(),
    };
    let mut sections = Vec::with_capacity(raw_sections.len());
    for section in &raw_sections {
        let start = section.raw_pointer.min(file_size);
        let end = section.raw_pointer.saturating_add(section.raw_size).min(file_size);
        sections.push(SectionEntropy {
            name: section.name.clone(),
            offset: section.raw_pointer,
            size: section.raw_size,
            entropy: reported(entropy::range(bytes, start, Some(end - start))?),
        });
    }

    let overlay = if session.format() == BinaryFormat::Pe {
        let end = payload_end(&raw_sections, file_size);
        (file_size > end).then_some(OverlayInfo { offset: end, size: file_size - end })
    }
    else {
        None
    };

    Ok(EntropyReport { file_size, file_entropy: reported(entropy::range(bytes, 0, Some(file_size))?), sections, overlay })
}

/// Rounds an owner value to the decimal places the product reports.
pub(crate) fn reported(entropy: f64) -> f64 {
    (entropy * ENTROPY_SCALE).round() / ENTROPY_SCALE
}

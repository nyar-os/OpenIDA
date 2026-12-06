//! Encoded string extraction over the opened bytes.
//!
//! The scanning belongs to `data-binary-inspect::text`: this workflow only
//! chooses the encoding, merges the ASCII and UTF-16LE families and applies the
//! product paging policy (`skip`, `limit`, `all`). `utf16le` means ASCII
//! characters stored with a zero high byte, not general Unicode text.

use data_binary_inspect::{
    BinarySession,
    text::{self, TextMode, TextOptions},
};
use serde::{Deserialize, Serialize};

use crate::Result;

/// Minimum run length used when the caller does not ask for one.
const DEFAULT_MIN_LENGTH: usize = 4;
/// Hit limit used when the caller does not ask for one.
const DEFAULT_LIMIT: usize = 100;
/// Hard cap on the number of hits that can be returned.
const MAX_LIMIT: usize = 10_000;
/// Hard cap on the number of hits returned by an uncapped (`all`) scan.
const MAX_ALL_LIMIT: usize = 2_000_000;

/// Byte encoding used to decode string runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StringEncoding {
    /// Contiguous printable ASCII bytes.
    #[default]
    Ascii,
    /// Printable ASCII code units stored with a zero high byte.
    Utf16Le,
    /// Both scanners merged and ordered by file offset.
    Both,
}

impl StringEncoding {
    /// Stable lower-case name used in reports and on the command line.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf16Le => "utf16le",
            Self::Both => "both",
        }
    }
}

fn default_min_length() -> usize {
    DEFAULT_MIN_LENGTH
}

fn default_limit() -> usize {
    DEFAULT_LIMIT
}

/// Inputs of one [`crate::OpenIda::strings_encoded`] call.
///
/// A domain request with natural `snake_case` fields. The JavaScript wire names
/// (`minLength`, ...) belong to the private request DTO in the Node-API crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringsOptions {
    /// Minimum number of characters in a run; values below one are treated as one.
    #[serde(default = "default_min_length")]
    pub min_length: usize,
    /// Maximum number of hits to return; capped at 10 000 unless `all` is set.
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// Number of leading hits to drop before the limit is applied.
    #[serde(default)]
    pub skip: usize,
    /// Bypass the 10 000 cap and return up to 2 000 000 hits.
    #[serde(default)]
    pub all: bool,
    /// Encoding scanned for.
    #[serde(default)]
    pub encoding: StringEncoding,
}

impl Default for StringsOptions {
    fn default() -> Self {
        Self { min_length: DEFAULT_MIN_LENGTH, limit: DEFAULT_LIMIT, skip: 0, all: false, encoding: StringEncoding::Ascii }
    }
}

/// One decoded string run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncodedStringHit {
    /// File offset where the run starts.
    pub offset: u64,
    /// Run length in bytes.
    pub length: u64,
    /// Encoding that produced this hit.
    pub encoding: StringEncoding,
    /// Decoded text.
    pub value: String,
}

/// Bounded result of one encoded string scan.
///
/// `snake_case` like the rest of the domain; the Node-API response DTO mirrors
/// it with the frozen camelCase JavaScript keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncodedStringsReport {
    /// Requested encoding.
    pub encoding: StringEncoding,
    /// Minimum run length that was applied.
    pub min_length: usize,
    /// Hit limit that was applied.
    pub limit: usize,
    /// Number of leading hits that were dropped before the limit.
    pub skip: usize,
    /// Whether the scan ran uncapped up to the `all` hard limit.
    pub all: bool,
    /// Hits that survived the skip and the limit.
    pub hits: Vec<EncodedStringHit>,
    /// Number of hits before the skip and the limit were applied.
    pub total: usize,
    /// Whether the skip or the limit removed hits.
    pub truncated: bool,
}

/// Scans one session with the requested encoding.
pub(crate) fn scan(session: &BinarySession, options: &StringsOptions) -> Result<EncodedStringsReport> {
    let bytes = session.read(0, session.size())?;
    let min_length = options.min_length.max(1);
    let limit = if options.all { MAX_ALL_LIMIT } else { options.limit.min(MAX_LIMIT) };

    let streams = match options.encoding {
        StringEncoding::Ascii => vec![(StringEncoding::Ascii, text::runs(bytes, TextMode::Ascii, min_length, 0, None)?)],
        StringEncoding::Utf16Le => utf16le_runs(bytes, min_length)?,
        StringEncoding::Both => {
            let mut streams = vec![(StringEncoding::Ascii, text::runs(bytes, TextMode::Ascii, min_length, 0, None)?)];
            streams.extend(utf16le_runs(bytes, min_length)?);
            streams
        }
    };
    let (hits, total) = merge_page(streams, options.skip, limit);
    let skip = options.skip.min(total);
    let truncated = skip > 0 || total > skip + hits.len();

    Ok(EncodedStringsReport { encoding: options.encoding, min_length, limit, skip, all: options.all, hits, total, truncated })
}

type RunStream<'a> = (StringEncoding, text::TextRuns<'a>);

/// Runs both UTF-16LE pair alignments lazily.
fn utf16le_runs(bytes: &[u8], min_length: usize) -> Result<Vec<RunStream<'_>>> {
    let mut streams = vec![(StringEncoding::Utf16Le, text::runs(bytes, TextMode::Utf16Le, min_length, 0, None)?)];
    if bytes.len() > 1 {
        streams.push((
            StringEncoding::Utf16Le,
            text::runs(bytes, TextMode::Utf16Le, min_length, 1, Some(bytes.len() as u64 - 1))?,
        ));
    }
    Ok(streams)
}

/// Merges streams by source offset and decodes only the requested global page.
fn merge_page(streams: Vec<RunStream<'_>>, skip: usize, limit: usize) -> (Vec<EncodedStringHit>, usize) {
    let mut streams: Vec<(StringEncoding, std::iter::Peekable<text::TextRuns<'_>>)> =
        streams.into_iter().map(|(encoding, runs)| (encoding, runs.peekable())).collect();
    let mut total = 0usize;
    let mut global_index = 0usize;
    let mut hits = Vec::new();
    loop {
        let mut next = None;
        for (index, (encoding, runs)) in streams.iter_mut().enumerate() {
            let Some(run) = runs.peek()
            else {
                continue;
            };
            let candidate = (run.offset(), *encoding, index);
            if next.is_none_or(|current| candidate < current) {
                next = Some(candidate);
            }
        }
        let Some((_, encoding, index)) = next
        else {
            break;
        };
        let run = streams[index].1.next().expect("the selected run is peeked");
        total += 1;
        if global_index >= skip && hits.len() < limit {
            hits.push(EncodedStringHit { offset: run.offset(), length: run.length(), encoding, value: run.decode() });
        }
        global_index += 1;
    }
    (hits, total)
}

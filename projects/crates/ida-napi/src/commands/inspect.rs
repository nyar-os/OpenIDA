//! Private Node-API request and response DTOs for the byte-observation verbs.
//!
//! `binary_strings_encoded` and `binary_find` are the first migrated slice: the
//! JavaScript keys are frozen here, the domain types stay `snake_case`, and
//! every nested object and enum is mapped one level at a time. This module is
//! the only place allowed to carry `serde(rename_all = "camelCase")`; the
//! exception list and its removal condition live in `documentation/`.
//!
//! The numeric defaults are read from `ida_domain::StringsOptions` and
//! `ida_domain::FindOptions`, so the product keeps a single source of truth for
//! them while the wire keys stay local to the binding.

use ida_domain::{EncodedStringHit, EncodedStringsReport, FindHit, FindOptions, FindReport, StringEncoding, StringsOptions};
use serde::{Deserialize, Serialize};

/// JavaScript name of the encoded string encoding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum StringEncodingDto {
    /// Contiguous printable ASCII bytes.
    #[default]
    Ascii,
    /// Printable ASCII code units stored with a zero high byte.
    Utf16Le,
    /// Both scanners merged and ordered by file offset.
    Both,
}

impl From<StringEncoding> for StringEncodingDto {
    fn from(value: StringEncoding) -> Self {
        match value {
            StringEncoding::Ascii => Self::Ascii,
            StringEncoding::Utf16Le => Self::Utf16Le,
            StringEncoding::Both => Self::Both,
        }
    }
}

impl From<StringEncodingDto> for StringEncoding {
    fn from(value: StringEncodingDto) -> Self {
        match value {
            StringEncodingDto::Ascii => Self::Ascii,
            StringEncodingDto::Utf16Le => Self::Utf16Le,
            StringEncodingDto::Both => Self::Both,
        }
    }
}

fn default_min_length() -> usize {
    StringsOptions::default().min_length
}

fn default_strings_limit() -> usize {
    StringsOptions::default().limit
}

/// Wire form of one `binary_strings_encoded` request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StringsOptionsDto {
    #[serde(default = "default_min_length")]
    min_length: usize,
    #[serde(default = "default_strings_limit")]
    limit: usize,
    #[serde(default)]
    skip: usize,
    #[serde(default)]
    all: bool,
    #[serde(default)]
    encoding: StringEncodingDto,
}

impl From<StringsOptionsDto> for StringsOptions {
    fn from(value: StringsOptionsDto) -> Self {
        Self {
            min_length: value.min_length,
            limit: value.limit,
            skip: value.skip,
            all: value.all,
            encoding: value.encoding.into(),
        }
    }
}

/// Wire form of one decoded string run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EncodedStringHitDto {
    offset: u64,
    length: u64,
    encoding: StringEncodingDto,
    value: String,
}

impl From<EncodedStringHit> for EncodedStringHitDto {
    fn from(value: EncodedStringHit) -> Self {
        Self { offset: value.offset, length: value.length, encoding: value.encoding.into(), value: value.value }
    }
}

/// Wire form of one bounded encoded string scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EncodedStringsReportDto {
    encoding: StringEncodingDto,
    min_length: usize,
    limit: usize,
    skip: usize,
    all: bool,
    hits: Vec<EncodedStringHitDto>,
    total: usize,
    truncated: bool,
}

impl From<EncodedStringsReport> for EncodedStringsReportDto {
    fn from(value: EncodedStringsReport) -> Self {
        Self {
            encoding: value.encoding.into(),
            min_length: value.min_length,
            limit: value.limit,
            skip: value.skip,
            all: value.all,
            hits: value.hits.into_iter().map(EncodedStringHitDto::from).collect(),
            total: value.total,
            truncated: value.truncated,
        }
    }
}

fn default_find_limit() -> Option<usize> {
    FindOptions::default().limit
}

fn default_find_context() -> usize {
    FindOptions::default().context
}

/// Wire form of one `binary_find` request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FindOptionsDto {
    pattern: String,
    #[serde(default)]
    case_insensitive: bool,
    #[serde(default)]
    skip: usize,
    #[serde(default = "default_find_limit")]
    limit: Option<usize>,
    #[serde(default = "default_find_context")]
    context: usize,
}

impl From<FindOptionsDto> for FindOptions {
    fn from(value: FindOptionsDto) -> Self {
        Self {
            pattern: value.pattern,
            case_insensitive: value.case_insensitive,
            skip: value.skip,
            limit: value.limit,
            context: value.context,
        }
    }
}

/// Wire form of one regex match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FindHitDto {
    offset: u64,
    length: usize,
    preview: String,
}

impl From<FindHit> for FindHitDto {
    fn from(value: FindHit) -> Self {
        Self { offset: value.offset, length: value.length, preview: value.preview }
    }
}

/// Wire form of one bounded byte-regex search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FindReportDto {
    pattern: String,
    case_insensitive: bool,
    skip: usize,
    limit: usize,
    context: usize,
    hits: Vec<FindHitDto>,
    total: usize,
    truncated: bool,
}

impl From<FindReport> for FindReportDto {
    fn from(value: FindReport) -> Self {
        Self {
            pattern: value.pattern,
            case_insensitive: value.case_insensitive,
            skip: value.skip,
            limit: value.limit,
            context: value.context,
            hits: value.hits.into_iter().map(FindHitDto::from).collect(),
            total: value.total,
            truncated: value.truncated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_request_keeps_the_frozen_javascript_keys() {
        let request: StringsOptionsDto =
            serde_json::from_str(r#"{"minLength":2,"limit":5,"skip":1,"all":true,"encoding":"utf16le"}"#)
                .expect("camelCase request");
        let options: StringsOptions = request.into();
        assert_eq!(options.min_length, 2);
        assert_eq!(options.limit, 5);
        assert_eq!(options.skip, 1);
        assert!(options.all);
        assert_eq!(options.encoding, StringEncoding::Utf16Le);

        let defaults: StringsOptions = serde_json::from_str::<StringsOptionsDto>("{}").expect("defaults").into();
        assert_eq!(defaults, StringsOptions::default());
    }

    #[test]
    fn strings_report_serializes_the_frozen_javascript_keys() {
        let report = EncodedStringsReport {
            encoding: StringEncoding::Both,
            min_length: 2,
            limit: 5,
            skip: 1,
            all: false,
            hits: vec![EncodedStringHit { offset: 3, length: 4, encoding: StringEncoding::Utf16Le, value: "wide".to_string() }],
            total: 2,
            truncated: true,
        };
        let value = serde_json::to_value(EncodedStringsReportDto::from(report)).expect("report json");
        assert_eq!(value["minLength"], 2);
        assert_eq!(value["hits"][0]["encoding"], "utf16le");
        assert_eq!(value["hits"][0]["value"], "wide");
        assert_eq!(value["truncated"], true);
    }

    #[test]
    fn find_request_keeps_the_frozen_javascript_keys() {
        let request: FindOptionsDto =
            serde_json::from_str(r#"{"pattern":"ab","caseInsensitive":true}"#).expect("camelCase request");
        let options: FindOptions = request.into();
        assert_eq!(options.pattern, "ab");
        assert!(options.case_insensitive);
        assert_eq!(options.limit, FindOptions::default().limit);
        assert_eq!(options.context, FindOptions::default().context);

        assert!(serde_json::from_str::<FindOptionsDto>("{}").is_err(), "the pattern stays required");
    }

    #[test]
    fn find_report_serializes_the_frozen_javascript_keys() {
        let report = FindReport {
            pattern: "ab".to_string(),
            case_insensitive: true,
            skip: 0,
            limit: 100,
            context: 12,
            hits: vec![FindHit { offset: 4, length: 2, preview: "ab".to_string() }],
            total: 1,
            truncated: false,
        };
        let value = serde_json::to_value(FindReportDto::from(report)).expect("report json");
        assert_eq!(value["caseInsensitive"], true);
        assert_eq!(value["hits"][0]["preview"], "ab");
        assert!(value.get("case_insensitive").is_none());
    }
}

//! Core binary session operations: open, headers, sections, strings, raw
//! bytes, patches, address mapping and comparison.

use std::path::{Path, PathBuf};

use data_encoding::representation::Hex;
use ida_domain::{DiffRange, DiffReport, EntropyReport, IdaError, OpenIdaOptions, OverlayInfo, SectionEntropy, StringsOptions};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wae::{CallContext, Error, JsValue, Result};

use crate::{
    args::{encoded, failure, handle, limit_value, number, optional_number, optional_text, respond, text},
    commands::inspect::{EncodedStringsReportDto, StringsOptionsDto},
    registry::{close_engine, lock, missing, open_engine, with_engine, with_engine_mut},
};

/// Wire form of one `binary_open` request; the JavaScript keys are frozen here.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OpenIdaOptionsDto {
    path: PathBuf,
    #[serde(default = "default_min_string_len")]
    min_string_len: usize,
    #[serde(default = "default_strings_limit")]
    strings_limit: Option<usize>,
    #[serde(default = "default_hexdump_length")]
    hexdump_length: u64,
}

fn option_defaults() -> OpenIdaOptions {
    OpenIdaOptions::new(PathBuf::new())
}

fn default_min_string_len() -> usize {
    option_defaults().min_string_len
}

fn default_strings_limit() -> Option<usize> {
    option_defaults().strings_limit
}

fn default_hexdump_length() -> u64 {
    option_defaults().hexdump_length
}

impl From<OpenIdaOptionsDto> for OpenIdaOptions {
    fn from(value: OpenIdaOptionsDto) -> Self {
        Self {
            path: value.path,
            min_string_len: value.min_string_len,
            strings_limit: value.strings_limit,
            hexdump_length: value.hexdump_length,
        }
    }
}

/// Wire form of one bounded diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DiffReportDto {
    left_size: u64,
    right_size: u64,
    left_hash: String,
    right_hash: String,
    identical: bool,
    first_difference: Option<u64>,
    differences: Vec<DiffRange>,
    total: usize,
    truncated: bool,
    compared_bytes: u64,
}

impl From<DiffReport> for DiffReportDto {
    fn from(value: DiffReport) -> Self {
        Self {
            left_size: value.left_size,
            right_size: value.right_size,
            left_hash: value.left_hash,
            right_hash: value.right_hash,
            identical: value.identical,
            first_difference: value.first_difference,
            differences: value.differences,
            total: value.total,
            truncated: value.truncated,
            compared_bytes: value.compared_bytes,
        }
    }
}

/// Wire form of one entropy summary.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EntropyReportDto {
    file_size: u64,
    file_entropy: f64,
    sections: Vec<SectionEntropy>,
    overlay: Option<OverlayInfo>,
}

impl From<EntropyReport> for EntropyReportDto {
    fn from(value: EntropyReport) -> Self {
        Self { file_size: value.file_size, file_entropy: value.file_entropy, sections: value.sections, overlay: value.overlay }
    }
}

pub(crate) fn section_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| Ok(json!({ "sections": encoded(&engine.sections()?)? })))
}

pub(crate) fn strings_report(handle: u64, min_len: Option<u64>, limit: Option<u64>) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| {
        let min_len =
            min_len.map(|value| usize::try_from(value).map_err(|_| IdaError::range("`minLen` is too large"))).transpose()?;
        let limit = limit.map(|value| usize::try_from(value).unwrap_or(usize::MAX));
        encoded(&engine.strings(min_len, limit))
    })
}

fn strings_encoded_report(handle: u64, options_json: &str) -> std::result::Result<Value, IdaError> {
    let request = serde_json::from_str::<StringsOptionsDto>(options_json)
        .map_err(|error| IdaError::parse(format!("invalid StringsOptions: {error}")))?;
    let options = StringsOptions::from(request);
    with_engine(handle, |engine| encoded(&EncodedStringsReportDto::from(engine.strings_encoded(&options)?)))
}

pub(crate) fn hexdump_report(handle: u64, offset: Option<u64>, length: Option<u64>) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| {
        let resolved_offset = offset.unwrap_or(0);
        let resolved_length = length.unwrap_or(engine.options().hexdump_length);
        let text = engine.hexdump(Some(resolved_offset), Some(resolved_length))?;
        Ok(json!({ "offset": resolved_offset, "length": resolved_length, "text": text }))
    })
}

pub(crate) fn read_report(handle: u64, offset: u64, length: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| {
        let bytes = engine.read(offset, length)?;
        let hex = String::from_utf8(Hex::lowercase().encode(bytes)).expect("hex encoding is ASCII");
        Ok(json!({ "offset": offset, "length": length, "hex": hex }))
    })
}

pub(crate) fn patch_report(
    handle: u64,
    offset: u64,
    hex_bytes: &str,
    output: Option<&Path>,
) -> std::result::Result<Value, IdaError> {
    let bytes = ida_domain::parse_hex(hex_bytes)?;
    with_engine_mut(handle, |engine| encoded(&engine.patch(offset, &bytes, output)?))
}

pub(crate) fn rva_report(handle: u64, rva: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| Ok(json!({ "rva": rva, "offset": engine.rva(rva)? })))
}

pub(crate) fn imports_report(handle: u64, limit: Option<u64>) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.imports(limit_value(limit))?))
}

pub(crate) fn exports_report(handle: u64, limit: Option<u64>) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.exports(limit_value(limit))?))
}

pub(crate) fn symbols_report(handle: u64, limit: Option<u64>) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.symbols(limit_value(limit))?))
}

pub(crate) fn entropy_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&EntropyReportDto::from(engine.entropy()?)))
}

pub(crate) fn diff_report(left: u64, right: u64) -> std::result::Result<Value, IdaError> {
    let registry = lock()?;
    let left_engine = registry.engines.get(&left).ok_or_else(|| missing(left))?;
    let right_engine = registry.engines.get(&right).ok_or_else(|| missing(right))?;
    encoded(&DiffReportDto::from(left_engine.diff(right_engine)?))
}

pub(crate) fn offset_to_va_report(handle: u64, offset: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| Ok(json!({ "offset": offset, "va": engine.offset_to_va(offset)? })))
}

pub(crate) fn offset_to_rva_report(handle: u64, offset: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| Ok(json!({ "offset": offset, "rva": engine.offset_to_rva(offset)? })))
}

pub(crate) fn binary_open(ctx: CallContext) -> Result<JsValue> {
    let raw = text(&ctx, 0)?;
    let options = serde_json::from_str::<OpenIdaOptionsDto>(&raw)
        .map_err(|error| Error::new(format!("binary/parse: invalid options: {error}")))?;
    match open_engine(OpenIdaOptions::from(options)) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_info(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match with_engine(handle, |engine| encoded(&engine.info()?)) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_sections(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match section_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_strings(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let min_len = optional_number(&ctx, 1)?;
    let limit = optional_number(&ctx, 2)?;
    match strings_report(handle, min_len, limit) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_strings_encoded(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let options = text(&ctx, 1)?;
    match strings_encoded_report(handle, &options) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_hexdump(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let offset = optional_number(&ctx, 1)?;
    let length = optional_number(&ctx, 2)?;
    match hexdump_report(handle, offset, length) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_read(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let offset = number(&ctx, 1)?;
    let length = number(&ctx, 2)?;
    match read_report(handle, offset, length) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_patch(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let offset = number(&ctx, 1)?;
    let hex_bytes = text(&ctx, 2)?;
    let output = optional_text(&ctx, 3)?;
    let path = output.as_deref().map(Path::new);
    match patch_report(handle, offset, &hex_bytes, path) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_rva(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let rva = number(&ctx, 1)?;
    match rva_report(handle, rva) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_imports(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let limit = optional_number(&ctx, 1)?;
    match imports_report(handle, limit) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_exports(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let limit = optional_number(&ctx, 1)?;
    match exports_report(handle, limit) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_symbols(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let limit = optional_number(&ctx, 1)?;
    match symbols_report(handle, limit) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_entropy(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match entropy_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_diff(ctx: CallContext) -> Result<JsValue> {
    let left = handle(&ctx, 0)?;
    let right = handle(&ctx, 1)?;
    match diff_report(left, right) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_offset_to_va(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let offset = number(&ctx, 1)?;
    match offset_to_va_report(handle, offset) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_offset_to_rva(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let offset = number(&ctx, 1)?;
    match offset_to_rva_report(handle, offset) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_close(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match close_engine(handle) {
        Ok(()) => ctx.env().boolean(true),
        Err(error) => Err(failure(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_request_keeps_the_frozen_javascript_keys() {
        let request: OpenIdaOptionsDto =
            serde_json::from_str(r#"{"path":"a.bin","minStringLen":2,"stringsLimit":5,"hexdumpLength":32}"#)
                .expect("camelCase request");
        let options = OpenIdaOptions::from(request);
        assert_eq!(options.min_string_len, 2);
        assert_eq!(options.strings_limit, Some(5));
        assert_eq!(options.hexdump_length, 32);

        let defaults: OpenIdaOptions =
            serde_json::from_str::<OpenIdaOptionsDto>(r#"{"path":"a.bin"}"#).expect("defaults").into();
        assert_eq!(defaults.min_string_len, 4);
        assert_eq!(defaults.strings_limit, Some(100));
        assert_eq!(defaults.hexdump_length, 256);
    }

    #[test]
    fn diff_report_serializes_the_frozen_javascript_keys() {
        let report = DiffReport {
            left_size: 8,
            right_size: 9,
            left_hash: "aa".to_string(),
            right_hash: "bb".to_string(),
            identical: false,
            first_difference: Some(3),
            differences: vec![DiffRange { offset: 3, length: 1 }],
            total: 1,
            truncated: false,
            compared_bytes: 8,
        };
        let value = serde_json::to_value(DiffReportDto::from(report)).expect("diff json");
        assert_eq!(value["leftSize"], 8);
        assert_eq!(value["rightHash"], "bb");
        assert_eq!(value["firstDifference"], 3);
        assert_eq!(value["differences"][0]["offset"], 3);
        assert_eq!(value["comparedBytes"], 8);
        assert!(value.get("left_size").is_none());
    }

    #[test]
    fn entropy_report_serializes_the_frozen_javascript_keys() {
        let report = EntropyReport {
            file_size: 64,
            file_entropy: 1.5,
            sections: vec![SectionEntropy { name: ".text".to_string(), offset: 0, size: 16, entropy: 2.0 }],
            overlay: Some(OverlayInfo { offset: 32, size: 32 }),
        };
        let value = serde_json::to_value(EntropyReportDto::from(report)).expect("entropy json");
        assert_eq!(value["fileSize"], 64);
        assert_eq!(value["fileEntropy"], 1.5);
        assert_eq!(value["sections"][0]["name"], ".text");
        assert_eq!(value["overlay"]["offset"], 32);
        assert!(value.get("file_size").is_none());
    }
}

//! PE-specific directory reports: debug, version, resources, mitigations,
//! exceptions, imports, relocations, certificates, TLS and load config.

use ida_domain::{CodeViewInfo, DebugEntry, DebugReport, IdaError, OverlayReport, OverlaySignature};
use serde::Serialize;
use serde_json::Value;
use wae::{CallContext, JsValue, Result};

use crate::{
    args::{encoded, failure, handle, limit_value, optional_number, respond},
    registry::with_engine,
};

/// Wire form of one PE debug directory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DebugEntryDto {
    debug_type: String,
    timestamp: u32,
    major_version: u16,
    minor_version: u16,
    size_of_data: u32,
    address_of_raw_data: u32,
    pointer_to_raw_data: u32,
    code_view: Option<CodeViewInfo>,
}

impl From<DebugEntry> for DebugEntryDto {
    fn from(value: DebugEntry) -> Self {
        Self {
            debug_type: value.debug_type,
            timestamp: value.timestamp,
            major_version: value.major_version,
            minor_version: value.minor_version,
            size_of_data: value.size_of_data,
            address_of_raw_data: value.address_of_raw_data,
            pointer_to_raw_data: value.pointer_to_raw_data,
            code_view: value.code_view,
        }
    }
}

/// Wire form of the bounded PE debug directory listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DebugReportDto {
    entries: Vec<DebugEntryDto>,
    total: usize,
    truncated: bool,
}

impl From<DebugReport> for DebugReportDto {
    fn from(value: DebugReport) -> Self {
        Self {
            entries: value.entries.into_iter().map(DebugEntryDto::from).collect(),
            total: value.total,
            truncated: value.truncated,
        }
    }
}

/// Wire form of the PE overlay anatomy.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OverlayReportDto {
    present: bool,
    offset: u64,
    size: u64,
    ratio: f64,
    entropy: f64,
    leading_magic: String,
    leading_kind: String,
    container: Option<String>,
    detail: Option<String>,
    signatures: Vec<OverlaySignature>,
    truncated: bool,
}

impl From<OverlayReport> for OverlayReportDto {
    fn from(value: OverlayReport) -> Self {
        Self {
            present: value.present,
            offset: value.offset,
            size: value.size,
            ratio: value.ratio,
            entropy: value.entropy,
            leading_magic: value.leading_magic,
            leading_kind: value.leading_kind,
            container: value.container,
            detail: value.detail,
            signatures: value.signatures,
            truncated: value.truncated,
        }
    }
}

pub(crate) fn debug_report(handle: u64, limit: Option<u64>) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&DebugReportDto::from(engine.debug(limit_value(limit))?)))
}

fn version_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.version()?))
}

fn mitigations_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.mitigations()?))
}

fn overlay_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&OverlayReportDto::from(engine.overlay()?)))
}

fn resources_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.resources()?))
}

fn relocations_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.relocations()?))
}

fn exception_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.exception()?))
}

fn delay_imports_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.delay_imports()?))
}

fn bound_imports_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.bound_imports()?))
}

fn rich_header_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.rich_header()?))
}

fn certificates_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.certificates()?))
}

fn tls_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.tls()?))
}

fn load_config_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.load_config()?))
}

pub(crate) fn binary_debug(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let limit = optional_number(&ctx, 1)?;
    match debug_report(handle, limit) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_version(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match version_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_mitigations(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match mitigations_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_overlay(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match overlay_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_resources(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match resources_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_relocations(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match relocations_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_exception(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match exception_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_delay_imports(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match delay_imports_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_bound_imports(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match bound_imports_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_rich_header(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match rich_header_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_certificates(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match certificates_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_tls(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match tls_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_load_config(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match load_config_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_report_serializes_the_frozen_javascript_keys() {
        let report = DebugReport {
            entries: vec![DebugEntry {
                debug_type: "codeview".to_string(),
                timestamp: 1,
                major_version: 0,
                minor_version: 0,
                size_of_data: 4,
                address_of_raw_data: 0x1000,
                pointer_to_raw_data: 0x400,
                code_view: Some(CodeViewInfo {
                    signature: "RSDS".to_string(),
                    guid: Some("guid".to_string()),
                    age: 1,
                    offset: None,
                    timestamp: None,
                    path: "a.pdb".to_string(),
                }),
            }],
            total: 1,
            truncated: false,
        };
        let value = serde_json::to_value(DebugReportDto::from(report)).expect("debug json");
        assert_eq!(value["entries"][0]["debugType"], "codeview");
        assert_eq!(value["entries"][0]["majorVersion"], 0);
        assert_eq!(value["entries"][0]["minorVersion"], 0);
        assert_eq!(value["entries"][0]["sizeOfData"], 4);
        assert_eq!(value["entries"][0]["addressOfRawData"], 0x1000);
        assert_eq!(value["entries"][0]["pointerToRawData"], 0x400);
        assert_eq!(value["entries"][0]["codeView"]["signature"], "RSDS");
        assert!(value["entries"][0].get("debug_type").is_none());
    }

    #[test]
    fn overlay_report_serializes_the_frozen_javascript_keys() {
        let report = OverlayReport {
            present: true,
            offset: 0,
            size: 4,
            ratio: 0.5,
            entropy: 1.0,
            leading_magic: "4d 5a".to_string(),
            leading_kind: "pe-image".to_string(),
            container: None,
            detail: None,
            signatures: vec![OverlaySignature { offset: 0, kind: "nsis".to_string(), detail: None }],
            truncated: false,
        };
        let value = serde_json::to_value(OverlayReportDto::from(report)).expect("overlay json");
        assert_eq!(value["leadingMagic"], "4d 5a");
        assert_eq!(value["leadingKind"], "pe-image");
        assert_eq!(value["signatures"][0]["kind"], "nsis");
        assert!(value.get("leading_magic").is_none());
    }
}

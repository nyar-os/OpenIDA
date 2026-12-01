//! ELF reports: static symbol table, dynamic dependencies, notes and the
//! program header table.

use ida_domain::{
    ElfAbiTag, ElfDynamicReport, ElfGnuProperty, ElfNote, ElfNotesReport, ElfSegment, ElfSegmentsReport, ElfStaticSymbol,
    ElfStaticSymbolsReport, IdaError,
};
use serde::Serialize;
use serde_json::Value;
use wae::{CallContext, JsValue, Result};

use crate::{
    args::{encoded, failure, handle, respond},
    registry::with_engine,
};

/// Wire form of one `.symtab` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ElfStaticSymbolDto {
    name: String,
    value: u64,
    size: u64,
    symbol_type: String,
    binding: String,
    visibility: String,
    section: String,
}

impl From<ElfStaticSymbol> for ElfStaticSymbolDto {
    fn from(value: ElfStaticSymbol) -> Self {
        Self {
            name: value.name,
            value: value.value,
            size: value.size,
            symbol_type: value.symbol_type,
            binding: value.binding,
            visibility: value.visibility,
            section: value.section,
        }
    }
}

/// Wire form of the bounded ELF static symbol listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ElfStaticSymbolsReportDto {
    present: bool,
    is64: bool,
    symbols: Vec<ElfStaticSymbolDto>,
    total: usize,
    truncated: bool,
}

impl From<ElfStaticSymbolsReport> for ElfStaticSymbolsReportDto {
    fn from(value: ElfStaticSymbolsReport) -> Self {
        Self {
            present: value.present,
            is64: value.is64,
            symbols: value.symbols.into_iter().map(ElfStaticSymbolDto::from).collect(),
            total: value.total,
            truncated: value.truncated,
        }
    }
}

/// Wire form of one ELF program header entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ElfSegmentDto {
    index: usize,
    segment_type: String,
    type_value: u32,
    offset: u64,
    virtual_address: u64,
    physical_address: u64,
    file_size: u64,
    memory_size: u64,
    flags: u32,
    flag_text: String,
    alignment: u64,
}

impl From<ElfSegment> for ElfSegmentDto {
    fn from(value: ElfSegment) -> Self {
        Self {
            index: value.index,
            segment_type: value.segment_type,
            type_value: value.type_value,
            offset: value.offset,
            virtual_address: value.virtual_address,
            physical_address: value.physical_address,
            file_size: value.file_size,
            memory_size: value.memory_size,
            flags: value.flags,
            flag_text: value.flag_text,
            alignment: value.alignment,
        }
    }
}

/// Wire form of the ELF program header table summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ElfSegmentsReportDto {
    present: bool,
    is64: bool,
    segments: Vec<ElfSegmentDto>,
    total: usize,
    truncated: bool,
}

impl From<ElfSegmentsReport> for ElfSegmentsReportDto {
    fn from(value: ElfSegmentsReport) -> Self {
        Self {
            present: value.present,
            is64: value.is64,
            segments: value.segments.into_iter().map(ElfSegmentDto::from).collect(),
            total: value.total,
            truncated: value.truncated,
        }
    }
}

/// Wire form of one `NT_GNU_PROPERTY_TYPE_0` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ElfGnuPropertyDto {
    property_type: String,
    data_size: u32,
    data: String,
}

impl From<ElfGnuProperty> for ElfGnuPropertyDto {
    fn from(value: ElfGnuProperty) -> Self {
        Self { property_type: value.property_type, data_size: value.data_size, data: value.data }
    }
}

/// Wire form of one ELF note record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ElfNoteDto {
    owner: String,
    note_type: String,
    description_size: u32,
    description: String,
}

impl From<ElfNote> for ElfNoteDto {
    fn from(value: ElfNote) -> Self {
        Self {
            owner: value.owner,
            note_type: value.note_type,
            description_size: value.description_size,
            description: value.description,
        }
    }
}

/// Wire form of the ELF note facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ElfNotesReportDto {
    present: bool,
    source: Option<String>,
    build_id: Option<String>,
    abi_tag: Option<ElfAbiTag>,
    properties: Vec<ElfGnuPropertyDto>,
    notes: Vec<ElfNoteDto>,
    total: usize,
    truncated: bool,
}

impl From<ElfNotesReport> for ElfNotesReportDto {
    fn from(value: ElfNotesReport) -> Self {
        Self {
            present: value.present,
            source: value.source,
            build_id: value.build_id,
            abi_tag: value.abi_tag,
            properties: value.properties.into_iter().map(ElfGnuPropertyDto::from).collect(),
            notes: value.notes.into_iter().map(ElfNoteDto::from).collect(),
            total: value.total,
            truncated: value.truncated,
        }
    }
}

/// Wire form of the ELF dynamic dependency facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ElfDynamicReportDto {
    present: bool,
    interpreter: Option<String>,
    soname: Option<String>,
    needed: Vec<String>,
    rpath: Vec<String>,
    runpath: Vec<String>,
    dynamic_entries: usize,
    truncated: bool,
}

impl From<ElfDynamicReport> for ElfDynamicReportDto {
    fn from(value: ElfDynamicReport) -> Self {
        Self {
            present: value.present,
            interpreter: value.interpreter,
            soname: value.soname,
            needed: value.needed,
            rpath: value.rpath,
            runpath: value.runpath,
            dynamic_entries: value.dynamic_entries,
            truncated: value.truncated,
        }
    }
}

fn static_symbols_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&ElfStaticSymbolsReportDto::from(engine.static_symbols()?)))
}

fn dynamic_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&ElfDynamicReportDto::from(engine.dynamic()?)))
}

fn notes_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&ElfNotesReportDto::from(engine.notes()?)))
}

fn segments_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&ElfSegmentsReportDto::from(engine.segments()?)))
}

pub(crate) fn binary_static_symbols(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match static_symbols_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_dynamic(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match dynamic_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_notes(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match notes_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_segments(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match segments_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_symbols_report_serializes_the_frozen_javascript_keys() {
        let report = ElfStaticSymbolsReport {
            present: true,
            is64: true,
            symbols: vec![ElfStaticSymbol {
                name: "main".to_string(),
                value: 0x401000,
                size: 16,
                symbol_type: "FUNC".to_string(),
                binding: "GLOBAL".to_string(),
                visibility: "DEFAULT".to_string(),
                section: ".text".to_string(),
            }],
            total: 1,
            truncated: false,
        };
        let value = serde_json::to_value(ElfStaticSymbolsReportDto::from(report)).expect("symbols json");
        assert_eq!(value["is64"], true);
        assert_eq!(value["symbols"][0]["symbolType"], "FUNC");
        assert!(value.get("is_64").is_none());
    }

    #[test]
    fn segments_report_serializes_the_frozen_javascript_keys() {
        let report = ElfSegmentsReport {
            present: true,
            is64: true,
            segments: vec![ElfSegment {
                index: 0,
                segment_type: "LOAD".to_string(),
                type_value: 1,
                offset: 0,
                virtual_address: 0x400000,
                physical_address: 0x400000,
                file_size: 16,
                memory_size: 16,
                flags: 5,
                flag_text: "R-X".to_string(),
                alignment: 16,
            }],
            total: 1,
            truncated: false,
        };
        let value = serde_json::to_value(ElfSegmentsReportDto::from(report)).expect("segments json");
        assert_eq!(value["segments"][0]["segmentType"], "LOAD");
        assert_eq!(value["segments"][0]["typeValue"], 1);
        assert_eq!(value["segments"][0]["virtualAddress"], 0x400000_u64);
        assert_eq!(value["segments"][0]["physicalAddress"], 0x400000_u64);
        assert_eq!(value["segments"][0]["fileSize"], 16);
        assert_eq!(value["segments"][0]["memorySize"], 16);
        assert_eq!(value["segments"][0]["flagText"], "R-X");
        assert!(value["segments"][0].get("segment_type").is_none());
    }

    #[test]
    fn notes_report_serializes_the_frozen_javascript_keys() {
        let report = ElfNotesReport {
            present: true,
            source: Some("segments".to_string()),
            build_id: Some("ab".to_string()),
            abi_tag: None,
            properties: vec![ElfGnuProperty { property_type: "x86".to_string(), data_size: 4, data: "00".to_string() }],
            notes: vec![ElfNote {
                owner: "GNU".to_string(),
                note_type: "build-id".to_string(),
                description_size: 4,
                description: "ab".to_string(),
            }],
            total: 1,
            truncated: false,
        };
        let value = serde_json::to_value(ElfNotesReportDto::from(report)).expect("notes json");
        assert_eq!(value["buildId"], "ab");
        assert_eq!(value["properties"][0]["propertyType"], "x86");
        assert_eq!(value["properties"][0]["dataSize"], 4);
        assert_eq!(value["notes"][0]["noteType"], "build-id");
        assert_eq!(value["notes"][0]["descriptionSize"], 4);
        assert!(value.get("build_id").is_none());
    }

    #[test]
    fn dynamic_report_serializes_the_frozen_javascript_keys() {
        let report = ElfDynamicReport {
            present: true,
            interpreter: Some("/lib/ld.so".to_string()),
            soname: None,
            needed: vec!["libc.so.6".to_string()],
            rpath: Vec::new(),
            runpath: Vec::new(),
            dynamic_entries: 3,
            truncated: false,
        };
        let value = serde_json::to_value(ElfDynamicReportDto::from(report)).expect("dynamic json");
        assert_eq!(value["dynamicEntries"], 3);
        assert_eq!(value["needed"][0], "libc.so.6");
        assert!(value.get("dynamic_entries").is_none());
    }
}

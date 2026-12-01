//! Mach-O reports: load commands, symbol tables, dyld structures, fat
//! containers and the embedded code signature.

use std::path::Path;

use ida_domain::{
    IdaError, MachOBinding, MachOBindingsReport, MachOChainedFixupsHeader, MachOChainedFixupsReport, MachOChainedImport,
    MachOCodeDirectory, MachOCodeSignatureReport, MachODylib, MachOEncryptionReport, MachOExport, MachOExportsReport,
    MachOFunctionStartsReport, MachOReport, MachOSection, MachOSegment, MachOSlice, MachOSlicesReport, MachOSymbol,
    MachOSymbolsReport,
};
use serde::Serialize;
use serde_json::Value;
use wae::{CallContext, Error, JsValue, Result};

use crate::{
    args::{encoded, failure, handle, limit_value, number, optional_number, respond, text},
    registry::with_engine,
};

/// Wire form of one dylib load command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachODylibDto {
    kind: String,
    name: String,
    timestamp: u32,
    current_version: String,
    compatibility_version: String,
}

impl From<MachODylib> for MachODylibDto {
    fn from(value: MachODylib) -> Self {
        Self {
            kind: value.kind,
            name: value.name,
            timestamp: value.timestamp,
            current_version: value.current_version,
            compatibility_version: value.compatibility_version,
        }
    }
}

/// Wire form of one segment load command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOSegmentDto {
    name: String,
    vm_address: u64,
    vm_size: u64,
    file_offset: u64,
    file_size: u64,
    readable: bool,
    writable: bool,
    executable: bool,
}

impl From<MachOSegment> for MachOSegmentDto {
    fn from(value: MachOSegment) -> Self {
        Self {
            name: value.name,
            vm_address: value.vm_address,
            vm_size: value.vm_size,
            file_offset: value.file_offset,
            file_size: value.file_size,
            readable: value.readable,
            writable: value.writable,
            executable: value.executable,
        }
    }
}

/// Wire form of one section entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOSectionDto {
    segment: String,
    name: String,
    address: u64,
    size: u64,
    file_offset: u64,
    alignment: u32,
    flags: u32,
    readable: bool,
    writable: bool,
    executable: bool,
}

impl From<MachOSection> for MachOSectionDto {
    fn from(value: MachOSection) -> Self {
        Self {
            segment: value.segment,
            name: value.name,
            address: value.address,
            size: value.size,
            file_offset: value.file_offset,
            alignment: value.alignment,
            flags: value.flags,
            readable: value.readable,
            writable: value.writable,
            executable: value.executable,
        }
    }
}

/// Wire form of the full Mach-O image summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOReportDto {
    is64: bool,
    endian: String,
    cpu_type: i32,
    cpu_subtype: i32,
    architecture: String,
    file_type: u32,
    kind: String,
    flags: u32,
    command_count: u32,
    size_of_commands: u32,
    uuid: Option<String>,
    platform: Option<String>,
    min_os: Option<String>,
    sdk: Option<String>,
    entry_offset: Option<u64>,
    entry_address: Option<u64>,
    dylibs: Vec<MachODylibDto>,
    segments: Vec<MachOSegmentDto>,
    sections: Vec<MachOSectionDto>,
}

impl From<MachOReport> for MachOReportDto {
    fn from(value: MachOReport) -> Self {
        Self {
            is64: value.is_64,
            endian: value.endian,
            cpu_type: value.cpu_type,
            cpu_subtype: value.cpu_subtype,
            architecture: value.architecture,
            file_type: value.file_type,
            kind: value.kind,
            flags: value.flags,
            command_count: value.command_count,
            size_of_commands: value.size_of_commands,
            uuid: value.uuid,
            platform: value.platform,
            min_os: value.min_os,
            sdk: value.sdk,
            entry_offset: value.entry_offset,
            entry_address: value.entry_address,
            dylibs: value.dylibs.into_iter().map(MachODylibDto::from).collect(),
            segments: value.segments.into_iter().map(MachOSegmentDto::from).collect(),
            sections: value.sections.into_iter().map(MachOSectionDto::from).collect(),
        }
    }
}

/// Wire form of the bounded `LC_SYMTAB` listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOSymbolsReportDto {
    symbols: Vec<MachOSymbol>,
    total: usize,
    truncated: bool,
    string_table_size: u32,
}

impl From<MachOSymbolsReport> for MachOSymbolsReportDto {
    fn from(value: MachOSymbolsReport) -> Self {
        Self {
            symbols: value.symbols,
            total: value.total,
            truncated: value.truncated,
            string_table_size: value.string_table_size,
        }
    }
}

/// Wire form of one dyld export trie symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOExportDto {
    name: String,
    flags: u64,
    flag_names: Vec<String>,
    address: Option<u64>,
    other: Option<u64>,
}

impl From<MachOExport> for MachOExportDto {
    fn from(value: MachOExport) -> Self {
        Self { name: value.name, flags: value.flags, flag_names: value.flag_names, address: value.address, other: value.other }
    }
}

/// Wire form of the bounded export trie listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOExportsReportDto {
    present: bool,
    exports: Vec<MachOExportDto>,
    total: usize,
    truncated: bool,
}

impl From<MachOExportsReport> for MachOExportsReportDto {
    fn from(value: MachOExportsReport) -> Self {
        Self {
            present: value.present,
            exports: value.exports.into_iter().map(MachOExportDto::from).collect(),
            total: value.total,
            truncated: value.truncated,
        }
    }
}

/// Wire form of the encryption information report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOEncryptionReportDto {
    present: bool,
    crypt_offset: u32,
    crypt_size: u32,
    crypt_id: u32,
    encrypted: bool,
    is64: bool,
}

impl From<MachOEncryptionReport> for MachOEncryptionReportDto {
    fn from(value: MachOEncryptionReport) -> Self {
        Self {
            present: value.present,
            crypt_offset: value.crypt_offset,
            crypt_size: value.crypt_size,
            crypt_id: value.crypt_id,
            encrypted: value.encrypted,
            is64: value.is_64,
        }
    }
}

/// Wire form of one chained-fixups import entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOChainedImportDto {
    lib_ordinal: i32,
    weak_import: bool,
    name_offset: u32,
    name: String,
    addend: Option<i64>,
}

impl From<MachOChainedImport> for MachOChainedImportDto {
    fn from(value: MachOChainedImport) -> Self {
        Self {
            lib_ordinal: value.lib_ordinal,
            weak_import: value.weak_import,
            name_offset: value.name_offset,
            name: value.name,
            addend: value.addend,
        }
    }
}

/// Wire form of the decoded chained-fixups header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOChainedFixupsHeaderDto {
    fixups_version: u32,
    starts_offset: u32,
    imports_offset: u32,
    symbols_offset: u32,
    imports_count: u32,
    imports_format: u32,
    symbols_format: u32,
}

impl From<MachOChainedFixupsHeader> for MachOChainedFixupsHeaderDto {
    fn from(value: MachOChainedFixupsHeader) -> Self {
        Self {
            fixups_version: value.fixups_version,
            starts_offset: value.starts_offset,
            imports_offset: value.imports_offset,
            symbols_offset: value.symbols_offset,
            imports_count: value.imports_count,
            imports_format: value.imports_format,
            symbols_format: value.symbols_format,
        }
    }
}

/// Wire form of the chained-fixups summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOChainedFixupsReportDto {
    present: bool,
    data_offset: u32,
    data_size: u32,
    header: Option<MachOChainedFixupsHeaderDto>,
    imports: Vec<MachOChainedImportDto>,
    truncated: bool,
    starts_in_image: Option<u32>,
    starts_in_segment_count: usize,
}

impl From<MachOChainedFixupsReport> for MachOChainedFixupsReportDto {
    fn from(value: MachOChainedFixupsReport) -> Self {
        Self {
            present: value.present,
            data_offset: value.data_offset,
            data_size: value.data_size,
            header: value.header.map(MachOChainedFixupsHeaderDto::from),
            imports: value.imports.into_iter().map(MachOChainedImportDto::from).collect(),
            truncated: value.truncated,
            starts_in_image: value.starts_in_image,
            starts_in_segment_count: value.starts_in_segment_count,
        }
    }
}

/// Wire form of one classic dyld binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOBindingDto {
    stream: String,
    address: u64,
    segment: String,
    symbol: String,
    dylib: String,
    bind_type: String,
    weak: bool,
    addend: i64,
}

impl From<MachOBinding> for MachOBindingDto {
    fn from(value: MachOBinding) -> Self {
        Self {
            stream: value.stream,
            address: value.address,
            segment: value.segment,
            symbol: value.symbol,
            dylib: value.dylib,
            bind_type: value.bind_type,
            weak: value.weak,
            addend: value.addend,
        }
    }
}

/// Wire form of the bounded bindings listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOBindingsReportDto {
    present: bool,
    bindings: Vec<MachOBindingDto>,
    total: usize,
    truncated: bool,
}

impl From<MachOBindingsReport> for MachOBindingsReportDto {
    fn from(value: MachOBindingsReport) -> Self {
        Self {
            present: value.present,
            bindings: value.bindings.into_iter().map(MachOBindingDto::from).collect(),
            total: value.total,
            truncated: value.truncated,
        }
    }
}

/// Wire form of the `LC_FUNCTION_STARTS` listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOFunctionStartsReportDto {
    image_base: u64,
    addresses: Vec<u64>,
    total: usize,
    truncated: bool,
}

impl From<MachOFunctionStartsReport> for MachOFunctionStartsReportDto {
    fn from(value: MachOFunctionStartsReport) -> Self {
        Self { image_base: value.image_base, addresses: value.addresses, total: value.total, truncated: value.truncated }
    }
}

/// Wire form of one fat/universal architecture slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOSliceDto {
    index: usize,
    cpu_type: i32,
    cpu_subtype: i32,
    architecture: String,
    offset: u64,
    size: u64,
    alignment: u32,
    bits: Option<u32>,
}

impl From<MachOSlice> for MachOSliceDto {
    fn from(value: MachOSlice) -> Self {
        Self {
            index: value.index,
            cpu_type: value.cpu_type,
            cpu_subtype: value.cpu_subtype,
            architecture: value.architecture,
            offset: value.offset,
            size: value.size,
            alignment: value.alignment,
            bits: value.bits,
        }
    }
}

/// Wire form of the fat/universal architecture table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOSlicesReportDto {
    is_fat64: bool,
    slices: Vec<MachOSliceDto>,
}

impl From<MachOSlicesReport> for MachOSlicesReportDto {
    fn from(value: MachOSlicesReport) -> Self {
        Self { is_fat64: value.is_fat64, slices: value.slices.into_iter().map(MachOSliceDto::from).collect() }
    }
}

/// Wire form of one decoded `CodeDirectory` blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOCodeDirectoryDto {
    version: u32,
    flags: u32,
    flag_text: Vec<String>,
    hash_type: String,
    hash_size: u8,
    page_size: u32,
    code_limit: u64,
    identifier: String,
    team_id: Option<String>,
    code_slots: u32,
    special_slots: u32,
}

impl From<MachOCodeDirectory> for MachOCodeDirectoryDto {
    fn from(value: MachOCodeDirectory) -> Self {
        Self {
            version: value.version,
            flags: value.flags,
            flag_text: value.flag_text,
            hash_type: value.hash_type,
            hash_size: value.hash_size,
            page_size: value.page_size,
            code_limit: value.code_limit,
            identifier: value.identifier,
            team_id: value.team_id,
            code_slots: value.code_slots,
            special_slots: value.special_slots,
        }
    }
}

/// Wire form of the embedded code signature summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MachOCodeSignatureReportDto {
    present: bool,
    data_offset: u32,
    data_size: u32,
    magic: Option<String>,
    blob_count: Option<u32>,
    blob_types: Vec<String>,
    code_directory: Option<MachOCodeDirectoryDto>,
    truncated: bool,
}

impl From<MachOCodeSignatureReport> for MachOCodeSignatureReportDto {
    fn from(value: MachOCodeSignatureReport) -> Self {
        Self {
            present: value.present,
            data_offset: value.data_offset,
            data_size: value.data_size,
            magic: value.magic,
            blob_count: value.blob_count,
            blob_types: value.blob_types,
            code_directory: value.code_directory.map(MachOCodeDirectoryDto::from),
            truncated: value.truncated,
        }
    }
}

fn macho_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&MachOReportDto::from(engine.macho()?)))
}

fn macho_symbols_report(handle: u64, limit: Option<u64>) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&MachOSymbolsReportDto::from(engine.macho_symbols(limit_value(limit))?)))
}

fn macho_slices_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&MachOSlicesReportDto::from(engine.macho_slices()?)))
}

fn macho_function_starts_report(handle: u64, limit: Option<u64>) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| {
        encoded(&MachOFunctionStartsReportDto::from(engine.macho_function_starts(limit_value(limit))?))
    })
}

fn macho_exports_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&MachOExportsReportDto::from(engine.macho_exports()?)))
}

fn macho_encryption_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&MachOEncryptionReportDto::from(engine.macho_encryption()?)))
}

fn macho_chained_fixups_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&MachOChainedFixupsReportDto::from(engine.macho_chained_fixups()?)))
}

fn macho_bindings_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&MachOBindingsReportDto::from(engine.macho_bindings()?)))
}

fn macho_extract_report(handle: u64, index: usize, output: &Path) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&engine.extract_slice(index, output)?))
}

fn code_signature_report(handle: u64) -> std::result::Result<Value, IdaError> {
    with_engine(handle, |engine| encoded(&MachOCodeSignatureReportDto::from(engine.code_signature()?)))
}

pub(crate) fn binary_macho(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match macho_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_macho_symbols(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let limit = optional_number(&ctx, 1)?;
    match macho_symbols_report(handle, limit) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_macho_exports(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match macho_exports_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_macho_encryption(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match macho_encryption_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_macho_chained_fixups(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match macho_chained_fixups_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_macho_bindings(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match macho_bindings_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_macho_function_starts(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let limit = optional_number(&ctx, 1)?;
    match macho_function_starts_report(handle, limit) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_macho_slices(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match macho_slices_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_macho_extract(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let index = number(&ctx, 1)?;
    let index = usize::try_from(index).map_err(|_| Error::new("binary/range: the slice index is too large"))?;
    let output = text(&ctx, 2)?;
    match macho_extract_report(handle, index, Path::new(&output)) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_code_signature(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    match code_signature_report(handle) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macho_report_serializes_the_frozen_javascript_keys() {
        let report = MachOReport {
            is_64: true,
            endian: "little".to_string(),
            cpu_type: 0x0100_000c,
            cpu_subtype: 0,
            architecture: "arm64".to_string(),
            file_type: 2,
            kind: "executable".to_string(),
            flags: 0,
            command_count: 1,
            size_of_commands: 8,
            uuid: None,
            platform: None,
            min_os: None,
            sdk: None,
            entry_offset: Some(0),
            entry_address: Some(0x1_0000_0000),
            dylibs: vec![MachODylib {
                kind: "load".to_string(),
                name: "/usr/lib/libc".to_string(),
                timestamp: 0,
                current_version: "1.0.0".to_string(),
                compatibility_version: "1.0.0".to_string(),
            }],
            segments: vec![MachOSegment {
                name: "__TEXT".to_string(),
                vm_address: 0x1_0000_0000,
                vm_size: 16,
                file_offset: 0,
                file_size: 16,
                readable: true,
                writable: false,
                executable: true,
            }],
            sections: vec![MachOSection {
                segment: "__TEXT".to_string(),
                name: "__text".to_string(),
                address: 0x1_0000_0000,
                size: 16,
                file_offset: 0,
                alignment: 2,
                flags: 0,
                readable: true,
                writable: false,
                executable: true,
            }],
        };
        let value = serde_json::to_value(MachOReportDto::from(report)).expect("macho json");
        assert_eq!(value["is64"], true);
        assert_eq!(value["cpuType"], 0x0100_000c);
        assert_eq!(value["fileType"], 2);
        assert_eq!(value["commandCount"], 1);
        assert_eq!(value["sizeOfCommands"], 8);
        assert_eq!(value["entryOffset"], 0);
        assert_eq!(value["dylibs"][0]["currentVersion"], "1.0.0");
        assert_eq!(value["segments"][0]["vmAddress"], 0x1_0000_0000_u64);
        assert_eq!(value["segments"][0]["vmSize"], 16);
        assert_eq!(value["segments"][0]["fileOffset"], 0);
        assert_eq!(value["sections"][0]["fileOffset"], 0);
        assert!(value.get("cpu_type").is_none());
    }

    #[test]
    fn symbols_and_encryption_reports_freeze_their_keys() {
        let symbols = MachOSymbolsReport {
            symbols: vec![MachOSymbol {
                name: "_main".to_string(),
                address: 0x1_0000_0000,
                kind: "section".to_string(),
                external: true,
                debug: false,
                section: Some(1),
                descriptor: 0,
            }],
            total: 1,
            truncated: false,
            string_table_size: 12,
        };
        let value = serde_json::to_value(MachOSymbolsReportDto::from(symbols)).expect("symbols json");
        assert_eq!(value["stringTableSize"], 12);
        assert_eq!(value["symbols"][0]["name"], "_main");

        let encryption = MachOEncryptionReport {
            present: true,
            crypt_offset: 0x1000,
            crypt_size: 0x200,
            crypt_id: 1,
            encrypted: true,
            is_64: true,
        };
        let value = serde_json::to_value(MachOEncryptionReportDto::from(encryption)).expect("encryption json");
        assert_eq!(value["cryptOffset"], 0x1000);
        assert_eq!(value["cryptSize"], 0x200);
        assert_eq!(value["cryptId"], 1);
        assert_eq!(value["is64"], true);
        assert!(value.get("crypt_offset").is_none());
    }
}

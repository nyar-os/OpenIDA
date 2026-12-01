//! Scanning operations: disassembly, pattern search, byte find, raw dump,
//! carving and Tauri asset extraction, each driven by an options JSON.

use ida_domain::{
    CarveOptions, CarveRegion, CarveReport, DisassembleOptions, DisassemblyInstruction, DisassemblyReport, DisassemblySyntax,
    DumpOptions, FindOptions, IdaError, InflateOptions, InflateReport, PycFormat, PycOptions, SearchOptions, SevenZEntry,
    SevenZFolder, SevenZPackRange, SevenZReport, TauriAssetsOptions, UnpackFormat, UnpackOptions, UnpackReport, sniff_pyc,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wae::{CallContext, JsValue, Result};

use crate::{
    args::{encoded, failure, handle, respond, text},
    commands::inspect::{FindOptionsDto, FindReportDto},
    registry::with_engine,
};

/// Wire form of one `binary_carve` request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CarveOptionsDto {
    marker: String,
    #[serde(default = "default_carve_min_region")]
    min_region: usize,
    #[serde(default = "default_carve_max_region")]
    max_region: usize,
    #[serde(default = "default_carve_expand_left")]
    expand_left: usize,
    #[serde(default = "default_carve_limit")]
    limit: usize,
    #[serde(default)]
    output_dir: Option<String>,
}

fn carve_defaults() -> CarveOptions {
    CarveOptions::default()
}

fn default_carve_min_region() -> usize {
    carve_defaults().min_region
}

fn default_carve_max_region() -> usize {
    carve_defaults().max_region
}

fn default_carve_expand_left() -> usize {
    carve_defaults().expand_left
}

fn default_carve_limit() -> usize {
    carve_defaults().limit
}

impl From<CarveOptionsDto> for CarveOptions {
    fn from(value: CarveOptionsDto) -> Self {
        Self {
            marker: value.marker,
            min_region: value.min_region,
            max_region: value.max_region,
            expand_left: value.expand_left,
            limit: value.limit,
            output_dir: value.output_dir,
        }
    }
}

/// Wire form of one carved printable region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CarveRegionDto {
    marker_offset: u64,
    region_offset: u64,
    region_length: usize,
    preview: String,
    file: Option<String>,
}

impl From<CarveRegion> for CarveRegionDto {
    fn from(value: CarveRegion) -> Self {
        Self {
            marker_offset: value.marker_offset,
            region_offset: value.region_offset,
            region_length: value.region_length,
            preview: value.preview,
            file: value.file,
        }
    }
}

/// Wire form of one bounded carve.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CarveReportDto {
    marker: String,
    min_region: usize,
    max_region: usize,
    expand_left: usize,
    limit: usize,
    output_dir: Option<String>,
    regions: Vec<CarveRegionDto>,
    total: usize,
    truncated: bool,
}

impl From<CarveReport> for CarveReportDto {
    fn from(value: CarveReport) -> Self {
        Self {
            marker: value.marker,
            min_region: value.min_region,
            max_region: value.max_region,
            expand_left: value.expand_left,
            limit: value.limit,
            output_dir: value.output_dir,
            regions: value.regions.into_iter().map(CarveRegionDto::from).collect(),
            total: value.total,
            truncated: value.truncated,
        }
    }
}

/// Wire form of one decoded compressed stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InflateReportDto {
    offset: u64,
    format: String,
    input_bytes: u64,
    output_bytes: u64,
    limit: usize,
    status: String,
    truncated: bool,
    magic: String,
    head_ascii: String,
    output: Option<String>,
}

impl From<InflateReport> for InflateReportDto {
    fn from(value: InflateReport) -> Self {
        Self {
            offset: value.offset,
            format: value.format,
            input_bytes: value.input_bytes,
            output_bytes: value.output_bytes,
            limit: value.limit,
            status: value.status,
            truncated: value.truncated,
            magic: value.magic,
            head_ascii: value.head_ascii,
            output: value.output,
        }
    }
}

/// Wire form of one `binary_unpack` request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct UnpackOptionsDto {
    format: UnpackFormat,
    offset: Option<u64>,
    entries_limit: usize,
    commands_limit: usize,
    strings_limit: usize,
    extract_dir: Option<String>,
    extract_limit: usize,
}

impl Default for UnpackOptionsDto {
    fn default() -> Self {
        let defaults = UnpackOptions::default();
        Self {
            format: defaults.format,
            offset: defaults.offset,
            entries_limit: defaults.entries_limit,
            commands_limit: defaults.commands_limit,
            strings_limit: defaults.strings_limit,
            extract_dir: defaults.extract_dir,
            extract_limit: defaults.extract_limit,
        }
    }
}

impl From<UnpackOptionsDto> for UnpackOptions {
    fn from(value: UnpackOptionsDto) -> Self {
        Self {
            format: value.format,
            offset: value.offset,
            entries_limit: value.entries_limit,
            commands_limit: value.commands_limit,
            strings_limit: value.strings_limit,
            extract_dir: value.extract_dir,
            extract_limit: value.extract_limit,
        }
    }
}

/// Wire form of one decoded disassembly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DisassemblyReportDto {
    architecture: String,
    bitness: u32,
    start_offset: u64,
    start_address: u64,
    syntax: String,
    instructions: Vec<DisassemblyInstruction>,
    truncated: bool,
}

impl From<DisassemblyReport> for DisassemblyReportDto {
    fn from(value: DisassemblyReport) -> Self {
        Self {
            architecture: value.architecture,
            bitness: value.bitness,
            start_offset: value.start_offset,
            start_address: value.start_address,
            syntax: value.syntax,
            instructions: value.instructions,
            truncated: value.truncated,
        }
    }
}

/// Wire form of one packed `7z` folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SevenZFolderDto {
    index: usize,
    coders: Vec<String>,
    pack_ranges: Vec<SevenZPackRange>,
    unpack_size: u64,
    crc: Option<u32>,
    sub_stream_count: usize,
}

impl From<SevenZFolder> for SevenZFolderDto {
    fn from(value: SevenZFolder) -> Self {
        Self {
            index: value.index,
            coders: value.coders,
            pack_ranges: value.pack_ranges,
            unpack_size: value.unpack_size,
            crc: value.crc,
            sub_stream_count: value.sub_stream_count,
        }
    }
}

/// Wire form of one `7z` archive entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SevenZEntryDto {
    index: usize,
    name: String,
    size: Option<u64>,
    offset: Option<u64>,
    attributes: Option<u32>,
    is_dir: bool,
    is_anti: bool,
    folder_index: Option<usize>,
    crc: Option<u32>,
    extracted: Option<String>,
}

impl From<SevenZEntry> for SevenZEntryDto {
    fn from(value: SevenZEntry) -> Self {
        Self {
            index: value.index,
            name: value.name,
            size: value.size,
            offset: value.offset,
            attributes: value.attributes,
            is_dir: value.is_dir,
            is_anti: value.is_anti,
            folder_index: value.folder_index,
            crc: value.crc,
            extracted: value.extracted,
        }
    }
}

/// Wire form of one `7z` container header summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SevenZReportDto {
    start_offset: u64,
    version: String,
    methods: Vec<String>,
    folder_count: usize,
    entry_count: usize,
    total_unpack_size: u64,
    folders: Vec<SevenZFolderDto>,
    entries: Vec<SevenZEntryDto>,
    truncated: bool,
}

impl From<SevenZReport> for SevenZReportDto {
    fn from(value: SevenZReport) -> Self {
        Self {
            start_offset: value.start_offset,
            version: value.version,
            methods: value.methods,
            folder_count: value.folder_count,
            entry_count: value.entry_count,
            total_unpack_size: value.total_unpack_size,
            folders: value.folders.into_iter().map(SevenZFolderDto::from).collect(),
            entries: value.entries.into_iter().map(SevenZEntryDto::from).collect(),
            truncated: value.truncated,
        }
    }
}

/// Wire form of the decoded container, tagged by the format that produced it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "format", rename_all = "lowercase")]
pub(crate) enum UnpackReportDto {
    /// A `7z` container.
    #[serde(rename = "7z")]
    SevenZ(SevenZReportDto),
    /// An Electron `asar` archive; its shape already matches the JavaScript contract.
    Asar(Value),
    /// An `NSIS` installer container; its shape already matches the JavaScript contract.
    Nsis(Value),
    /// A PyInstaller container; its shape already matches the JavaScript contract.
    Pyinstaller(Value),
}

impl TryFrom<UnpackReport> for UnpackReportDto {
    type Error = IdaError;

    fn try_from(value: UnpackReport) -> std::result::Result<Self, Self::Error> {
        Ok(match value {
            UnpackReport::SevenZ(report) => Self::SevenZ(SevenZReportDto::from(report)),
            UnpackReport::Asar(report) => Self::Asar(encoded(&report)?),
            UnpackReport::Nsis(report) => Self::Nsis(encoded(&report)?),
            UnpackReport::Pyinstaller(report) => Self::Pyinstaller(encoded(&report)?),
        })
    }
}

/// Combined inputs of the unified disassembly route: `format` picks the
/// machine path (`x86`), the bytecode path (`pyc`) or a sniff of the bytes
/// at `offset` (`auto`). Fields irrelevant to the chosen path are ignored.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct DisasmInput {
    offset: Option<u64>,
    count: Option<usize>,
    syntax: Option<DisassemblySyntax>,
    format: Option<String>,
    code: Option<String>,
    python: Option<u16>,
    code_limit: Option<usize>,
    instruction_limit: Option<usize>,
}

pub(crate) fn disasm_report(handle: u64, options_json: &str) -> std::result::Result<Value, IdaError> {
    let input = serde_json::from_str::<DisasmInput>(options_json)
        .map_err(|error| IdaError::parse(format!("invalid DisassembleOptions: {error}")))?;
    with_engine(handle, |engine| {
        let bytecode = match input.format.as_deref().unwrap_or("auto") {
            "x86" => false,
            "pyc" => true,
            "auto" => {
                let size = engine.session().size();
                let length = 8u64.min(size.saturating_sub(input.offset.unwrap_or(0)));
                length > 0 && sniff_pyc(engine.session().read(input.offset.unwrap_or(0), length)?)
            }
            other => {
                return Err(IdaError::parse(format!("unknown disassembly format `{other}`; expected auto, x86 or pyc")));
            }
        };
        if bytecode {
            let defaults = PycOptions::default();
            let options = PycOptions {
                offset: input.offset,
                format: PycFormat::Auto,
                code: input.code,
                python: input.python,
                code_limit: input.code_limit.unwrap_or(defaults.code_limit),
                instruction_limit: input.instruction_limit.unwrap_or(defaults.instruction_limit),
            };
            encoded(&engine.pyc(&options)?)
        }
        else {
            let defaults = DisassembleOptions::default();
            let options = DisassembleOptions {
                offset: input.offset.unwrap_or(defaults.offset),
                count: input.count.unwrap_or(defaults.count),
                syntax: input.syntax.unwrap_or(defaults.syntax),
            };
            encoded(&DisassemblyReportDto::from(engine.disasm(&options)?))
        }
    })
}

pub(crate) fn search_report(handle: u64, options_json: &str) -> std::result::Result<Value, IdaError> {
    let options = serde_json::from_str::<SearchOptions>(options_json)
        .map_err(|error| IdaError::parse(format!("invalid SearchOptions: {error}")))?;
    with_engine(handle, |engine| encoded(&engine.search(&options)?))
}

fn find_report(handle: u64, options_json: &str) -> std::result::Result<Value, IdaError> {
    let request = serde_json::from_str::<FindOptionsDto>(options_json)
        .map_err(|error| IdaError::parse(format!("invalid FindOptions: {error}")))?;
    let options = FindOptions::from(request);
    with_engine(handle, |engine| encoded(&FindReportDto::from(engine.find(&options)?)))
}

fn dump_report(handle: u64, options_json: &str) -> std::result::Result<Value, IdaError> {
    let options = serde_json::from_str::<DumpOptions>(options_json)
        .map_err(|error| IdaError::parse(format!("invalid DumpOptions: {error}")))?;
    with_engine(handle, |engine| encoded(&engine.dump(&options)?))
}

fn carve_report(handle: u64, options_json: &str) -> std::result::Result<Value, IdaError> {
    let request = serde_json::from_str::<CarveOptionsDto>(options_json)
        .map_err(|error| IdaError::parse(format!("invalid CarveOptions: {error}")))?;
    let options = CarveOptions::from(request);
    with_engine(handle, |engine| encoded(&CarveReportDto::from(engine.carve(&options)?)))
}

fn tauri_assets_report(handle: u64, options_json: &str) -> std::result::Result<Value, IdaError> {
    let options = serde_json::from_str::<TauriAssetsOptions>(options_json)
        .map_err(|error| IdaError::parse(format!("invalid TauriAssetsOptions: {error}")))?;
    with_engine(handle, |engine| encoded(&engine.tauri_assets(&options)?))
}

fn inflate_report(handle: u64, options_json: &str) -> std::result::Result<Value, IdaError> {
    let options = serde_json::from_str::<InflateOptions>(options_json)
        .map_err(|error| IdaError::parse(format!("invalid InflateOptions: {error}")))?;
    with_engine(handle, |engine| encoded(&InflateReportDto::from(engine.inflate(&options)?)))
}

fn unpack_report(handle: u64, options_json: &str) -> std::result::Result<Value, IdaError> {
    let request = serde_json::from_str::<UnpackOptionsDto>(options_json)
        .map_err(|error| IdaError::parse(format!("invalid UnpackOptions: {error}")))?;
    let options = UnpackOptions::from(request);
    with_engine(handle, |engine| encoded(&UnpackReportDto::try_from(engine.unpack(&options)?)?))
}

pub(crate) fn binary_disasm(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let options = text(&ctx, 1)?;
    match disasm_report(handle, &options) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_search(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let options = text(&ctx, 1)?;
    match search_report(handle, &options) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_find(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let options = text(&ctx, 1)?;
    match find_report(handle, &options) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_dump(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let options = text(&ctx, 1)?;
    match dump_report(handle, &options) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_carve(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let options = text(&ctx, 1)?;
    match carve_report(handle, &options) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_tauri_assets(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let options = text(&ctx, 1)?;
    match tauri_assets_report(handle, &options) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_inflate(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let options = text(&ctx, 1)?;
    match inflate_report(handle, &options) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn binary_unpack(ctx: CallContext) -> Result<JsValue> {
    let handle = handle(&ctx, 0)?;
    let options = text(&ctx, 1)?;
    match unpack_report(handle, &options) {
        Ok(value) => respond(&ctx, &value),
        Err(error) => Err(failure(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disassembly_report_serializes_the_frozen_javascript_keys() {
        let report = DisassemblyReport {
            architecture: "x64".to_string(),
            bitness: 64,
            start_offset: 4,
            start_address: 0x1_4000_1004,
            syntax: "intel".to_string(),
            instructions: vec![DisassemblyInstruction {
                address: 0x1_4000_1004,
                offset: 4,
                length: 1,
                bytes: "c3".to_string(),
                text: "ret".to_string(),
            }],
            truncated: false,
        };
        let value = serde_json::to_value(DisassemblyReportDto::from(report)).expect("disasm json");
        assert_eq!(value["startOffset"], 4);
        assert_eq!(value["startAddress"], 0x1_4000_1004_u64);
        assert_eq!(value["instructions"][0]["bytes"], "c3");
        assert!(value.get("start_offset").is_none());
    }

    #[test]
    fn carve_report_serializes_the_frozen_javascript_keys() {
        let report = CarveReport {
            marker: "ab".to_string(),
            min_region: 200,
            max_region: 262_144,
            expand_left: 4_096,
            limit: 20,
            output_dir: None,
            regions: vec![CarveRegion {
                marker_offset: 0,
                region_offset: 0,
                region_length: 2,
                preview: "ab".to_string(),
                file: None,
            }],
            total: 1,
            truncated: false,
        };
        let value = serde_json::to_value(CarveReportDto::from(report)).expect("carve json");
        assert_eq!(value["minRegion"], 200);
        assert_eq!(value["expandLeft"], 4_096);
        assert_eq!(value["outputDir"], serde_json::Value::Null);
        assert_eq!(value["regions"][0]["markerOffset"], 0);
        assert_eq!(value["regions"][0]["regionLength"], 2);
        assert!(value.get("min_region").is_none());
    }

    #[test]
    fn carve_request_defaults_stay_camel_case() {
        let request: CarveOptionsDto =
            serde_json::from_str(r#"{"marker":"ab","expandLeft":8,"outputDir":"out"}"#).expect("camelCase request");
        let options = CarveOptions::from(request);
        assert_eq!(options.expand_left, 8);
        assert_eq!(options.output_dir.as_deref(), Some("out"));
        assert_eq!(options.min_region, 200);
        assert!(serde_json::from_str::<CarveOptionsDto>("{}").is_err(), "the marker is required");
    }

    #[test]
    fn inflate_report_serializes_the_frozen_javascript_keys() {
        let report = InflateReport {
            offset: 0,
            format: "zlib".to_string(),
            input_bytes: 8,
            output_bytes: 4,
            limit: 1_048_576,
            status: "complete".to_string(),
            truncated: false,
            magic: "00 01".to_string(),
            head_ascii: "abc.".to_string(),
            output: None,
        };
        let value = serde_json::to_value(InflateReportDto::from(report)).expect("inflate json");
        assert_eq!(value["inputBytes"], 8);
        assert_eq!(value["outputBytes"], 4);
        assert_eq!(value["headAscii"], "abc.");
        assert!(value.get("input_bytes").is_none());
    }

    #[test]
    fn unpack_request_defaults_stay_camel_case() {
        let request: UnpackOptionsDto =
            serde_json::from_str(r#"{"entriesLimit":7,"extractDir":"out","format":"7z"}"#).expect("camelCase request");
        let options = UnpackOptions::from(request);
        assert_eq!(options.entries_limit, 7);
        assert_eq!(options.extract_dir.as_deref(), Some("out"));
        assert_eq!(options.format, UnpackFormat::SevenZ);
        assert_eq!(options.commands_limit, 4096);
    }

    #[test]
    fn sevenz_report_serializes_the_frozen_javascript_keys() {
        let report = UnpackReport::SevenZ(SevenZReport {
            start_offset: 0,
            version: "0.4".to_string(),
            methods: Vec::new(),
            folder_count: 1,
            entry_count: 1,
            total_unpack_size: 4,
            folders: vec![SevenZFolder {
                index: 0,
                coders: Vec::new(),
                pack_ranges: vec![SevenZPackRange { start: 0, length: 4 }],
                unpack_size: 4,
                crc: None,
                sub_stream_count: 1,
            }],
            entries: vec![SevenZEntry {
                index: 0,
                name: "a.txt".to_string(),
                size: Some(4),
                offset: Some(0),
                attributes: None,
                is_dir: false,
                is_anti: false,
                folder_index: Some(0),
                crc: None,
                extracted: None,
            }],
            truncated: false,
        });
        let value = serde_json::to_value(UnpackReportDto::try_from(report).expect("unpack dto")).expect("unpack json");
        assert_eq!(value["format"], "7z");
        assert_eq!(value["startOffset"], 0);
        assert_eq!(value["folderCount"], 1);
        assert_eq!(value["totalUnpackSize"], 4);
        assert_eq!(value["folders"][0]["packRanges"][0]["start"], 0);
        assert_eq!(value["folders"][0]["subStreamCount"], 1);
        assert_eq!(value["entries"][0]["isDir"], false);
        assert_eq!(value["entries"][0]["folderIndex"], 0);
        assert!(value.get("start_offset").is_none());
    }
}

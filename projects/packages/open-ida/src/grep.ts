/**
 * Recursive byte-regex search over files and directories.
 *
 * The engine `find` verb opens one binary; this module is the CLI-side walker
 * that answers `grep`. It evaluates the same byte-oriented regular expression
 * on a latin1 view of each file, so every reported offset stays a file offset,
 * then renders text hits with a line and column. Gzip, brotli and ZIP
 * containers are inflated in memory before the search when `inflate` is
 * `auto`; size caps keep a scan from loading a huge file more than once.
 */

import { isUtf8 } from 'node:buffer';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { brotliDecompressSync, gunzipSync, inflateRawSync } from 'node:zlib';

/** Bytes rendered around one match. */
export const GREP_DEFAULT_CONTEXT = 60;

/** Hard cap on the rendered context per hit. */
export const GREP_MAX_CONTEXT = 512;

/** Total hits recorded before the scan stops. */
export const GREP_DEFAULT_LIMIT = 200;

/** Hard cap on `--limit`. */
export const GREP_MAX_LIMIT = 5000;

/** Files larger than this are skipped without being read. */
export const GREP_DEFAULT_MAX_FILE_SIZE = 32 * 1024 * 1024;

/** Inputs of one `grep` run. */
export interface GrepOptions {
    /** Byte-level regular expression. */
    readonly pattern: string;
    /** Globs that filter candidate files, such as `*.js`; empty means every file. */
    readonly globs?: readonly string[];
    /** Whether ASCII letters match case-insensitively. */
    readonly ignoreCase?: boolean;
    /** Bytes rendered around each match; defaults to 60 and is capped at 512. */
    readonly context?: number;
    /** Total hits recorded; defaults to 200 and is capped at 5000. */
    readonly limit?: number;
    /** Files at or above this size are skipped; defaults to 32 MiB. */
    readonly maxFileSize?: number;
    /** Inflate `.gz`, `.br` and `.zip` containers before searching; defaults to `auto`. */
    readonly inflate?: 'auto' | 'off';
}

/** One match inside a file. */
export interface GrepHit {
    /** Byte offset of the match in the searched body. */
    readonly offset: number;
    /** One-based line number, present only when the body is valid UTF-8 text. */
    readonly line?: number;
    /** One-based byte column within the line, present only for text. */
    readonly column?: number;
    /** Printable preview around the match. */
    readonly preview: string;
}

/** All recorded hits of one file, grouped by path. */
export interface GrepFile {
    /** File path; a ZIP entry is `<archive>!<entry>`. */
    readonly path: string;
    /** Size of the searched body in bytes (decompressed when inflated). */
    readonly size: number;
    readonly hits: readonly GrepHit[];
    /** Whether the scan stopped inside this file before its last match. */
    readonly truncated: boolean;
}

/** Result of one `grep` run. */
export interface GrepReport {
    readonly pattern: string;
    readonly files: readonly GrepFile[];
    readonly total: number;
    readonly truncated: boolean;
}

interface ScanState {
    hitCount: number;
    readonly limit: number;
    truncated: boolean;
    readonly files: GrepFile[];
}

interface GlobMatcher {
    readonly regex: RegExp;
    readonly pathOnly: boolean;
}

/** Raised for a missing path or an invalid pattern; the CLI maps it to a code. */
export class GrepError extends Error {
    readonly kind: 'path' | 'pattern';

    constructor(kind: 'path' | 'pattern', message: string) {
        super(message);
        this.name = 'GrepError';
        this.kind = kind;
    }
}

/** Walks `target` (file or directory) and returns the bounded report. */
export async function runGrep(target: string, options: GrepOptions): Promise<GrepReport> {
    const regex = compilePattern(options);
    const matchers = compileGlobs(options.globs ?? []);
    const context = Math.min(options.context ?? GREP_DEFAULT_CONTEXT, GREP_MAX_CONTEXT);
    const limit = Math.min(Math.max(options.limit ?? GREP_DEFAULT_LIMIT, 1), GREP_MAX_LIMIT);
    const maxFileSize = options.maxFileSize ?? GREP_DEFAULT_MAX_FILE_SIZE;
    const state: ScanState = { hitCount: 0, limit, truncated: false, files: [] };

    const absolute = path.resolve(target);
    let stat;
    try {
        stat = await fs.stat(absolute);
    } catch {
        throw new GrepError('path', `cannot read \`${target}\`: the path does not exist or is not accessible`);
    }

    if (stat.isDirectory()) {
        await walkDirectory(absolute, '', matchers, regex, context, maxFileSize, options.inflate ?? 'auto', state);
    } else if (stat.isFile()) {
        if (matchesGlobs(path.basename(absolute), path.basename(absolute), matchers)) {
            await scanFile(absolute, regex, context, maxFileSize, options.inflate ?? 'auto', state);
        }
    } else {
        throw new GrepError('path', `cannot search \`${target}\`: it is not a regular file or directory`);
    }

    return { pattern: options.pattern, files: state.files, total: state.hitCount, truncated: state.truncated };
}

function compilePattern(options: GrepOptions): RegExp {
    try {
        return new RegExp(options.pattern, options.ignoreCase === true ? 'gi' : 'g');
    } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        throw new GrepError('pattern', `invalid pattern: ${message}`);
    }
}

function compileGlobs(values: readonly string[]): GlobMatcher[] {
    const patterns = values
        .flatMap((value) => value.split(','))
        .map((value) => value.trim())
        .filter((value) => value.length > 0);
    return patterns.map((pattern) => ({
        regex: globToRegExp(pattern),
        pathOnly: pattern.replace(/\\/g, '/').includes('/'),
    }));
}

/** Converts a small glob dialect (`*`, `**`, `?`) into a path regex. */
function globToRegExp(pattern: string): RegExp {
    const normalized = pattern.replace(/\\/g, '/').replace(/^\.\//, '');
    let source = '';
    for (let index = 0; index < normalized.length; index += 1) {
        const character = normalized[index];
        if (character === '*') {
            if (normalized[index + 1] === '*') {
                index += 1;
                if (normalized[index + 1] === '/') {
                    index += 1;
                    source += '(?:.*/)?';
                } else {
                    source += '.*';
                }
            } else {
                source += '[^/]*';
            }
        } else if (character === '?') {
            source += '[^/]';
        } else if ('\\^$.|+()[]{}'.includes(character)) {
            source += `\\${character}`;
        } else {
            source += character;
        }
    }
    return new RegExp(`^${source}$`);
}

function matchesGlobs(relativePath: string, basename: string, matchers: readonly GlobMatcher[]): boolean {
    if (matchers.length === 0) {
        return true;
    }
    const relative = relativePath.replace(/\\/g, '/');
    return matchers.some((matcher) => matcher.regex.test(matcher.pathOnly ? relative : basename));
}

async function walkDirectory(
    directory: string,
    relativeDirectory: string,
    matchers: readonly GlobMatcher[],
    regex: RegExp,
    context: number,
    maxFileSize: number,
    inflate: 'auto' | 'off',
    state: ScanState,
): Promise<void> {
    if (state.hitCount >= state.limit) {
        state.truncated = true;
        return;
    }
    let entries;
    try {
        entries = await fs.readdir(directory, { withFileTypes: true });
    } catch {
        return;
    }
    entries.sort((left, right) => left.name.localeCompare(right.name));
    for (const entry of entries) {
        if (state.hitCount >= state.limit) {
            state.truncated = true;
            return;
        }
        const absolute = path.join(directory, entry.name);
        const relative = relativeDirectory.length === 0 ? entry.name : `${relativeDirectory}/${entry.name}`;
        if (entry.isSymbolicLink()) {
            // Directory links can form cycles; the real target is scanned where it lives.
            continue;
        }
        if (entry.isDirectory()) {
            await walkDirectory(absolute, relative, matchers, regex, context, maxFileSize, inflate, state);
        } else if (entry.isFile() && matchesGlobs(relative, entry.name, matchers)) {
            await scanFile(absolute, regex, context, maxFileSize, inflate, state);
        }
    }
}

async function scanFile(
    file: string,
    regex: RegExp,
    context: number,
    maxFileSize: number,
    inflate: 'auto' | 'off',
    state: ScanState,
): Promise<void> {
    if (state.hitCount >= state.limit) {
        state.truncated = true;
        return;
    }
    let stat;
    try {
        stat = await fs.stat(file);
    } catch {
        return;
    }
    if (!stat.isFile() || stat.size > maxFileSize) {
        return;
    }
    let buffer: Buffer;
    try {
        buffer = await fs.readFile(file);
    } catch {
        return;
    }
    if (inflate === 'auto') {
        const extension = path.extname(file).toLowerCase();
        if (extension === '.gz') {
            const inflated = inflateBytes(() => gunzipSync(buffer, { maxOutputLength: maxFileSize }));
            if (inflated !== null) {
                searchBody(inflated, file, regex, context, state);
                return;
            }
        } else if (extension === '.br') {
            const inflated = inflateBytes(() => brotliDecompressSync(buffer, { maxOutputLength: maxFileSize }));
            if (inflated !== null) {
                searchBody(inflated, file, regex, context, state);
                return;
            }
        } else if (extension === '.zip') {
            const entries = readZipEntries(buffer, maxFileSize);
            if (entries !== null) {
                for (const entry of entries) {
                    if (state.hitCount >= state.limit) {
                        state.truncated = true;
                        break;
                    }
                    searchBody(entry.data, `${file}!${entry.name}`, regex, context, state);
                }
                return;
            }
        }
    }
    searchBody(buffer, file, regex, context, state);
}

function inflateBytes(decode: () => Buffer): Buffer | null {
    try {
        return decode();
    } catch {
        return null;
    }
}

interface ZipEntry {
    readonly name: string;
    readonly data: Buffer;
}

/** Reads stored and deflated entries from a ZIP central directory. */
function readZipEntries(buffer: Buffer, maxOutputSize: number): ZipEntry[] | null {
    const eocd = findEndOfCentralDirectory(buffer);
    if (eocd < 0) {
        return null;
    }
    const count = buffer.readUInt16LE(eocd + 10);
    let offset = buffer.readUInt32LE(eocd + 16);
    const entries: ZipEntry[] = [];
    for (let index = 0; index < count && offset + 46 <= buffer.length; index += 1) {
        if (buffer.readUInt32LE(offset) !== 0x02014b50) {
            break;
        }
        const method = buffer.readUInt16LE(offset + 10);
        const compressedSize = buffer.readUInt32LE(offset + 20);
        const uncompressedSize = buffer.readUInt32LE(offset + 24);
        const nameLength = buffer.readUInt16LE(offset + 28);
        const extraLength = buffer.readUInt16LE(offset + 30);
        const commentLength = buffer.readUInt16LE(offset + 32);
        const localOffset = buffer.readUInt32LE(offset + 42);
        const name = buffer.subarray(offset + 46, offset + 46 + nameLength).toString('utf8');
        offset += 46 + nameLength + extraLength + commentLength;
        if (name.endsWith('/') || compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localOffset === 0xffffffff) {
            continue;
        }
        if (localOffset + 30 > buffer.length || buffer.readUInt32LE(localOffset) !== 0x04034b50) {
            continue;
        }
        const localNameLength = buffer.readUInt16LE(localOffset + 26);
        const localExtraLength = buffer.readUInt16LE(localOffset + 28);
        const dataStart = localOffset + 30 + localNameLength + localExtraLength;
        if (dataStart + compressedSize > buffer.length) {
            continue;
        }
        const packed = buffer.subarray(dataStart, dataStart + compressedSize);
        try {
            if (method === 0) {
                entries.push({ name, data: Buffer.from(packed) });
            } else if (method === 8) {
                entries.push({ name, data: inflateRawSync(packed, { maxOutputLength: maxOutputSize }) });
            }
        } catch {
            continue;
        }
    }
    return entries;
}

function findEndOfCentralDirectory(buffer: Buffer): number {
    const lowest = Math.max(0, buffer.length - 0xffff - 22);
    for (let offset = buffer.length - 22; offset >= lowest; offset -= 1) {
        if (buffer.readUInt32LE(offset) === 0x06054b50) {
            return offset;
        }
    }
    return -1;
}

function searchBody(buffer: Buffer, displayPath: string, regex: RegExp, context: number, state: ScanState): void {
    if (buffer.length === 0) {
        return;
    }
    if (state.hitCount >= state.limit) {
        state.truncated = true;
        return;
    }
    const body = buffer.toString('latin1');
    const text = isUtf8(buffer);
    const lineStarts = text ? collectLineStarts(buffer) : undefined;
    const hits: GrepHit[] = [];
    let fileTruncated = false;
    regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = regex.exec(body)) !== null) {
        const offset = match.index;
        if (match[0].length === 0) {
            regex.lastIndex = offset + 1;
        }
        if (state.hitCount >= state.limit) {
            fileTruncated = true;
            state.truncated = true;
            break;
        }
        if (text && lineStarts !== undefined) {
            const location = locate(lineStarts, offset);
            hits.push({
                offset,
                line: location.line,
                column: location.column,
                preview: textPreview(buffer, lineStarts, location.line, offset, context),
            });
        } else {
            hits.push({ offset, preview: binaryPreview(body, offset, context) });
        }
        state.hitCount += 1;
        if (state.hitCount >= state.limit) {
            // Detect one more match in this body before declaring the scan cut.
            fileTruncated = regex.exec(body) !== null;
            if (fileTruncated) {
                state.truncated = true;
            }
            break;
        }
    }
    if (hits.length > 0) {
        state.files.push({ path: displayPath, size: buffer.length, hits, truncated: fileTruncated });
    }
}

function collectLineStarts(buffer: Buffer): number[] {
    const starts: number[] = [0];
    for (let index = 0; index < buffer.length; index += 1) {
        if (buffer[index] === 0x0a) {
            starts.push(index + 1);
        }
    }
    return starts;
}

function locate(lineStarts: readonly number[], offset: number): { line: number; column: number } {
    let low = 0;
    let high = lineStarts.length - 1;
    while (low < high) {
        const middle = Math.ceil((low + high) / 2);
        if (lineStarts[middle] <= offset) {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    return { line: low + 1, column: offset - lineStarts[low] + 1 };
}

function textPreview(buffer: Buffer, lineStarts: readonly number[], line: number, offset: number, context: number): string {
    const start = lineStarts[line - 1];
    const rawEnd = line < lineStarts.length ? lineStarts[line] - 1 : buffer.length;
    const end = rawEnd > start && buffer[rawEnd - 1] === 0x0d ? rawEnd - 1 : rawEnd;
    const lineText = buffer.subarray(start, end).toString('utf8');
    const width = Math.max(16, context * 2);
    if (lineText.length <= width) {
        return lineText.trim();
    }
    const column = offset - start;
    let windowStart = Math.max(0, Math.min(column - (context >> 1), lineText.length - width));
    const windowEnd = Math.min(lineText.length, windowStart + width);
    let preview = lineText.slice(windowStart, windowEnd).trim();
    if (windowStart > 0) {
        preview = `…${preview}`;
    }
    if (windowEnd < lineText.length) {
        preview = `${preview}…`;
    }
    return preview;
}

function binaryPreview(body: string, offset: number, context: number): string {
    const width = Math.max(16, context * 2);
    const end = Math.min(body.length, offset + width);
    let preview = '';
    for (let index = offset; index < end; index += 1) {
        const code = body.charCodeAt(index);
        preview += code >= 0x20 && code !== 0x7f ? body[index] : '.';
    }
    return preview;
}

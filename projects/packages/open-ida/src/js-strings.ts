/**
 * JavaScript / TypeScript string-literal extraction.
 *
 * Minified bundles hide lookup tables — error codes next to their messages —
 * inside plain string literals. This scanner walks the source bytes once,
 * accepts single quotes, double quotes and template literals, decodes the usual
 * escapes and keeps the literal text of `${...}` untouched. It never executes
 * or parses the program.
 */

/** Shortest literal kept; defaults to 8 characters. */
export const JS_STRINGS_DEFAULT_MIN_LENGTH = 8;

/** Default number of literals returned. */
export const JS_STRINGS_DEFAULT_LIMIT = 500;

/** Inputs of one `js-strings` run. */
export interface JsStringsOptions {
    /** Shortest decoded value kept; defaults to 8. */
    readonly minLength?: number;
    /** Regular expression the decoded value must match. */
    readonly pattern?: string;
    /** Keep the first occurrence of each value; defaults to true. */
    readonly dedupe?: boolean;
    /** Maximum literals returned; defaults to 500. */
    readonly limit?: number;
}

/** One extracted literal. */
export interface JsStringHit {
    /** Byte offset of the opening quote. */
    readonly offset: number;
    /** Decoded literal value; template interpolation is preserved verbatim. */
    readonly value: string;
}

/** Result of one scan, without the file path the CLI adds. */
export interface JsStringsScan {
    readonly strings: readonly JsStringHit[];
    readonly total: number;
    readonly truncated: boolean;
}

/** Raised for an invalid filter pattern; the CLI maps it to a stable code. */
export class JsStringsError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'JsStringsError';
    }
}

/** Extracts the literals of `source` that pass the length, pattern and limit. */
export function extractJsStrings(source: Buffer, options: JsStringsOptions = {}): JsStringsScan {
    const minLength = Math.max(options.minLength ?? JS_STRINGS_DEFAULT_MIN_LENGTH, 0);
    const limit = Math.max(options.limit ?? JS_STRINGS_DEFAULT_LIMIT, 0);
    const dedupe = options.dedupe ?? true;
    const filter = compileFilter(options.pattern);
    const seen = new Set<string>();
    const strings: JsStringHit[] = [];
    let total = 0;
    let truncated = false;

    for (let index = 0; index < source.length; index += 1) {
        const quote = source[index];
        if (quote !== 0x27 && quote !== 0x22 && quote !== 0x60) {
            continue;
        }
        const opening = index;
        const end = findLiteralEnd(source, index + 1, quote);
        if (end < 0) {
            continue;
        }
        const value = unescapeJs(source.subarray(index + 1, end).toString('utf8'));
        index = end;
        if (value.length < minLength) {
            continue;
        }
        if (filter !== undefined && !filter.test(value)) {
            continue;
        }
        if (dedupe) {
            if (seen.has(value)) {
                continue;
            }
            seen.add(value);
        }
        total += 1;
        if (strings.length < limit) {
            strings.push({ offset: opening, value });
        } else {
            truncated = true;
        }
    }

    return { strings, total, truncated };
}

function compileFilter(pattern: string | undefined): RegExp | undefined {
    if (pattern === undefined || pattern.length === 0) {
        return undefined;
    }
    try {
        return new RegExp(pattern);
    } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        throw new JsStringsError(`invalid pattern: ${message}`);
    }
}

/** Returns the closing quote offset, or -1 for an unterminated literal. */
function findLiteralEnd(buffer: Buffer, start: number, quote: number): number {
    for (let index = start; index < buffer.length; index += 1) {
        const byte = buffer[index];
        if (byte === 0x5c) {
            index += 1;
            continue;
        }
        if (byte === quote) {
            return index;
        }
        if (quote !== 0x60 && (byte === 0x0a || byte === 0x0d)) {
            // A plain literal cannot span a line; an apostrophe in a comment is not a literal.
            return -1;
        }
    }
    return -1;
}

/** Decodes the common JavaScript escape sequences. */
function unescapeJs(value: string): string {
    if (!value.includes('\\')) {
        return value;
    }
    let out = '';
    for (let index = 0; index < value.length; index += 1) {
        const character = value[index];
        if (character !== '\\') {
            out += character;
            continue;
        }
        index += 1;
        const next = value[index];
        if (next === undefined) {
            out += '\\';
            break;
        }
        switch (next) {
            case 'n':
                out += '\n';
                break;
            case 'r':
                out += '\r';
                break;
            case 't':
                out += '\t';
                break;
            case 'b':
                out += '\b';
                break;
            case 'f':
                out += '\f';
                break;
            case 'v':
                out += '\v';
                break;
            case '0':
                out += '\0';
                break;
            case 'x': {
                const hex = value.slice(index + 1, index + 3);
                if (/^[0-9a-fA-F]{2}$/.test(hex)) {
                    out += String.fromCharCode(Number.parseInt(hex, 16));
                    index += 2;
                } else {
                    out += 'x';
                }
                break;
            }
            case 'u': {
                if (value[index + 1] === '{') {
                    const close = value.indexOf('}', index + 2);
                    const hex = close < 0 ? '' : value.slice(index + 2, close);
                    if (/^[0-9a-fA-F]+$/.test(hex)) {
                        const code = Number.parseInt(hex, 16);
                        out += code <= 0x10ffff ? String.fromCodePoint(code) : '';
                        index = close;
                    } else {
                        out += 'u';
                    }
                } else {
                    const hex = value.slice(index + 1, index + 5);
                    if (/^[0-9a-fA-F]{4}$/.test(hex)) {
                        out += String.fromCharCode(Number.parseInt(hex, 16));
                        index += 4;
                    } else {
                        out += 'u';
                    }
                }
                break;
            }
            case '\r':
                if (value[index + 1] === '\n') {
                    index += 1;
                }
                break;
            case '\n':
            case '\u2028':
            case '\u2029':
                break;
            default:
                out += next;
                break;
        }
    }
    return out;
}
